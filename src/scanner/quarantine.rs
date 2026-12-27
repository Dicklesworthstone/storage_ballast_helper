//! Quarantine-first deletion (Layer 7).
//!
//! At Green, and for manual `clean`,
//! a candidate is not unlinked but renamed into
//! `<mount>/.sbh/quarantine/<decision-id>/<basename>` on the same
//! filesystem, next to a metadata record that names its original path. The
//! space is not freed yet; it is "reclaimable on demand": expired entries
//! are unlinked on Green ticks, and pressure drains the quarantine
//! oldest-first before any new deletion. `sbh undo <decision-id>` restores
//! an entry by renaming it back.
//!
//! Why: on 2026-05-16 and 2026-05-22 a mis-scoring deleted ~87 working
//! trees and ~28 crate directories at once, and the only remedy was a
//! backup. The vetoes that closed that hole cannot close the next one; at
//! Green there is time to keep the bytes around, so sbh does.
//!
//! Invariant (property-tested): a path is never both present at its
//! original location and held in quarantine.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::core::errors::{Result, SbhError};
use crate::scanner::deletion::{RecoveryCause, error_recovery_cause, read_only_is_mount_local};
use crate::scanner::patterns::ArtifactCategory;
use crate::scanner::protection::{MARKER_FILENAME, create_marker};

mod budget;
mod placement;
mod registered;
mod safety;

pub use budget::DEFAULT_DRAIN_WORK;
use budget::PurgeBudget;
#[cfg(feature = "daemon")]
pub(crate) use budget::sweep_maintenance_stores;
#[cfg(feature = "daemon")]
pub(crate) use placement::QuarantineScope;
pub use registered::{RegisteredStore, can_register, register, registered};
#[cfg(all(target_os = "linux", any(test, feature = "daemon")))]
pub(crate) use safety::mount_id as descriptor_mount_id;
#[cfg(unix)]
pub(crate) use safety::open_beneath;
#[cfg_attr(not(target_os = "linux"), allow(unused_imports))]
pub(crate) use safety::{remove_direct, remove_direct_with_authority};

/// Directory under the mount's `.sbh` that holds quarantined entries.
pub const QUARANTINE_DIR_NAME: &str = "quarantine";

/// Key in a record's decision snapshot that says `sbh clean` made the entry
/// (see [`QuarantineRecord::made_by_clean`]).
pub(crate) const MADE_BY_CLEAN: &str = "made_by_clean";

/// Default time an entry stays in quarantine before it is unlinked.
pub const DEFAULT_TTL_HOURS: u64 = 24;

/// Default share of the volume the quarantine may occupy before the oldest
/// entries are unlinked to make room.
pub const DEFAULT_MAX_BYTES_PCT: f64 = 5.0;

/// Initial delay after a failed automatic purge. Subsequent failures double
/// the delay until automatic attempts stop and the entry needs an operator.
pub const STUCK_RETRY_SECS: u64 = 3600;
const MAX_PURGE_FAILURES: u32 = 5;

/// Extension of the sidecar that remembers a failed purge. Deliberately not
/// `json`, so `records()` can never mistake it for a record.
const STUCK_EXTENSION: &str = "stuck";

#[cfg(test)]
std::thread_local! {
    static PURGE_SYNC_ERROR: std::cell::RefCell<Option<(PathBuf, i32)>> =
        const { std::cell::RefCell::new(None) };
    static TRANSFER_ERROR: std::cell::RefCell<Option<(PathBuf, TransferFailurePoint, i32)>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransferFailurePoint {
    PrepareSync,
    FinalizeSync,
}

/// Fail one native transaction boundary without bypassing source admission.
#[cfg(test)]
pub(crate) fn with_transfer_error<T>(
    source: &Path,
    point: TransferFailurePoint,
    errno: i32,
    run: impl FnOnce() -> T,
) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            TRANSFER_ERROR.with(|fault| *fault.borrow_mut() = None);
        }
    }
    TRANSFER_ERROR.with(|fault| {
        assert!(fault.borrow().is_none(), "nested transfer fault");
        *fault.borrow_mut() = Some((source.to_path_buf(), point, errno));
    });
    let _reset = Reset;
    run()
}

#[cfg(test)]
fn transfer_error(source: &Path, point: TransferFailurePoint) -> Option<io::Error> {
    TRANSFER_ERROR.with(|fault| {
        let mut fault = fault.borrow_mut();
        if fault
            .as_ref()
            .is_some_and(|(path, expected_point, _)| path == source && *expected_point == point)
        {
            fault
                .take()
                .map(|(_, _, errno)| io::Error::from_raw_os_error(errno))
        } else {
            None
        }
    })
}

/// Fail one real purge-intent sync on this thread, restoring the hook on panic.
#[cfg(test)]
pub(crate) fn with_purge_sync_error<T>(payload: &Path, errno: i32, run: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            PURGE_SYNC_ERROR.with(|fault| *fault.borrow_mut() = None);
        }
    }
    PURGE_SYNC_ERROR.with(|fault| {
        assert!(fault.borrow().is_none(), "nested purge sync fault");
        *fault.borrow_mut() = Some((payload.to_path_buf(), errno));
    });
    let _reset = Reset;
    run()
}

#[cfg(test)]
fn purge_sync_error(payload: &Path) -> Option<io::Error> {
    PURGE_SYNC_ERROR.with(|fault| {
        let mut fault = fault.borrow_mut();
        if fault.as_ref().is_some_and(|(path, _)| path == payload) {
            fault
                .take()
                .map(|(_, errno)| io::Error::from_raw_os_error(errno))
        } else {
            None
        }
    })
}

/// One entry a drain could not unlink, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainFailure {
    /// The decision whose entry would not go.
    pub decision_id: String,
    /// Where the entry is held.
    pub path: PathBuf,
    /// How many consecutive drains have failed on it, this one included.
    pub failures: u32,
    /// The `SBH-*` code of the underlying error, for the activity log.
    pub code: String,
    /// The underlying error.
    pub error: String,
    /// A filesystem incident stops the drain without an artifact cooldown.
    pub recovery_cause: Option<RecoveryCause>,
}

/// A native filesystem refusal, retained independently of purge authority.
/// Device evidence is present only after admission read the locked manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QuarantineRecoveryFailure {
    pub(crate) path: PathBuf,
    pub(crate) device_id: Option<u64>,
    pub(crate) failed_at: Instant,
    pub(crate) cause: RecoveryCause,
}

impl QuarantineRecoveryFailure {
    pub(crate) fn from_error(
        error: &SbhError,
        device_id: Option<u64>,
        failed_at: Instant,
    ) -> Option<Self> {
        let cause = error_recovery_cause(error)?;
        let SbhError::Io { path, .. } = error else {
            return None;
        };
        // A read-only bind in the daemon's namespace needs a unit fix, not
        // ballast release or a recovery hold on the writable superblock.
        if cause == RecoveryCause::ReadOnly && read_only_is_mount_local(path) {
            return None;
        }
        Some(Self {
            path: path.clone(),
            device_id,
            failed_at,
            cause,
        })
    }
}

type QuarantineRecoveryObserver<'a> = dyn FnMut(&QuarantineRecoveryFailure) + 'a;

/// How [`QuarantineStore::sweep`] drains a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepMode {
    /// The mount is under pressure: drain eligible entries, respecting retry holds.
    Pressure,
    /// Explicit emergency operation: retry even held entries under the caller's gates.
    OperatorEmergency,
    /// Routine upkeep: expired entries, then the oldest toward `cap_bytes`.
    Maintenance {
        /// Most bytes the store may hold; `None` skips the cap.
        cap_bytes: Option<u64>,
    },
}

/// What one [`QuarantineStore::sweep`] did.
#[derive(Debug, Default)]
pub struct SweepOutcome {
    /// Everything drained (expiry and cap merged).
    pub drained: DrainOutcome,
    /// Why entries were drained: `pressure`, `size cap` or `ttl`.
    pub reason: &'static str,
    /// Bytes still held afterwards (record estimates).
    pub held_bytes: u64,
}

/// One payload root actually unlinked and durably finalized by this drain.
///
/// An absent payload, interrupted restore, partial purge or failed finalization
/// is not a completion. Size remains the decision-time estimate, including zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineCompletion {
    /// The fresh manifest admitted while holding the store lock.
    pub record: QuarantineRecord,
    /// When permanent removal completed, rather than when it was quarantined.
    pub completed_at: SystemTime,
}

impl QuarantineCompletion {
    /// Structural classification captured when the artifact entered quarantine.
    /// Legacy or malformed snapshots stay unknown; paths are never guessed.
    #[must_use]
    pub fn category(&self) -> Option<ArtifactCategory> {
        self.record.category()
    }
}

/// Audit boundary for one bounded attempt to permanently remove a held entry.
///
/// Only `Completed` proves a payload removal and durable finalization. An
/// unmatched `Attempt`, or `Incomplete`, can describe a partially removed tree;
/// neither carries evidence of a particular reclaimed-byte count.
#[derive(Debug, Clone, Copy)]
pub enum QuarantineReceiptOutcome<'a> {
    /// The fresh selected manifest is locked and live authority was checked.
    /// The observer runs before any payload mutation, and authority is renewed
    /// after it returns because writing a receipt can block.
    Attempt,
    /// Physical removal and manifest finalization both completed.
    Completed(&'a QuarantineCompletion),
    /// A failure, work-budget pause or later pressure hold ended the attempt.
    /// Some children may already be removed; no successful root is implied.
    Incomplete(Option<&'a SbhError>),
    /// Live authority was withdrawn before payload removal was attempted.
    Cancelled,
}

pub(crate) type QuarantineReceiptObserver<'a> =
    dyn FnMut(&QuarantineRecord, &str, QuarantineReceiptOutcome<'_>) + 'a;

/// What a drain actually managed to do.
///
/// Drains are best-effort per entry: an artifact refusal must not abort the
/// batch. A native filesystem incident stops it until recovery instead of
/// assigning each remaining artifact a cooldown. Before this existed the
/// drains propagated the first
/// per-entry error with `?`, and because `records()` is sorted oldest-first
/// and the sweep re-enters from the top every minute, one stuck entry wedged
/// the whole store permanently while `sbh status` still read green.
/// A large payload may now span several calls. A budget pause preserves its
/// recovery metadata and is reported separately from a deletion failure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DrainOutcome {
    /// Entries unlinked.
    pub entries: usize,
    /// Bytes their records claimed. A partially purged entry is not credited
    /// until its payload root is removed and the transaction is finalized.
    pub bytes: u64,
    /// Successful physical removals whose metadata transaction also completed.
    /// The shared traversal budget bounds their count in every batch drain.
    pub completed: Vec<QuarantineCompletion>,
    /// Entries that would not unlink this pass.
    pub failures: Vec<DrainFailure>,
    /// Entries skipped because they are cooling down or need operator intervention.
    pub skipped_stuck: usize,
    /// Selected entries deferred without a deletion failure because of a
    /// budget pause, pressure hold, lock contention or changed inventory.
    /// This does not count the unvisited suffix after the drain yields.
    pub deferred_entries: usize,
    /// The shared traversal allowance ended before all requested work could
    /// finish. Call the drain again to resume from the remaining payloads.
    /// A pressure hold, contention or changed selection can defer work
    /// without setting this.
    pub budget_exhausted: bool,
}

impl DrainOutcome {
    /// Nothing was fully unlinked and nothing failed. Deferred work may still
    /// exist; inspect `budget_exhausted` and `deferred_entries` as well.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries == 0 && self.failures.is_empty()
    }

    /// `(entries, bytes)` for callers that only report totals.
    #[must_use]
    pub const fn counts(&self) -> (usize, u64) {
        (self.entries, self.bytes)
    }

    /// Fold `other` into this outcome (used when a TTL pass and a cap pass
    /// run in the same sweep).
    #[must_use]
    pub fn merged(mut self, other: Self) -> Self {
        self.entries = self.entries.saturating_add(other.entries);
        self.bytes = self.bytes.saturating_add(other.bytes);
        self.skipped_stuck = self.skipped_stuck.saturating_add(other.skipped_stuck);
        self.deferred_entries = self.deferred_entries.saturating_add(other.deferred_entries);
        self.budget_exhausted |= other.budget_exhausted;
        self.failures.extend(other.failures);
        self.completed.extend(other.completed);
        self
    }

    /// Failures seen for the first time, which are the ones worth logging.
    /// A still-stuck entry is not news every hour.
    pub fn new_failures(&self) -> impl Iterator<Item = &DrainFailure> {
        self.failures.iter().filter(|f| f.failures == 1)
    }
}

/// A durable reason for retaining a selected payload. Transient admission
/// failures (such as an expired lease) never become operator holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHold {
    /// An exclusion overlaps the original path and no tier exception applies.
    Excluded,
    /// An operator protection pattern covers the original path or its contents.
    Protected,
    /// A protection marker exists at the original path or an ancestor.
    Marker,
    /// Regret calibration suspended cleanup for the recorded category.
    CategorySuspended,
    /// An alias, marker or pattern check could not establish the policy.
    UnverifiedPath,
}

impl PolicyHold {
    /// Operator-facing explanation of the current refusal.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Excluded => "original path overlaps scanner.excluded_paths",
            Self::Protected => "original path overlaps scanner.protected_paths",
            Self::Marker => "original path or ancestor has a .sbh-protect marker",
            Self::CategorySuspended => "cleanup suspended for this artifact category",
            Self::UnverifiedPath => "could not verify protection of the original path",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum DrainSelection {
    Admit,
    Defer,
    Hold(PolicyHold),
}

impl From<bool> for DrainSelection {
    fn from(allowed: bool) -> Self {
        if allowed { Self::Admit } else { Self::Defer }
    }
}

/// A quarantine entry held by policy or a failed unlink, persisted next to
/// the record so the state survives a daemon restart and `sbh doctor` can
/// report it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StuckEntry {
    /// The decision whose entry will not go.
    pub decision_id: String,
    /// Where the entry is held.
    pub path: PathBuf,
    /// Consecutive failed drains.
    pub failures: u32,
    /// Failures since bounded retries were introduced. Old markers get a fresh
    /// attempt so an upgrade that repairs their underlying cause can recover them.
    #[serde(default)]
    pub retry_failures: u32,
    /// Unix seconds of the first failure.
    pub first_failed_at: u64,
    /// Unix seconds of the most recent failure.
    pub last_failed_at: u64,
    /// The most recent error.
    pub last_error: String,
    /// Last observed policy hold. Keep the real error history independent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hold: Option<PolicyHold>,
}

impl StuckEntry {
    /// Prefer the active policy hold over a historical unlink failure.
    #[must_use]
    pub fn reason(&self) -> &str {
        match self.policy_hold {
            Some(hold) => hold.reason(),
            None => &self.last_error,
        }
    }

    /// Automatic sweeps have stopped. Explicit restore and emergency retain
    /// their normal identity, protection and confirmation checks.
    #[must_use]
    pub const fn needs_operator(&self) -> bool {
        self.policy_hold.is_some() || self.retry_failures >= MAX_PURGE_FAILURES
    }

    /// Earliest Unix second an automatic purge can retry. A legacy marker is
    /// immediately eligible and a terminal marker has no scheduled retry.
    #[must_use]
    pub const fn next_retry_at(&self) -> Option<u64> {
        if self.policy_hold.is_some() {
            None
        } else {
            self.failure_retry_at()
        }
    }

    // Always renew policy on the next eligible sweep, even for a held
    // record. A hold can neither reset nor exhaust the I/O retry budget.
    const fn failure_retry_at(&self) -> Option<u64> {
        if self.retry_failures >= MAX_PURGE_FAILURES {
            None
        } else if self.retry_failures == 0 {
            Some(0)
        } else {
            let delay = STUCK_RETRY_SECS << (self.retry_failures - 1);
            Some(self.last_failed_at.saturating_add(delay))
        }
    }
}

/// What durable recovery metadata proves about the held payload.
///
/// A purge intent is recorded before unlinking, so `PurgeStarted` means
/// contents may be incomplete even if the next operation was refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryState {
    /// Legacy metadata cannot prove whether a prior purge removed children.
    #[default]
    Unknown,
    /// A durable intact witness proves this store has not begun a purge.
    Intact,
    /// Purge authority was durably recorded; only remaining contents survive.
    PurgeStarted,
}

impl RecoveryState {
    /// A recorded size estimate can describe the whole restored artifact only
    /// while the original intact witness remains valid.
    #[must_use]
    pub const fn is_intact(self) -> bool {
        matches!(self, Self::Intact)
    }
}

/// Identity evidence captured when a payload is moved into the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineAnchor {
    /// Inode of the store directory that owns the manifest and payload.
    pub store_inode: u64,
    /// Whether the admitted payload was a directory.
    pub is_directory: bool,
    /// Source-parent inode captured from its pinned descriptor before rename.
    /// Its device is the payload's filesystem, refreshed from the opened store.
    /// Older manifests cannot prove an aliased fallback origin this way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_parent_inode: Option<u64>,
}

/// The record kept next to a quarantined entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    /// The decision that quarantined the entry (`decision_log` id).
    pub decision_id: String,
    /// Where the entry lived.
    pub original_path: PathBuf,
    /// Where it is held now (`<root>/<decision-id>/<basename>`).
    pub quarantine_path: PathBuf,
    /// Device at admission on disk, refreshed from the opened store on read.
    pub device_id: u64,
    /// Store and payload evidence. Older manifests lack this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_anchor: Option<QuarantineAnchor>,
    /// Inode of the entry at quarantine time.
    pub inode: u64,
    /// Size estimate at decision time (bytes).
    pub size_bytes: u64,
    /// Unix seconds.
    pub quarantined_at: u64,
    /// Unix seconds after which the entry may be unlinked.
    pub expires_at: u64,
    /// Recovery completeness, renewed from the durable intact witness when read.
    /// Older manifests have no witness protocol and remain explicitly unknown.
    #[serde(default)]
    pub recovery_state: RecoveryState,
    /// A compact decision snapshot for `sbh explain`.
    #[serde(default)]
    pub decision: Option<serde_json::Value>,
}

impl QuarantineRecord {
    fn matches_payload(&self, device: u64, inode: u64, is_directory: bool) -> bool {
        self.device_id == device
            && self.inode == inode
            && self
                .identity_anchor
                .is_none_or(|anchor| anchor.is_directory == is_directory)
    }

    /// Structural classification captured by the original cleanup decision.
    /// Legacy or malformed snapshots stay unknown; paths are never guessed.
    #[must_use]
    pub fn category(&self) -> Option<ArtifactCategory> {
        self.decision
            .as_ref()?
            .get("category")?
            .as_str()?
            .parse()
            .ok()
    }

    /// Evidence required to spend RAM- or inode-only deletion authority.
    /// A prior recoverable move does not upgrade a weaker or missing decision.
    #[must_use]
    pub fn definite_category(&self) -> Option<ArtifactCategory> {
        if self.decision.as_ref()?.get("certainty")?.as_str()? != "Definite" {
            return None;
        }
        self.category()
            .filter(|category| *category != ArtifactCategory::Unknown)
    }

    /// Whether `sbh clean` made this entry, on folders its caller named.
    ///
    /// That caller chose the folder and was promised that the entry expires,
    /// so the daemon may remove it outside the folders it watches too.
    #[must_use]
    pub fn made_by_clean(&self) -> bool {
        self.decision
            .as_ref()
            .and_then(|decision| decision.get(MADE_BY_CLEAN))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
    }
}

/// Recoverable entries found without hiding gaps in the store inspection.
#[derive(Debug, Default)]
pub struct QuarantineInventory {
    /// Valid held records, ordered by quarantine time and then decision id.
    pub records: Vec<QuarantineRecord>,
    /// Retained entries or metadata that could not be accounted for.
    pub issues: Vec<QuarantineInventoryIssue>,
}

impl QuarantineInventory {
    /// Whether inspection found no unreadable or unrecognized entries.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.issues.is_empty()
    }
}

/// A coverage gap; it never supplies authority to remove the affected entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineInventoryIssue {
    /// Manifest, retained entry, or store whose inspection failed.
    pub path: PathBuf,
    /// Read or validation failure, suitable for recovery diagnostics.
    pub error: String,
}

/// Why a recoverable move was refused. This does not authorize an unlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineUnavailable {
    /// The quarantine root could not be created or is not a directory.
    RootUnavailable(String),
    /// The candidate lives on a different filesystem than the quarantine
    /// root: a rename would be a copy, which is neither instant nor safe.
    CrossDevice,
    /// The rename itself failed.
    RenameFailed(String),
    /// Preserve native filesystem failures across the recoverable-transfer
    /// boundary. Stringifying these used to prevent the executor from pausing
    /// EROFS/ENOSPC retries or publishing recovery to other workers.
    FilesystemFailure {
        /// Path of the failing source or quarantine operation.
        path: PathBuf,
        /// Native errno preserved across rollback and reporting.
        errno: i32,
        /// Device verified by the transaction, when available.
        device_id: Option<u64>,
        /// Original failure time, before cleanup or observer delays.
        failed_at: Instant,
        /// Captured before rollback or observers can change the namespace.
        /// A namespace-only read-only bind preserves errno without a hold.
        recovery_cause: Option<RecoveryCause>,
    },
    /// Live authority expired after the store was prepared. The original
    /// remains in place; this is a policy skip, not an unavailable store.
    AuthorizationDenied(crate::scanner::deletion::SkipReason),
}

impl QuarantineUnavailable {
    // A `map_err` adapter: callers hand over the owned error.
    #[allow(clippy::needless_pass_by_value)]
    fn root_io(path: &Path, error: io::Error, device_id: Option<u64>) -> Self {
        Self::filesystem_failure(path, &error, device_id, None)
            .unwrap_or_else(|| Self::RootUnavailable(error.to_string()))
    }

    fn filesystem_failure(
        path: &Path,
        error: &io::Error,
        device_id: Option<u64>,
        source: Option<&Path>,
    ) -> Option<Self> {
        let cause = crate::scanner::deletion::io_error_recovery_cause(error)?;
        let failed_at = Instant::now();
        // Rename can be refused by a read-only source bind even when its
        // same-device quarantine is writable. Retain that source attribution
        // and do not revoke the writable superblock's other mounts.
        let source_read_only = source
            .filter(|source| cause == RecoveryCause::ReadOnly && read_only_is_mount_local(source));
        let namespace_only = source_read_only.is_some()
            || (cause == RecoveryCause::ReadOnly && read_only_is_mount_local(path));
        Some(Self::FilesystemFailure {
            path: source_read_only.unwrap_or(path).to_path_buf(),
            errno: error.raw_os_error()?,
            device_id,
            failed_at,
            recovery_cause: (!namespace_only).then_some(cause),
        })
    }

    fn observed(self, observer: Option<TransferRecoveryObserver<'_>>) -> Self {
        if let Self::FilesystemFailure {
            path,
            device_id,
            failed_at,
            recovery_cause: Some(cause),
            ..
        } = &self
            && let Some(observer) = observer
        {
            observer(&QuarantineRecoveryFailure {
                path: path.clone(),
                device_id: *device_id,
                failed_at: *failed_at,
                cause: *cause,
            });
        }
        self
    }
}

/// Read-only live permission renewed after durable preparation, before rename.
pub(crate) type TransferAuthorization<'a> =
    &'a dyn Fn() -> std::result::Result<(), crate::scanner::deletion::SkipReason>;

/// Native-I/O-free revocation before transfer rollback or success reporting.
pub(crate) type TransferRecoveryObserver<'a> = &'a dyn Fn(&QuarantineRecoveryFailure);

impl std::fmt::Display for QuarantineUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootUnavailable(detail) => write!(f, "quarantine root unavailable: {detail}"),
            Self::CrossDevice => f.write_str("candidate is on a different filesystem"),
            Self::RenameFailed(detail) => write!(f, "rename into quarantine failed: {detail}"),
            Self::FilesystemFailure { path, errno, .. } => write!(
                f,
                "quarantine filesystem failure at {}: {}",
                path.display(),
                io::Error::from_raw_os_error(*errno)
            ),
            Self::AuthorizationDenied(reason) => {
                write!(
                    f,
                    "quarantine authorization withdrawn: {}",
                    reason.explanation()
                )
            }
        }
    }
}

/// What `restore` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// The decision whose entry was restored.
    pub decision_id: String,
    /// Where the entry was put back (differs from the record's original path
    /// only under `force_suffix`).
    pub restored_to: PathBuf,
    /// Original recorded estimate before any irreversible purge work.
    pub original_size_bytes: u64,
    /// Restored-byte estimate only when completeness is proven intact.
    /// Unknown or possibly partial contents have no defensible byte total.
    pub size_bytes: Option<u64>,
    /// Whether the recovered contents are intact, possibly partial, or unknown.
    pub completeness: RecoveryState,
}

/// A quarantine root on one mount.
#[derive(Debug, Clone)]
pub struct QuarantineStore {
    root: PathBuf,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(unix)]
fn device_of(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn device_of(_path: &Path) -> io::Result<(u64, u64)> {
    Ok((0, 0))
}

impl QuarantineStore {
    /// The store whose root directory is `root` (see `quarantine_root_for`).
    #[must_use]
    pub fn for_root(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// The store under a scan root or mount point: `<base>/.sbh/quarantine`.
    #[must_use]
    pub fn under(base: &Path) -> Self {
        Self {
            root: base.join(".sbh").join(QUARANTINE_DIR_NAME),
        }
    }

    /// A store at an explicit root (tests, `sbh undo --path`).
    #[must_use]
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// The directory holding the entries and their records.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Create the root (with its `.sbh-protect` marker so no scan ever
    /// scores it) or report why it cannot be used.
    fn ensure_root(&self) -> std::result::Result<(), QuarantineUnavailable> {
        fs::create_dir_all(&self.root)
            .map_err(|e| QuarantineUnavailable::root_io(&self.root, e, None))?;
        if !fs::symlink_metadata(&self.root).is_ok_and(|metadata| metadata.file_type().is_dir()) {
            return Err(QuarantineUnavailable::RootUnavailable(
                "not a directory, or is a symlink".to_string(),
            ));
        }
        if !self.root.join(MARKER_FILENAME).exists() {
            create_marker(&self.root, None).map_err(|error| match error {
                SbhError::Io { path, source } => {
                    QuarantineUnavailable::root_io(&path, source, None)
                }
                other => QuarantineUnavailable::RootUnavailable(other.to_string()),
            })?;
        }
        Ok(())
    }

    fn record_path(&self, decision_id: &str) -> PathBuf {
        self.root.join(format!("{decision_id}.json"))
    }

    fn entry_dir(&self, decision_id: &str) -> PathBuf {
        self.root.join(decision_id)
    }

    fn stuck_path(&self, decision_id: &str) -> PathBuf {
        self.root.join(format!("{decision_id}.{STUCK_EXTENSION}"))
    }

    /// The stuck marker for `decision_id`, if a drain has failed on it.
    fn stuck(&self, decision_id: &str) -> Option<StuckEntry> {
        safety::validate_id(decision_id).ok()?;
        safety::read_json(&self.stuck_path(decision_id)).ok()
    }

    /// Record (or extend) a failed purge. Returns the updated marker so the
    /// caller can tell a first failure from a repeat.
    fn note_stuck(&self, record: &QuarantineRecord, error: &str, now_unix: u64) -> StuckEntry {
        let previous = self.stuck(&record.decision_id);
        let marker = StuckEntry {
            decision_id: record.decision_id.clone(),
            path: record.quarantine_path.clone(),
            failures: previous
                .as_ref()
                .map_or(1, |p| p.failures.saturating_add(1)),
            retry_failures: previous
                .as_ref()
                .map_or(1, |p| p.retry_failures.saturating_add(1)),
            first_failed_at: previous
                .as_ref()
                .filter(|p| p.failures > 0)
                .map_or(now_unix, |p| p.first_failed_at),
            last_failed_at: now_unix,
            last_error: error.to_string(),
            policy_hold: None,
        };
        // Best-effort: if the marker cannot be written the drain still
        // continues, it just retries this entry next sweep instead of
        // cooling down. Never fail a drain over bookkeeping.
        // Selected-inventory callers may supply an invalid decision ID.
        // A refused purge must not turn its error bookkeeping into a path escape.
        if safety::validate_id(&record.decision_id).is_ok() {
            let _ = safety::write_json(&self.stuck_path(&record.decision_id), &marker);
        }
        marker
    }

    /// Automatic sweeps respect both a scheduled delay and a terminal hold.
    fn cooling_down(&self, decision_id: &str, now_unix: u64) -> bool {
        self.stuck(decision_id)
            .is_some_and(|s| s.failure_retry_at().is_none_or(|at| now_unix < at))
    }

    /// Every entry a drain has failed to unlink, oldest failure first.
    /// Markers whose record is already gone are dropped as they are found.
    pub fn stuck_entries(&self) -> Result<Vec<StuckEntry>> {
        self.list_stuck_entries(true)
    }

    /// Read failed-purge markers for status or doctor without changing the store.
    pub fn inspect_stuck_entries(&self) -> Result<Vec<StuckEntry>> {
        self.list_stuck_entries(false)
    }

    fn list_stuck_entries(&self, remove_orphans: bool) -> Result<Vec<StuckEntry>> {
        let mut stuck = Vec::new();
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(stuck),
            Err(e) => return Err(SbhError::io(&self.root, e)),
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some(STUCK_EXTENSION) {
                continue;
            }
            if let Ok(marker) = safety::read_json::<StuckEntry>(&path)
                && safety::validate_id(&marker.decision_id).is_ok()
                && path.file_stem().and_then(|s| s.to_str()) == Some(marker.decision_id.as_str())
            {
                // An orphan marker (record purged by another path) is noise.
                if self.record_path(&marker.decision_id).exists()
                    || safety::has_pending_record(self, &marker.decision_id)
                {
                    stuck.push(marker);
                } else if remove_orphans {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        stuck.sort_by(|a, b| {
            a.first_failed_at
                .cmp(&b.first_failed_at)
                .then_with(|| a.decision_id.cmp(&b.decision_id))
        });
        Ok(stuck)
    }

    /// Try one selected entry. Return false when a budget pause or transient
    /// contention yields the drain; genuine per-entry failures still let the
    /// batch continue. Filesystem incidents stop it without a payload cooldown.
    /// Never record an admission wait as a stuck payload.
    fn try_purge(
        &self,
        record: &QuarantineRecord,
        now_unix: u64,
        out: &mut DrainOutcome,
        budget: &mut PurgeBudget,
    ) -> bool {
        self.try_purge_with_gate(record, now_unix, out, budget, &mut |_| true)
    }

    fn try_purge_with_gate(
        &self,
        record: &QuarantineRecord,
        now_unix: u64,
        out: &mut DrainOutcome,
        budget: &mut PurgeBudget,
        gate: &mut impl FnMut(&QuarantineRecord) -> bool,
    ) -> bool {
        self.try_purge_with_filter(record, now_unix, out, budget, &mut |_| true, gate)
    }

    fn try_purge_with_filter(
        &self,
        record: &QuarantineRecord,
        now_unix: u64,
        out: &mut DrainOutcome,
        budget: &mut PurgeBudget,
        select: &mut impl FnMut(&QuarantineRecord) -> bool,
        gate: &mut impl FnMut(&QuarantineRecord) -> bool,
    ) -> bool {
        self.try_purge_with_receipts(record, now_unix, out, budget, select, gate, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_purge_with_receipts<S: Into<DrainSelection>>(
        &self,
        record: &QuarantineRecord,
        now_unix: u64,
        out: &mut DrainOutcome,
        budget: &mut PurgeBudget,
        select: &mut impl FnMut(&QuarantineRecord) -> S,
        gate: &mut impl FnMut(&QuarantineRecord) -> bool,
        receipt: Option<&mut QuarantineReceiptObserver<'_>>,
        recovery: Option<&mut QuarantineRecoveryObserver<'_>>,
    ) -> bool {
        // Selection runs on the fresh locked manifest, including subsequent
        // checkpoints within a partial payload. An ineligible oldest record
        // must not prevent later eligible records from relieving pressure.
        let mut filtered = false;
        let mut admitted_device = None;
        let mut admit = |fresh: &QuarantineRecord| {
            // This manifest was reopened beneath the locked store. Discovery
            // hints alone cannot assign an earlier lock/read failure a device.
            admitted_device = Some(fresh.device_id);
            match select(fresh).into() {
                DrainSelection::Admit => gate(fresh).into(),
                refusal => {
                    filtered = true;
                    refusal
                }
            }
        };
        // Charge attempted records as well as tree traversal, so a long run
        // of manifest/permission errors cannot receive a fresh budget per item.
        let result = if budget.take() {
            safety::purge_with_budget_gate_and_receipts(self, record, budget, &mut admit, receipt)
        } else {
            Ok(None)
        };
        match result {
            Ok(Some(purged)) => {
                out.entries += 1;
                out.bytes = out.bytes.saturating_add(purged.bytes);
                out.completed.extend(purged.completed);
            }
            Ok(None) => {
                out.deferred_entries += 1;
                out.budget_exhausted |= budget.exhausted();
                return filtered && !budget.exhausted();
            }
            Err(SbhError::Io { source, .. }) if source.kind() == io::ErrorKind::WouldBlock => {
                // Another cooperating operation owns the store, or the
                // selected manifest changed before locking. Stop this batch
                // without poisoning every following entry with a cooldown.
                out.deferred_entries += 1;
                return false;
            }
            Err(e) => {
                let recovery_failure =
                    QuarantineRecoveryFailure::from_error(&e, admitted_device, Instant::now());
                let recovery_cause = recovery_failure.as_ref().map(|failure| failure.cause);
                let failures = recovery_failure.as_ref().map_or_else(
                    || self.note_stuck(record, &e.to_string(), now_unix).failures,
                    |failure| {
                        // Publish revocation before best-effort native bookkeeping
                        // or another entry. A filesystem failure is not an artifact
                        // defect and must remain retryable after mount recovery.
                        if let Some(observer) = recovery {
                            observer(failure);
                        }
                        1
                    },
                );
                let code = e.code().to_string();
                let error = e.to_string();
                out.failures.push(DrainFailure {
                    decision_id: record.decision_id.clone(),
                    path: record.quarantine_path.clone(),
                    failures,
                    code,
                    error,
                    recovery_cause,
                });
                if recovery_cause.is_some() {
                    return false;
                }
            }
        }
        true
    }

    /// Move `path` into quarantine under `decision_id`. Same filesystem
    /// only. Failure does not authorize permanently deleting the candidate.
    pub fn quarantine(
        &self,
        path: &Path,
        decision_id: &str,
        size_bytes: u64,
        ttl: Duration,
        decision: Option<serde_json::Value>,
    ) -> std::result::Result<QuarantineRecord, QuarantineUnavailable> {
        // Capture admission before placement or store preparation can yield
        // to another writer. Neither operation may authorize a replacement
        // object that later appears at the same pathname.
        let expected = fs::symlink_metadata(path)
            .map_err(|error| QuarantineUnavailable::root_io(path, error, None))?;
        self.quarantine_checked(
            path,
            &expected,
            decision_id,
            size_bytes,
            ttl,
            decision,
            None,
            None,
        )
    }

    /// Carry the caller's admitted source identity through store preparation
    /// and the descriptor-relative transfer. A replacement is never adopted
    /// as the source of an already-approved quarantine operation.
    /// Renew optional live authority after store preparation and fsync; only
    /// a still-authorized source may enter the descriptor-relative rename.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn quarantine_checked(
        &self,
        path: &Path,
        expected: &fs::Metadata,
        decision_id: &str,
        size_bytes: u64,
        ttl: Duration,
        decision: Option<serde_json::Value>,
        authorize: Option<TransferAuthorization<'_>>,
        recovery: Option<TransferRecoveryObserver<'_>>,
    ) -> std::result::Result<QuarantineRecord, QuarantineUnavailable> {
        placement::validate(path, self.root()).map_err(|error| {
            QuarantineUnavailable::root_io(self.root(), error, None).observed(recovery)
        })?;
        safety::quarantine(
            self,
            path,
            expected,
            decision_id,
            size_bytes,
            ttl,
            decision,
            authorize,
            recovery,
        )
    }

    /// Every readable, valid record in the store, oldest first. Completed
    /// moves with a write-ahead `.pending` record are included after an
    /// interruption. Use [`Self::inventory`] when complete coverage matters.
    /// Record-specific recovery can still proceed despite a damaged peer.
    pub fn records(&self) -> Result<Vec<QuarantineRecord>> {
        Ok(self.inventory()?.records)
    }

    /// Inspect recovery records without dropping unreadable or invalid entries.
    ///
    /// This is read-only and does not recurse through held payloads. Empty
    /// pre-move reservations are not held data; a nonempty entry directory
    /// without a valid record leaves coverage incomplete. Concurrent changes
    /// can also leave gaps, so mutations must still revalidate each record.
    pub fn inventory(&self) -> Result<QuarantineInventory> {
        let mut inventory = QuarantineInventory::default();
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(inventory),
            Err(e) => return Err(SbhError::io(&self.root, e)),
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut directories = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    inventory.issues.push(QuarantineInventoryIssue {
                        path: self.root.clone(),
                        error: error.to_string(),
                    });
                    continue;
                }
            };
            let path = entry.path();
            if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("json" | "pending")
            ) {
                let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
                    inventory.issues.push(QuarantineInventoryIssue {
                        path,
                        error: "quarantine manifest has an invalid decision id".into(),
                    });
                    continue;
                };
                if seen.insert(id.to_string()) {
                    match self.record(id) {
                        Ok(Some(record)) => inventory.records.push(record),
                        Ok(None) => {}
                        Err(error) => inventory.issues.push(QuarantineInventoryIssue {
                            path,
                            error: error.to_string(),
                        }),
                    }
                }
                continue;
            }
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => directories.push(path),
                Ok(kind)
                    if kind.is_file()
                        && (entry.file_name() == MARKER_FILENAME
                            || matches!(
                                path.extension().and_then(|e| e.to_str()),
                                Some("intact" | "stuck" | "tmp")
                            )) => {}
                result => inventory.issues.push(QuarantineInventoryIssue {
                    path,
                    error: result.map_or_else(
                        |error| error.to_string(),
                        |_| "unrecognized quarantine store entry".into(),
                    ),
                }),
            }
        }
        let held_ids: std::collections::BTreeSet<_> = inventory
            .records
            .iter()
            .map(|record| record.decision_id.as_str())
            .collect();
        for path in directories {
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|id| held_ids.contains(id))
            {
                continue;
            }
            match holds_no_payload(&path) {
                Ok(true) => {}
                result => inventory.issues.push(QuarantineInventoryIssue {
                    path,
                    error: result.map_or_else(
                        |error| error.to_string(),
                        |_| "retained quarantine entry has no readable recovery record".into(),
                    ),
                }),
            }
        }
        inventory.records.sort_by(|a, b| {
            a.quarantined_at
                .cmp(&b.quarantined_at)
                .then_with(|| a.decision_id.cmp(&b.decision_id))
        });
        inventory
            .issues
            .sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.error.cmp(&b.error)));
        Ok(inventory)
    }

    /// The record for `decision_id`, if held.
    pub fn record(&self, decision_id: &str) -> Result<Option<QuarantineRecord>> {
        safety::read_record(self, decision_id)
    }

    /// Bytes held (the decision-time size estimates summed).
    pub fn held_bytes(&self) -> Result<u64> {
        Ok(self
            .records()?
            .iter()
            .map(|r| r.size_bytes)
            .fold(0u64, u64::saturating_add))
    }

    /// Unlink one entry for good (record included). Returns the bytes its
    /// record claimed. Unlike batch drains, this explicit operation runs to
    /// completion or a filesystem error without a cooperative work limit.
    pub fn purge(&self, decision_id: &str) -> Result<u64> {
        safety::purge(self, decision_id)
    }

    /// Drain expired entries using one shared [`DEFAULT_DRAIN_WORK`] allowance.
    ///
    /// Best-effort per entry: failures are recorded and skipped. A partial
    /// purge is instead deferred with its manifest intact and no stuck marker;
    /// another call continues removing the remaining children. Lock contention
    /// or changed selection defers without a cooldown too. `Err` means the
    /// store itself could not be read. Inventory and sync are not time-bounded.
    pub fn drain_expired(&self, now_unix: u64) -> Result<DrainOutcome> {
        self.drain_expired_with_budget(now_unix, DEFAULT_DRAIN_WORK)
    }

    /// `drain_expired` with an explicit traversal-work allowance. Very small
    /// allowances may not reach a leaf in a deep tree; increase the allowance
    /// or use explicit `purge` to finish one entry synchronously.
    pub fn drain_expired_with_budget(
        &self,
        now_unix: u64,
        max_steps: usize,
    ) -> Result<DrainOutcome> {
        let mut out = DrainOutcome::default();
        let mut budget = PurgeBudget::bounded(max_steps);
        for record in self.records()? {
            if record.expires_at > now_unix {
                continue;
            }
            if self.cooling_down(&record.decision_id, now_unix) {
                out.skipped_stuck += 1;
                continue;
            }
            if !self.try_purge(&record, now_unix, &mut out, &mut budget) {
                break;
            }
        }
        Ok(out)
    }

    /// Drain oldest-first until the byte target, store end, or shared work
    /// allowance is reached. Inspect deferred work before assuming all
    /// requested space could be reclaimed in this call.
    pub fn drain_oldest(&self, bytes_needed: u64) -> Result<DrainOutcome> {
        self.drain_oldest_inner(bytes_needed, now_secs(), false, DEFAULT_DRAIN_WORK)
    }

    /// `drain_oldest`, ignoring the stuck cooldown, not the work allowance.
    /// For an explicit retry even when automatic sweeps have stopped.
    pub fn drain_oldest_forced(&self, bytes_needed: u64) -> Result<DrainOutcome> {
        self.drain_oldest_inner(bytes_needed, now_secs(), true, DEFAULT_DRAIN_WORK)
    }

    fn drain_oldest_inner(
        &self,
        bytes_needed: u64,
        now_unix: u64,
        force: bool,
        max_steps: usize,
    ) -> Result<DrainOutcome> {
        let mut out = DrainOutcome::default();
        if bytes_needed == 0 {
            return Ok(out);
        }
        let mut budget = PurgeBudget::bounded(max_steps);
        for record in self.records()? {
            if out.bytes >= bytes_needed {
                break;
            }
            if !force && self.cooling_down(&record.decision_id, now_unix) {
                out.skipped_stuck += 1;
                continue;
            }
            if !self.try_purge(&record, now_unix, &mut out, &mut budget) {
                break;
            }
        }
        Ok(out)
    }

    /// Request reclamation of everything held, including cooling-down entries.
    /// Large stores may require several calls; a pause is reported rather than
    /// monopolizing a monitoring tick until a whole payload tree is unlinked.
    pub fn drain_all(&self) -> Result<DrainOutcome> {
        self.drain_oldest_forced(u64::MAX)
    }

    /// `drain_all` with an explicit allowance shared by every selected entry.
    /// This is a traversal bound, not an elapsed-time or inventory-size bound.
    pub fn drain_all_with_budget(&self, max_steps: usize) -> Result<DrainOutcome> {
        self.drain_oldest_inner(u64::MAX, now_secs(), true, max_steps)
    }

    /// Drain oldest entries toward `max_bytes`, within the shared work limit.
    /// A deferred outcome means the cap may need another sweep to be reached.
    pub fn enforce_cap(&self, max_bytes: u64) -> Result<DrainOutcome> {
        let held = self.held_bytes()?;
        if held <= max_bytes {
            return Ok(DrainOutcome::default());
        }
        self.drain_oldest(held - max_bytes)
    }

    /// One sweep over a single read of the records: in [`SweepMode::Pressure`]
    /// drain eligible entries while honoring persistent retry holds; in
    /// [`SweepMode::Maintenance`] drain expired entries, then the oldest toward
    /// the byte cap (like [`Self::drain_expired`] then [`Self::enforce_cap`]).
    /// Reports what is still held. The daemon sweeps every store each minute,
    /// and every tick under pressure; the separate calls read and parsed every
    /// record three or four times per sweep (bd-os02).
    pub fn sweep(&self, now_unix: u64, mode: SweepMode) -> Result<SweepOutcome> {
        self.sweep_with_pressure_gate(now_unix, mode, |_| true)
    }

    /// Renew pressure authority after locking and admitting each manifest, and
    /// after at most 64 payload unlink attempts within a large entry.
    ///
    /// A false gate cooperatively defers the sweep without recording a failure
    /// or cooldown. Any remaining payload and its manifest stay recoverable;
    /// partial entries do not receive a reclaimed-byte credit. The work budget
    /// continues to bound traversal independently of the pressure checks.
    ///
    /// Maintenance has its own TTL/cap authority and does not call this gate.
    /// The callback runs under the store lock: it may inspect live filesystem
    /// and policy state, but must not reenter or modify the quarantine store.
    pub fn sweep_with_pressure_gate(
        &self,
        now_unix: u64,
        mode: SweepMode,
        gate: impl FnMut(&QuarantineRecord) -> bool,
    ) -> Result<SweepOutcome> {
        self.sweep_with_pressure_filter(now_unix, mode, |_| true, gate)
    }

    /// Apply narrower resource eligibility without starving later entries.
    ///
    /// Both callbacks inspect the fresh locked manifest and are renewed at the
    /// same bounded checkpoints. A false selection retains this entry and
    /// continues to the next one; a false gate stops the sweep. Both defer
    /// without failure, cooldown or completed-removal credit. Rejected entries
    /// consume the same record-attempt budget as accepted entries.
    ///
    /// Maintenance ignores both callbacks and retains its TTL/cap authority.
    /// Callbacks must not reenter or modify the quarantine store.
    pub fn sweep_with_pressure_filter(
        &self,
        now_unix: u64,
        mode: SweepMode,
        select: impl FnMut(&QuarantineRecord) -> bool,
        gate: impl FnMut(&QuarantineRecord) -> bool,
    ) -> Result<SweepOutcome> {
        self.sweep_with_gates(now_unix, mode, select, gate, |_| true)
    }

    /// Purge operator-approved entries under fresh pressure checks, observing
    /// each attempt before mutation and its outcome before the next entry.
    ///
    /// Attempt receipts run under the store lock on the fresh admitted manifest;
    /// the callback must not reenter or modify the quarantine store. Pressure
    /// and selection are renewed after it returns. Outcome receipts run after
    /// releasing the lock. Observers are advisory and must handle their own I/O
    /// errors so emergency recovery never depends on a writable audit sink.
    pub fn drain_emergency_with_receipts(
        &self,
        now_unix: u64,
        select: impl FnMut(&QuarantineRecord) -> bool,
        gate: impl FnMut(&QuarantineRecord) -> bool,
        receipt: impl FnMut(&QuarantineRecord, &str, QuarantineReceiptOutcome<'_>),
    ) -> Result<DrainOutcome> {
        Ok(self.drain_emergency_records_with_receipts(
            &self.records()?,
            now_unix,
            select,
            gate,
            receipt,
        ))
    }

    /// Drain only the caller's selected inventory, with the same locked manifest,
    /// payload identity, receipt and live-authority checks as an emergency sweep.
    ///
    /// An ancestor store can contain unrelated scan roots' payloads. Omitting
    /// those records avoids spending this drain's budget or reporting them as
    /// deferred work. Supplied records are discovery evidence only: each is
    /// reopened and must still match the store's fresh manifest before mutation.
    pub fn drain_emergency_records_with_receipts(
        &self,
        records: &[QuarantineRecord],
        now_unix: u64,
        mut select: impl FnMut(&QuarantineRecord) -> bool,
        mut gate: impl FnMut(&QuarantineRecord) -> bool,
        mut receipt: impl FnMut(&QuarantineRecord, &str, QuarantineReceiptOutcome<'_>),
    ) -> DrainOutcome {
        self.drain_pressure_records(
            records,
            now_unix,
            SweepMode::OperatorEmergency,
            &mut select,
            &mut gate,
            Some(&mut receipt),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_pressure_records<S: Into<DrainSelection>>(
        &self,
        records: &[QuarantineRecord],
        now_unix: u64,
        mode: SweepMode,
        select: &mut impl FnMut(&QuarantineRecord) -> S,
        gate: &mut impl FnMut(&QuarantineRecord) -> bool,
        mut receipt: Option<&mut QuarantineReceiptObserver<'_>>,
        mut recovery: Option<&mut QuarantineRecoveryObserver<'_>>,
    ) -> DrainOutcome {
        let mut drained = DrainOutcome::default();
        let mut budget = PurgeBudget::bounded(DEFAULT_DRAIN_WORK);
        for entry in records {
            if mode != SweepMode::OperatorEmergency
                && self.cooling_down(&entry.decision_id, now_unix)
            {
                drained.skipped_stuck += 1;
                continue;
            }
            let keep_going = self.try_purge_with_receipts(
                entry,
                now_unix,
                &mut drained,
                &mut budget,
                select,
                gate,
                receipt.as_deref_mut(),
                recovery.as_deref_mut(),
            );
            if !keep_going {
                break;
            }
        }
        drained
    }

    /// Sweep with distinct pressure and maintenance mutation authority.
    ///
    /// Pressure uses `select` and `pressure_gate` exactly as
    /// [`Self::sweep_with_pressure_filter`]. TTL/cap maintenance instead renews
    /// `maintenance_gate` after manifest admission, after durable recovery-state
    /// updates, and at the same bounded payload checkpoints. Maintenance never
    /// borrows resource selection or a pressure goal.
    ///
    /// A refused maintenance gate pauses the entire sweep, including any cap
    /// phase that would otherwise follow expiry. Remaining payloads stay
    /// recoverable without a failure, cooldown or completed-removal credit.
    /// None of these callbacks may reenter or modify the quarantine store.
    pub fn sweep_with_gates(
        &self,
        now_unix: u64,
        mode: SweepMode,
        select: impl FnMut(&QuarantineRecord) -> bool,
        pressure_gate: impl FnMut(&QuarantineRecord) -> bool,
        maintenance_gate: impl FnMut(&QuarantineRecord) -> bool,
    ) -> Result<SweepOutcome> {
        self.sweep_with_filters_and_gates(
            now_unix,
            mode,
            select,
            pressure_gate,
            |_| true,
            maintenance_gate,
        )
    }

    /// Sweep with separate record selection for pressure and maintenance.
    ///
    /// Both filters renew against the locked manifest and at the bounded
    /// payload checkpoints. A rejected record remains recoverable while later
    /// eligible records can proceed. A rejected mutation gate instead pauses
    /// the entire sweep, including its remaining TTL/cap phases. Maintenance
    /// never borrows the pressure filter or its resource-specific authority.
    pub fn sweep_with_filters_and_gates(
        &self,
        now_unix: u64,
        mode: SweepMode,
        select: impl FnMut(&QuarantineRecord) -> bool,
        pressure_gate: impl FnMut(&QuarantineRecord) -> bool,
        maintenance_select: impl FnMut(&QuarantineRecord) -> bool,
        maintenance_gate: impl FnMut(&QuarantineRecord) -> bool,
    ) -> Result<SweepOutcome> {
        self.sweep_with_filters_gates_and_recovery(
            now_unix,
            mode,
            select,
            pressure_gate,
            maintenance_select,
            maintenance_gate,
            |_| {},
        )
    }

    /// Publish a typed filesystem incident before bookkeeping or later entries.
    /// Inventory failures have no admitted device. The observer must retain
    /// revocation even after cancellation and must not perform native I/O.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sweep_with_filters_gates_and_recovery<S: Into<DrainSelection>>(
        &self,
        now_unix: u64,
        mode: SweepMode,
        mut select: impl FnMut(&QuarantineRecord) -> S,
        mut pressure_gate: impl FnMut(&QuarantineRecord) -> bool,
        mut maintenance_select: impl FnMut(&QuarantineRecord) -> bool,
        mut maintenance_gate: impl FnMut(&QuarantineRecord) -> bool,
        mut recovery: impl FnMut(&QuarantineRecoveryFailure),
    ) -> Result<SweepOutcome> {
        let records = self.records().inspect_err(|error| {
            if let Some(failure) =
                QuarantineRecoveryFailure::from_error(error, None, Instant::now())
            {
                recovery(&failure);
            }
        })?;
        let mut held = records
            .iter()
            .map(|r| r.size_bytes)
            .fold(0u64, u64::saturating_add);
        let mut drained = DrainOutcome::default();
        let mut reason = "ttl";
        match mode {
            SweepMode::Pressure | SweepMode::OperatorEmergency => {
                reason = "pressure";
                drained = self.drain_pressure_records(
                    &records,
                    now_unix,
                    mode,
                    &mut select,
                    &mut pressure_gate,
                    None,
                    Some(&mut recovery),
                );
            }
            SweepMode::Maintenance { cap_bytes } => {
                let mut purged = std::collections::HashSet::new();
                let mut budget = PurgeBudget::bounded(DEFAULT_DRAIN_WORK);
                let mut keep_going = true;
                for entry in records.iter().filter(|r| r.expires_at <= now_unix) {
                    if self.cooling_down(&entry.decision_id, now_unix) {
                        drained.skipped_stuck += 1;
                        continue;
                    }
                    let before = drained.entries;
                    keep_going = self.try_purge_with_receipts(
                        entry,
                        now_unix,
                        &mut drained,
                        &mut budget,
                        &mut maintenance_select,
                        &mut maintenance_gate,
                        None,
                        Some(&mut recovery),
                    );
                    if drained.entries > before {
                        purged.insert(entry.decision_id.as_str());
                    }
                    if !keep_going {
                        break;
                    }
                }
                let remaining = held.saturating_sub(drained.bytes);
                if keep_going
                    && let Some(cap) = cap_bytes
                    && remaining > cap
                {
                    let needed = remaining - cap;
                    let mut capped = DrainOutcome::default();
                    let mut budget = PurgeBudget::bounded(DEFAULT_DRAIN_WORK);
                    for entry in records
                        .iter()
                        .filter(|r| !purged.contains(r.decision_id.as_str()))
                    {
                        if capped.bytes >= needed {
                            break;
                        }
                        if self.cooling_down(&entry.decision_id, now_unix) {
                            capped.skipped_stuck += 1;
                            continue;
                        }
                        if !self.try_purge_with_receipts(
                            entry,
                            now_unix,
                            &mut capped,
                            &mut budget,
                            &mut maintenance_select,
                            &mut maintenance_gate,
                            None,
                            Some(&mut recovery),
                        ) {
                            break;
                        }
                    }
                    if capped.entries > 0 {
                        reason = "size cap";
                    }
                    drained = drained.merged(capped);
                }
            }
        }
        held = held.saturating_sub(drained.bytes);
        Ok(SweepOutcome {
            drained,
            reason,
            held_bytes: held,
        })
    }

    /// Put an entry back where it came from by rename. Refuses when the
    /// original path exists again unless `force_suffix`, which restores to
    /// `<original>.restored-<decision-id>` instead. After a partial purge,
    /// only the payload's remaining contents can be restored.
    pub fn restore(&self, decision_id: &str, force_suffix: bool) -> Result<RestoreOutcome> {
        safety::restore(self, decision_id, force_suffix, None)
    }

    /// Restore only the entry selected from a previous inventory. Re-read its
    /// manifest under the store lock and refuse changed origins, identities
    /// or recovery evidence rather than granting a reused ID the old scope.
    pub fn restore_reviewed(
        &self,
        reviewed: &QuarantineRecord,
        force_suffix: bool,
    ) -> Result<RestoreOutcome> {
        safety::restore(self, &reviewed.decision_id, force_suffix, Some(reviewed))
    }

    /// Restore a reviewed entry beneath directories restored by this operation.
    /// Every supplied ancestor must still occupy its original destination with
    /// the reviewed device and inode before the descendant can be renamed.
    pub fn restore_reviewed_with_ancestors(
        &self,
        reviewed: &QuarantineRecord,
        force_suffix: bool,
        ancestors: &[&QuarantineRecord],
    ) -> Result<RestoreOutcome> {
        safety::restore_with_ancestors(self, reviewed, force_suffix, ancestors)
    }

    /// The record whose original path is `path`, if held.
    pub fn record_for_path(&self, path: &Path) -> Result<Option<QuarantineRecord>> {
        let path = std::path::absolute(path).map_err(|e| SbhError::io(path, e))?;
        Ok(self
            .records()?
            .into_iter()
            .find(|record| std::path::absolute(&record.original_path).is_ok_and(|p| p == path)))
    }
}

#[cfg(test)]
fn write_record(path: &Path, record: &QuarantineRecord) -> io::Result<()> {
    safety::write_json(path, record)
}

/// Place quarantine beneath a same-filesystem configured ancestor or mount.
///
/// Select the deepest ancestor, excluding the candidate itself.
/// Aliases are resolved for comparison without changing the store's spelling.
#[must_use]
pub fn quarantine_root_for(path: &Path, roots: &[PathBuf]) -> PathBuf {
    placement::root_for(path, roots)
}

/// The highest ancestor of `path` on the same device: its mount point
/// (`/` when the path cannot be stat'ed).
#[must_use]
pub fn mount_point_of(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = fs::symlink_metadata(path) else {
            return PathBuf::from("/");
        };
        let dev = meta.dev();
        let mut current = path.to_path_buf();
        loop {
            let Some(parent) = current.parent() else {
                return current;
            };
            match fs::metadata(parent) {
                Ok(m) if m.dev() == dev => current = parent.to_path_buf(),
                _ => return current,
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        PathBuf::from("/")
    }
}

/// The lock files Cargo keeps in a build profile.
const CARGO_LOCKS: [&str; 3] = [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];

/// An entry directory without a record holds nothing to recover when it is
/// empty or keeps only a protection marker. Restoring a protected entry moves
/// its payload out but leaves the operator's marker, and with it the
/// directory; that must not make every later search of the store incomplete.
/// The same goes for empty Cargo locks: an entry that holds a `debug` folder
/// looks like a target directory, and another program had locked four of them
/// (hz3 and yto, 2026-12-24). After the purge the locks remained, and the size
/// cap of that store was suspended for good (bd-73b6).
fn holds_no_payload(path: &Path) -> io::Result<bool> {
    for child in fs::read_dir(path)? {
        let child = child?;
        let name = child.file_name();
        let idle_file = child.file_type()?.is_file()
            && (name == MARKER_FILENAME
                || (CARGO_LOCKS.iter().any(|lock| name == *lock) && child.metadata()?.len() == 0));
        if !idle_file {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn tree(dir: &Path, name: &str, files: usize) -> PathBuf {
        let root = dir.join(name);
        fs::create_dir_all(root.join("deep")).unwrap();
        for i in 0..files {
            fs::write(root.join("deep").join(format!("f{i}")), vec![b'x'; 100 + i]).unwrap();
        }
        root
    }

    #[test]
    fn inventory_reports_damaged_and_unmanifested_payloads_without_hiding_healthy_records() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        let healthy = store
            .quarantine(
                &tree(dir.path(), "healthy", 1),
                "healthy",
                100,
                Duration::ZERO,
                None,
            )
            .unwrap();
        let damaged = store
            .quarantine(
                &tree(dir.path(), "damaged", 1),
                "damaged",
                100,
                Duration::ZERO,
                None,
            )
            .unwrap();
        fs::write(store.record_path("damaged"), b"{broken").unwrap();
        let orphan = tree(store.root(), "lost-record/payload", 1);
        let empty = store.entry_dir("empty-reservation");
        fs::create_dir(&empty).unwrap();

        let inventory = store.inventory().unwrap();
        assert!(!inventory.is_complete());
        assert_eq!(inventory.records, vec![healthy.clone()]);
        assert!(
            inventory
                .issues
                .iter()
                .any(|issue| issue.path == store.record_path("damaged"))
        );
        assert!(
            inventory
                .issues
                .iter()
                .any(|issue| issue.path == store.entry_dir("lost-record"))
        );
        assert!(!inventory.issues.iter().any(|issue| issue.path == empty));
        assert_eq!(store.records().unwrap(), vec![healthy.clone()]);

        store.restore("healthy", false).unwrap();
        assert!(healthy.original_path.join("deep/f0").exists());
        assert!(damaged.quarantine_path.join("deep/f0").exists());
        assert!(orphan.join("deep/f0").exists());
        let remaining = store.inventory().unwrap();
        assert!(remaining.records.is_empty());
        assert!(
            !remaining.is_complete(),
            "retained payloads are not an empty store"
        );
    }

    #[test]
    fn inventory_ignores_a_restored_entry_kept_only_by_its_protection_marker() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        let record = store
            .quarantine(
                &tree(dir.path(), "protected", 1),
                "protected",
                100,
                Duration::ZERO,
                None,
            )
            .unwrap();
        // `sbh protect` on a held entry writes its marker beside the payload.
        create_marker(&store.entry_dir("protected"), None).unwrap();
        store.restore("protected", false).unwrap();
        assert!(record.original_path.join("deep/f0").exists());
        let entry = store.entry_dir("protected");
        let mut left: Vec<_> = fs::read_dir(&entry)
            .unwrap()
            .map(|child| child.unwrap().file_name())
            .collect();
        left.sort();
        assert_eq!(left, vec![std::ffi::OsString::from(MARKER_FILENAME)]);

        let inventory = store.inventory().unwrap();
        assert!(inventory.is_complete(), "{:?}", inventory.issues);
        assert!(inventory.records.is_empty());

        // Anything beside the marker is still unaccounted payload.
        fs::write(entry.join("payload"), b"x").unwrap();
        let damaged = store.inventory().unwrap();
        assert!(!damaged.is_complete());
        assert!(damaged.issues.iter().any(|issue| issue.path == entry));
    }

    #[test]
    fn inventory_ignores_a_purged_entry_kept_only_by_empty_cargo_locks() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        store
            .quarantine(
                &tree(dir.path(), "debug", 1),
                "locked",
                100,
                Duration::ZERO,
                None,
            )
            .unwrap();
        // Another program takes the entry for a target directory and locks it.
        let entry = store.entry_dir("locked");
        for lock in CARGO_LOCKS {
            fs::write(entry.join(lock), b"").unwrap();
        }
        assert!(store.purge("locked").unwrap() > 0);
        assert!(!entry.join("debug").exists());
        assert!(entry.join(CARGO_LOCKS[0]).exists());
        let inventory = store.inventory().unwrap();
        assert!(inventory.is_complete(), "{:?}", inventory.issues);
        assert!(inventory.records.is_empty());

        // A lock with content is not one of Cargo's, and may be payload.
        fs::write(entry.join(CARGO_LOCKS[0]), b"x").unwrap();
        let damaged = store.inventory().unwrap();
        assert!(damaged.issues.iter().any(|issue| issue.path == entry));
    }

    #[test]
    fn inventory_preserves_pending_moves_and_ignores_empty_unmoved_reservations() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        let mut held = Vec::new();
        for id in ["complete", "pending", "unmoved"] {
            let record = store
                .quarantine(&tree(dir.path(), id, 1), id, 100, Duration::ZERO, None)
                .unwrap();
            if id == "complete" {
                fs::hard_link(
                    store.record_path(id),
                    store.root().join(format!("{id}.pending")),
                )
                .unwrap();
            } else {
                fs::rename(
                    store.record_path(id),
                    store.root().join(format!("{id}.pending")),
                )
                .unwrap();
            }
            if id == "unmoved" {
                fs::rename(&record.quarantine_path, &record.original_path).unwrap();
            } else {
                held.push(record);
            }
        }
        let inventory = store.inventory().unwrap();
        assert!(inventory.is_complete(), "{:?}", inventory.issues);
        assert_eq!(inventory.records, held);
        assert!(store.record("unmoved").unwrap().is_none());
        assert!(dir.path().join("unmoved/deep/f0").exists());

        fs::write(store.root().join("invalid id.json"), b"{}").unwrap();
        let invalid = store.inventory().unwrap();
        assert!(!invalid.is_complete());
        assert_eq!(invalid.records, held);
        assert!(
            invalid
                .issues
                .iter()
                .any(|issue| issue.path == store.root().join("invalid id.json"))
        );
    }

    #[test]
    fn selected_emergency_inventory_rejects_ids_without_writing_outside_store() {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().canonicalize().unwrap();
        let store = QuarantineStore::at(base.join("quarantine"));
        let payload = tree(&base, "target", 1);
        let selected = store
            .quarantine(&payload, "held", 100, Duration::ZERO, None)
            .unwrap();
        for id in [
            "../outside".to_string(),
            base.join("outside").to_string_lossy().into_owned(),
        ] {
            let mut forged = selected.clone();
            forged.decision_id = id;
            let drained = store.drain_emergency_records_with_receipts(
                &[forged],
                0,
                |_| true,
                |_| true,
                |_, _, _| panic!("invalid record must not begin a removal"),
            );
            assert_eq!(drained.failures.len(), 1);
            assert_eq!(drained.entries, 0);
            assert!(!base.join("outside.stuck").exists());
            assert_eq!(store.record("held").unwrap().unwrap(), selected);
            assert!(selected.quarantine_path.join("deep/f0").exists());
        }
    }

    fn tree_digest(root: &Path) -> BTreeSet<(PathBuf, Vec<u8>)> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeSet<(PathBuf, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(base, &path, out);
                } else {
                    out.insert((
                        path.strip_prefix(base).unwrap().to_path_buf(),
                        fs::read(&path).unwrap(),
                    ));
                }
            }
        }
        let mut out = BTreeSet::new();
        walk(root, root, &mut out);
        out
    }

    #[test]
    fn quarantine_renames_within_the_device_and_restore_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        let target = tree(dir.path(), "proj/target", 5);
        let before = tree_digest(&target);
        let record = store
            .quarantine(&target, "d1", 4096, Duration::from_hours(24), None)
            .unwrap();
        assert!(!target.exists(), "the original is gone");
        assert!(record.quarantine_path.exists());
        assert!(
            store.root().join(MARKER_FILENAME).exists(),
            "root is protected"
        );
        assert_eq!(store.records().unwrap().len(), 1);
        assert_eq!(store.held_bytes().unwrap(), 4096);
        assert_eq!(
            store.record_for_path(&target).unwrap().unwrap().decision_id,
            "d1"
        );

        let outcome = store.restore("d1", false).unwrap();
        assert_eq!(outcome.restored_to, target);
        assert_eq!(outcome.completeness, RecoveryState::Intact);
        assert_eq!(outcome.size_bytes, Some(4096));
        assert_eq!(outcome.original_size_bytes, 4096);
        assert!(!store.root().join("d1.intact").exists());
        assert_eq!(tree_digest(&target), before, "restore is byte-identical");
        assert!(store.records().unwrap().is_empty());
        assert!(store.record("d1").unwrap().is_none());
    }

    #[test]
    fn restore_refuses_an_existing_original_unless_suffixed() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        let target = tree(dir.path(), "proj/target", 2);
        store
            .quarantine(&target, "d2", 10, Duration::from_hours(1), None)
            .unwrap();
        // A rebuild recreates the original path.
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("new"), b"fresh").unwrap();
        let err = store.restore("d2", false).unwrap_err().to_string();
        assert!(err.contains("exists again"), "{err}");
        assert!(store.record("d2").unwrap().is_some(), "still held");
        let outcome = store.restore("d2", true).unwrap();
        assert_eq!(
            outcome.restored_to,
            dir.path().join("proj").join("target.restored-d2")
        );
        assert!(outcome.restored_to.join("deep").join("f0").exists());
        assert!(target.join("new").exists(), "the rebuild is untouched");
        assert!(store.restore("d2", true).is_err(), "restored once only");
    }

    #[test]
    fn cross_device_candidates_are_refused() {
        // /dev/shm (tmpfs) is a different device from /data/tmp or /tmp on
        // every host this runs on; skip honestly when it is not.
        let shm = Path::new("/dev/shm");
        if !shm.is_dir() {
            eprintln!("no /dev/shm here; cross-device case not exercised");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        store.ensure_root().unwrap();
        let (root_dev, _) = device_of(store.root()).unwrap();
        let (shm_dev, _) = device_of(shm).unwrap();
        if root_dev == shm_dev {
            eprintln!("/dev/shm shares a device with the scratch dir; case not exercised");
            return;
        }
        let victim = tempfile::tempdir_in(shm).unwrap();
        let file = victim.path().join("artifact");
        fs::write(&file, b"x").unwrap();
        let err = store
            .quarantine(&file, "d3", 1, Duration::from_hours(1), None)
            .unwrap_err();
        assert_eq!(err, QuarantineUnavailable::CrossDevice);
        assert!(file.exists(), "a refused quarantine touches nothing");
    }

    #[test]
    fn an_unusable_root_is_reported_not_unlinked() {
        let dir = tempfile::tempdir().unwrap();
        // A file where the root should be.
        let root = dir.path().join("q");
        fs::write(&root, b"not a dir").unwrap();
        let store = QuarantineStore::at(root);
        let target = tree(dir.path(), "proj/target", 1);
        let err = store
            .quarantine(&target, "d4", 1, Duration::from_hours(1), None)
            .unwrap_err();
        assert!(
            matches!(err, QuarantineUnavailable::RootUnavailable(_)),
            "{err}"
        );
        assert!(target.exists());
    }

    #[test]
    fn filesystem_incidents_stop_sweeps_without_artifact_cooldowns() {
        for mode in ["pressure", "ttl", "cap"] {
            for (errno, cause) in [
                (libc::ENOSPC, Some(RecoveryCause::NoSpace)),
                (libc::EROFS, Some(RecoveryCause::ReadOnly)),
                (libc::EACCES, None),
            ] {
                let directory = tempfile::tempdir().unwrap();
                let store = QuarantineStore::under(directory.path());
                let first = store
                    .quarantine(
                        &tree(directory.path(), "a/target", 1),
                        "a",
                        100,
                        if mode == "ttl" {
                            Duration::ZERO
                        } else {
                            Duration::from_hours(24)
                        },
                        None,
                    )
                    .unwrap();
                let second = store
                    .quarantine(
                        &tree(directory.path(), "b/target", 1),
                        "b",
                        100,
                        Duration::from_hours(24),
                        None,
                    )
                    .unwrap();
                let sweep_mode = if mode == "pressure" {
                    SweepMode::Pressure
                } else {
                    SweepMode::Maintenance { cap_bytes: Some(0) }
                };
                let now = second.quarantined_at;
                let mut incidents = Vec::new();
                let swept = with_purge_sync_error(&first.quarantine_path, errno, || {
                    store.sweep_with_filters_gates_and_recovery(
                        now,
                        sweep_mode,
                        |_| true,
                        |_| true,
                        |_| true,
                        |_| true,
                        |failure| {
                            // Delivery precedes stuck bookkeeping and any
                            // same-store sibling mutation.
                            assert!(!store.stuck_path("a").exists());
                            assert!(second.quarantine_path.exists());
                            incidents.push(failure.clone());
                        },
                    )
                })
                .unwrap();
                assert_eq!(swept.drained.failures.len(), 1, "{mode}: {errno}");
                assert_eq!(swept.drained.failures[0].recovery_cause, cause);
                assert!(first.quarantine_path.exists());
                assert!(!swept.drained.budget_exhausted);
                if cause.is_some() {
                    assert_eq!(swept.drained.counts(), (0, 0), "{mode}: {errno}");
                    assert_eq!(swept.held_bytes, 200);
                    assert_eq!(incidents.len(), 1);
                    assert_eq!(incidents[0].path, first.quarantine_path);
                    assert_eq!(incidents[0].device_id, Some(first.device_id));
                    assert!(second.quarantine_path.exists());
                    assert!(store.stuck_entries().unwrap().is_empty());
                    // Fresh authority after recovery can retry immediately,
                    // without an hour-long artifact hold.
                    assert_eq!(
                        store.sweep(now, sweep_mode).unwrap().drained.counts(),
                        (2, 200)
                    );
                    assert!(store.records().unwrap().is_empty());
                } else {
                    // Permission failures retain per-entry isolation: later
                    // eligible payloads proceed and only this artifact cools.
                    assert!(incidents.is_empty());
                    assert_eq!(swept.drained.counts(), (1, 100));
                    assert!(!second.quarantine_path.exists());
                    assert_eq!(store.stuck_entries().unwrap().len(), 1);
                    assert_eq!(
                        store.sweep(now, sweep_mode).unwrap().drained.counts(),
                        (0, 0)
                    );
                    assert!(first.quarantine_path.exists());
                }
            }
        }
    }

    #[test]
    fn drains_follow_ttl_age_and_cap() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        for (i, ttl) in [3600u64, 0, 7200].iter().enumerate() {
            let target = tree(dir.path(), &format!("p{i}/target"), 1);
            store
                .quarantine(
                    &target,
                    &format!("d{i}"),
                    1000 * (i as u64 + 1),
                    Duration::from_secs(*ttl),
                    None,
                )
                .unwrap();
            // Distinct ages for oldest-first ordering.
            let path = store.record_path(&format!("d{i}"));
            let mut record: QuarantineRecord =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            record.quarantined_at = 1_000 + i as u64;
            record.expires_at = record.quarantined_at + ttl;
            write_record(&path, &record).unwrap();
        }
        assert_eq!(store.held_bytes().unwrap(), 6000);
        // Only d1 (ttl 0) has expired at t = 1_500.
        assert_eq!(store.drain_expired(1_500).unwrap().counts(), (1, 2000));
        assert!(store.record("d1").unwrap().is_none());
        // Oldest first: d0 goes before d2.
        assert_eq!(store.drain_oldest(1).unwrap().counts(), (1, 1000));
        assert!(store.record("d0").unwrap().is_none());
        assert!(store.record("d2").unwrap().is_some());
        // The cap.
        let target = tree(dir.path(), "p9/target", 1);
        store
            .quarantine(&target, "d9", 5000, Duration::from_hours(1), None)
            .unwrap();
        assert_eq!(store.held_bytes().unwrap(), 8000);
        assert_eq!(store.enforce_cap(6000).unwrap().counts(), (1, 3000));
        assert_eq!(store.held_bytes().unwrap(), 5000);
        assert_eq!(store.drain_all().unwrap().counts(), (1, 5000));
        assert_eq!(store.held_bytes().unwrap(), 0);
        assert_eq!(store.enforce_cap(0).unwrap().counts(), (0, 0));
    }

    #[test]
    fn one_sweep_matches_the_separate_drains_and_reports_what_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        // d0 1000 B (live), d1 2000 B (expired), d2 3000 B (live), oldest first.
        for (i, ttl) in [3600u64, 0, 7200].iter().enumerate() {
            let target = tree(dir.path(), &format!("p{i}/target"), 1);
            store
                .quarantine(
                    &target,
                    &format!("d{i}"),
                    1000 * (i as u64 + 1),
                    Duration::from_secs(*ttl),
                    None,
                )
                .unwrap();
            let path = store.record_path(&format!("d{i}"));
            let mut record: QuarantineRecord =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            record.quarantined_at = 1_000 + i as u64;
            record.expires_at = record.quarantined_at + ttl;
            write_record(&path, &record).unwrap();
        }
        // Maintenance without a cap: only the expired entry goes.
        let swept = store
            .sweep(1_500, SweepMode::Maintenance { cap_bytes: None })
            .unwrap();
        assert_eq!((swept.drained.counts(), swept.reason), ((1, 2000), "ttl"));
        assert_eq!(swept.held_bytes, 4000);
        assert_eq!(swept.held_bytes, store.held_bytes().unwrap());
        // A cap drains oldest first, and never the entry expiry just removed.
        let swept = store
            .sweep(
                1_500,
                SweepMode::Maintenance {
                    cap_bytes: Some(3500),
                },
            )
            .unwrap();
        assert_eq!(
            (swept.drained.counts(), swept.reason),
            ((1, 1000), "size cap")
        );
        assert!(store.record("d0").unwrap().is_none());
        assert_eq!(swept.held_bytes, 3000);
        assert_eq!(swept.held_bytes, store.held_bytes().unwrap());
        // Pressure drains everything left.
        let swept = store.sweep(1_500, SweepMode::Pressure).unwrap();
        assert_eq!(
            (swept.drained.counts(), swept.reason),
            ((1, 3000), "pressure")
        );
        assert_eq!(swept.held_bytes, 0);
        // An empty store sweeps to nothing.
        let swept = store.sweep(1_500, SweepMode::Pressure).unwrap();
        assert_eq!((swept.drained.counts(), swept.held_bytes), ((0, 0), 0));
    }

    #[test]
    fn a_sweep_expiring_and_capping_in_one_pass_counts_each_entry_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        // d0 expired (1000 B), d1 live (2000 B): with a 500 B cap the sweep
        // expires d0, then caps d1; the cap never re-selects d0.
        for (i, ttl) in [0u64, 3600].iter().enumerate() {
            let target = tree(dir.path(), &format!("p{i}/target"), 1);
            store
                .quarantine(
                    &target,
                    &format!("d{i}"),
                    1000 * (i as u64 + 1),
                    Duration::from_secs(*ttl),
                    None,
                )
                .unwrap();
            let path = store.record_path(&format!("d{i}"));
            let mut record: QuarantineRecord =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            record.quarantined_at = 1_000 + i as u64;
            record.expires_at = record.quarantined_at + ttl;
            write_record(&path, &record).unwrap();
        }
        let swept = store
            .sweep(
                1_500,
                SweepMode::Maintenance {
                    cap_bytes: Some(500),
                },
            )
            .unwrap();
        assert_eq!(swept.drained.counts(), (2, 3000));
        assert_eq!(swept.reason, "size cap");
        assert_eq!(swept.held_bytes, 0);
        assert!(store.records().unwrap().is_empty());
    }

    #[test]
    fn quarantine_root_prefers_the_longest_scan_root_then_the_mount() {
        let roots = vec![PathBuf::from("/data"), PathBuf::from("/data/projects")];
        assert_eq!(
            quarantine_root_for(Path::new("/data/projects/x/target"), &roots),
            PathBuf::from("/data/projects/.sbh/quarantine")
        );
        assert_eq!(
            quarantine_root_for(Path::new("/data/other/target"), &roots),
            PathBuf::from("/data/.sbh/quarantine")
        );
        assert_eq!(
            mount_point_of(Path::new("/dev/shm/nonexistent-sbh-probe")),
            PathBuf::from("/"),
            "unstat-able paths fall back to /"
        );
        assert_eq!(mount_point_of(Path::new("/")), PathBuf::from("/"));
        let dir = tempfile::tempdir().unwrap();
        let mp = mount_point_of(dir.path());
        assert!(
            dir.path().starts_with(&mp),
            "{} under {}",
            dir.path().display(),
            mp.display()
        );
        assert_eq!(
            quarantine_root_for(dir.path(), &[]),
            mp.join(".sbh").join(QUARANTINE_DIR_NAME)
        );
    }

    /// For any sequence of quarantine / drain / restore operations no path
    /// is ever both at its original location and held in quarantine, and
    /// every held record points at an existing entry.
    #[test]
    fn no_path_is_both_present_and_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(dir.path().join("q"));
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let originals: Vec<PathBuf> = (0..6)
            .map(|i| dir.path().join(format!("p{i}")).join("target"))
            .collect();
        for path in &originals {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("f"), b"x").unwrap();
        }
        let check = |store: &QuarantineStore| {
            let records = store.records().unwrap();
            for record in &records {
                assert!(
                    fs::symlink_metadata(&record.original_path).is_err(),
                    "{} is both present and quarantined",
                    record.original_path.display()
                );
                assert!(record.quarantine_path.exists(), "{record:?}");
            }
        };
        for step in 0..300 {
            let i = (next() % 6) as usize;
            let id = format!("id{i}");
            match next() % 5 {
                0 | 1 => {
                    if originals[i].exists() {
                        store
                            .quarantine(&originals[i], &id, 1, Duration::from_secs(60), None)
                            .unwrap();
                    }
                }
                2 => {
                    if store.record(&id).unwrap().is_some() {
                        store.restore(&id, false).unwrap();
                    }
                }
                3 => {
                    let _ = store.purge(&id).unwrap();
                    if !originals[i].exists() {
                        // Something else recreated the path.
                        fs::create_dir_all(&originals[i]).unwrap();
                        fs::write(originals[i].join("f"), b"y").unwrap();
                    }
                }
                _ => {
                    let _ = store.drain_oldest(1).unwrap();
                }
            }
            check(&store);
            let _ = step;
        }
    }

    /// Make `purge` fail for `decision_id` in a way root cannot bypass:
    /// replace the entry directory with a regular file, so `remove_dir_all`
    /// gets `ENOTDIR`. A permissions-based poison (chmod the entry dir) would
    /// silently succeed when the suite runs as root — which it does whenever
    /// `cargo test` is offloaded — and the test would prove nothing.
    fn poison(store: &QuarantineStore, decision_id: &str) {
        let dir = store.entry_dir(decision_id);
        fs::remove_dir_all(&dir).unwrap();
        fs::write(&dir, b"not a directory").unwrap();
    }

    /// Quarantine `n` entries with ids `d0..dn`, all expired at `t = 1_500`,
    /// each claiming 1000 bytes, with distinct ascending ages.
    fn expired_store(dir: &Path, n: usize) -> QuarantineStore {
        let store = QuarantineStore::at(dir.join("q"));
        for i in 0..n {
            let target = tree(dir, &format!("p{i}/target"), 1);
            let id = format!("d{i}");
            store
                .quarantine(&target, &id, 1000, Duration::from_secs(0), None)
                .unwrap();
            let path = store.record_path(&id);
            let mut record: QuarantineRecord =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            record.quarantined_at = 1_000 + i as u64;
            record.expires_at = 1_100;
            write_record(&path, &record).unwrap();
        }
        store
    }

    #[test]
    fn one_unremovable_entry_does_not_abort_the_batch() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 3);
        // Poison the OLDEST entry: `records()` is sorted oldest-first, so the
        // previous `?`-in-loop implementation freed exactly nothing here.
        poison(&store, "d0");

        let out = store.drain_expired(1_500).unwrap();

        assert_eq!(out.entries, 2, "the two healthy entries must still drain");
        assert_eq!(out.bytes, 2000);
        assert_eq!(out.failures.len(), 1);
        assert_eq!(out.failures[0].decision_id, "d0");
        assert_eq!(out.failures[0].failures, 1);
        assert!(store.record("d1").unwrap().is_none());
        assert!(store.record("d2").unwrap().is_none());
        assert!(
            store.record("d0").unwrap().is_some(),
            "poisoned entry stays"
        );
    }

    #[test]
    fn a_stuck_entry_is_reported_once_then_cools_down() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 1);
        poison(&store, "d0");

        let first = store.drain_expired(1_500).unwrap();
        assert_eq!(first.new_failures().count(), 1, "first failure is news");
        assert_eq!(first.skipped_stuck, 0);

        // Same second: still inside STUCK_RETRY_SECS, so it is skipped rather
        // than retried, and produces no second log line.
        let second = store.drain_expired(1_500).unwrap();
        assert_eq!(second.entries, 0);
        assert!(second.failures.is_empty());
        assert_eq!(second.skipped_stuck, 1);
        assert_eq!(second.new_failures().count(), 0);

        // Past the cooldown it is retried, and the repeat is not "new".
        let later = store.drain_expired(1_500 + STUCK_RETRY_SECS).unwrap();
        assert_eq!(later.failures.len(), 1);
        assert_eq!(later.failures[0].failures, 2);
        assert_eq!(later.new_failures().count(), 0);
    }

    #[test]
    fn explicit_drain_retries_an_entry_that_is_cooling_down() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 2);
        poison(&store, "d0");

        let cooled = store.drain_expired(1_500).unwrap();
        assert_eq!(cooled.failures.len(), 1);
        assert_eq!(cooled.entries, 1, "d1 drains");

        // The force-drain API remains available for explicit recovery.
        let forced = store.drain_all().unwrap();
        assert_eq!(
            forced.skipped_stuck, 0,
            "the force-drain API bypasses the hold"
        );
        assert_eq!(forced.failures.len(), 1);
        assert_eq!(forced.failures[0].decision_id, "d0");
    }

    #[test]
    fn repeated_failures_back_off_across_restarts_and_eventually_need_an_operator() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 2);
        poison(&store, "d0");
        let mut now = 1_500;
        for attempt in 1..=MAX_PURGE_FAILURES {
            let reopened = QuarantineStore::at(store.root().to_path_buf());
            let sweep = reopened.sweep(now, SweepMode::Pressure).unwrap();
            assert_eq!(sweep.drained.entries, usize::from(attempt == 1));
            assert_eq!(sweep.drained.failures[0].failures, attempt);
            let marker = reopened.stuck_entries().unwrap().pop().unwrap();
            if attempt < MAX_PURGE_FAILURES {
                now += STUCK_RETRY_SECS << (attempt - 1);
                assert_eq!(marker.next_retry_at(), Some(now));
                assert_eq!(reopened.drain_expired(now - 1).unwrap().skipped_stuck, 1);
                let early = reopened.sweep(now - 1, SweepMode::Pressure).unwrap();
                assert_eq!(early.drained.skipped_stuck, 1);
            } else {
                assert!(marker.needs_operator());
                assert_eq!(marker.next_retry_at(), None);
            }
        }
        assert_eq!(store.drain_expired(u64::MAX).unwrap().skipped_stuck, 1);
        let held = store.sweep(u64::MAX, SweepMode::Pressure).unwrap();
        assert_eq!(held.drained.skipped_stuck, 1);
        let explicit = store.sweep(now, SweepMode::OperatorEmergency).unwrap();
        assert_eq!(
            explicit.drained.failures[0].failures,
            MAX_PURGE_FAILURES + 1
        );
    }

    #[test]
    fn upgrade_rechecks_even_a_legacy_marker_with_a_million_failures() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 1);
        let record = store.record("d0").unwrap().unwrap();
        safety::write_json(
            &store.stuck_path("d0"),
            &serde_json::json!({
                "decision_id": "d0",
                "path": record.quarantine_path,
                "failures": 1_164_036,
                "first_failed_at": 1_100,
                "last_failed_at": 1_499,
                "last_error": "payload identity changed"
            }),
        )
        .unwrap();
        let out = store.sweep(1_500, SweepMode::Pressure).unwrap();
        assert_eq!(out.drained.entries, 1);
        assert!(store.stuck_entries().unwrap().is_empty());
    }

    #[test]
    fn stuck_entries_are_listed_and_cleared_when_the_entry_finally_goes() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 2);
        // Keep the original inode: repairing permissions or a mount must not
        // authorize purging an unrelated replacement at the same path.
        let saved = dir.path().join("saved");
        fs::rename(store.entry_dir("d0").join("target"), &saved).unwrap();
        poison(&store, "d0");
        store.drain_expired(1_500).unwrap();

        let stuck = store.stuck_entries().unwrap();
        assert_eq!(stuck.len(), 1);
        assert_eq!(stuck[0].decision_id, "d0");
        assert_eq!(stuck[0].failures, 1);
        assert!(!stuck[0].last_error.is_empty());

        // Repair the entry and drain past the cooldown: the marker must go
        // with it, or `doctor` reports a phantom forever.
        let entry = store.entry_dir("d0");
        fs::remove_file(&entry).unwrap();
        fs::create_dir(&entry).unwrap();
        fs::rename(&saved, entry.join("target")).unwrap();
        let out = store.drain_expired(1_500 + STUCK_RETRY_SECS).unwrap();
        assert_eq!(out.entries, 1);
        assert!(out.failures.is_empty());
        assert!(store.stuck_entries().unwrap().is_empty());
        assert!(!store.stuck_path("d0").exists());
    }

    #[test]
    fn diagnostic_inventory_leaves_orphan_failure_markers_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 1);
        let record = store.record("d0").unwrap().unwrap();
        let marker = store.note_stuck(&record, "failed purge", record.quarantined_at);
        assert_eq!(store.inspect_stuck_entries().unwrap(), vec![marker]);
        fs::remove_file(store.record_path("d0")).unwrap();

        assert!(store.inspect_stuck_entries().unwrap().is_empty());
        assert!(store.stuck_path("d0").exists());
        assert!(store.stuck_entries().unwrap().is_empty());
        assert!(!store.stuck_path("d0").exists());
    }

    #[test]
    fn a_stuck_marker_is_never_mistaken_for_a_record() {
        let dir = tempfile::tempdir().unwrap();
        let store = expired_store(dir.path(), 2);
        poison(&store, "d0");
        store.drain_expired(1_500).unwrap();
        // `records()` keys off the `json` extension; `.stuck` must not parse
        // as a record or held_bytes and the drains would double-count.
        assert_eq!(store.records().unwrap().len(), 1);
        assert_eq!(store.held_bytes().unwrap(), 1000);
    }

    #[test]
    fn bytes_freed_equal_the_sum_over_removable_expired_entries() {
        // The acceptance property: no early exit, whatever the mix.
        for poisoned in [vec![], vec![0], vec![2], vec![0, 3], vec![0, 1, 2, 3, 4]] {
            let dir = tempfile::tempdir().unwrap();
            let store = expired_store(dir.path(), 5);
            for i in &poisoned {
                poison(&store, &format!("d{i}"));
            }
            let expected = 5 - poisoned.len();
            let out = store.drain_expired(1_500).unwrap();
            assert_eq!(out.entries, expected, "poisoned={poisoned:?}");
            assert_eq!(out.bytes, expected as u64 * 1000, "poisoned={poisoned:?}");
            assert_eq!(out.failures.len(), poisoned.len(), "poisoned={poisoned:?}");
        }
    }
}
