//! Multi-volume ballast pool coordinator: per-filesystem pool management
//! with auto-detection, per-volume overrides, and targeted release.
//!
//! Each monitored filesystem gets its own ballast pool so that releasing
//! ballast on volume A actually frees space on volume A (not some other mount).

#![allow(missing_docs)]
#![allow(clippy::cast_precision_loss)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::ballast::manager::{
    BallastAvailability, BallastHeadroom, BallastHealth, BallastManager, ProvisionFloor,
    ProvisionReport, ReleaseReport, VerifyReport, orphan_ballast_files,
};
use crate::core::config::BallastConfig;
use crate::core::errors::Result;
use crate::daemon::coverage::{on_silent_disk, silent_mounts_apart_from};
use crate::daemon::service::ServiceSandbox;
use crate::platform::pal::{MountPoint, Platform};

mod provision;
mod stranded;
use stranded::StrandedReserve;

// ──────────────────── constants ────────────────────

/// Subdirectory name placed on each volume for ballast files.
const BALLAST_SUBDIR: &str = ".sbh/ballast";

/// Filesystem types where `fallocate()` / `F_PREALLOCATE` reserves real blocks.
const FALLOCATE_FRIENDLY: &[&str] = &["ext4", "xfs", "ext3", "ext2", "apfs"];

/// CoW filesystems where fallocate doesn't prevent dedup — random data required.
const COW_FILESYSTEMS: &[&str] = &["btrfs", "zfs", "bcachefs"];

/// RAM-backed filesystems where ballast is counterproductive.
const RAM_FILESYSTEMS: &[&str] = &["tmpfs", "ramfs", "devtmpfs"];

/// Network filesystems where ballast is unreliable.
const NETWORK_FILESYSTEMS: &[&str] = &["nfs", "nfs4", "cifs", "smbfs", "fuse.sshfs"];

// ──────────────────── types ────────────────────

/// Filesystem discovery hints shared by the daemon and offline pool actions.
pub fn ballast_discovery_paths(
    config: &crate::core::config::Config,
    special_locations: &crate::monitor::special_locations::SpecialLocationRegistry,
) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(config.scanner.root_paths.len() + 4);
    let mut add = |path: &Path| {
        if !paths.iter().any(|existing| existing == path) {
            paths.push(path.to_owned());
        }
    };
    for root in &config.scanner.root_paths {
        add(root);
    }
    for location in special_locations.all() {
        add(&location.path);
    }
    if let Some(parent) = config.paths.state_file.parent() {
        add(parent);
    }
    // The reserve can itself be a mount or point to another filesystem. Its
    // parent alone would omit that owner when the complete plan is adopted.
    add(&config.paths.ballast_dir);
    if let Some(parent) = config.paths.ballast_dir.parent() {
        add(parent);
    }
    paths
}

/// Provisioning strategy based on filesystem type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvisionStrategy {
    /// Use fallocate / preallocate for instant block allocation (ext4, xfs, apfs).
    Fallocate,
    /// Write random data to defeat CoW dedup (btrfs, zfs).
    RandomData,
    /// Skip entirely — ballast on this FS type is counterproductive.
    Skip,
}

impl ProvisionStrategy {
    /// Preallocate alias matching platform preallocation terminology.
    #[allow(non_upper_case_globals)]
    pub const Preallocate: Self = Self::Fallocate;
}

/// Convenience alias for `ProvisionStrategy::Fallocate` / `ProvisionStrategy::Preallocate`.
#[allow(non_upper_case_globals)]
pub const Preallocate: ProvisionStrategy = ProvisionStrategy::Fallocate;

/// A single per-volume ballast pool.
pub struct BallastPool {
    pub mount_point: PathBuf,
    pub ballast_dir: PathBuf,
    pub fs_type: String,
    pub strategy: ProvisionStrategy,
    /// Device observed during discovery. A later refill cannot rebind the
    /// plan by looking up its mount name after the filesystem disappears.
    refill_device: Option<u64>,
    manager: BallastManager,
    /// Verified, identity-bound reserve outside the managed directory. Release
    /// retired files first; never provision into a former installation's pool.
    stranded: StrandedReserve,
    /// Ballast directories on this filesystem that are read-only to us or have
    /// no lock file.
    unreachable_reserve: Vec<PathBuf>,
}

impl BallastPool {
    /// How many bytes can be released from this pool.
    pub fn releasable_bytes(&self) -> u64 {
        self.manager
            .releasable_bytes()
            .saturating_add(self.stranded.bytes())
    }

    /// Number of ballast files currently available (not released),
    /// stranded files on the same filesystem included.
    pub fn available_count(&self) -> usize {
        self.manager
            .available_count()
            .saturating_add(self.stranded.files().len())
    }

    /// sbh ballast files adopted from stranded dirs on this filesystem.
    pub fn stranded_files(&self) -> &[(PathBuf, u64)] {
        self.stranded.files()
    }

    /// Number of files currently on disk in the managed directory.
    pub fn actual_count(&self) -> usize {
        self.manager.inventory().len()
    }

    /// Number of files this pool targets, including learned reserve demand.
    pub fn expected_count(&self) -> usize {
        self.manager.config().file_count
    }

    /// Uniform slot size used by this physical pool's effective configuration.
    pub(crate) fn file_size_bytes(&self) -> u64 {
        self.manager.config().file_size_bytes
    }
}

/// Status snapshot of a single pool for reporting.
#[derive(Debug, Clone)]
pub struct PoolInventory {
    pub mount_point: PathBuf,
    pub ballast_dir: PathBuf,
    pub fs_type: String,
    pub strategy: ProvisionStrategy,
    pub files_available: usize,
    /// Exact managed-slot counts from a live directory inspection. Cached
    /// inventories cannot infer missing slots from a total that includes surplus.
    pub managed_availability: Option<BallastAvailability>,
    pub files_total: usize,
    pub releasable_bytes: u64,
    /// Bytes the configuration asks for on this mount (`files_total` files).
    pub configured_bytes: u64,
    /// Health of this pool (`Unconfigured` for skipped volumes).
    pub health: BallastHealth,
    /// Ballast files in the pool dir outside the configured index range;
    /// reported here, removed only by provision/replenish under the lock.
    pub orphans: Vec<PathBuf>,
    /// Directories on this pool's filesystem that hold sbh ballast this
    /// process cannot remove, because they are read-only to it (outside a
    /// `ProtectSystem=strict` unit's `ReadWritePaths=`) or come from an early
    /// version that kept no lock file. Never counted as releasable.
    pub unreachable_reserve: Vec<PathBuf>,
    pub skipped: bool,
    pub skip_reason: Option<String>,
}

/// Availability of the instant-release ballast reserve, independent of disk
/// pressure. A Yellow filesystem can have a healthy or exhausted reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BallastReserveState {
    /// No reserve bytes are configured for this pool.
    Unconfigured,
    /// Confirmed reserve meets or exceeds the configured byte target.
    Healthy,
    /// Confirmed reserve exceeds one quarter but is below the byte target.
    Depleted,
    /// A positive confirmed reserve of at most one quarter of the byte target.
    Critical,
    /// Current authoritative inventory confirms no releasable reserve bytes.
    Exhausted,
    /// Current reserve availability cannot be confirmed.
    Unknown,
}

impl BallastReserveState {
    /// Critically depleted means a positive reserve of at most one quarter
    /// of configured bytes. Integer arithmetic makes the boundary exact,
    /// including pools above the range of exactly representable f64 values.
    pub fn classify(configured_bytes: u64, releasable_bytes: u64, authoritative: bool) -> Self {
        if configured_bytes == 0 {
            Self::Unconfigured
        } else if !authoritative {
            Self::Unknown
        } else if releasable_bytes == 0 {
            Self::Exhausted
        } else if u128::from(releasable_bytes) * 4 <= u128::from(configured_bytes) {
            Self::Critical
        } else if releasable_bytes < configured_bytes {
            Self::Depleted
        } else {
            Self::Healthy
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Healthy => "healthy",
            Self::Depleted => "depleted",
            Self::Critical => "critical",
            Self::Exhausted => "exhausted",
            Self::Unknown => "unknown",
        }
    }
}

/// A current reason automatic refill cannot proceed. These reasons describe
/// existing safety and scheduling decisions; none grants allocation authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BallastRefillBlocker {
    NotEvaluated,
    AutoProvisionDisabled,
    PressurePolicy,
    Forecast,
    RamPressure,
    MemoryPressure,
    InodePressure,
    MountRecovery,
    MountInactive,
    DryRun,
    KillSwitch,
    Shutdown,
    Cooldown,
    WorkerBusy,
    InventoryUnreadable,
    FilesystemStatsUnavailable,
    ReadOnlyFilesystem,
    ObservationStale,
    SafetyFloor,
}

impl BallastRefillBlocker {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotEvaluated => "not_evaluated",
            Self::AutoProvisionDisabled => "auto_provision_disabled",
            Self::PressurePolicy => "pressure_policy",
            Self::Forecast => "forecast",
            Self::RamPressure => "ram_pressure",
            Self::MemoryPressure => "memory_pressure",
            Self::InodePressure => "inode_pressure",
            Self::MountRecovery => "mount_recovery",
            Self::MountInactive => "mount_inactive",
            Self::DryRun => "dry_run",
            Self::KillSwitch => "kill_switch",
            Self::Shutdown => "shutdown",
            Self::Cooldown => "cooldown",
            Self::WorkerBusy => "worker_busy",
            Self::InventoryUnreadable => "inventory_unreadable",
            Self::FilesystemStatsUnavailable => "filesystem_stats_unavailable",
            Self::ReadOnlyFilesystem => "read_only_filesystem",
            Self::ObservationStale => "observation_stale",
            Self::SafetyFloor => "safety_floor",
        }
    }

    pub const fn explanation(self) -> &'static str {
        match self {
            Self::NotEvaluated => "automatic refill eligibility has not been evaluated",
            Self::AutoProvisionDisabled => {
                "ballast.auto_provision is disabled; provision explicitly"
            }
            Self::PressurePolicy => "the current pressure policy suppresses refill",
            Self::Forecast => "the pressure forecast indicates imminent danger",
            Self::RamPressure => "RAM-backed pressure is being relieved",
            Self::MemoryPressure => "critical system memory pressure suppresses reserve growth",
            Self::InodePressure => "inode pressure is being relieved",
            Self::MountRecovery => "the filesystem is in recovery",
            Self::MountInactive => "the mount is not eligible for reserve maintenance",
            Self::DryRun => "scanner dry-run is enabled",
            Self::KillSwitch => "the policy kill switch is enabled",
            Self::Shutdown => "the daemon is shutting down",
            Self::Cooldown => "the refill cooldown or attempt interval has not elapsed",
            Self::WorkerBusy => "a refill worker is still occupied",
            Self::InventoryUnreadable => "reserve inventory could not be read reliably",
            Self::FilesystemStatsUnavailable => "filesystem headroom could not be established",
            Self::ReadOnlyFilesystem => "the filesystem is read-only",
            Self::ObservationStale => "the reserve observation is stale",
            Self::SafetyFloor => "another configured file would cross the safety floor",
        }
    }
}

/// A read-only, per-physical-pool reserve observation for status and alerts.
///
/// The byte count estimates allocation; filesystem snapshots can retain
/// extents after unlink. Without authoritative inventory, observed quantities
/// do not establish a usable reserve.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BallastReserveSnapshot {
    /// Completion time of the read-only observation, in RFC3339 UTC. Empty
    /// for an explicitly unobserved or pending pool.
    #[serde(default)]
    pub observed_at: String,
    /// Canonical mount whose physical pool this observation describes.
    #[serde(with = "crate::core::path_serde")]
    pub mount_point: PathBuf,
    /// Active pool directory; retained with mount identity across reporting.
    #[serde(with = "crate::core::path_serde")]
    pub ballast_dir: PathBuf,
    /// Observed valid files, including validated stranded reserve.
    pub files_available: usize,
    /// Number of files requested by the per-volume configuration.
    pub files_total: usize,
    /// Observed allocation estimate, usable only when inventory is authoritative.
    pub releasable_bytes: u64,
    /// Per-volume configured file count multiplied by configured file size.
    pub configured_bytes: u64,
    /// Reserve coverage band, separate from the filesystem pressure level.
    pub state: BallastReserveState,
    /// Whether current releasable availability is confirmed. Unreadable
    /// inventory or a read-only filesystem cannot establish usable reserve.
    pub inventory_authoritative: bool,
    /// Entries whose readability could not be established during observation.
    pub unreadable_count: usize,
    /// Exact existing per-file floor decision, explained without allocating.
    pub headroom: Option<BallastHeadroom>,
    /// Failure to obtain a usable headroom observation, when applicable.
    pub headroom_error: Option<String>,
    /// Current policy, scheduling, and observation reasons preventing refill.
    #[serde(default)]
    pub refill_blockers: Vec<BallastRefillBlocker>,
    /// An existing replenishment worker is currently processing this pool.
    #[serde(default)]
    pub refill_in_progress: bool,
}

impl BallastReserveSnapshot {
    /// Describe a configured pool whose current inventory has not been
    /// observed. Cached actuator counts are never presented as proof that a
    /// reserve is present or exhausted.
    pub fn from_inventory(pool: &PoolInventory) -> Self {
        let mut snapshot = Self::from_observed_inventory(pool);
        snapshot.observed_at.clear();
        snapshot.inventory_authoritative = false;
        snapshot.state = BallastReserveState::classify(pool.configured_bytes, 0, false);
        snapshot.files_available = 0;
        snapshot.releasable_bytes = 0;
        snapshot.unreadable_count = 0;
        snapshot
    }

    /// Build from fresh `inventory_for_config` evidence for read-only CLI
    /// output. Do not pass the daemon's cached `inventory()` to this method.
    pub fn from_observed_inventory(pool: &PoolInventory) -> Self {
        let authoritative = pool.health != BallastHealth::Indeterminate;
        Self {
            observed_at: chrono::Utc::now().to_rfc3339(),
            mount_point: pool.mount_point.clone(),
            ballast_dir: pool.ballast_dir.clone(),
            files_available: pool.files_available,
            files_total: pool.files_total,
            releasable_bytes: pool.releasable_bytes,
            configured_bytes: pool.configured_bytes,
            state: BallastReserveState::classify(
                pool.configured_bytes,
                pool.releasable_bytes,
                authoritative,
            ),
            inventory_authoritative: authoritative,
            unreadable_count: usize::from(!authoritative),
            headroom: None,
            headroom_error: None,
            refill_blockers: vec![BallastRefillBlocker::NotEvaluated],
            refill_in_progress: false,
        }
    }

    /// Shared operator explanation for the ordinary status and notification
    /// stream. Pressure is deliberately not raised or rewritten by this view.
    pub fn summary(&self) -> String {
        let state = match self.state {
            BallastReserveState::Critical => "critically depleted (at most 25% remains)",
            state => state.as_str(),
        };
        let quantity = if self.inventory_authoritative {
            "bytes releasable"
        } else {
            "bytes observed"
        };
        let mut message = format!(
            "Ballast reserve {state} on {}: {}/{} files, {}/{} {quantity}",
            self.mount_point.display(),
            self.files_available,
            self.files_total,
            self.releasable_bytes,
            self.configured_bytes,
        );
        if self.state == BallastReserveState::Exhausted {
            message.push_str("; no ballast reserve remains to release");
        } else if self.state == BallastReserveState::Unknown {
            message.push_str(
                "; availability could not be confirmed; observed quantities are not a confirmed reserve",
            );
        }
        if matches!(
            self.state,
            BallastReserveState::Unconfigured | BallastReserveState::Healthy
        ) {
            return message;
        }
        if self.refill_in_progress {
            message.push_str("; refill is in progress");
        } else if !self.refill_blockers.is_empty() {
            message.push_str("; refill: ");
            message.push_str(
                &self
                    .refill_blockers
                    .iter()
                    .map(|reason| reason.explanation())
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        } else if self.state == BallastReserveState::Unknown {
            message.push_str("; refill eligibility is unknown");
        } else if self.state != BallastReserveState::Healthy {
            message.push_str("; refill is eligible under the current policy");
        }
        if let Some(headroom) = self.headroom {
            use std::fmt::Write;

            // Percentages are display-only. `can_allocate` comes from the
            // exact integer admission predicate, not these rounded values.
            let _ = write!(
                message,
                "; now {:.3}% free; another {}-byte file would leave {:.3}% free (safety floor {:.3}%; {})",
                headroom.available_bytes as f64 / headroom.total_bytes as f64 * 100.0,
                headroom.file_size_bytes,
                headroom.free_pct_after,
                headroom.floor_pct,
                if headroom.can_allocate {
                    "fits"
                } else {
                    "does not fit"
                },
            );
        } else if let Some(error) = &self.headroom_error {
            message.push_str("; headroom unavailable: ");
            message.push_str(error);
        }
        message
    }
}

/// A pool the coordinator would manage, before any manager is opened.
#[derive(Debug, Clone)]
struct PlannedPool {
    mount_point: PathBuf,
    ballast_dir: PathBuf,
    fs_type: String,
    strategy: ProvisionStrategy,
    config: BallastConfig,
    /// Default and conventional legacy pool directories on this filesystem,
    /// excluding the active managed directory.
    stranded_dirs: Vec<PathBuf>,
    /// The same locations holding sbh ballast but read-only to this process.
    unreachable_reserve: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct SkippedPoolInfo {
    ballast_dir: PathBuf,
    fs_type: String,
    strategy: ProvisionStrategy,
    reason: String,
    /// Missing native evidence is retryable when this mount first supplies a
    /// pressure observation; configured/platform skips are settled decisions.
    observation_failed: bool,
}

/// Aggregated provision report across all volumes.
#[derive(Debug, Clone)]
pub struct MultiProvisionReport {
    pub per_volume: Vec<(PathBuf, ProvisionReport)>,
    pub skipped_volumes: Vec<(PathBuf, String)>,
}

impl MultiProvisionReport {
    pub fn total_files_created(&self) -> usize {
        self.per_volume.iter().map(|(_, r)| r.files_created).sum()
    }

    pub fn total_bytes(&self) -> u64 {
        self.per_volume.iter().map(|(_, r)| r.total_bytes).sum()
    }

    pub fn has_errors(&self) -> bool {
        self.per_volume.iter().any(|(_, r)| !r.errors.is_empty())
    }

    /// Files across all volumes that the headroom floor kept from being created.
    pub fn total_skipped_for_floor(&self) -> usize {
        self.per_volume
            .iter()
            .map(|(_, r)| r.skipped_for_floor)
            .sum()
    }
}

// ──────────────────── coordinator ────────────────────

/// Coordinates ballast pools across multiple filesystem volumes.
///
/// Each monitored volume gets its own pool with independent file inventory.
/// Release targets the exact volume under pressure.
#[derive(Default)]
pub struct BallastPoolCoordinator {
    pools: HashMap<PathBuf, BallastPool>,
    skipped_pools: HashMap<PathBuf, SkippedPoolInfo>,
    /// Mount entries that are the same filesystem as a pooled mount (bind
    /// mounts, e.g. the `ReadWritePaths=` binds a sandboxed systemd unit
    /// sees), mapped to the mount that holds that filesystem's pool.
    aliases: HashMap<PathBuf, PathBuf>,
    /// Worker results belong to this discovery and this pool's latest mutation.
    /// Neither cloning a task nor admitting its result performs filesystem I/O.
    worker_origin: Arc<()>,
    pool_revisions: HashMap<PathBuf, u64>,
}

/// Memory-only witness that a replacement plan did not overlap a newer
/// release, allocation, or policy change in the active coordinator.
pub(crate) struct BallastDiscoveryRevision {
    origin: Arc<()>,
    pools: HashMap<PathBuf, u64>,
}

/// An independent, memory-only pool snapshot for a bounded refill worker.
/// The coordinator retains its own release handle while this task performs I/O.
pub(crate) struct BallastReplenishment {
    pool: BallastPool,
    origin: Arc<()>,
    revision: u64,
    initial_provision: bool,
    inventory_current: bool,
    inventory_observation: Option<super::release::BallastInventoryObservation>,
}

impl BallastReplenishment {
    pub(crate) fn mount(&self) -> &Path {
        &self.pool.mount_point
    }

    /// The captured allocation surface, including the device on which a
    /// missing pool directory may be created. Reading this performs no I/O;
    /// the worker still revalidates the native binding before every write.
    pub(crate) fn allocation_surface(&self) -> (&Path, Option<u64>) {
        (&self.pool.ballast_dir, self.pool.refill_device)
    }

    pub(crate) fn run(&mut self, still_allowed: &dyn Fn() -> bool) -> Result<ProvisionReport> {
        self.run_with_headroom(still_allowed, None)
    }

    fn run_with_headroom(
        &mut self,
        still_allowed: &dyn Fn() -> bool,
        free_pct_check: Option<&dyn Fn() -> f64>,
    ) -> Result<ProvisionReport> {
        let mount = self.pool.mount_point.clone();
        let directory = self.pool.ballast_dir.clone();
        let device = self.pool.refill_device;
        let revoked = std::cell::Cell::new(false);
        let scope_current = || {
            if revoked.get() {
                return false;
            }
            let current = device.is_some_and(|expected| {
                provision::refill_device_matches(&mount, &directory, expected)
            });
            revoked.set(!current);
            current
        };
        // Either native lookup can stall. Check live authority again before
        // the provisioner may allocate or repair the next chunk.
        let allowed = || still_allowed() && scope_current() && still_allowed();
        let mut result = if self.initial_provision {
            provision::provision_guarded(&mut self.pool, free_pct_check, &allowed)
        } else {
            provision::replenish_one_guarded(&mut self.pool, &allowed)
        };
        self.inventory_observation = if scope_current() {
            super::release::BallastInventoryObservation::capture(
                &directory,
                self.pool.available_count(),
            )
        } else {
            None
        };
        self.inventory_current = scope_current();
        if !self.inventory_current {
            let details = format!(
                "cannot verify the discovered filesystem for ballast refill at {} on {}",
                directory.display(),
                mount.display()
            );
            // Preserve any completed slot receipts, without publishing
            // inventory from a replacement filesystem.
            match &mut result {
                Ok(report) => report.errors.push(details),
                Err(error) => *error = crate::core::errors::SbhError::Runtime { details },
            }
            self.inventory_observation = None;
        }
        result
    }

    pub(crate) fn is_initial_provision(&self) -> bool {
        self.initial_provision
    }

    pub(crate) fn inventory_observation(
        &self,
    ) -> Option<super::release::BallastInventoryObservation> {
        self.inventory_observation
    }
}

/// A release owns its native handles and inventory independently of the monitor.
pub(crate) struct BallastRelease {
    pool: BallastPool,
    origin: Arc<()>,
    revision: u64,
    before: Option<super::release::BallastInventoryObservation>,
    after: Option<super::release::BallastInventoryObservation>,
    inventory_current: bool,
    unbound_counts: Option<(usize, usize)>,
    release_budget: Option<super::release::BallastReleaseBudgetReceipt>,
}

/// The managed directory can be bound even if an adopted pool's inventory
/// is busy or unreadable. Only a verified absence permits stranded-only work.
#[derive(Clone, Copy)]
enum ReleaseDirectory {
    Present(super::release::BallastInventoryObservation),
    Absent,
}

impl ReleaseDirectory {
    fn capture(path: &Path, available: usize) -> Option<Self> {
        if let Some(identity) =
            super::release::BallastInventoryObservation::capture(path, available)
        {
            return Some(Self::Present(identity));
        }
        std::fs::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            .then_some(Self::Absent)
    }

    fn same_pool(self, other: Self) -> bool {
        match (self, other) {
            (Self::Present(before), Self::Present(after)) => before.same_pool(after),
            (Self::Absent, Self::Absent) => true,
            _ => false,
        }
    }

    fn observation(self) -> Option<super::release::BallastInventoryObservation> {
        match self {
            Self::Present(observation) => Some(observation),
            Self::Absent => None,
        }
    }
}

#[derive(Clone, Copy)]
struct ReleaseInventory {
    directory: ReleaseDirectory,
    available: usize,
    bytes: u64,
}

/// Pure admission evidence; constructing it performs no filesystem operations.
pub(crate) struct BallastReleasePlan {
    pub response: crate::monitor::pid::PressureResponse,
    pub release_all: bool,
    pub history: Option<super::release::BallastReleaseHistory>,
    pub unbound_history: Option<super::release::BallastUnboundReleaseHistory>,
    pub efficiency: f64,
    pub device_id: u64,
}

#[derive(Clone, Copy)]
enum ReleaseCount<'a> {
    Automatic(&'a BallastReleasePlan),
    Operator(usize),
}

impl BallastRelease {
    pub(crate) fn mount(&self) -> &Path {
        &self.pool.mount_point
    }

    /// Inventory must be independently complete and retain the same directory
    /// identity across its reads. Cached actuator counts cannot become fresh
    /// observations merely because a release was cancelled before native I/O.
    fn observe_inventory(&self) -> Option<ReleaseInventory> {
        let first = ReleaseDirectory::capture(&self.pool.ballast_dir, 0)?;
        let managed =
            BallastAvailability::observe(&self.pool.ballast_dir, self.pool.manager.config());
        let (stranded_count, stranded_bytes, stranded_unreadable) = self.pool.stranded.observe();
        if managed.unreadable_count > 0 || stranded_unreadable > 0 {
            return None;
        }
        let available = managed.available_count.saturating_add(stranded_count);
        let observed = ReleaseInventory {
            directory: ReleaseDirectory::capture(&self.pool.ballast_dir, available)?,
            available,
            bytes: managed.releasable_bytes.saturating_add(stranded_bytes),
        };
        first.same_pool(observed.directory).then_some(observed)
    }

    /// Refresh both owned snapshots on the worker. Independently complete
    /// observations must agree with the inventory that finish_release publishes.
    /// A stranded-only release must not publish an old managed inventory.
    fn refresh_inventory(&mut self) -> Option<ReleaseInventory> {
        let before = self.observe_inventory()?;
        self.pool.manager.refresh_inventory();
        if !self.pool.stranded.refresh().is_empty() {
            return None;
        }
        let after = self.observe_inventory()?;
        (before.directory.same_pool(after.directory)
            && before.available == after.available
            && before.bytes == after.bytes
            && after.available == self.pool.available_count()
            && after.bytes == self.pool.releasable_bytes())
        .then_some(after)
    }

    pub(crate) fn run(
        &mut self,
        plan: &BallastReleasePlan,
        still_allowed: &dyn Fn() -> bool,
    ) -> ReleaseReport {
        self.run_scoped(plan.device_id, ReleaseCount::Automatic(plan), still_allowed)
    }

    /// Execute an operator's exact count with the same native identity and
    /// cancellation checks as automatic release. Native observation stays on
    /// the worker, including when a pool had no files at discovery.
    pub(crate) fn run_manual(
        &mut self,
        count: usize,
        still_allowed: &dyn Fn() -> bool,
    ) -> ReleaseReport {
        if count == 0 || !still_allowed() {
            return stranded::empty_report();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            match std::fs::metadata(&self.pool.mount_point) {
                Ok(metadata) => {
                    self.run_scoped(metadata.dev(), ReleaseCount::Operator(count), still_allowed)
                }
                Err(error) => {
                    let mut report = stranded::empty_report();
                    report.errors.push(format!(
                        "ballast mount {}: {error}",
                        self.pool.mount_point.display()
                    ));
                    report
                }
            }
        }
        #[cfg(not(unix))]
        {
            let mut report = stranded::empty_report();
            report
                .errors
                .push("native ballast release is unavailable on this platform".into());
            report
        }
    }

    #[allow(clippy::too_many_lines)]
    fn run_scoped(
        &mut self,
        device_id: u64,
        requested: ReleaseCount<'_>,
        still_allowed: &dyn Fn() -> bool,
    ) -> ReleaseReport {
        let mut report = stranded::empty_report();
        let operator = matches!(&requested, ReleaseCount::Operator(_));
        let directory = self.pool.ballast_dir.clone();
        let mount = self.pool.mount_point.clone();
        let device_matches = self.pool.stranded.matches_device(device_id);
        if !device_matches || !still_allowed() {
            if operator {
                report.errors.push(if device_matches {
                    "operator ballast release was cancelled before it started".into()
                } else {
                    format!(
                        "ballast reserve for {} belongs to a different filesystem",
                        mount.display()
                    )
                });
            }
            return report;
        }
        let Some(admitted_directory) = ReleaseDirectory::capture(&directory, 0) else {
            if operator {
                report.errors.push(format!(
                    "cannot verify ballast directory {} before operator release",
                    directory.display()
                ));
            }
            return report;
        };
        let scope_current = || {
            ReleaseDirectory::capture(&directory, 0)
                .is_some_and(|current| admitted_directory.same_pool(current))
        };
        let device_current = || {
            #[cfg(unix)]
            let current = {
                use std::os::unix::fs::MetadataExt;
                // The mount and every present managed directory must still
                // belong to the observed filesystem. A missing managed pool
                // can retain separately identity-bound stranded reserve.
                std::fs::metadata(&mount).is_ok_and(|metadata| metadata.dev() == device_id)
                    && match std::fs::symlink_metadata(&directory) {
                        Ok(metadata) => {
                            metadata.is_dir()
                                && !metadata.file_type().is_symlink()
                                && metadata.dev() == device_id
                        }
                        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                    }
            };
            #[cfg(not(unix))]
            let current = false;
            current
        };
        let native_scope_current = || device_current() && scope_current() && still_allowed();
        if !native_scope_current() {
            if operator {
                report.errors.push(
                    "ballast filesystem or directory changed, or operator release was cancelled"
                        .into(),
                );
            }
            return report;
        }
        let revoked = std::cell::Cell::new(false);
        let allowed = || {
            if revoked.get() || !still_allowed() {
                revoked.set(true);
                return false;
            }
            let permitted = native_scope_current();
            if !permitted {
                revoked.set(true);
            }
            permitted
        };
        let observed = self
            .refresh_inventory()
            .filter(|inventory| admitted_directory.same_pool(inventory.directory));
        self.before = observed.and_then(|inventory| inventory.directory.observation());
        self.after = self.before;
        self.inventory_current = observed.is_some() && device_current();
        self.unbound_counts = observed
            .filter(|inventory| matches!(inventory.directory, ReleaseDirectory::Absent))
            .map(|inventory| (inventory.available, inventory.available));
        self.release_budget = observed.map(|before| super::release::BallastReleaseBudgetReceipt {
            observation: before.directory.observation(),
            origin: Arc::clone(&self.origin),
            available_before: before.available,
            released: 0,
        });
        if !allowed() {
            self.inventory_current = false;
            self.after = None;
            self.unbound_counts = None;
            if operator {
                report.errors.push(
                    "operator ballast release was cancelled or its native scope changed".into(),
                );
            }
            return report;
        }

        // Graduated release needs a complete native baseline, even for its
        // first attempt. Otherwise an unpublishable result could repeatedly
        // grant a fresh Orange quota to a healthy sibling directory.
        // Emergency/recovery release-all still attempts every known reserve.
        let count = match requested {
            ReleaseCount::Operator(count) => count,
            ReleaseCount::Automatic(plan) => {
                let emergency = plan.release_all
                    || plan.response.level == crate::monitor::pid::PressureLevel::Critical
                    || plan.response.urgency >= 0.9;
                if emergency {
                    // Each actuator enumerates its own eligible slots under
                    // its lock, including externally provisioned reserve.
                    usize::MAX
                } else if let Some(inventory) = observed {
                    let mut controller = super::release::BallastReleaseController::new(0);
                    let restored = match inventory.directory {
                        ReleaseDirectory::Absent => {
                            plan.unbound_history.as_ref().is_some_and(|history| {
                                controller.restore_unbound_pool_history(
                                    &self.pool.mount_point,
                                    &self.origin,
                                    history,
                                )
                            })
                        }
                        ReleaseDirectory::Present(_) => plan.history.is_some_and(|history| {
                            controller.restore_pool_history(
                                &self.pool.mount_point,
                                &self.pool.ballast_dir,
                                history,
                            )
                        }),
                    };
                    if restored {
                        controller.set_release_efficiency(&self.pool.mount_point, plan.efficiency);
                    }
                    controller.bind_pool(&self.pool.mount_point, &self.pool.ballast_dir);
                    controller.files_to_release(
                        &self.pool.mount_point,
                        &plan.response,
                        inventory.available,
                        self.pool.expected_count(),
                    )
                } else {
                    return report;
                }
            }
        };
        if !allowed() {
            self.inventory_current = false;
            self.after = None;
            self.unbound_counts = None;
            if operator {
                report.errors.push(
                    "operator ballast release was cancelled or its native scope changed".into(),
                );
            }
            return report;
        }
        if count == 0 {
            return report;
        }

        self.after = None;
        self.inventory_current = false;
        self.unbound_counts = None;
        report = self.pool.stranded.release_guarded(count, &allowed);
        let wanted = count.saturating_sub(report.files_released);
        if wanted > 0 && allowed() {
            match self.pool.manager.release_guarded(wanted, &allowed) {
                Ok(managed) => {
                    report.files_released =
                        report.files_released.saturating_add(managed.files_released);
                    report.bytes_freed = report.bytes_freed.saturating_add(managed.bytes_freed);
                    report.warnings.extend(managed.warnings);
                    report.errors.extend(managed.errors);
                    report.released.extend(managed.released);
                }
                Err(error) => {
                    let message = format!(
                        "managed ballast {}: {error}",
                        self.pool.ballast_dir.display()
                    );
                    report.warnings.push(message.clone());
                    report.errors.push(message);
                }
            }
        }
        if let Some(budget) = &mut self.release_budget {
            budget.released = report.files_released;
        }
        // A cancelled task may have removed earlier files. Observe remaining
        // reserve read-only and account the report, without granting new writes.
        if let Some(before) = observed
            && let Some(after) = self.refresh_inventory()
            && before.directory.same_pool(after.directory)
            && device_current()
        {
            self.after = after.directory.observation();
            self.inventory_current = true;
            if matches!(after.directory, ReleaseDirectory::Absent) {
                self.unbound_counts = Some((before.available, after.available));
            }
        }
        report
    }

    pub(crate) fn release_budget(&self) -> Option<super::release::BallastReleaseBudgetReceipt> {
        self.release_budget.clone()
    }

    /// Verified missing-directory counts retain coordinator provenance, never
    /// a fabricated native pool identity or restart-persisted release credit.
    pub(crate) fn unbound_observations(&self) -> Option<(Arc<()>, usize, usize)> {
        if !self.inventory_current {
            return None;
        }
        let (before, after) = self.unbound_counts?;
        Some((Arc::clone(&self.origin), before, after))
    }

    pub(crate) fn observations(
        &self,
    ) -> Option<(
        super::release::BallastInventoryObservation,
        super::release::BallastInventoryObservation,
    )> {
        Some((self.before?, self.after?))
    }
}

/// Owned, memory-only capture to hand to a bounded background observer. Its
/// read-only I/O must not run on the daemon's pressure-monitoring thread.
pub(crate) struct BallastReserveObservation {
    origin: Arc<()>,
    pools: Vec<ReserveProbePool>,
}

struct ReserveProbePool {
    mount_point: PathBuf,
    ballast_dir: PathBuf,
    config: BallastConfig,
    floor: ProvisionFloor,
    stranded: StrandedReserve,
    revision: u64,
}

/// Completed observations retain their mutation epochs until accepted by the
/// coordinator. A slow observer can never resurrect a reserve after a release.
pub(crate) struct BallastReserveObservationResult {
    origin: Arc<()>,
    snapshots: Vec<(u64, BallastReserveSnapshot)>,
}

impl BallastReserveObservation {
    pub(crate) fn run(self, platform: &dyn Platform) -> BallastReserveObservationResult {
        let snapshots = self
            .pools
            .into_iter()
            .map(|pool| {
                let observed = BallastAvailability::observe(&pool.ballast_dir, &pool.config);
                let (stranded_count, stranded_bytes, stranded_unreadable) = pool.stranded.observe();
                let unreadable_count = observed
                    .unreadable_count
                    .saturating_add(stranded_unreadable);
                let releasable_bytes = observed.releasable_bytes.saturating_add(stranded_bytes);
                let mut refill_blockers = vec![BallastRefillBlocker::NotEvaluated];
                if unreadable_count > 0 {
                    refill_blockers.push(BallastRefillBlocker::InventoryUnreadable);
                }
                let headroom = observe_headroom(&pool, platform);
                let (headroom, headroom_error) = match headroom {
                    Ok(headroom) => {
                        if !headroom.can_allocate {
                            refill_blockers.push(BallastRefillBlocker::SafetyFloor);
                        }
                        (Some(headroom), None)
                    }
                    Err((blocker, error)) => {
                        refill_blockers.push(blocker);
                        (None, Some(error))
                    }
                };
                let inventory_authoritative = unreadable_count == 0
                    && !refill_blockers.contains(&BallastRefillBlocker::ReadOnlyFilesystem);
                let snapshot = BallastReserveSnapshot {
                    observed_at: chrono::Utc::now().to_rfc3339(),
                    mount_point: pool.mount_point,
                    ballast_dir: pool.ballast_dir,
                    files_available: observed.available_count.saturating_add(stranded_count),
                    files_total: observed.configured_count,
                    releasable_bytes,
                    configured_bytes: observed.configured_pool_bytes,
                    state: BallastReserveState::classify(
                        observed.configured_pool_bytes,
                        releasable_bytes,
                        inventory_authoritative,
                    ),
                    inventory_authoritative,
                    unreadable_count,
                    headroom,
                    headroom_error,
                    refill_blockers,
                    refill_in_progress: false,
                };
                (pool.revision, snapshot)
            })
            .collect();
        BallastReserveObservationResult {
            origin: self.origin,
            snapshots,
        }
    }
}

fn observe_headroom(
    pool: &ReserveProbePool,
    platform: &dyn Platform,
) -> std::result::Result<BallastHeadroom, (BallastRefillBlocker, String)> {
    let unavailable = |error: String| (BallastRefillBlocker::FilesystemStatsUnavailable, error);
    // A reserve may never have been provisioned. Inspect its nearest existing
    // ancestor without creating the missing directory. Do not skip a denied or
    // otherwise unreadable ancestor in search of a more optimistic reading.
    let mut path = pool.ballast_dir.as_path();
    loop {
        match std::fs::symlink_metadata(path) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                path = path.parent().ok_or_else(|| {
                    unavailable("no existing parent for ballast pool".to_string())
                })?;
            }
            Err(error) => return Err(unavailable(error.to_string())),
        }
    }
    let stats = platform
        .fs_stats(path)
        .map_err(|error| unavailable(error.to_string()))?;
    BallastHeadroom::evaluate(&stats, pool.config.file_size_bytes, pool.floor).map_err(|error| {
        let blocker = if stats.is_readonly {
            BallastRefillBlocker::ReadOnlyFilesystem
        } else {
            BallastRefillBlocker::FilesystemStatsUnavailable
        };
        (blocker, error.to_string())
    })
}

/// The mount planning decided on: pools to build, mounts skipped with a
/// reason, and duplicate mounts aliased to the mount holding their pool.
struct PoolPlan {
    planned: Vec<PlannedPool>,
    skipped: HashMap<PathBuf, SkippedPoolInfo>,
    aliases: HashMap<PathBuf, PathBuf>,
}

impl BallastPoolCoordinator {
    pub(crate) fn discovery_revision(&self) -> BallastDiscoveryRevision {
        BallastDiscoveryRevision {
            origin: Arc::clone(&self.worker_origin),
            pools: self.pool_revisions.clone(),
        }
    }

    pub(crate) fn matches_discovery_revision(&self, revision: &BallastDiscoveryRevision) -> bool {
        Arc::ptr_eq(&self.worker_origin, &revision.origin) && self.pool_revisions == revision.pools
    }

    /// Open the existing operator-selected reserve without probing another
    /// filesystem. Startup can release this pool while the complete layout is
    /// still being discovered; this result never authorizes initial growth.
    pub(crate) fn discover_existing_configured_pool(
        config: &BallastConfig,
        platform: &Arc<dyn Platform>,
        configured_dir: &Path,
    ) -> Result<Option<(Self, MountPoint)>> {
        use super::release::BallastInventoryObservation;
        use crate::core::errors::SbhError;
        use crate::monitor::fs_stats::ObservedDirectory;

        let refuse = |reason: &str| SbhError::SafetyVeto {
            path: configured_dir.to_path_buf(),
            reason: reason.to_owned(),
        };
        match std::fs::symlink_metadata(configured_dir) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(SbhError::io(configured_dir, error)),
        }
        let configured_binding = ObservedDirectory::collect(configured_dir)
            .ok_or_else(|| refuse("cannot bind the configured ballast directory"))?;
        let ballast_dir = resolve_configured_pool_alias(configured_dir);
        let pool_binding = BallastInventoryObservation::capture(&ballast_dir, 0)
            .ok_or_else(|| refuse("configured ballast pool is not a real directory"))?;
        let owner = platform.mount_identity(&ballast_dir)?;
        let mount_str = owner.path.to_string_lossy();
        let strategy = provision_strategy(&owner.fs_type);
        if !config.is_volume_enabled(&mount_str)
            || owner.is_ram_backed
            || strategy == ProvisionStrategy::Skip
        {
            return Ok(None);
        }
        // Native capacity observations avoid optional APFS/global metadata.
        // The returned owner must agree with the independently observed mount.
        let stats = platform.observe_fs_stats(&ballast_dir)?;
        if (&stats.mount_point, &stats.fs_type) != (&owner.path, &owner.fs_type) {
            return Err(refuse("configured ballast filesystem ownership changed"));
        }
        if stats.is_readonly {
            return Ok(None);
        }
        let mount_binding = ObservedDirectory::collect(&owner.path)
            .ok_or_else(|| refuse("cannot bind the configured ballast filesystem"))?;
        let device = pool_binding.device_id();
        if configured_binding.identity.device_id != device
            || mount_binding.identity.device_id != device
        {
            return Err(refuse(
                "configured ballast pool is on a different filesystem",
            ));
        }
        let volume_config = per_volume_config(config, &mount_str);
        let observed = BallastAvailability::observe(&ballast_dir, &volume_config);
        if !observed.is_authoritative() {
            return Err(refuse(
                "configured ballast inventory could not be read completely",
            ));
        }
        let mut manager = BallastManager::with_platform(
            ballast_dir.clone(),
            volume_config,
            Arc::clone(platform),
        )?;
        if manager.available_count() != observed.available_count
            || manager.releasable_bytes() != observed.releasable_bytes
        {
            return Err(refuse(
                "configured ballast inventory changed during discovery",
            ));
        }
        let final_stats = platform.observe_fs_stats(&ballast_dir)?;
        if final_stats.is_readonly
            || (&final_stats.mount_point, &final_stats.fs_type) != (&owner.path, &owner.fs_type)
            || platform.mount_identity(&ballast_dir)? != owner
            || ObservedDirectory::collect(configured_dir).as_ref() != Some(&configured_binding)
            || ObservedDirectory::collect(&owner.path).as_ref() != Some(&mount_binding)
            || !BallastInventoryObservation::capture(&ballast_dir, 0)
                .is_some_and(|current| pool_binding.same_pool(current))
        {
            return Err(refuse(
                "configured ballast binding changed during discovery",
            ));
        }
        if strategy == ProvisionStrategy::RandomData {
            manager.set_skip_fallocate(true);
        }
        let pool = BallastPool {
            mount_point: owner.path.clone(),
            ballast_dir,
            fs_type: owner.fs_type.clone(),
            strategy,
            refill_device: Some(device),
            manager,
            stranded: StrandedReserve::default(),
            unreachable_reserve: Vec::new(),
        };
        Ok(Some((
            Self {
                pools: HashMap::from([(owner.path.clone(), pool)]),
                ..Self::default()
            },
            owner,
        )))
    }

    /// Route a freshly observed bind mount to the existing configured pool.
    /// The caller owns freshness and config admission; this only compares
    /// captured evidence and never probes or changes a physical pool.
    pub(crate) fn register_discovered_alias(
        &mut self,
        owner: &MountPoint,
        alias: &MountPoint,
        device_id: u64,
    ) -> bool {
        let Some(pool) = self.pools.get(&owner.path) else {
            return false;
        };
        if alias.path == owner.path
            || self.pools.contains_key(&alias.path)
            || self.aliases.contains_key(&alias.path)
            || owner.device.strip_prefix("/dev/").is_none_or(str::is_empty)
            || alias.device != owner.device
            || alias.fs_type != owner.fs_type
            || alias.is_ram_backed != owner.is_ram_backed
            || owner.is_ram_backed
            || pool.fs_type != owner.fs_type
            || pool.refill_device != Some(device_id)
        {
            return false;
        }
        self.aliases.insert(alias.path.clone(), owner.path.clone());
        self.skipped_pools.insert(
            alias.path.clone(),
            SkippedPoolInfo {
                ballast_dir: pool.ballast_dir.clone(),
                fs_type: alias.fs_type.clone(),
                strategy: pool.strategy,
                reason: format!(
                    "same filesystem as {} (its pool serves this mount)",
                    owner.path.display()
                ),
                observation_failed: false,
            },
        );
        true
    }

    /// Discover and initialize pools for all unique mount points derived from
    /// the given watched paths. Skips RAM-backed and read-only filesystems.
    pub fn discover(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        platform: &dyn Platform,
    ) -> Result<Self> {
        let manager_platform: Arc<dyn Platform> = Arc::new(crate::platform::current());
        Self::discover_with_manager_platform(config, watched_paths, platform, &manager_platform)
    }

    /// Discover and initialize pools, honoring an operator-configured ballast
    /// directory.
    ///
    /// `configured_ballast_dir` is the operator's `[paths] ballast_dir`. When
    /// it is `Some`, the pool whose mount point contains that directory is
    /// provisioned at that exact path instead of the per-volume `.sbh/ballast`
    /// subdirectory default. All other volumes keep the subdirectory default so
    /// per-volume release semantics are preserved.
    pub fn discover_with_configured_dir(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        platform: &dyn Platform,
        configured_ballast_dir: Option<&Path>,
    ) -> Result<Self> {
        let manager_platform: Arc<dyn Platform> = Arc::new(crate::platform::current());
        Self::discover_inner(
            config,
            watched_paths,
            platform,
            &manager_platform,
            configured_ballast_dir,
        )
    }

    pub(crate) fn discover_with_manager_platform(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        platform: &dyn Platform,
        manager_platform: &Arc<dyn Platform>,
    ) -> Result<Self> {
        Self::discover_inner(config, watched_paths, platform, manager_platform, None)
    }

    pub(crate) fn discover_inner(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        platform: &dyn Platform,
        manager_platform: &Arc<dyn Platform>,
        configured_ballast_dir: Option<&Path>,
    ) -> Result<Self> {
        let plan = Self::plan_pools(
            config,
            watched_paths,
            platform,
            configured_ballast_dir,
            None,
        )?;
        Ok(Self::from_plan(plan, manager_platform))
    }

    /// Open only the pool the operator saw, if live discovery still selects
    /// that directory for the requested mount. Planning has no side effects.
    #[cfg(feature = "tui")]
    pub(crate) fn discover_confirmed_pool(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        platform: &Arc<dyn Platform>,
        configured_ballast_dir: &Path,
        mount: &Path,
        displayed_dir: &Path,
    ) -> Result<Option<Self>> {
        let plan = Self::plan_pools(
            config,
            watched_paths,
            platform.as_ref(),
            Some(configured_ballast_dir),
            Some(mount),
        )?;
        if !plan
            .planned
            .iter()
            .any(|pool| pool.ballast_dir == displayed_dir)
        {
            return Ok(None);
        }
        Ok(Some(Self::from_plan(plan, platform)))
    }

    fn from_plan(plan: PoolPlan, manager_platform: &Arc<dyn Platform>) -> Self {
        let PoolPlan {
            planned,
            skipped: mut skipped_pools,
            aliases,
        } = plan;
        let mut pools = HashMap::new();
        for plan in planned {
            let refill_device = provision::mount_device(&plan.mount_point);
            let mut manager = match BallastManager::with_platform(
                plan.ballast_dir.clone(),
                plan.config,
                Arc::clone(manager_platform),
            ) {
                Ok(manager) => manager,
                Err(err) => {
                    skipped_pools.insert(
                        plan.mount_point.clone(),
                        SkippedPoolInfo {
                            ballast_dir: plan.ballast_dir.clone(),
                            fs_type: plan.fs_type.clone(),
                            strategy: plan.strategy,
                            reason: format!("failed to initialize ballast manager: {err}"),
                            observation_failed: true,
                        },
                    );
                    continue;
                }
            };

            // On CoW filesystems, force random-data writes (fallocate zeros are
            // trivially deduplicated, defeating the purpose of ballast).
            if plan.strategy == ProvisionStrategy::RandomData {
                manager.set_skip_fallocate(true);
            }
            let stranded = StrandedReserve::discover(
                &plan.stranded_dirs,
                &plan.ballast_dir,
                &plan.mount_point,
            );
            pools.insert(
                plan.mount_point.clone(),
                BallastPool {
                    refill_device,
                    mount_point: plan.mount_point,
                    ballast_dir: plan.ballast_dir,
                    fs_type: plan.fs_type,
                    strategy: plan.strategy,
                    manager,
                    stranded,
                    unreachable_reserve: plan.unreachable_reserve,
                },
            );
        }

        Self {
            pools,
            skipped_pools,
            aliases,
            worker_origin: Arc::new(()),
            pool_revisions: HashMap::new(),
        }
    }

    /// The mount whose pool serves `mount_path` (itself unless it is an
    /// alias of another mount on the same filesystem).
    fn pool_key<'a>(&'a self, mount_path: &'a Path) -> &'a Path {
        self.aliases
            .get(mount_path)
            .map_or(mount_path, PathBuf::as_path)
    }

    /// Read-only view of every pool the coordinator would manage for this
    /// config: the same mount selection and skip reasons the daemon uses,
    /// observed without opening managers, creating directories, or pruning.
    /// This is what `sbh ballast status` and `sbh status` show.
    pub fn inventory_for_config(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        platform: &dyn Platform,
        configured_ballast_dir: Option<&Path>,
    ) -> Result<Vec<PoolInventory>> {
        let plan = Self::plan_pools(
            config,
            watched_paths,
            platform,
            configured_ballast_dir,
            None,
        )?;
        Ok(Self::observe_plan(plan))
    }

    /// Release only reserve on an exact configured mount (including a known
    /// alias) while its daemon is offline. Bind the requested directory before
    /// discovery and renew that binding and process permission around each unlink.
    pub fn release_offline_mount(
        config: &crate::core::config::Config,
        watched_paths: &[PathBuf],
        mount: &Path,
        count: usize,
        platform: &Arc<dyn Platform>,
        still_offline: &dyn Fn() -> bool,
    ) -> Result<ReleaseReport> {
        use super::release::BallastInventoryObservation;
        use crate::core::errors::SbhError;

        let refuse = |reason: &str| SbhError::SafetyVeto {
            path: mount.to_owned(),
            reason: reason.to_owned(),
        };
        if count == 0 || !still_offline() {
            return Err(refuse(
                "offline ballast release needs a positive count and a stopped daemon",
            ));
        }
        if !config.ballast.is_volume_enabled(&mount.to_string_lossy()) {
            return Err(refuse("ballast is disabled on the requested mount"));
        }
        let binding = BallastInventoryObservation::capture(mount, 0)
            .ok_or_else(|| refuse("cannot verify the requested mount directory"))?;
        let plan = Self::plan_pools(
            &config.ballast,
            watched_paths,
            platform.as_ref(),
            Some(&config.paths.ballast_dir),
            Some(mount),
        )?;
        let mut coordinator = Self::from_plan(plan, platform);
        let Some(mut task) = coordinator.prepare_release(mount) else {
            let key = coordinator.pool_key(mount);
            return Err(refuse(
                coordinator
                    .skipped_pools
                    .get(key)
                    .map_or("no ballast pool serves this mount", |pool| {
                        pool.reason.as_str()
                    }),
            ));
        };
        let allowed = || {
            BallastInventoryObservation::capture(mount, 0)
                .is_some_and(|current| binding.same_pool(current))
                && still_offline()
        };
        Ok(task.run_scoped(binding.device_id(), ReleaseCount::Operator(count), &allowed))
    }

    /// Observe the checked mount's local reserve without enumerating other
    /// pools' files. Select the physical pool using all the daemon's watched
    /// paths so an unwatched bind alias resolves to the same serving mount.
    pub fn inventory_for_mount(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        mount: &Path,
        platform: &dyn Platform,
        configured_ballast_dir: &Path,
    ) -> Result<Option<PoolInventory>> {
        let plan = Self::plan_pools(
            config,
            watched_paths,
            platform,
            Some(configured_ballast_dir),
            Some(mount),
        )?;
        Ok(Self::observe_plan(plan).pop())
    }

    fn observe_plan(plan: PoolPlan) -> Vec<PoolInventory> {
        let PoolPlan {
            planned, skipped, ..
        } = plan;
        let mut inventory: Vec<PoolInventory> = planned
            .into_iter()
            .map(|plan| {
                let observed = BallastAvailability::observe(&plan.ballast_dir, &plan.config);
                let stranded = StrandedReserve::discover(
                    &plan.stranded_dirs,
                    &plan.ballast_dir,
                    &plan.mount_point,
                );
                let releasable_bytes = observed.releasable_bytes.saturating_add(stranded.bytes());
                PoolInventory {
                    orphans: orphan_ballast_files(&plan.ballast_dir, plan.config.file_count),
                    mount_point: plan.mount_point,
                    ballast_dir: plan.ballast_dir,
                    fs_type: plan.fs_type,
                    strategy: plan.strategy,
                    files_available: observed
                        .available_count
                        .saturating_add(stranded.files().len()),
                    files_total: observed.configured_count,
                    releasable_bytes,
                    configured_bytes: observed.configured_pool_bytes,
                    health: stranded::health(
                        observed.configured_pool_bytes,
                        observed.health,
                        releasable_bytes,
                    ),
                    unreachable_reserve: plan.unreachable_reserve,
                    skipped: false,
                    skip_reason: None,
                    managed_availability: Some(observed),
                }
            })
            .collect();
        inventory.extend(
            skipped
                .into_iter()
                .map(|(mount_point, info)| PoolInventory {
                    mount_point,
                    ballast_dir: info.ballast_dir,
                    fs_type: info.fs_type,
                    strategy: info.strategy,
                    files_available: 0,
                    files_total: 0,
                    releasable_bytes: 0,
                    configured_bytes: 0,
                    health: BallastHealth::Unconfigured,
                    orphans: Vec::new(),
                    unreachable_reserve: Vec::new(),
                    skipped: true,
                    skip_reason: Some(info.reason),
                    managed_availability: None,
                }),
        );
        inventory.sort_by(|left, right| left.mount_point.cmp(&right.mount_point));
        inventory
    }

    /// Decide which mounts get a pool (and why the others do not), observing
    /// conventional legacy locations without creating or changing anything.
    #[allow(clippy::too_many_lines)]
    fn plan_pools(
        config: &BallastConfig,
        watched_paths: &[PathBuf],
        platform: &dyn Platform,
        configured_ballast_dir: Option<&Path>,
        only_mount: Option<&Path>,
    ) -> Result<PoolPlan> {
        // Resolve an operator-selected directory alias at the configuration
        // boundary, before choosing its volume. The manager still opens the
        // resulting real pool with O_NOFOLLOW and verifies every slot's identity.
        let bound_configured_dir = configured_ballast_dir.map(resolve_configured_pool_alias);
        let configured_ballast_dir = bound_configured_dir.as_deref();
        let mounts = platform.mount_points()?;
        let mut planned = Vec::new();
        let mut skipped_pools = HashMap::new();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let legacy_dirs =
            stranded::legacy_dirs(watched_paths, configured_ballast_dir, home.as_deref());
        let service = InstalledService::installed();

        // Deduplicate watched paths by mount point.
        let mut seen_mounts = HashMap::<PathBuf, MountPoint>::new();
        for path in watched_paths {
            if let Some(mount) = owning_mount(path, platform, &mounts) {
                seen_mounts
                    .entry(mount.path.clone())
                    .or_insert_with(|| mount.clone());
            }
        }

        // Identify which discovered mount actually owns the operator-configured
        // ballast dir, so only that single pool is redirected to the configured
        // path (not every ancestor mount, e.g. `/` of `/data/...`).
        let configured_owner_mount =
            configured_owner_mount(configured_ballast_dir, platform, &mounts, &seen_mounts);

        // One pool per filesystem: fold mount entries of the same device.
        let aliases = fold_same_filesystem_mounts(
            &mut seen_mounts,
            platform,
            configured_owner_mount.as_deref(),
        );
        record_folded_mounts(&aliases, &mounts, &mut skipped_pools);
        let aliases = alias_other_entries_of_pooled_devices(aliases, &seen_mounts, &mounts);
        if let Some(mount) = only_mount {
            let keeper = aliases.get(mount).map_or(mount, PathBuf::as_path);
            seen_mounts.retain(|path, _| path == keeper);
            skipped_pools.retain(|path, _| path == keeper);
        }

        for (mount_path, mount) in &seen_mounts {
            let mount_str = mount_path.to_string_lossy();
            let strategy = provision_strategy(&mount.fs_type);
            let configured_for_mount = configured_ballast_dir
                .filter(|_| configured_owner_mount.as_deref() == Some(mount_path.as_path()));
            let resolved_dir = resolve_ballast_dir(mount_path, configured_for_mount);
            let skip_dir = resolved_dir.clone();
            let mut skip_with = |reason: String, observation_failed: bool| {
                skipped_pools.insert(
                    mount_path.clone(),
                    SkippedPoolInfo {
                        ballast_dir: skip_dir.clone(),
                        fs_type: mount.fs_type.clone(),
                        strategy,
                        reason,
                        observation_failed,
                    },
                );
            };

            // Warn about non-UTF-8 mount paths that may cause config-matching issues.
            if mount_path.to_str().is_none() {
                eprintln!(
                    "[SBH-WARN] mount path contains non-UTF-8 bytes, lossy representation: {mount_str}"
                );
            }

            // Check override: explicitly disabled?
            if !config.is_volume_enabled(&mount_str) {
                skip_with("disabled via ballast volume override".to_string(), false);
                continue;
            }

            // Skip RAM-backed (tmpfs/ramfs) — ballast on RAM defeats the purpose.
            if mount.is_ram_backed || RAM_FILESYSTEMS.contains(&mount.fs_type.as_str()) {
                skip_with(
                    "ram-backed filesystem (ballast disabled)".to_string(),
                    false,
                );
                continue;
            }

            // Skip network filesystems — unreliable for ballast.
            if NETWORK_FILESYSTEMS.contains(&mount.fs_type.as_str()) {
                skip_with("network filesystem (ballast disabled)".to_string(), false);
                continue;
            }

            // Check read-only via platform. Skip volumes where fs_stats fails
            // (e.g. permission denied) rather than aborting discovery for all.
            let stats = match platform.fs_stats(mount_path) {
                Ok(stats) => stats,
                Err(err) => {
                    skip_with(format!("failed to stat filesystem: {err}"), true);
                    continue;
                }
            };
            if stats.is_readonly {
                skip_with("read-only filesystem".to_string(), false);
                continue;
            }

            if strategy == ProvisionStrategy::Skip {
                skip_with("filesystem strategy marked as skip".to_string(), false);
                continue;
            }
            if only_mount.is_some()
                && resolved_dir.exists()
                && pool_filesystem_access(&resolved_dir, mount_path, &aliases, platform, &mounts)
                    != Some(true)
            {
                skip_with(
                    "pool directory is not writable on the checked filesystem".into(),
                    false,
                );
                continue;
            }

            // Configured ballast_dir on this mount is honored verbatim;
            // otherwise fall back to the per-volume subdirectory.
            let (stranded_dirs, unreachable_reserve) = stranded_pool_dirs(
                mount_path,
                &aliases,
                &resolved_dir,
                &service,
                &legacy_dirs,
                platform,
                &mounts,
            );
            planned.push(PlannedPool {
                mount_point: mount_path.clone(),
                ballast_dir: resolved_dir,
                fs_type: mount.fs_type.clone(),
                strategy,
                config: per_volume_config(config, &mount_str),
                stranded_dirs,
                unreachable_reserve,
            });
        }

        Ok(PoolPlan {
            planned,
            skipped: skipped_pools,
            aliases,
        })
    }

    /// Apply one headroom floor to every pool (percent free that must remain
    /// after each ballast file is created).
    pub fn set_provision_floor(&mut self, floor_pct: f64) {
        self.worker_origin = Arc::new(());
        for pool in self.pools.values_mut() {
            pool.manager.set_provision_floor(floor_pct);
        }
    }

    /// Apply one headroom rule to every pool; each pool evaluates it against
    /// the capacity of its own volume (see [`ProvisionFloor`]).
    pub fn set_provision_floor_rule(&mut self, floor: ProvisionFloor) {
        self.worker_origin = Arc::new(());
        for pool in self.pools.values_mut() {
            pool.manager.set_provision_floor_rule(floor);
        }
    }

    /// Provision all pools (idempotent: skips existing valid files).
    pub fn provision_all(&mut self, platform: &dyn Platform) -> Result<MultiProvisionReport> {
        Ok(self.provision_all_inner(platform, None))
    }

    /// [`Self::provision_all`] that stops when `stop` is set: the pool being
    /// grown stops at its next allocation boundary, and remaining pools are skipped.
    /// Provisioning can write gigabytes at disk speed, and a daemon asked to
    /// stop in the middle of it must not hold the service manager's stop until
    /// every pool is full.
    pub fn provision_all_until(
        &mut self,
        platform: &dyn Platform,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<MultiProvisionReport> {
        Ok(self.provision_all_inner(platform, Some(stop)))
    }

    fn provision_all_inner(
        &mut self,
        platform: &dyn Platform,
        stop: Option<&std::sync::atomic::AtomicBool>,
    ) -> MultiProvisionReport {
        self.worker_origin = Arc::new(());
        let stopped = || stop.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed));
        let mut per_volume = Vec::new();
        let mut skipped_volumes = Vec::new();

        let mounts: Vec<_> = self.pools.keys().cloned().collect();
        for mount_path in &mounts {
            if stopped() {
                skipped_volumes.push((
                    mount_path.clone(),
                    "provisioning stopped: shutdown requested".to_string(),
                ));
                continue;
            }
            // A volume whose stats cannot be read cannot be planned against.
            if let Err(e) = platform.fs_stats(mount_path) {
                skipped_volumes.push((mount_path.clone(), format!("failed to get fs stats: {e}")));
                continue;
            }

            // Live probe for the manager's per-file headroom admission. There
            // is no wholesale refusal here: a low-but-not-critical volume gets
            // a partial reserve instead of none.
            // A stop request admits no further file: the manager treats
            // zero headroom as "refuse the next file" and returns.
            let free_check = || -> f64 {
                if stopped() {
                    return 0.0;
                }
                platform.fs_stats(mount_path).map_or(0.0, |s| s.free_pct())
            };

            // An explicit CLI provision retains the synchronous manager's
            // repair/prune behavior. Daemon startup uses cancellable growth,
            // which preserves surplus reserve while its authority can change.
            let result = if stop.is_some() {
                // Synchronous startup has the same device and publication
                // requirements as background startup. Keep its additional
                // mount headroom probe when running the shared actuator.
                let mut task = self
                    .prepare_initial_provision(mount_path)
                    .expect("mount selected from current pools");
                let result = task.run_with_headroom(&|| !stopped(), Some(&free_check));
                self.finish_replenishment(task);
                result
            } else {
                let pool = self.pools.get_mut(mount_path).expect("current pool");
                provision::provision(pool, Some(&free_check))
            };
            match result {
                Ok(report) => per_volume.push((mount_path.clone(), report)),
                Err(e) => {
                    skipped_volumes.push((mount_path.clone(), format!("provision failed: {e}")));
                }
            }
        }

        MultiProvisionReport {
            per_volume,
            skipped_volumes,
        }
    }

    /// Release ballast files on a SPECIFIC mount point under pressure.
    ///
    /// Retired reserves go first so release does not depend on opening or
    /// allocating anything in the managed directory. Preserve partial progress
    /// if that directory subsequently fails; each error remains in the report.
    /// A cached empty inventory does not rule out an external provision.
    /// Returns None if there is no pool, no release requested, or the locked
    /// release finds no files and no error to report.
    pub fn release_for_mount(
        &mut self,
        mount_path: &Path,
        count: usize,
    ) -> Result<Option<ReleaseReport>> {
        let key = self.pool_key(mount_path).to_path_buf();
        let Some(pool) = self.pools.get_mut(&key) else {
            return Ok(None);
        };
        if count == 0 {
            return Ok(None);
        }

        // A late worker snapshot must not resurrect inventory that this release
        // has refreshed or removed, even if the release could only partly finish.
        let revision = self.pool_revisions.entry(key).or_default();
        *revision = revision.wrapping_add(1);

        let mut report = pool.stranded.release(count);
        let wanted = count.saturating_sub(report.files_released);
        if wanted > 0 {
            // The manager re-enumerates canonical slots under the existing
            // nonblocking pool lock. Startup/release inventory may be empty
            // even though another sbh process has since provisioned reserve.
            match pool.manager.release(wanted) {
                Ok(managed) => {
                    report.files_released =
                        report.files_released.saturating_add(managed.files_released);
                    report.bytes_freed = report.bytes_freed.saturating_add(managed.bytes_freed);
                    report.warnings.extend(managed.warnings);
                    report.errors.extend(managed.errors);
                    report.released.extend(managed.released);
                }
                Err(error) => {
                    let message =
                        format!("managed ballast {}: {error}", pool.ballast_dir.display());
                    report.warnings.push(message.clone());
                    report.errors.push(message);
                }
            }
        }
        if report.files_released == 0 && report.errors.is_empty() && report.warnings.is_empty() {
            Ok(None)
        } else {
            Ok(Some(report))
        }
    }

    /// Replenish at most one ballast file on a specific mount point after
    /// pressure subsides.  Gradual one-file-at-a-time replenishment avoids a
    /// burst of disk I/O at the moment the system is recovering from pressure.
    pub fn replenish_for_mount(
        &mut self,
        mount_path: &Path,
        free_pct_check: Option<&dyn Fn() -> f64>,
    ) -> Result<Option<ProvisionReport>> {
        let key = self.pool_key(mount_path).to_path_buf();
        let Some(pool) = self.pools.get_mut(&key) else {
            return Ok(None);
        };

        let revision = self.pool_revisions.entry(key).or_default();
        *revision = revision.wrapping_add(1);

        let report = provision::replenish_one(pool, free_pct_check)?;
        Ok(Some(report))
    }

    /// Revoke outstanding inventory for an observed filesystem replacement.
    /// This only advances the existing physical pool's mutation witness.
    pub(crate) fn invalidate_pool_inventory(&mut self, mount_path: &Path) {
        let key = self.pool_key(mount_path).to_path_buf();
        if self.pools.contains_key(&key) {
            let revision = self.pool_revisions.entry(key).or_default();
            *revision = revision.wrapping_add(1);
        }
    }

    /// Withdraw routes invalidated by a remount without touching native files.
    /// A changed alias leaves its keeper and the other aliases usable; a
    /// changed keeper invalidates every alias that still points to it.
    pub(crate) fn retire_mount_binding(&mut self, mount: &Path) {
        self.skipped_pools.remove(mount);
        if self.aliases.remove(mount).is_none() {
            self.pools.remove(mount);
            self.aliases.retain(|alias, keeper| {
                if keeper.as_path() == mount {
                    self.skipped_pools.remove(alias);
                    return false;
                }
                true
            });
        }
    }

    /// Reserve a mutation epoch and capture a pool without native I/O.
    /// An older observer/refill cannot publish through an admitted release.
    pub(crate) fn prepare_release(&mut self, mount_path: &Path) -> Option<BallastRelease> {
        let key = self.pool_key(mount_path).to_path_buf();
        let pool = self.pools.get(&key)?;
        let revision = self.pool_revisions.entry(key).or_default();
        *revision = revision.wrapping_add(1);
        Some(BallastRelease {
            pool: BallastPool {
                mount_point: pool.mount_point.clone(),
                ballast_dir: pool.ballast_dir.clone(),
                fs_type: pool.fs_type.clone(),
                strategy: pool.strategy,
                refill_device: pool.refill_device,
                manager: pool.manager.worker_snapshot(),
                stranded: pool.stranded.clone(),
                unreachable_reserve: pool.unreachable_reserve.clone(),
            },
            origin: Arc::clone(&self.worker_origin),
            revision: *revision,
            before: None,
            after: None,
            inventory_current: false,
            unbound_counts: None,
            release_budget: None,
        })
    }

    /// A verified before snapshot and actual unlink debt remain usable after
    /// an incomplete post-observation, but never after a newer pool mutation.
    pub(crate) fn release_budget_is_current(&self, task: &BallastRelease) -> bool {
        Arc::ptr_eq(&task.origin, &self.worker_origin)
            && self
                .pool_revisions
                .get(&task.pool.mount_point)
                .copied()
                .unwrap_or(0)
                == task.revision
            && self
                .pools
                .get(&task.pool.mount_point)
                .is_some_and(|pool| pool.ballast_dir == task.pool.ballast_dir)
    }

    /// Publish only a complete observation of the same pool and mutation epoch.
    /// The caller still audits actual unlinks when stale inventory is refused.
    pub(crate) fn finish_release(&mut self, task: BallastRelease) -> bool {
        let key = &task.pool.mount_point;
        if !Arc::ptr_eq(&task.origin, &self.worker_origin)
            || self.pool_revisions.get(key).copied().unwrap_or(0) != task.revision
            || !task.inventory_current
        {
            return false;
        }
        let Some(pool) = self.pools.get_mut(key) else {
            return false;
        };
        if pool.ballast_dir != task.pool.ballast_dir {
            return false;
        }
        pool.manager = task.pool.manager;
        pool.stranded = task.pool.stranded;
        let revision = self.pool_revisions.entry(key.clone()).or_default();
        *revision = revision.wrapping_add(1);
        true
    }

    /// Raise the live target from observed demand, preserving the configured
    /// minimum and every existing file. Bound learned counts to the same
    /// 100,000-slot ceiling as the global configuration. No native I/O occurs;
    /// the ordinary worker still applies its per-file headroom floor.
    pub(crate) fn raise_reserve_target(&mut self, mount: &Path, bytes: u64) -> bool {
        let key = self.pool_key(mount).to_path_buf();
        let Some(pool) = self.pools.get_mut(&key) else {
            return false;
        };
        let size = pool.file_size_bytes();
        if size == 0 {
            return false;
        }
        let count = usize::try_from(bytes.div_ceil(size).min(100_000)).unwrap_or(100_000);
        if !pool.manager.raise_file_count(count) {
            return false;
        }
        // A previously prepared refill, release or observation cannot restore
        // the smaller target when it eventually publishes its snapshot.
        let revision = self.pool_revisions.entry(key).or_default();
        *revision = revision.wrapping_add(1);
        true
    }

    /// Prepare one refill without probing storage on the monitoring thread.
    pub(crate) fn prepare_replenishment(&self, mount_path: &Path) -> Option<BallastReplenishment> {
        let key = self.pool_key(mount_path);
        let pool = self.pools.get(key)?;
        Some(BallastReplenishment {
            pool: BallastPool {
                mount_point: pool.mount_point.clone(),
                ballast_dir: pool.ballast_dir.clone(),
                fs_type: pool.fs_type.clone(),
                strategy: pool.strategy,
                refill_device: pool.refill_device,
                manager: pool.manager.worker_snapshot(),
                stranded: pool.stranded.clone(),
                unreachable_reserve: pool.unreachable_reserve.clone(),
            },
            origin: Arc::clone(&self.worker_origin),
            revision: self.pool_revisions.get(key).copied().unwrap_or(0),
            initial_provision: false,
            inventory_current: false,
            inventory_observation: None,
        })
    }

    /// Startup fills each pool once, using the same guarded worker and live
    /// headroom floor as subsequent one-file replenishment.
    pub(crate) fn prepare_initial_provision(
        &self,
        mount_path: &Path,
    ) -> Option<BallastReplenishment> {
        let mut task = self.prepare_replenishment(mount_path)?;
        task.initial_provision = true;
        Some(task)
    }

    /// Publish completed inventory only while its pool and mutation epoch match.
    /// A release, reload or another refill keeps its newer inventory intact.
    pub(crate) fn finish_replenishment(&mut self, task: BallastReplenishment) -> bool {
        let key = &task.pool.mount_point;
        if !task.inventory_current
            || !Arc::ptr_eq(&task.origin, &self.worker_origin)
            || self.pool_revisions.get(key).copied().unwrap_or(0) != task.revision
        {
            return false;
        }
        let Some(pool) = self.pools.get_mut(key) else {
            return false;
        };
        if pool.ballast_dir != task.pool.ballast_dir {
            return false;
        }
        pool.manager = task.pool.manager;
        pool.stranded = task.pool.stranded;
        let revision = self.pool_revisions.entry(key.clone()).or_default();
        *revision = revision.wrapping_add(1);
        true
    }

    /// Verify integrity of all pools.
    pub fn verify_all(&mut self) -> Vec<(PathBuf, VerifyReport)> {
        self.worker_origin = Arc::new(());
        self.pools
            .iter_mut()
            .map(|(mount, pool)| {
                let report = match pool.manager.verify() {
                    Ok(r) => r,
                    Err(e) => VerifyReport {
                        files_checked: 0,
                        files_ok: 0,
                        files_corrupted: 0,
                        files_missing: 0,
                        details: vec![format!("verification failed: {e}")],
                    },
                };
                (mount.clone(), report)
            })
            .collect()
    }

    /// Get inventory snapshot across all pools.
    pub fn inventory(&self) -> Vec<PoolInventory> {
        self.inventory_inner(true)
    }

    /// Cached actuator inventory, without native directory or orphan probes.
    /// Current reserve authority comes from the separate reserve observer.
    pub(crate) fn inventory_cached(&self) -> Vec<PoolInventory> {
        self.inventory_inner(false)
    }

    fn inventory_inner(&self, observe_orphans: bool) -> Vec<PoolInventory> {
        let mut inventory: Vec<PoolInventory> = self
            .pools
            .values()
            .map(|pool| PoolInventory {
                mount_point: pool.mount_point.clone(),
                ballast_dir: pool.ballast_dir.clone(),
                fs_type: pool.fs_type.clone(),
                strategy: pool.strategy,
                files_available: pool.available_count(),
                managed_availability: None,
                files_total: pool.expected_count(),
                releasable_bytes: pool.releasable_bytes(),
                configured_bytes: pool
                    .manager
                    .config()
                    .file_size_bytes
                    .saturating_mul(u64::try_from(pool.expected_count()).unwrap_or(u64::MAX)),
                health: stranded::health(
                    pool.manager.configured_pool_bytes(),
                    pool.manager.health(),
                    pool.releasable_bytes(),
                ),
                orphans: if observe_orphans {
                    pool.manager.orphans()
                } else {
                    Vec::new()
                },
                unreachable_reserve: pool.unreachable_reserve.clone(),
                skipped: false,
                skip_reason: None,
            })
            .collect();

        inventory.extend(
            self.skipped_pools
                .iter()
                .map(|(mount_point, skipped)| PoolInventory {
                    mount_point: mount_point.clone(),
                    ballast_dir: skipped.ballast_dir.clone(),
                    fs_type: skipped.fs_type.clone(),
                    strategy: skipped.strategy,
                    files_available: 0,
                    files_total: 0,
                    releasable_bytes: 0,
                    configured_bytes: 0,
                    health: BallastHealth::Unconfigured,
                    orphans: Vec::new(),
                    unreachable_reserve: Vec::new(),
                    skipped: true,
                    skip_reason: Some(skipped.reason.clone()),
                    managed_availability: None,
                }),
        );

        inventory.sort_by(|left, right| left.mount_point.cmp(&right.mount_point));
        inventory
    }

    /// Describe every managed physical pool without any filesystem access.
    /// Pending or stalled observers must remain visible as unknown instead of
    /// disappearing from status or borrowing the actuator's cached bytes.
    pub(crate) fn reserve_observation_seeds(&self) -> Vec<BallastReserveSnapshot> {
        let mut snapshots: Vec<_> = self
            .pools
            .values()
            .map(|pool| {
                let configured_bytes = pool.manager.configured_pool_bytes();
                BallastReserveSnapshot {
                    observed_at: String::new(),
                    mount_point: pool.mount_point.clone(),
                    ballast_dir: pool.ballast_dir.clone(),
                    files_available: 0,
                    files_total: pool.expected_count(),
                    releasable_bytes: 0,
                    configured_bytes,
                    state: BallastReserveState::classify(configured_bytes, 0, false),
                    inventory_authoritative: false,
                    unreadable_count: 0,
                    headroom: None,
                    headroom_error: None,
                    refill_blockers: vec![BallastRefillBlocker::NotEvaluated],
                    refill_in_progress: false,
                }
            })
            .collect();
        snapshots.sort_by(|left, right| left.mount_point.cmp(&right.mount_point));
        snapshots
    }

    fn reserve_probe(&self, pool: &BallastPool) -> ReserveProbePool {
        ReserveProbePool {
            mount_point: pool.mount_point.clone(),
            ballast_dir: pool.ballast_dir.clone(),
            config: pool.manager.config().clone(),
            floor: pool.manager.provision_floor(),
            stranded: pool.stranded.clone(),
            revision: self
                .pool_revisions
                .get(&pool.mount_point)
                .copied()
                .unwrap_or(0),
        }
    }

    /// Capture one physical pool without native I/O. Independent tasks let a
    /// healthy filesystem publish reserve evidence while a peer's probe is
    /// stalled. Aliases resolve to the same pool and mutation epoch.
    pub(crate) fn prepare_pool_reserve_observation(
        &self,
        mount: &Path,
    ) -> Option<BallastReserveObservation> {
        let pool = self.pool_for_mount(mount)?;
        Some(BallastReserveObservation {
            origin: Arc::clone(&self.worker_origin),
            pools: vec![self.reserve_probe(pool)],
        })
    }

    /// Synchronous whole-inventory fixture helper. The daemon submits only
    /// independent pool tasks so one stalled pool cannot hold every result.
    #[cfg(test)]
    pub(crate) fn prepare_reserve_observation(&self) -> BallastReserveObservation {
        let mut pools: Vec<_> = self
            .pools
            .values()
            .map(|pool| self.reserve_probe(pool))
            .collect();
        pools.sort_by(|left, right| left.mount_point.cmp(&right.mount_point));
        BallastReserveObservation {
            origin: Arc::clone(&self.worker_origin),
            pools,
        }
    }

    /// Publish only observations still belonging to the same pool, config
    /// generation and release/refill revision. Does not update actuator state.
    pub(crate) fn accept_reserve_observation(
        &self,
        result: BallastReserveObservationResult,
    ) -> Vec<BallastReserveSnapshot> {
        if !Arc::ptr_eq(&self.worker_origin, &result.origin) {
            return Vec::new();
        }
        result
            .snapshots
            .into_iter()
            .filter_map(|(revision, snapshot)| {
                let pool = self.pools.get(&snapshot.mount_point)?;
                (pool.ballast_dir == snapshot.ballast_dir
                    && self
                        .pool_revisions
                        .get(&snapshot.mount_point)
                        .copied()
                        .unwrap_or(0)
                        == revision)
                    .then_some(snapshot)
            })
            .collect()
    }

    /// Total releasable bytes across all pools.
    pub fn total_releasable(&self) -> u64 {
        self.pools
            .values()
            .map(BallastPool::releasable_bytes)
            .fold(0, u64::saturating_add)
    }

    /// Number of pools.
    pub fn pool_count(&self) -> usize {
        self.pools.len()
    }

    /// Check if a specific mount point has a pool.
    pub fn has_pool(&self, mount_path: &Path) -> bool {
        self.pools.contains_key(self.pool_key(mount_path))
    }

    /// Whether the last complete plan decided this mount, including a
    /// deliberate skip or an alias of another pool. A failed observation is
    /// still unresolved. This never grants permission to allocate or release.
    pub(crate) fn recognizes_mount(&self, mount_path: &Path) -> bool {
        let key = self.pool_key(mount_path);
        self.pools.contains_key(key)
            || self
                .skipped_pools
                .get(key)
                .is_some_and(|skipped| !skipped.observation_failed)
    }

    /// Get the pool for a specific mount point (immutable).
    pub fn pool_for_mount(&self, mount_path: &Path) -> Option<&BallastPool> {
        self.pools.get(self.pool_key(mount_path))
    }

    /// Current physical-pool routes, without probing native filesystems.
    pub(crate) fn mount_pool_routes(&self) -> impl Iterator<Item = (&Path, &Path)> {
        self.pools
            .keys()
            .map(|pool| (pool.as_path(), pool.as_path()))
            .chain(
                self.aliases
                    .iter()
                    .map(|(alias, pool)| (alias.as_path(), pool.as_path())),
            )
    }

    /// Capture post-actuation inventory for native-action test fixtures.
    #[cfg(test)]
    pub(crate) fn observe_pool_inventory(
        &self,
        mount_path: &Path,
    ) -> Option<super::release::BallastInventoryObservation> {
        let pool = self.pool_for_mount(mount_path)?;
        super::release::BallastInventoryObservation::capture(
            &pool.ballast_dir,
            pool.available_count(),
        )
    }

    /// Resolve a path to its mount point and return the associated pool.
    pub fn pool_for_path(
        &self,
        path: &Path,
        platform: &dyn Platform,
    ) -> Result<Option<&BallastPool>> {
        let mounts = platform.mount_points()?;
        let Some(mount) = owning_mount(path, platform, &mounts) else {
            return Ok(None);
        };
        Ok(self.pools.get(self.pool_key(&mount.path)))
    }

    /// Release ballast for a path (resolves to mount point first).
    pub fn release_for_path(
        &mut self,
        path: &Path,
        count: usize,
        platform: &dyn Platform,
    ) -> Result<Option<ReleaseReport>> {
        let mounts = platform.mount_points()?;
        let Some(mount) = owning_mount(path, platform, &mounts) else {
            return Ok(None);
        };
        let mount_path = mount.path.clone();
        self.release_for_mount(&mount_path, count)
    }

    /// Propagate configuration updates to all pools.
    pub fn update_config(&mut self, config: &BallastConfig) {
        self.worker_origin = Arc::new(());
        for (mount_path, pool) in &mut self.pools {
            let mount_str = mount_path.to_string_lossy();
            let pool_config = per_volume_config(config, &mount_str);
            pool.manager.update_config(pool_config);
        }
    }

    /// Retain previously verified reserve only for release while a new plan
    /// is pending. This never rescans a directory or grants refill authority.
    /// A redirected configured pool revokes every old alias conservatively.
    pub(crate) fn retain_release_only(&mut self, config: &BallastConfig, redirected: bool) {
        self.worker_origin = Arc::new(());
        self.pools
            .retain(|mount, _| !redirected && config.is_volume_enabled(&mount.to_string_lossy()));
        self.aliases.retain(|alias, keeper| {
            self.pools.contains_key(keeper) && config.is_volume_enabled(&alias.to_string_lossy())
        });
        self.skipped_pools.clear();
        self.pool_revisions
            .retain(|mount, _| self.pools.contains_key(mount));
    }
}

// ──────────────────── helpers ────────────────────

/// Bind a configured ballast directory that is a symlink to its target.
///
/// Pool roots are opened without following links, so every reader of
/// `paths.ballast_dir` (daemon, CLI, TUI) must bind the alias first or it
/// reports an existing reserve as unreadable. Regular, nonexistent and
/// dangling paths are returned unchanged.
#[must_use]
pub fn resolve_configured_pool_alias(path: &Path) -> PathBuf {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    }
}

/// The effective settings for the operator-selected pool on its actual volume.
///
/// Resolving these settings is read-only and does not enumerate other pools.
/// A disabled volume still has readable/releasable reserve; `enabled` only
/// determines whether a caller may provision or replenish it.
pub struct ConfiguredPoolSettings {
    /// The configured directory after binding a final symlink alias.
    pub ballast_dir: PathBuf,
    /// Native owner of the pool or its nearest existing ancestor.
    pub mount: MountPoint,
    /// Per-volume overrides applied to the global ballast defaults.
    pub config: BallastConfig,
    /// Whether the operator enabled growth on this volume.
    pub enabled: bool,
    /// The allocation strategy used by the daemon on this filesystem.
    pub strategy: ProvisionStrategy,
}

/// Resolve the same native owner and volume overrides used by daemon pools.
///
/// Unprovisioned directories are resolved through their nearest existing
/// ancestor. Permission/identity errors are returned rather than silently
/// applying global defaults, which could prune another pool's valid reserve.
pub fn resolve_configured_pool(
    config: &BallastConfig,
    configured_dir: &Path,
    platform: &dyn Platform,
) -> Result<ConfiguredPoolSettings> {
    use crate::core::errors::SbhError;

    let ballast_dir = resolve_configured_pool_alias(configured_dir);
    let ancestor = ballast_dir
        .ancestors()
        // A relative path ends at the empty path, whose owner is the current
        // directory even when every configured component is still absent.
        .map(|path| {
            if path.as_os_str().is_empty() {
                Path::new(".")
            } else {
                path
            }
        })
        .find_map(|path| match std::fs::metadata(path) {
            Ok(metadata) if metadata.is_dir() => Some(Ok(path)),
            Ok(_) => Some(Err(SbhError::SafetyVeto {
                path: path.to_path_buf(),
                reason: "configured ballast path or ancestor is not a directory".to_owned(),
            })),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => Some(Err(SbhError::io(path, error))),
        })
        .transpose()?
        .ok_or_else(|| SbhError::FsStats {
            path: ballast_dir.clone(),
            details: "configured ballast directory has no existing ancestor".to_owned(),
        })?;
    let mount = platform.mount_identity(ancestor)?;
    let mount_str = mount.path.to_string_lossy();
    Ok(ConfiguredPoolSettings {
        ballast_dir,
        config: per_volume_config(config, &mount_str),
        enabled: config.is_volume_enabled(&mount_str),
        strategy: provision_strategy(&mount.fs_type),
        mount,
    })
}

/// Build the per-volume `BallastConfig` for one mount, applying any
/// per-volume file-count / file-size overrides for that mount.
fn per_volume_config(config: &BallastConfig, mount_str: &str) -> BallastConfig {
    BallastConfig {
        file_count: config.effective_file_count(mount_str),
        file_size_bytes: config.effective_file_size_bytes(mount_str),
        replenish_cooldown_minutes: config.replenish_cooldown_minutes,
        auto_provision: config.auto_provision,
        overrides: BTreeMap::new(),
    }
}

/// Find the discovered mount that owns the operator-configured ballast dir.
///
/// Returns the mount path (longest matching prefix) only when that mount is
/// among the volumes we are provisioning pools for, so an ancestor mount like
/// `/` is never redirected away from its `.sbh/ballast` default.
fn configured_owner_mount(
    configured_ballast_dir: Option<&Path>,
    platform: &dyn Platform,
    mounts: &[MountPoint],
    seen_mounts: &HashMap<PathBuf, MountPoint>,
) -> Option<PathBuf> {
    let dir = configured_ballast_dir?;
    let mount = owning_mount(dir, platform, mounts)?;
    if seen_mounts.contains_key(&mount.path) {
        Some(mount.path.clone())
    } else {
        None
    }
}

/// List each folded mount entry as skipped, naming the mount whose pool
/// serves it.
fn record_folded_mounts(
    aliases: &HashMap<PathBuf, PathBuf>,
    mounts: &[MountPoint],
    skipped_pools: &mut HashMap<PathBuf, SkippedPoolInfo>,
) {
    for (alias, keeper) in aliases {
        if let Some(mount) = mounts.iter().find(|m| &m.path == alias) {
            skipped_pools.insert(
                alias.clone(),
                SkippedPoolInfo {
                    ballast_dir: keeper.join(BALLAST_SUBDIR),
                    fs_type: mount.fs_type.clone(),
                    strategy: provision_strategy(&mount.fs_type),
                    reason: format!(
                        "same filesystem as {} (its pool serves this mount)",
                        keeper.display()
                    ),
                    observation_failed: false,
                },
            );
        }
    }
}

/// What this process knows about the installed sbh service (see
/// `installed_service_ballast_dir` for which service that is).
#[derive(Debug, Clone, Default)]
struct InstalledService {
    /// Its configured pool: live, so never stranded, even when this process
    /// runs with another config.
    ballast_dir: Option<PathBuf>,
    /// Its systemd sandbox. A root CLI run outside the sandbox can write a
    /// reserve the service cannot, and must not count it as releasable.
    sandbox: Option<ServiceSandbox>,
}

impl InstalledService {
    fn installed() -> Self {
        Self {
            ballast_dir: crate::core::config::installed_service_ballast_dir(),
            sandbox: crate::core::config::installed_service_sandbox(),
        }
    }
}

/// Conventional reserve locations on this pool's filesystem: those the
/// service can write (stranded reserve, adopted and released), and those that
/// hold sbh ballast but are read-only to it, so it can neither count nor
/// release them. Under `ProtectSystem=strict` everything outside
/// `ReadWritePaths=` is read-only (trj, 2026-10-16: 10 GiB at `/.sbh/ballast`
/// while the configured pool was empty and `/` stayed at Critical). Inside
/// the sandbox the mount reports that itself; outside it (a root
/// `sbh ballast status`) the installed unit's sandbox decides. A pool of an
/// early version has no lock file and belongs to the second group too: three
/// 1 MiB files of that kind failed a release every second and kept trj's
/// configured 10 GiB from being built (bd-um89).
/// Discovery subsequently deduplicates directory inode aliases and excludes
/// any alias of the managed directory itself.
fn stranded_pool_dirs(
    mount_path: &Path,
    aliases: &HashMap<PathBuf, PathBuf>,
    resolved_dir: &Path,
    service: &InstalledService,
    legacy_dirs: &[PathBuf],
    platform: &dyn Platform,
    mounts: &[MountPoint],
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let same_dir = |a: &Path, b: &Path| {
        a == b
            || matches!(
                (std::fs::canonicalize(a), std::fs::canonicalize(b)),
                (Ok(a), Ok(b)) if a == b
            )
    };
    let service_denied = |dir: &Path| {
        service.sandbox.as_ref().is_some_and(|sandbox| {
            sandbox.denies_write(dir)
                && std::fs::canonicalize(dir).map_or(true, |real| sandbox.denies_write(&real))
        })
    };
    // One home on a dead server must not hold up the reserve of every disk
    // (bd-2x39). What is over there takes no space on this disk, and what is
    // behind a local disk mounted in there has another name.
    let silent = silent_mounts_apart_from([mount_path]);
    let (mut retired, mut unreachable) = (Vec::new(), Vec::new());
    for dir in std::iter::once(mount_path)
        .chain(
            aliases
                .iter()
                .filter(|(_, keeper)| keeper.as_path() == mount_path)
                .map(|(alias, _)| alias.as_path()),
        )
        .map(|root| root.join(BALLAST_SUBDIR))
        .chain(legacy_dirs.iter().cloned())
        .filter(|dir| !on_silent_disk(dir, &silent))
        .filter(|dir| !same_dir(dir, resolved_dir))
        .filter(|dir| {
            !service
                .ballast_dir
                .as_deref()
                .is_some_and(|live| same_dir(dir, live))
        })
    {
        match pool_filesystem_access(&dir, mount_path, aliases, platform, mounts) {
            Some(true) if !service_denied(&dir) && stranded::has_pool_lock(&dir) => {
                retired.push(dir);
            }
            Some(_) if holds_ballast_files(&dir) => unreachable.push(dir),
            _ => {}
        }
    }
    for dirs in [&mut retired, &mut unreachable] {
        dirs.sort();
        dirs.dedup();
    }
    (retired, unreachable)
}

/// Whether `dir` directly contains a canonically named sbh ballast file.
fn holds_ballast_files(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries.take(4096).flatten().any(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                name.starts_with("SBH_BALLAST_FILE_")
                    && Path::new(name)
                        .extension()
                        .is_some_and(|extension| extension == "dat")
            })
        })
    })
}

#[cfg(test)]
fn same_pool_filesystem(
    dir: &Path,
    mount_path: &Path,
    aliases: &HashMap<PathBuf, PathBuf>,
    platform: &dyn Platform,
    mounts: &[MountPoint],
) -> bool {
    pool_filesystem_access(dir, mount_path, aliases, platform, mounts) == Some(true)
}

/// `Some(writable)` when `dir` is on the pool's filesystem, else `None`.
fn pool_filesystem_access(
    dir: &Path,
    mount_path: &Path,
    aliases: &HashMap<PathBuf, PathBuf>,
    platform: &dyn Platform,
    mounts: &[MountPoint],
) -> Option<bool> {
    let stats = platform.fs_stats(dir).ok()?;
    let writable = !stats.is_readonly;
    if stats.mount_point == mount_path
        || aliases
            .get(&stats.mount_point)
            .is_some_and(|keeper| keeper == mount_path)
    {
        return Some(writable);
    }
    // An old user-scope pool can be behind a bind mount that is not itself
    // watched. As in folding, only actual block-device sources may alias.
    let owner = mounts.iter().find(|mount| mount.path == mount_path);
    let legacy = mounts.iter().find(|mount| mount.path == stats.mount_point);
    owner
        .zip(legacy)
        .is_some_and(|(owner, legacy)| {
            owner.device.starts_with("/dev/") && owner.device == legacy.device
        })
        .then_some(writable)
}

/// The mount entry that holds `path`, as the kernel reports it.
///
/// A path-prefix match is wrong where the namespace is stitched together:
/// on macOS `/Users/...` lives on `/System/Volumes/Data` through a firmlink,
/// so the prefix match picked the sealed, read-only `/` and every macOS pool
/// was skipped as "read-only filesystem". The platform's `fs_stats` answers
/// from `statfs`; the nearest existing ancestor stands in for a path that
/// does not exist yet (an unprovisioned ballast dir). The prefix match
/// remains the fallback when the platform cannot say.
fn owning_mount<'a>(
    path: &Path,
    platform: &dyn Platform,
    mounts: &'a [MountPoint],
) -> Option<&'a MountPoint> {
    let reported = path
        .ancestors()
        .find_map(|candidate| platform.fs_stats(candidate).ok())
        .map(|stats| stats.mount_point);
    reported
        .and_then(|mount_point| mounts.iter().find(|mount| mount.path == mount_point))
        .or_else(|| find_mount(path, mounts))
}

/// Map every other mount-table entry of a pooled block device to that
/// device's pool, so pressure reported on any entry of the filesystem reaches
/// its ballast. Folding sees only entries that own a watched path; under
/// `ProtectSystem=strict` the read-only bind of `/` may own none, while the
/// pool sits on a `ReadWritePaths=` bind of the same device. trj's `/` stayed
/// at Critical and every release found no pool ("released 0 ballast
/// file(s)", eight times, 2026-10-13..16). Unlike folded entries these are
/// not listed as skipped volumes: they were never candidates.
fn alias_other_entries_of_pooled_devices(
    mut aliases: HashMap<PathBuf, PathBuf>,
    seen_mounts: &HashMap<PathBuf, MountPoint>,
    mounts: &[MountPoint],
) -> HashMap<PathBuf, PathBuf> {
    // Folding leaves at most one seen entry per `/dev/` device.
    let keepers: HashMap<&str, &PathBuf> = seen_mounts
        .iter()
        .filter(|(_, mount)| mount.device.starts_with("/dev/"))
        .map(|(path, mount)| (mount.device.as_str(), path))
        .collect();
    for mount in mounts {
        if seen_mounts.contains_key(&mount.path) || aliases.contains_key(&mount.path) {
            continue;
        }
        if let Some(keeper) = keepers.get(mount.device.as_str()) {
            aliases.insert(mount.path.clone(), (*keeper).clone());
        }
    }
    aliases
}

/// Fold mount entries that are the same filesystem into one pool, returning
/// each folded entry mapped to the mount that keeps the pool.
///
/// A sandboxed systemd unit (`ProtectSystem=strict`) sees every
/// `ReadWritePaths=` entry as its own bind mount of the root filesystem;
/// planning one pool per entry built several pools on one disk and released
/// none of them when the pressured entry was not the one holding files
/// (vmi1227854: Critical with 10 GiB of ballast, 0 released). The keeper is
/// the mount that owns the configured ballast dir, else the first writable
/// entry (the read-only bind of `/` under `ProtectSystem=strict` cannot hold
/// files), else the first entry, in path order.
///
/// Identity is the mount's source block device as the platform reports it:
/// a bind mount repeats its source's device. Only real `/dev/` devices fold;
/// pseudo sources (`tmpfs`, `overlay`, `none`) are shared by unrelated
/// filesystems.
fn fold_same_filesystem_mounts(
    seen_mounts: &mut HashMap<PathBuf, MountPoint>,
    platform: &dyn Platform,
    configured_owner: Option<&Path>,
) -> HashMap<PathBuf, PathBuf> {
    let mut by_device: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for (mount_path, mount) in seen_mounts.iter() {
        if mount.device.starts_with("/dev/") {
            by_device
                .entry(mount.device.clone())
                .or_default()
                .push(mount_path.clone());
        }
    }
    let mut aliases = HashMap::new();
    for mut group in by_device.into_values().filter(|group| group.len() > 1) {
        group.sort();
        let writable = |path: &PathBuf| {
            platform
                .fs_stats(path)
                .is_ok_and(|stats| !stats.is_readonly)
        };
        let keeper = configured_owner
            .and_then(|owner| group.iter().find(|path| path.as_path() == owner))
            .or_else(|| group.iter().find(|path| writable(path)))
            .unwrap_or(&group[0])
            .clone();
        for path in group {
            if path != keeper {
                seen_mounts.remove(&path);
                aliases.insert(path, keeper.clone());
            }
        }
    }
    aliases
}

/// Resolve the ballast directory for a single volume.
///
/// `configured` is the operator's `[paths] ballast_dir`, passed only for
/// the mount that owns it (ownership comes from the kernel's answer, see
/// `owning_mount`, not from a path prefix, which a firmlink breaks); it is
/// used verbatim (issue #14). Otherwise the per-volume `.sbh/ballast`
/// subdirectory is used so that ballast still lands on the right filesystem.
pub(crate) fn resolve_ballast_dir(mount_path: &Path, configured: Option<&Path>) -> PathBuf {
    configured.map_or_else(|| mount_path.join(BALLAST_SUBDIR), Path::to_path_buf)
}

/// Provisioning strategy for a given filesystem type.
#[must_use]
pub fn strategy_for_fs(fs_type: &str) -> ProvisionStrategy {
    provision_strategy(fs_type)
}

/// Determine the provisioning strategy based on filesystem type.
#[must_use]
pub fn provision_strategy(fs_type: &str) -> ProvisionStrategy {
    if RAM_FILESYSTEMS.contains(&fs_type) || NETWORK_FILESYSTEMS.contains(&fs_type) {
        return ProvisionStrategy::Skip;
    }
    if COW_FILESYSTEMS.contains(&fs_type) {
        return ProvisionStrategy::RandomData;
    }
    if FALLOCATE_FRIENDLY.contains(&fs_type) {
        return ProvisionStrategy::Fallocate;
    }
    // Unknown FS — default to random data (safest).
    ProvisionStrategy::RandomData
}

fn find_mount<'a>(path: &Path, mounts: &'a [MountPoint]) -> Option<&'a MountPoint> {
    mounts
        .iter()
        .filter(|mount| path.starts_with(&mount.path))
        .max_by_key(|mount| mount.path.as_os_str().len())
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::BallastVolumeOverride;
    use crate::platform::pal::{FsStats, MemoryInfo, MockPlatform, PlatformPaths};
    use crate::platform::types::PalError;
    use std::collections::HashMap;
    use std::fs;

    fn tiny_ballast_config() -> BallastConfig {
        BallastConfig {
            file_count: 3,
            file_size_bytes: 4096 + 4096, // header + 4KB data
            replenish_cooldown_minutes: 0,
            auto_provision: true,
            overrides: BTreeMap::new(),
        }
    }

    fn mock_platform_two_volumes(dir_data: &Path, dir_tmp: &Path) -> MockPlatform {
        let mounts = vec![
            MountPoint {
                path: dir_data.to_path_buf(),
                device: "/dev/sda1".to_string(),
                fs_type: "ext4".to_string(),
                is_ram_backed: false,
            },
            MountPoint {
                path: dir_tmp.to_path_buf(),
                device: "/dev/sdb1".to_string(),
                fs_type: "ext4".to_string(),
                is_ram_backed: false,
            },
        ];

        let total = 100_000_000_000u64;
        let available = 50_000_000_000u64;
        let stats = HashMap::from([
            (
                dir_data.to_path_buf(),
                FsStats {
                    total_bytes: total,
                    free_bytes: available,
                    available_bytes: available,
                    fs_type: "ext4".to_string(),
                    mount_point: dir_data.to_path_buf(),
                    is_readonly: false,
                },
            ),
            (
                dir_tmp.to_path_buf(),
                FsStats {
                    total_bytes: total,
                    free_bytes: available,
                    available_bytes: available,
                    fs_type: "ext4".to_string(),
                    mount_point: dir_tmp.to_path_buf(),
                    is_readonly: false,
                },
            ),
        ]);

        MockPlatform::new(
            mounts,
            stats,
            MemoryInfo {
                total_bytes: 32_000_000_000,
                available_bytes: 16_000_000_000,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        )
    }

    #[cfg(unix)]
    mod configured_bootstrap {
        use super::*;
        use crate::core::errors::SbhError;
        use crate::platform::pal::ServiceManager;
        use std::os::unix::fs::{MetadataExt, symlink};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        #[allow(clippy::struct_excessive_bools)]
        struct LocalOnlyPlatform {
            owner: MountPoint,
            directory: PathBuf,
            readonly: bool,
            fail_observation: bool,
            change_owner: bool,
            replace_directory: bool,
            observations: AtomicUsize,
            owner_queries: AtomicUsize,
            /// Set once discovery returns. Later operations, such as a
            /// release's best-effort snapshot warning, may ask for capacity.
            bootstrapped: AtomicBool,
        }

        impl LocalOnlyPlatform {
            fn new(mount: &Path, directory: &Path) -> Self {
                Self {
                    owner: mock_mount(mount, "/dev/configured-pool"),
                    directory: directory.to_path_buf(),
                    readonly: false,
                    fail_observation: false,
                    change_owner: false,
                    replace_directory: false,
                    observations: AtomicUsize::new(0),
                    owner_queries: AtomicUsize::new(0),
                    bootstrapped: AtomicBool::new(false),
                }
            }
        }

        impl Platform for LocalOnlyPlatform {
            fn fs_stats(&self, path: &Path) -> Result<FsStats> {
                assert!(
                    self.bootstrapped.load(Ordering::SeqCst),
                    "bootstrap requested optional/global capacity metadata"
                );
                Err(SbhError::io(
                    path,
                    std::io::Error::other("capacity metadata unavailable"),
                ))
            }

            fn observe_fs_stats(&self, path: &Path) -> Result<FsStats> {
                assert_eq!(path, self.directory, "bootstrap probed an unrelated path");
                let call = self.observations.fetch_add(1, Ordering::SeqCst);
                if self.fail_observation {
                    return Err(SbhError::io(path, std::io::Error::other("native failure")));
                }
                if self.replace_directory && call == 0 {
                    fs::rename(&self.directory, self.directory.with_extension("retired")).unwrap();
                    fs::create_dir(&self.directory).unwrap();
                }
                let mut stats = mock_stats(&self.owner.path, self.readonly);
                stats.fs_type.clone_from(&self.owner.fs_type);
                Ok(stats)
            }

            fn mount_points(&self) -> Result<Vec<MountPoint>> {
                panic!("bootstrap requested the global mount inventory")
            }

            fn mount_identity(&self, path: &Path) -> Result<MountPoint> {
                assert_eq!(path, self.directory, "bootstrap probed an unrelated path");
                let call = self.owner_queries.fetch_add(1, Ordering::SeqCst);
                let mut owner = self.owner.clone();
                if self.change_owner && call > 0 {
                    owner.device = "/dev/replacement".into();
                }
                Ok(owner)
            }

            fn is_ram_backed(&self, _path: &Path) -> Result<bool> {
                panic!("bootstrap should use its local mount identity")
            }

            fn default_paths(&self) -> PlatformPaths {
                panic!("bootstrap requested unrelated platform paths")
            }

            fn memory_info(&self) -> Result<MemoryInfo> {
                panic!("bootstrap requested unrelated memory information")
            }

            fn service_manager(&self) -> Box<dyn ServiceManager> {
                panic!("bootstrap requested installed-service discovery")
            }
        }

        fn provision(directory: &Path) {
            let mut manager =
                BallastManager::new_unfloored(directory.to_path_buf(), tiny_ballast_config())
                    .unwrap();
            assert_eq!(manager.provision(None).unwrap().files_created, 3);
        }

        #[test]
        fn configured_settings_resolve_missing_pool_from_native_ancestor_without_writes() {
            let root = tempfile::tempdir().unwrap();
            let directory = root.path().join("not-created").join("ballast");
            // A native owner need not be a lexical ancestor (e.g. APFS
            // firmlinks). Only its override may size the future pool.
            let owner = Path::new("/native-volume");
            let platform = LocalOnlyPlatform::new(owner, root.path());
            let mut config = tiny_ballast_config();
            config.overrides.insert(
                owner.display().to_string(),
                BallastVolumeOverride {
                    file_count: Some(7),
                    file_size_bytes: Some(12_288),
                    ..BallastVolumeOverride::default()
                },
            );
            let settings = resolve_configured_pool(&config, &directory, &platform).unwrap();
            assert_eq!(settings.ballast_dir, directory);
            assert_eq!(settings.mount.path, owner);
            assert_eq!(settings.config.file_count, 7);
            assert_eq!(settings.config.file_size_bytes, 12_288);
            assert!(settings.config.overrides.is_empty());
            assert!(settings.enabled);
            assert!(!root.path().join("not-created").exists());
            assert_eq!(platform.owner_queries.load(Ordering::SeqCst), 1);
            assert_eq!(platform.observations.load(Ordering::SeqCst), 0);
        }

        #[test]
        fn configured_settings_bind_alias_and_preserve_disabled_volume_inventory_settings() {
            let root = tempfile::tempdir().unwrap();
            let directory = root.path().join("reserve");
            fs::create_dir(&directory).unwrap();
            let alias = root.path().join("selected");
            symlink(&directory, &alias).unwrap();
            let mut platform = LocalOnlyPlatform::new(root.path(), &directory);
            platform.owner.fs_type = "btrfs".into();
            let mut config = tiny_ballast_config();
            config.overrides.insert(
                root.path().display().to_string(),
                BallastVolumeOverride {
                    enabled: false,
                    file_count: Some(5),
                    file_size_bytes: Some(16_384),
                },
            );
            let settings = resolve_configured_pool(&config, &alias, &platform).unwrap();
            assert_eq!(settings.ballast_dir, directory);
            assert_eq!(settings.config.file_count, 5);
            assert_eq!(settings.config.file_size_bytes, 16_384);
            assert!(!settings.enabled);
            assert_eq!(settings.strategy, ProvisionStrategy::RandomData);
            assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        }

        #[test]
        fn configured_settings_resolve_missing_relative_pool_from_current_directory() {
            let unique = tempfile::tempdir().unwrap();
            let parent = PathBuf::from(format!(
                "unprovisioned-{}",
                unique.path().file_name().unwrap().to_string_lossy()
            ));
            assert!(!parent.exists());
            let directory = parent.join("ballast");
            let platform = LocalOnlyPlatform::new(Path::new("/"), Path::new("."));
            let mut config = tiny_ballast_config();
            config.overrides.insert(
                "/".to_owned(),
                BallastVolumeOverride {
                    file_count: Some(7),
                    ..BallastVolumeOverride::default()
                },
            );
            let settings = resolve_configured_pool(&config, &directory, &platform).unwrap();
            assert_eq!(settings.ballast_dir, directory);
            assert_eq!(settings.config.file_count, 7);
            assert_eq!(platform.owner_queries.load(Ordering::SeqCst), 1);
            assert_eq!(platform.observations.load(Ordering::SeqCst), 0);
            assert!(!parent.exists());
        }

        #[test]
        fn configured_settings_do_not_fall_back_past_a_nondirectory_ancestor() {
            let root = tempfile::tempdir().unwrap();
            let file = root.path().join("file");
            fs::write(&file, b"unrelated data").unwrap();
            let platform = LocalOnlyPlatform::new(root.path(), root.path());
            assert!(
                resolve_configured_pool(&tiny_ballast_config(), &file.join("ballast"), &platform,)
                    .is_err()
            );
            assert_eq!(platform.owner_queries.load(Ordering::SeqCst), 0);
            assert_eq!(fs::read(&file).unwrap(), b"unrelated data");
        }

        #[test]
        fn configured_alias_opens_existing_reserve_without_global_or_legacy_probes() {
            let root = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(root.path()).unwrap_or_else(|_| root.path().to_path_buf());
            let directory = base.join("active");
            let alias = base.join("selected");
            let legacy = base.join(BALLAST_SUBDIR);
            provision(&directory);
            provision(&legacy);
            symlink(&directory, &alias).unwrap();
            let local = Arc::new(LocalOnlyPlatform::new(&base, &directory));
            let platform: Arc<dyn Platform> = local.clone();
            let mut config = tiny_ballast_config();
            config.overrides.insert(
                base.display().to_string(),
                BallastVolumeOverride {
                    file_count: Some(2),
                    ..BallastVolumeOverride::default()
                },
            );
            let (mut coordinator, owner) =
                BallastPoolCoordinator::discover_existing_configured_pool(
                    &config, &platform, &alias,
                )
                .unwrap()
                .unwrap();
            assert_eq!(owner.path, base);
            assert_eq!(coordinator.pool_count(), 1);
            let pool = coordinator.pool_for_mount(&base).unwrap();
            assert_eq!(pool.ballast_dir, directory);
            assert_eq!(
                pool.expected_count(),
                2,
                "native owner chooses the override"
            );
            assert_eq!(
                pool.available_count(),
                3,
                "verified surplus stays releasable"
            );
            assert!(pool.stranded_files().is_empty());
            // A completed release asks for capacity to warn about local
            // snapshots; unavailable metadata only omits that warning.
            // The pool is keyed by the canonical mount, not the temp path.
            local.bootstrapped.store(true, Ordering::SeqCst);
            let mut release = coordinator.prepare_release(&base).unwrap();
            assert_eq!(release.run_manual(1, &|| true).files_released, 1);
            assert!(coordinator.finish_release(release));
            assert_eq!(
                BallastAvailability::observe(&legacy, &tiny_ballast_config()).available_count,
                3,
                "bootstrap has no authority over conventional legacy directories"
            );
        }

        #[test]
        fn missing_configured_pool_settles_without_native_probes_or_creation() {
            let root = tempfile::tempdir().unwrap();
            let directory = root.path().join("missing").join("ballast");
            let local = Arc::new(LocalOnlyPlatform::new(root.path(), &directory));
            let platform: Arc<dyn Platform> = local.clone();
            assert!(
                BallastPoolCoordinator::discover_existing_configured_pool(
                    &tiny_ballast_config(),
                    &platform,
                    &directory,
                )
                .unwrap()
                .is_none()
            );
            assert_eq!(local.owner_queries.load(Ordering::SeqCst), 0);
            assert_eq!(local.observations.load(Ordering::SeqCst), 0);
            assert!(!root.path().join("missing").exists());
        }

        #[test]
        fn configured_bootstrap_respects_disabled_ram_network_and_readonly_mounts() {
            for case in ["disabled", "ram_flag", "tmpfs", "nfs4", "readonly"] {
                let root = tempfile::tempdir().unwrap();
                let directory = root.path().join("ballast");
                fs::create_dir(&directory).unwrap();
                let mut local = LocalOnlyPlatform::new(root.path(), &directory);
                let mut config = tiny_ballast_config();
                match case {
                    "disabled" => {
                        config.overrides.insert(
                            root.path().display().to_string(),
                            BallastVolumeOverride {
                                enabled: false,
                                ..BallastVolumeOverride::default()
                            },
                        );
                    }
                    "ram_flag" => local.owner.is_ram_backed = true,
                    "tmpfs" | "nfs4" => local.owner.fs_type = case.into(),
                    "readonly" => local.readonly = true,
                    _ => unreachable!(),
                }
                let platform: Arc<dyn Platform> = Arc::new(local);
                assert!(
                    BallastPoolCoordinator::discover_existing_configured_pool(
                        &config, &platform, &directory,
                    )
                    .unwrap()
                    .is_none(),
                    "{case} acquired a pool"
                );
                assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
            }
        }

        #[test]
        fn native_failure_owner_change_and_directory_replacement_remain_retryable() {
            for case in ["native_failure", "owner_change", "directory_replacement"] {
                let root = tempfile::tempdir().unwrap();
                let directory = root.path().join("ballast");
                provision(&directory);
                let mut local = LocalOnlyPlatform::new(root.path(), &directory);
                match case {
                    "native_failure" => local.fail_observation = true,
                    "owner_change" => local.change_owner = true,
                    "directory_replacement" => local.replace_directory = true,
                    _ => unreachable!(),
                }
                let platform: Arc<dyn Platform> = Arc::new(local);
                assert!(
                    BallastPoolCoordinator::discover_existing_configured_pool(
                        &tiny_ballast_config(),
                        &platform,
                        &directory,
                    )
                    .is_err(),
                    "{case} settled instead of retrying"
                );
                let retained = if case == "directory_replacement" {
                    directory.with_extension("retired")
                } else {
                    directory
                };
                assert_eq!(
                    BallastAvailability::observe(&retained, &tiny_ballast_config()).available_count,
                    3
                );
            }
        }

        #[test]
        fn alias_registration_requires_real_source_and_matching_native_device() {
            let root = tempfile::tempdir().unwrap();
            let directory = root.path().join("ballast");
            provision(&directory);
            let platform: Arc<dyn Platform> =
                Arc::new(LocalOnlyPlatform::new(root.path(), &directory));
            let (mut coordinator, owner) =
                BallastPoolCoordinator::discover_existing_configured_pool(
                    &tiny_ballast_config(),
                    &platform,
                    &directory,
                )
                .unwrap()
                .unwrap();
            let device = fs::metadata(root.path()).unwrap().dev();
            let revision = coordinator.discovery_revision();
            let alias = MountPoint {
                path: root.path().join("unprobed-bind"),
                ..owner.clone()
            };
            assert!(!alias.path.exists());
            assert!(!coordinator.register_discovered_alias(&owner, &alias, device.wrapping_add(1)));
            let mut changed = alias.clone();
            changed.device = "/dev/other".into();
            assert!(!coordinator.register_discovered_alias(&owner, &changed, device));
            changed.device.clone_from(&owner.device);
            changed.fs_type = "btrfs".into();
            assert!(!coordinator.register_discovered_alias(&owner, &changed, device));
            changed.fs_type.clone_from(&owner.fs_type);
            changed.is_ram_backed = true;
            assert!(!coordinator.register_discovered_alias(&owner, &changed, device));
            for source in ["overlay", "tmpfs", "none", "", "/dev/"] {
                let mut pseudo_owner = owner.clone();
                pseudo_owner.device = source.into();
                let mut pseudo_alias = alias.clone();
                pseudo_alias.device = source.into();
                assert!(!coordinator.register_discovered_alias(
                    &pseudo_owner,
                    &pseudo_alias,
                    device
                ));
            }
            assert!(coordinator.register_discovered_alias(&owner, &alias, device));
            assert!(!coordinator.register_discovered_alias(&owner, &alias, device));
            assert_eq!(
                coordinator.pool_for_mount(&alias.path).unwrap().ballast_dir,
                directory
            );
            assert_eq!(coordinator.pool_count(), 1);
            assert!(coordinator.matches_discovery_revision(&revision));
            assert!(
                !alias.path.exists(),
                "alias registration performed native work"
            );
        }
    }

    #[cfg(unix)]
    mod automatic_release {
        use super::*;
        use crate::ballast::release::BallastReleaseController;
        use crate::monitor::pid::{PressureLevel, PressureResponse};
        use std::cell::Cell;
        use std::os::unix::fs::MetadataExt;
        use std::time::Duration;

        fn fixture(
            with_stranded: bool,
        ) -> (tempfile::TempDir, BallastPoolCoordinator, MockPlatform) {
            let mount = tempfile::tempdir().unwrap();
            let configured = mount.path().join("active");
            let mut manager =
                BallastManager::new_unfloored(configured.clone(), tiny_ballast_config()).unwrap();
            assert_eq!(manager.provision(None).unwrap().files_created, 3);
            if with_stranded {
                let mut legacy = BallastManager::new_unfloored(
                    mount.path().join(BALLAST_SUBDIR),
                    tiny_ballast_config(),
                )
                .unwrap();
                assert_eq!(legacy.provision(None).unwrap().files_created, 3);
            }
            let platform = MockPlatform::new(
                vec![mock_mount(mount.path(), "/dev/release-test")],
                HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
                mock_memory(),
                PlatformPaths::default(),
            );
            let coordinator = BallastPoolCoordinator::discover_with_configured_dir(
                &tiny_ballast_config(),
                &[mount.path().to_path_buf()],
                &platform,
                Some(&configured),
            )
            .unwrap();
            (mount, coordinator, platform)
        }

        fn plan(mount: &Path, critical: bool) -> BallastReleasePlan {
            BallastReleasePlan {
                response: PressureResponse {
                    level: if critical {
                        PressureLevel::Critical
                    } else {
                        PressureLevel::Orange
                    },
                    urgency: if critical { 1.0 } else { 0.4 },
                    scan_interval: Duration::from_secs(1),
                    release_ballast_files: 0,
                    max_delete_batch: 0,
                    fallback_active: false,
                    causing_mount: mount.to_path_buf(),
                    free_pct: 1.0,
                    predicted_seconds: None,
                },
                release_all: false,
                history: None,
                unbound_history: None,
                efficiency: 1.0,
                device_id: fs::metadata(mount).unwrap().dev(),
            }
        }

        #[test]
        fn manual_ballast_release_explains_replaced_directory_refusal() {
            let (mount, mut coordinator, _) = fixture(false);
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            let managed = mount.path().join("active");
            let moved = mount.path().join("moved");
            fs::rename(&managed, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &managed).unwrap();

            let report = task.run_manual(usize::MAX, &|| true);

            assert_eq!(report.files_released, 0);
            assert!(
                report
                    .errors
                    .iter()
                    .any(|error| error.contains("cannot verify ballast directory"))
            );
            assert!(moved.join("SBH_BALLAST_FILE_00001.dat").exists());
            assert!(!coordinator.finish_release(task));
        }

        #[test]
        fn zero_release_reconciles_external_depletion_and_revokes_old_observer() {
            let (mount, mut coordinator, platform) = fixture(false);
            let mut controller = BallastReleaseController::new(0);
            controller.observe_pool_inventory(
                mount.path(),
                coordinator.observe_pool_inventory(mount.path()).unwrap(),
            );
            let mut plan = plan(mount.path(), false);
            plan.history = controller.cached_pool_history(mount.path());
            let stale_observer = coordinator.prepare_reserve_observation().run(&platform);
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            assert!(
                coordinator
                    .accept_reserve_observation(stale_observer)
                    .is_empty()
            );
            fs::remove_file(mount.path().join("active/SBH_BALLAST_FILE_00003.dat")).unwrap();

            // One externally removed file already satisfies this cumulative
            // Orange target. The no-op still publishes the refreshed cache.
            let report = task.run(&plan, &|| true);
            assert_eq!(report.files_released, 0);
            assert!(task.observations().is_some());
            assert!(coordinator.finish_release(task));
            assert_eq!(
                coordinator
                    .pool_for_mount(mount.path())
                    .unwrap()
                    .actual_count(),
                2
            );
            assert_eq!(
                coordinator
                    .pool_for_mount(mount.path())
                    .unwrap()
                    .available_count(),
                2
            );
        }

        #[test]
        fn stranded_only_release_publishes_fresh_managed_inventory() {
            let (mount, mut coordinator, _) = fixture(true);
            let stranded_dir = fs::canonicalize(mount.path().join(BALLAST_SUBDIR))
                .unwrap_or_else(|_| mount.path().join(BALLAST_SUBDIR));
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            fs::remove_file(mount.path().join("active/SBH_BALLAST_FILE_00003.dat")).unwrap();
            let report = task.run(&plan(mount.path(), false), &|| true);
            assert_eq!(report.files_released, 1);
            assert!(report.released[0].0.starts_with(&stranded_dir));
            assert!(task.observations().is_some());
            assert!(coordinator.finish_release(task));
            let pool = coordinator.pool_for_mount(mount.path()).unwrap();
            assert_eq!(pool.actual_count(), 2);
            assert_eq!(pool.stranded_files().len(), 2);
            assert_eq!(pool.available_count(), 4);
        }

        #[test]
        fn absent_managed_directory_can_publish_completed_stranded_inventory() {
            let (mount, mut coordinator, _) = fixture(true);
            let stranded_dir = fs::canonicalize(mount.path().join(BALLAST_SUBDIR))
                .unwrap_or_else(|_| mount.path().join(BALLAST_SUBDIR));
            let managed = mount.path().join("active");
            fs::remove_dir_all(&managed).unwrap();
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            let report = task.run(&plan(mount.path(), true), &|| true);
            assert_eq!(report.files_released, 3);
            assert!(
                report
                    .released
                    .iter()
                    .all(|(path, _)| path.starts_with(&stranded_dir))
            );
            assert!(
                task.observations().is_none(),
                "absence invents no directory identity"
            );
            assert!(coordinator.finish_release(task));
            let pool = coordinator.pool_for_mount(mount.path()).unwrap();
            assert_eq!(pool.actual_count(), 0);
            assert!(pool.stranded_files().is_empty());
            assert_eq!(pool.available_count(), 0);
            assert_eq!(pool.releasable_bytes(), 0);
            assert!(
                !managed.exists(),
                "release does not provision its missing directory"
            );
        }

        #[test]
        fn missing_managed_pool_keeps_one_cumulative_orange_release_window() {
            let (mount, mut coordinator, _) = fixture(true);
            let managed = mount.path().join("active");
            fs::remove_dir_all(&managed).unwrap();
            let mut controller = BallastReleaseController::new(0);
            let cycle = |coordinator: &mut BallastPoolCoordinator,
                         controller: &mut BallastReleaseController,
                         level: PressureLevel| {
                let mut request = plan(mount.path(), false);
                request.response.level = level;
                request.unbound_history = controller.cached_unbound_pool_history(mount.path());
                let mut task = coordinator.prepare_release(mount.path()).unwrap();
                let report = task.run(&request, &|| true);
                assert!(task.observations().is_none());
                let (origin, before, after) = task.unbound_observations().unwrap();
                assert!(coordinator.finish_release(task));
                controller.observe_unbound_pool_inventory(mount.path(), &origin, before);
                if report.files_released > 0 {
                    controller.on_released(mount.path(), report.files_released);
                }
                controller.observe_unbound_pool_inventory(mount.path(), &origin, after);
                assert!(controller.cached_pool_history(mount.path()).is_none());
                report.files_released
            };

            for expected in [1, 0, 0] {
                assert_eq!(
                    cycle(&mut coordinator, &mut controller, PressureLevel::Orange),
                    expected,
                );
            }
            assert_eq!(
                coordinator
                    .pool_for_mount(mount.path())
                    .unwrap()
                    .available_count(),
                2
            );
            fs::remove_file(
                mount
                    .path()
                    .join(BALLAST_SUBDIR)
                    .join("SBH_BALLAST_FILE_00002.dat"),
            )
            .unwrap();
            assert_eq!(
                cycle(&mut coordinator, &mut controller, PressureLevel::Orange),
                0
            );
            // The real external loss also counts toward the stronger target:
            // one worker release plus one external removal leaves one to free.
            assert_eq!(
                cycle(&mut coordinator, &mut controller, PressureLevel::Red),
                1
            );
            assert_eq!(
                coordinator
                    .pool_for_mount(mount.path())
                    .unwrap()
                    .available_count(),
                0
            );

            // A newly provisioned managed directory owns a new physical
            // release window; old unbound depletion cannot strand its reserve.
            BallastManager::new_unfloored(managed, tiny_ballast_config())
                .unwrap()
                .provision(None)
                .unwrap();
            let mut request = plan(mount.path(), false);
            request.unbound_history = controller.cached_unbound_pool_history(mount.path());
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            assert_eq!(task.run(&request, &|| true).files_released, 1);
            assert!(task.observations().is_some());
            assert!(task.unbound_observations().is_none());
            assert!(coordinator.finish_release(task));
        }

        #[test]
        fn incomplete_adopted_inventory_cannot_reset_orange_quota_on_a_healthy_sibling() {
            use rustix::fs::{FlockOperation, flock};

            let (mount, mut coordinator, _) = fixture(true);
            let managed = mount.path().join("active");
            fs::remove_dir_all(&managed).unwrap();
            let first = mount.path().join(BALLAST_SUBDIR);
            let second = mount.path().join("other-retired");
            BallastManager::new_unfloored(second.clone(), tiny_ballast_config())
                .unwrap()
                .provision(None)
                .unwrap();
            coordinator.pools.get_mut(mount.path()).unwrap().stranded =
                StrandedReserve::discover(&[first.clone(), second.clone()], &managed, mount.path());

            let mut controller = BallastReleaseController::new(0);
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            let report = task.run(&plan(mount.path(), false), &|| true);
            assert_eq!(report.files_released, 1);
            let (origin, before, after) = task.unbound_observations().unwrap();
            assert!(coordinator.finish_release(task));
            controller.observe_unbound_pool_inventory(mount.path(), &origin, before);
            controller.on_released(mount.path(), report.files_released);
            controller.observe_unbound_pool_inventory(mount.path(), &origin, after);

            let lock = fs::File::open(first.join(".lock")).unwrap();
            flock(&lock, FlockOperation::LockExclusive).unwrap();
            for history in [None, controller.cached_unbound_pool_history(mount.path())] {
                let mut request = plan(mount.path(), false);
                request.unbound_history = history;
                let mut task = coordinator.prepare_release(mount.path()).unwrap();
                let report = task.run(&request, &|| true);
                assert_eq!(report.files_released, 0);
                assert!(
                    task.unbound_observations().is_none(),
                    "busy is not fresh inventory"
                );
                assert!(
                    task.release_budget().is_none(),
                    "no complete before witness"
                );
                assert!(!coordinator.finish_release(task));
                for slot in 1..=3 {
                    assert!(
                        second
                            .join(format!("SBH_BALLAST_FILE_{slot:05}.dat"))
                            .exists()
                    );
                }
            }
            flock(&lock, FlockOperation::Unlock).unwrap();
        }

        #[test]
        fn incomplete_emergency_inventory_still_releases_every_verified_managed_slot() {
            use rustix::fs::{FlockOperation, flock};

            for recovery in [false, true] {
                let (mount, mut coordinator, _) = fixture(true);
                let managed = mount.path().join("active");
                let retired = mount.path().join(BALLAST_SUBDIR);
                // Discovery counted three managed and three retired files. An
                // independent provisioner then added six valid surplus slots.
                let mut grown = tiny_ballast_config();
                grown.file_count = 9;
                BallastManager::new_unfloored(managed.clone(), grown)
                    .unwrap()
                    .provision(None)
                    .unwrap();
                let lock = fs::File::open(retired.join(".lock")).unwrap();
                flock(&lock, FlockOperation::LockExclusive).unwrap();

                let mut request = plan(mount.path(), !recovery);
                request.release_all = recovery;
                let mut task = coordinator.prepare_release(mount.path()).unwrap();
                let report = task.run(&request, &|| true);
                assert_eq!(report.files_released, 9);
                assert!(
                    report
                        .released
                        .iter()
                        .all(|(path, _)| path.starts_with(&managed))
                );
                assert!(task.release_budget().is_none());
                assert!(!coordinator.finish_release(task));
                for slot in 1..=3 {
                    assert!(
                        retired
                            .join(format!("SBH_BALLAST_FILE_{slot:05}.dat"))
                            .exists()
                    );
                }
            }
        }

        #[test]
        fn incomplete_emergency_inventory_still_binds_the_managed_directory() {
            use rustix::fs::{FlockOperation, flock};

            let (mount, mut coordinator, _) = fixture(true);
            let managed = mount.path().join("active");
            let replacement = mount.path().join("replacement");
            let original = mount.path().join("original");
            BallastManager::new_unfloored(replacement.clone(), tiny_ballast_config())
                .unwrap()
                .provision(None)
                .unwrap();
            let lock = fs::File::open(mount.path().join(BALLAST_SUBDIR).join(".lock")).unwrap();
            flock(&lock, FlockOperation::LockExclusive).unwrap();

            let checks = Cell::new(0);
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            let report = task.run(&plan(mount.path(), true), &|| {
                checks.set(checks.get() + 1);
                // The first renewal after pre-inventory encounters a different
                // directory at the exact same path on the exact same device.
                if checks.get() == 3 {
                    fs::rename(&managed, &original).unwrap();
                    fs::rename(&replacement, &managed).unwrap();
                }
                true
            });
            assert_eq!(checks.get(), 3);
            assert_eq!(report.files_released, 0);
            assert!(!coordinator.finish_release(task));
            for directory in [original, managed] {
                for slot in 1..=3 {
                    assert!(
                        directory
                            .join(format!("SBH_BALLAST_FILE_{slot:05}.dat"))
                            .exists()
                    );
                }
            }
        }

        #[test]
        fn incomplete_post_inventory_keeps_actual_debt_without_publishing_native_counts() {
            let (mount, mut coordinator, _) = fixture(true);
            let managed = mount.path().join("active");
            fs::remove_dir_all(&managed).unwrap();
            let first = mount.path().join(BALLAST_SUBDIR);
            let second = mount.path().join("other-retired");
            BallastManager::new_unfloored(second.clone(), tiny_ballast_config())
                .unwrap()
                .provision(None)
                .unwrap();
            coordinator.pools.get_mut(mount.path()).unwrap().stranded =
                StrandedReserve::discover(&[first.clone(), second.clone()], &managed, mount.path());
            let cached_available = coordinator
                .pool_for_mount(mount.path())
                .unwrap()
                .available_count();
            // The cache still includes three removed managed slots alongside
            // the six adopted slots. Only a complete result may replace it.
            assert_eq!(cached_available, 9);

            let last = first.join("SBH_BALLAST_FILE_00003.dat");
            let interrupted = Cell::new(false);
            let mut request = plan(mount.path(), false);
            request.response.release_ballast_files = 2;
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            let report = task.run(&request, &|| {
                if !last.exists() && !interrupted.replace(true) {
                    // After one real unlink, an unrelated adopted directory
                    // becomes unreadable to the safe reserve observer.
                    fs::rename(second.join(".lock"), second.join(".lock.saved")).unwrap();
                    return false;
                }
                true
            });
            assert!(interrupted.get());
            assert_eq!(report.files_released, 1);
            assert!(task.unbound_observations().is_none());
            let budget = task.release_budget().unwrap();
            assert!(coordinator.release_budget_is_current(&task));
            assert!(!coordinator.finish_release(task));
            assert_eq!(
                coordinator
                    .pool_for_mount(mount.path())
                    .unwrap()
                    .available_count(),
                cached_available,
            );

            let mut controller = BallastReleaseController::new(0);
            controller.apply_release_budget(mount.path(), &budget);
            assert!(controller.cached_pool_history(mount.path()).is_none());
            fs::rename(second.join(".lock.saved"), second.join(".lock")).unwrap();
            for (level, expected) in [(PressureLevel::Orange, 0), (PressureLevel::Red, 2)] {
                let mut request = plan(mount.path(), false);
                request.response.level = level;
                request.unbound_history = controller.cached_unbound_pool_history(mount.path());
                let mut task = coordinator.prepare_release(mount.path()).unwrap();
                let report = task.run(&request, &|| true);
                assert_eq!(report.files_released, expected);
                let (origin, before, after) = task.unbound_observations().unwrap();
                assert!(coordinator.finish_release(task));
                controller.observe_unbound_pool_inventory(mount.path(), &origin, before);
                if report.files_released > 0 {
                    controller.on_released(mount.path(), report.files_released);
                }
                controller.observe_unbound_pool_inventory(mount.path(), &origin, after);
            }
            assert_eq!(
                coordinator
                    .pool_for_mount(mount.path())
                    .unwrap()
                    .available_count(),
                3
            );
        }

        #[test]
        fn changed_managed_identity_requires_a_new_task_before_the_first_unlink() {
            for previously_absent in [false, true] {
                let (mount, mut coordinator, _) = fixture(previously_absent);
                let managed = mount.path().join("active");
                if previously_absent {
                    fs::remove_dir_all(&managed).unwrap();
                }
                let retired = mount.path().join("previous-managed");
                let checks = Cell::new(0usize);
                let mut task = coordinator.prepare_release(mount.path()).unwrap();
                let report = task.run(&plan(mount.path(), false), &|| {
                    let check = checks.get() + 1;
                    checks.set(check);
                    // Initial authorization is checked before/after its native
                    // probe. The next renewal follows complete pre-inventory.
                    if check == 3 {
                        if !previously_absent {
                            fs::rename(&managed, &retired).unwrap();
                        }
                        fs::create_dir(&managed).unwrap();
                        for slot in 1..=3 {
                            fs::write(
                                managed.join(format!("SBH_BALLAST_FILE_{slot:05}.dat")),
                                vec![7u8; 8192],
                            )
                            .unwrap();
                        }
                    }
                    true
                });
                assert_eq!(checks.get(), 3);
                assert_eq!(report.files_released, 0);
                assert!(task.observations().is_none());
                assert!(task.unbound_observations().is_none());
                assert!(!coordinator.finish_release(task));
                for slot in 1..=3 {
                    assert!(
                        managed
                            .join(format!("SBH_BALLAST_FILE_{slot:05}.dat"))
                            .exists()
                    );
                    let prior = if previously_absent {
                        mount.path().join(BALLAST_SUBDIR)
                    } else {
                        retired.clone()
                    };
                    assert!(
                        prior
                            .join(format!("SBH_BALLAST_FILE_{slot:05}.dat"))
                            .exists()
                    );
                }
            }
        }

        #[test]
        fn refusal_in_stranded_release_cannot_reauthorize_the_managed_pass() {
            let (mount, mut coordinator, _) = fixture(true);
            let retired_last = mount
                .path()
                .join(BALLAST_SUBDIR)
                .join("SBH_BALLAST_FILE_00003.dat");
            let refused_once = Cell::new(false);
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            let report = task.run(&plan(mount.path(), true), &|| {
                !(!retired_last.exists() && !refused_once.replace(true))
            });
            assert!(refused_once.get());
            assert_eq!(report.files_released, 1);
            assert!(task.observations().is_some());
            assert!(coordinator.finish_release(task));
            let pool = coordinator.pool_for_mount(mount.path()).unwrap();
            assert_eq!(
                pool.actual_count(),
                3,
                "managed files retain no revived authority"
            );
            assert_eq!(pool.stranded_files().len(), 2);
        }

        #[test]
        fn directory_replacement_rejects_old_receipt_without_losing_actual_unlinks() {
            let (mount, mut coordinator, _) = fixture(false);
            let directory = mount.path().join("active");
            let retired = mount.path().join("retired");
            let last = directory.join("SBH_BALLAST_FILE_00003.dat");
            let replaced = Cell::new(false);
            let mut task = coordinator.prepare_release(mount.path()).unwrap();
            let report = task.run(&plan(mount.path(), true), &|| {
                if !last.exists() && !replaced.replace(true) {
                    fs::rename(&directory, &retired).unwrap();
                    fs::create_dir(&directory).unwrap();
                    fs::write(
                        directory.join("SBH_BALLAST_FILE_00001.dat"),
                        vec![7u8; 8192],
                    )
                    .unwrap();
                    return false;
                }
                true
            });
            assert!(replaced.get());
            assert_eq!(report.files_released, 1);
            assert_eq!(report.released.len(), 1, "actual unlink remains auditable");
            assert!(task.observations().is_none());
            assert!(!coordinator.finish_release(task));
            assert!(retired.join("SBH_BALLAST_FILE_00001.dat").exists());
            assert!(directory.join("SBH_BALLAST_FILE_00001.dat").exists());
        }
    }

    #[test]
    fn discover_creates_pools_for_each_mount() {
        let dir_data = tempfile::tempdir().unwrap();
        let dir_tmp = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_data.path(), dir_tmp.path());

        let watched = vec![dir_data.path().to_path_buf(), dir_tmp.path().to_path_buf()];
        let config = tiny_ballast_config();

        let coordinator = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        assert_eq!(coordinator.pool_count(), 2);
        assert!(coordinator.has_pool(dir_data.path()));
        assert!(coordinator.has_pool(dir_tmp.path()));
    }

    #[test]
    fn discover_skips_ram_backed_volumes() {
        let dir_data = tempfile::tempdir().unwrap();
        let dir_tmp = tempfile::tempdir().unwrap();

        let mounts = vec![
            MountPoint {
                path: dir_data.path().to_path_buf(),
                device: "/dev/sda1".to_string(),
                fs_type: "ext4".to_string(),
                is_ram_backed: false,
            },
            MountPoint {
                path: dir_tmp.path().to_path_buf(),
                device: "tmpfs".to_string(),
                fs_type: "tmpfs".to_string(),
                is_ram_backed: true,
            },
        ];

        let stats = HashMap::from([
            (
                dir_data.path().to_path_buf(),
                FsStats {
                    total_bytes: 100_000_000_000,
                    free_bytes: 50_000_000_000,
                    available_bytes: 50_000_000_000,
                    fs_type: "ext4".to_string(),
                    mount_point: dir_data.path().to_path_buf(),
                    is_readonly: false,
                },
            ),
            (
                dir_tmp.path().to_path_buf(),
                FsStats {
                    total_bytes: 1_000_000_000,
                    free_bytes: 500_000_000,
                    available_bytes: 500_000_000,
                    fs_type: "tmpfs".to_string(),
                    mount_point: dir_tmp.path().to_path_buf(),
                    is_readonly: false,
                },
            ),
        ]);

        let platform = MockPlatform::new(
            mounts,
            stats,
            MemoryInfo {
                total_bytes: 32_000_000_000,
                available_bytes: 16_000_000_000,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        );

        let watched = vec![dir_data.path().to_path_buf(), dir_tmp.path().to_path_buf()];
        let config = tiny_ballast_config();

        let coordinator = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        assert_eq!(coordinator.pool_count(), 1);
        assert!(coordinator.has_pool(dir_data.path()));
        assert!(!coordinator.has_pool(dir_tmp.path()));
    }

    #[test]
    fn discover_skips_disabled_overrides() {
        let dir_data = tempfile::tempdir().unwrap();
        let dir_scratch = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_data.path(), dir_scratch.path());

        let mut config = tiny_ballast_config();
        config.overrides.insert(
            dir_scratch.path().to_string_lossy().to_string(),
            BallastVolumeOverride {
                enabled: false,
                file_count: None,
                file_size_bytes: None,
            },
        );

        let watched = vec![
            dir_data.path().to_path_buf(),
            dir_scratch.path().to_path_buf(),
        ];

        let coordinator = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        assert_eq!(coordinator.pool_count(), 1);
        assert!(coordinator.has_pool(dir_data.path()));
        assert!(!coordinator.has_pool(dir_scratch.path()));
        let inv = coordinator.inventory();
        assert_eq!(inv.len(), 2);
        assert!(inv.iter().any(|item| {
            item.mount_point == dir_scratch.path()
                && item.skipped
                && item
                    .skip_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("disabled"))
        }));
    }

    /// The read-only enumeration shows the same volumes and skip reasons as
    /// discovery, without creating a single pool directory.
    #[test]
    fn inventory_for_config_observes_every_volume_without_creating_pools() {
        let dir_data = tempfile::tempdir().unwrap();
        let dir_scratch = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_data.path(), dir_scratch.path());
        let watched = vec![
            dir_data.path().to_path_buf(),
            dir_scratch.path().to_path_buf(),
        ];
        let mut config = tiny_ballast_config();
        config.overrides.insert(
            dir_scratch.path().to_string_lossy().to_string(),
            crate::core::config::BallastVolumeOverride {
                enabled: false,
                ..Default::default()
            },
        );
        // A pre-existing pool on the data volume with one orphan.
        let pool_dir = dir_data.path().join(".sbh").join("ballast");
        std::fs::create_dir_all(&pool_dir).unwrap();
        let orphan = pool_dir.join("SBH_BALLAST_FILE_00099.dat");
        std::fs::write(&orphan, b"stale").unwrap();

        let inventory =
            BallastPoolCoordinator::inventory_for_config(&config, &watched, &platform, None)
                .unwrap();
        assert_eq!(inventory.len(), 2, "{inventory:?}");
        let data = inventory
            .iter()
            .find(|item| item.mount_point == dir_data.path())
            .expect("data volume listed");
        assert!(!data.skipped);
        assert_eq!(data.ballast_dir, pool_dir);
        assert_eq!(data.files_total, config.file_count);
        assert_eq!(data.files_available, 0);
        assert_eq!(data.health, BallastHealth::Empty);
        assert_eq!(data.orphans, vec![orphan.clone()]);
        assert!(orphan.exists(), "enumeration never prunes");
        let scratch = inventory
            .iter()
            .find(|item| item.mount_point == dir_scratch.path())
            .expect("scratch volume listed");
        assert!(scratch.skipped);
        assert!(
            scratch
                .skip_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("disabled"))
        );
        assert!(
            !dir_scratch.path().join(".sbh").exists(),
            "a skipped volume gets no directory"
        );

        // Discovery (manager-backed) agrees and still creates nothing until provision.
        let coordinator = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        assert_eq!(coordinator.pool_count(), 1);
        let discovered = coordinator.inventory();
        let discovered_data = discovered
            .iter()
            .find(|item| item.mount_point == dir_data.path())
            .unwrap();
        assert_eq!(discovered_data.orphans, vec![orphan.clone()]);
        assert!(orphan.exists(), "opening managers never prunes");
    }

    /// A daemon asked to stop while provisioning stops before the next file
    /// and skips the remaining pools (a `systemctl stop` during a fresh
    /// install's first start otherwise waited for every pool to fill).
    #[test]
    fn provisioning_stops_when_shutdown_is_requested() {
        let dir_data = tempfile::tempdir().unwrap();
        let dir_scratch = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_data.path(), dir_scratch.path());
        let watched = vec![
            dir_data.path().to_path_buf(),
            dir_scratch.path().to_path_buf(),
        ];
        let config = tiny_ballast_config();
        let manager_platform: Arc<dyn Platform> = Arc::new(platform.clone());
        let mut coordinator = BallastPoolCoordinator::discover_with_manager_platform(
            &config,
            &watched,
            &platform,
            &manager_platform,
        )
        .unwrap();

        let stop = std::sync::atomic::AtomicBool::new(true);
        let report = coordinator.provision_all_until(&platform, &stop).unwrap();

        assert_eq!(report.total_files_created(), 0);
        assert_eq!(
            report.skipped_volumes.len(),
            2,
            "{:?}",
            report.skipped_volumes
        );
        assert!(
            report
                .skipped_volumes
                .iter()
                .all(|(_, reason)| reason.contains("shutdown requested"))
        );
        // Not stopping provisions as before.
        let report = coordinator.provision_all(&platform).unwrap();
        assert_eq!(report.total_files_created(), 6);
    }

    #[test]
    fn provision_all_creates_files_on_each_volume() {
        let dir_data = tempfile::tempdir().unwrap();
        let dir_scratch = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_data.path(), dir_scratch.path());

        let watched = vec![
            dir_data.path().to_path_buf(),
            dir_scratch.path().to_path_buf(),
        ];
        let config = tiny_ballast_config();

        let manager_platform: Arc<dyn Platform> = Arc::new(platform.clone());
        let mut coordinator = BallastPoolCoordinator::discover_with_manager_platform(
            &config,
            &watched,
            &platform,
            &manager_platform,
        )
        .unwrap();
        let report = coordinator.provision_all(&platform).unwrap();

        assert_eq!(report.total_files_created(), 6); // 3 per volume
        assert!(
            report.skipped_volumes.is_empty(),
            "expected no skipped volumes, got {:?}",
            report.skipped_volumes
        );
        assert!(!report.has_errors());
    }

    /// A volume at 12% free is no longer refused wholesale: with the floor
    /// derived from config (10%) it gets its reserve, and with the legacy
    /// 20% floor the refusal is a per-volume plan outcome, not a skip.
    #[test]
    fn provision_all_plans_a_low_volume_against_the_floor_instead_of_skipping_it() {
        /// Two ext4 volumes: `dir_low` at 12% free, `dir_roomy` at 50%.
        fn low_and_roomy(dir_low: &Path, dir_roomy: &Path) -> MockPlatform {
            let volume = |dir: &Path, device: &str, available: u64| {
                (
                    MountPoint {
                        path: dir.to_path_buf(),
                        device: device.to_string(),
                        fs_type: "ext4".to_string(),
                        is_ram_backed: false,
                    },
                    FsStats {
                        total_bytes: 100_000_000_000,
                        free_bytes: available,
                        available_bytes: available,
                        fs_type: "ext4".to_string(),
                        mount_point: dir.to_path_buf(),
                        is_readonly: false,
                    },
                )
            };
            let (low_mount, low_stats) = volume(dir_low, "/dev/sda1", 12_000_000_000);
            let (roomy_mount, roomy_stats) = volume(dir_roomy, "/dev/sdb1", 50_000_000_000);
            MockPlatform::new(
                vec![low_mount, roomy_mount],
                HashMap::from([
                    (dir_low.to_path_buf(), low_stats),
                    (dir_roomy.to_path_buf(), roomy_stats),
                ]),
                MemoryInfo {
                    total_bytes: 32_000_000_000,
                    available_bytes: 16_000_000_000,
                    swap_total_bytes: 0,
                    swap_free_bytes: 0,
                },
                PlatformPaths::default(),
            )
        }

        let dir_low = tempfile::tempdir().unwrap();
        let dir_roomy = tempfile::tempdir().unwrap();
        let platform = low_and_roomy(dir_low.path(), dir_roomy.path());
        let watched = vec![dir_low.path().to_path_buf(), dir_roomy.path().to_path_buf()];
        let config = tiny_ballast_config();
        let manager_platform: Arc<dyn Platform> = Arc::new(platform.clone());

        let mut with_config_floor = BallastPoolCoordinator::discover_with_manager_platform(
            &config,
            &watched,
            &platform,
            &manager_platform,
        )
        .unwrap();
        with_config_floor.set_provision_floor(10.0);
        let report = with_config_floor.provision_all(&platform).unwrap();
        assert_eq!(report.total_files_created(), 6);
        assert_eq!(report.total_skipped_for_floor(), 0);
        assert!(
            report.skipped_volumes.is_empty(),
            "expected no skipped volumes, got {:?}",
            report.skipped_volumes
        );
        assert!(!report.has_errors());

        // Fresh directories so the second coordinator starts from an empty pool.
        let dir_low = tempfile::tempdir().unwrap();
        let dir_roomy = tempfile::tempdir().unwrap();
        let platform = low_and_roomy(dir_low.path(), dir_roomy.path());
        let watched = vec![dir_low.path().to_path_buf(), dir_roomy.path().to_path_buf()];
        let manager_platform: Arc<dyn Platform> = Arc::new(platform.clone());
        let mut with_legacy_floor = BallastPoolCoordinator::discover_with_manager_platform(
            &config,
            &watched,
            &platform,
            &manager_platform,
        )
        .unwrap();
        with_legacy_floor.set_provision_floor(20.0);
        let report = with_legacy_floor.provision_all(&platform).unwrap();
        assert_eq!(
            report.total_files_created(),
            3,
            "only the roomy volume gets files"
        );
        assert_eq!(report.total_skipped_for_floor(), 3);
        assert!(
            report.skipped_volumes.is_empty(),
            "a floor refusal is a plan outcome, not a skipped volume: {:?}",
            report.skipped_volumes
        );
        assert!(!report.has_errors());
    }

    #[test]
    fn provision_all_reports_storage_full_without_aborting_other_volumes() {
        let dir_data = tempfile::tempdir().unwrap();
        let dir_scratch = tempfile::tempdir().unwrap();
        let failing_ballast = dir_data
            .path()
            .join(BALLAST_SUBDIR)
            .join("SBH_BALLAST_FILE_00001.dat");
        let platform = mock_platform_two_volumes(dir_data.path(), dir_scratch.path())
            .with_preallocate_failure(
                failing_ballast,
                PalError::method_failed(
                    "macos",
                    "preallocate_file",
                    "No space left on device (os error 28)",
                ),
            );

        let watched = vec![
            dir_data.path().to_path_buf(),
            dir_scratch.path().to_path_buf(),
        ];
        let config = tiny_ballast_config();

        let manager_platform: Arc<dyn Platform> = Arc::new(platform.clone());
        let mut coordinator = BallastPoolCoordinator::discover_with_manager_platform(
            &config,
            &watched,
            &platform,
            &manager_platform,
        )
        .unwrap();
        let report = coordinator.provision_all(&platform).unwrap();

        let failed = report
            .per_volume
            .iter()
            .find(|(mount, _)| mount == dir_data.path())
            .expect("failed volume should still have a provision report");
        let succeeded = report
            .per_volume
            .iter()
            .find(|(mount, _)| mount == dir_scratch.path())
            .expect("healthy volume should still provision");

        assert_eq!(failed.1.files_created, 0);
        assert_eq!(failed.1.errors.len(), 1);
        assert!(failed.1.errors[0].contains("storage exhausted"));
        assert_eq!(succeeded.1.files_created, 3);
        assert!(
            report.skipped_volumes.is_empty(),
            "a storage-full volume must be reported per-volume, not skipped; got {:?}",
            report.skipped_volumes
        );
        assert!(report.has_errors());
    }

    #[test]
    fn release_targets_specific_mount() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let config = tiny_ballast_config();

        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();

        // Release 2 files from volume A only.
        let report = coordinator
            .release_for_mount(dir_a.path(), 2)
            .unwrap()
            .expect("should have a release report");
        assert_eq!(report.files_released, 2);

        // Volume A should have 1 left, volume B still has 3.
        let pool_a = coordinator.pool_for_mount(dir_a.path()).unwrap();
        assert_eq!(pool_a.available_count(), 1);

        let pool_b = coordinator.pool_for_mount(dir_b.path()).unwrap();
        assert_eq!(pool_b.available_count(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn stopped_daemon_releases_only_the_named_pool_and_honors_takeover() {
        use crate::core::config::Config;

        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let watched = vec![first.path().to_owned(), second.path().to_owned()];
        let platform: Arc<dyn Platform> =
            Arc::new(mock_platform_two_volumes(first.path(), second.path()));
        let mut config = Config::default();
        config.paths.ballast_dir = first.path().join("custom-reserve");
        config.ballast = tiny_ballast_config();
        let mut initial = BallastPoolCoordinator::discover_inner(
            &config.ballast,
            &watched,
            platform.as_ref(),
            &platform,
            Some(&config.paths.ballast_dir),
        )
        .unwrap();
        initial.set_provision_floor(0.0);
        assert_eq!(
            initial
                .provision_all(platform.as_ref())
                .unwrap()
                .total_files_created(),
            6
        );
        drop(initial);

        config.ballast.auto_provision = false;
        let second_pool = second.path().join(BALLAST_SUBDIR);
        let count_slots = |pool: &Path| {
            fs::read_dir(pool)
                .unwrap()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".dat"))
                .count()
        };
        let release = |mount: &Path, count, offline: &dyn Fn() -> bool| {
            BallastPoolCoordinator::release_offline_mount(
                &config, &watched, mount, count, &platform, offline,
            )
        };
        assert!(release(second.path(), 3, &|| false).is_err());
        // An interior path is on a pooled filesystem but is not a named mount.
        assert!(release(&second_pool, 1, &|| true).is_err());
        assert_eq!(count_slots(&second_pool), 3);

        let partial = release(second.path(), 3, &|| count_slots(&second_pool) == 3).unwrap();
        assert_eq!(partial.files_released, 1);
        assert_eq!(partial.bytes_freed, config.ballast.file_size_bytes);
        assert_eq!(count_slots(&second_pool), 2);
        assert_eq!(count_slots(&config.paths.ballast_dir), 3);

        let remaining = release(second.path(), 2, &|| true).unwrap();
        assert_eq!(remaining.files_released, 2);
        assert!(remaining.errors.is_empty());
        assert_eq!(count_slots(&second_pool), 0);
        assert_eq!(count_slots(&config.paths.ballast_dir), 3);
    }

    #[test]
    fn release_for_unknown_mount_returns_none() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let watched = vec![dir_a.path().to_path_buf()];
        let config = tiny_ballast_config();

        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();

        let result = coordinator
            .release_for_mount(Path::new("/nonexistent"), 1)
            .unwrap();
        assert!(result.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn release_rechecks_an_externally_provisioned_empty_pool_under_its_lock() {
        use rustix::fs::{FlockOperation, flock};

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());
        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let config = tiny_ballast_config();
        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        let pool = coordinator.pool_for_mount(dir_a.path()).unwrap();
        let directory = pool.ballast_dir.clone();
        assert_eq!(pool.available_count(), 0);

        // A separate CLI invocation provisions after the daemon's discovery.
        let mut external = BallastManager::new_unfloored(directory.clone(), config).unwrap();
        assert_eq!(external.provision(None).unwrap().files_created, 3);
        assert_eq!(
            coordinator
                .pool_for_mount(dir_a.path())
                .unwrap()
                .available_count(),
            0,
            "external provisioning does not update the daemon's cached inventory"
        );

        let lock = std::fs::File::open(directory.join(".lock")).unwrap();
        flock(&lock, FlockOperation::LockExclusive).unwrap();
        let busy = coordinator
            .release_for_mount(dir_a.path(), 2)
            .unwrap()
            .unwrap();
        assert_eq!(busy.files_released, 0);
        assert!(
            !busy.errors.is_empty(),
            "the native lock still governs release"
        );
        assert!(directory.join("SBH_BALLAST_FILE_00003.dat").exists());
        flock(&lock, FlockOperation::Unlock).unwrap();

        let released = coordinator
            .release_for_mount(dir_a.path(), 2)
            .unwrap()
            .unwrap();
        assert_eq!(released.files_released, 2);
        assert!(released.errors.is_empty());
        assert_eq!(
            coordinator
                .pool_for_mount(dir_a.path())
                .unwrap()
                .available_count(),
            1
        );
        assert_eq!(
            coordinator
                .pool_for_mount(dir_b.path())
                .unwrap()
                .available_count(),
            0
        );
        assert!(!directory.join("SBH_BALLAST_FILE_00003.dat").exists());
        assert!(directory.join("SBH_BALLAST_FILE_00001.dat").exists());
        assert_eq!(
            coordinator
                .release_for_mount(dir_a.path(), 1)
                .unwrap()
                .unwrap()
                .files_released,
            1
        );
        assert!(
            coordinator
                .release_for_mount(dir_a.path(), 1)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn total_releasable_aggregates_all_pools() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let config = tiny_ballast_config();

        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();

        // 3 files per volume * 2 volumes * (4096 + 4096) bytes each
        let expected = 6 * config.file_size_bytes;
        assert_eq!(coordinator.total_releasable(), expected);
    }

    #[test]
    fn per_volume_overrides_applied() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let mut config = tiny_ballast_config();
        // Override: volume A gets 2 files instead of 3.
        config.overrides.insert(
            dir_a.path().to_string_lossy().to_string(),
            BallastVolumeOverride {
                enabled: true,
                file_count: Some(2),
                file_size_bytes: None,
            },
        );

        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();

        // Volume A: 2 files, Volume B: 3 files (default)
        let pool_a = coordinator.pool_for_mount(dir_a.path()).unwrap();
        assert_eq!(pool_a.available_count(), 2);

        let pool_b = coordinator.pool_for_mount(dir_b.path()).unwrap();
        assert_eq!(pool_b.available_count(), 3);
    }

    #[test]
    fn verify_all_reports_per_volume() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let config = tiny_ballast_config();

        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();

        let reports = coordinator.verify_all();
        assert_eq!(reports.len(), 2);
        for (_, report) in &reports {
            assert_eq!(report.files_ok, 3);
            assert_eq!(report.files_corrupted, 0);
        }
    }

    #[test]
    fn replenish_for_mount_recreates_released() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let config = tiny_ballast_config();

        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();

        // Release all from volume A.
        coordinator.release_for_mount(dir_a.path(), 3).unwrap();
        assert_eq!(
            coordinator
                .pool_for_mount(dir_a.path())
                .unwrap()
                .available_count(),
            0
        );

        // Replenish volume A (one file per call, matching daemon tick behavior).
        let mut total_created = 0;
        for _ in 0..3 {
            let report = coordinator
                .replenish_for_mount(dir_a.path(), None)
                .unwrap()
                .expect("should have provision report");
            total_created += report.files_created;
        }
        assert_eq!(total_created, 3);
        assert_eq!(
            coordinator
                .pool_for_mount(dir_a.path())
                .unwrap()
                .available_count(),
            3
        );
    }

    #[cfg(unix)]
    mod replenishment_tests {
        use super::*;

        fn fixture() -> (tempfile::TempDir, MockPlatform, BallastPoolCoordinator) {
            let temp = tempfile::tempdir().unwrap();
            let first = temp.path().join("first");
            let second = temp.path().join("second");
            fs::create_dir(&first).unwrap();
            fs::create_dir(&second).unwrap();
            let platform = mock_platform_two_volumes(&first, &second);
            let mut coordinator = BallastPoolCoordinator::discover(
                &tiny_ballast_config(),
                &[first, second],
                &platform,
            )
            .unwrap();
            coordinator.set_provision_floor(0.0);
            (temp, platform, coordinator)
        }

        #[test]
        fn adaptive_reserve_target_grows_one_slot_and_preserves_existing_reserve() {
            let (temp, platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let size = tiny_ballast_config().file_size_bytes;
            coordinator.provision_all(&platform).unwrap();
            assert!(coordinator.raise_reserve_target(&mount, size * 5 + 1));
            let pool = coordinator.pool_for_mount(&mount).unwrap();
            assert_eq!(pool.expected_count(), 6);
            assert_eq!(pool.available_count(), 3);
            let mut task = coordinator.prepare_replenishment(&mount).unwrap();
            let report = task.run(&|| true).unwrap();
            assert_eq!(report.files_created, 1, "{report:?}");
            assert!(coordinator.finish_replenishment(task));
            assert!(!coordinator.raise_reserve_target(&mount, size * 2));
            let pool = coordinator.pool_for_mount(&mount).unwrap();
            assert_eq!(pool.expected_count(), 6);
            assert_eq!(pool.available_count(), 4);
            let other = coordinator
                .pool_for_mount(&temp.path().join("second"))
                .unwrap();
            assert_eq!(other.expected_count(), 3);
            assert_eq!(other.available_count(), 3);
        }

        #[test]
        fn adaptive_reserve_target_rejects_old_receipts_and_remains_headroom_limited() {
            let (temp, _platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let size = tiny_ballast_config().file_size_bytes;
            let mut old = coordinator.prepare_replenishment(&mount).unwrap();
            assert_eq!(old.run(&|| true).unwrap().files_created, 1);
            assert!(coordinator.raise_reserve_target(&mount, size * 6));
            assert!(!coordinator.finish_replenishment(old));
            assert_eq!(
                coordinator.pool_for_mount(&mount).unwrap().expected_count(),
                6
            );
            coordinator.set_provision_floor(100.0);
            let mut task = coordinator.prepare_replenishment(&mount).unwrap();
            let report = task.run(&|| true).unwrap();
            assert_eq!(report.files_created, 0);
            assert!(report.skipped_for_floor > 0, "{report:?}");
            assert!(coordinator.finish_replenishment(task));
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                1
            );
        }

        #[test]
        fn adaptive_reserve_target_is_bounded_and_does_not_enable_a_disabled_pool() {
            let (temp, _platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            assert!(coordinator.raise_reserve_target(&mount, u64::MAX));
            assert_eq!(
                coordinator.pool_for_mount(&mount).unwrap().expected_count(),
                100_000
            );
            // This updates memory only: no directory or slots were allocated.
            assert!(
                !coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .ballast_dir
                    .exists()
            );
            let disabled = BallastConfig {
                file_count: 0,
                ..tiny_ballast_config()
            };
            coordinator.update_config(&disabled);
            assert!(!coordinator.raise_reserve_target(&mount, u64::MAX));
            assert_eq!(
                coordinator.pool_for_mount(&mount).unwrap().expected_count(),
                0
            );
        }

        #[test]
        fn worker_credit_is_deferred_until_its_inventory_is_published() {
            let (temp, _platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let mut task = coordinator.prepare_replenishment(&mount).unwrap();
            assert_eq!(task.mount(), mount);
            let report = task.run(&|| true).unwrap();
            assert_eq!(report.files_created, 1, "{report:?}");
            assert!(report.errors.is_empty(), "{report:?}");
            assert_eq!(task.pool.available_count(), 1);
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                0
            );

            assert!(coordinator.finish_replenishment(task));
            let pool = coordinator.pool_for_mount(&mount).unwrap();
            assert_eq!(pool.available_count(), 1);
            assert_eq!(
                pool.releasable_bytes(),
                tiny_ballast_config().file_size_bytes
            );
            assert_eq!(pool.expected_count(), 3);
        }

        #[test]
        fn refill_rejects_a_lost_mount_device_before_creating_or_repairing_slots() {
            for initial in [true, false] {
                let (temp, _platform, mut coordinator) = fixture();
                let mount = temp.path().join("first");
                let mut task = if initial {
                    coordinator.prepare_initial_provision(&mount).unwrap()
                } else {
                    coordinator.prepare_replenishment(&mount).unwrap()
                };
                let directory = task.pool.ballast_dir.clone();
                let file = directory.join("SBH_BALLAST_FILE_00001.dat");
                if !initial {
                    fs::create_dir_all(&directory).unwrap();
                    fs::write(&file, b"existing damaged reserve").unwrap();
                }
                // Model an earlier discovery of a different device at the
                // same path, without mounting over a host filesystem.
                task.pool.refill_device = Some(task.pool.refill_device.unwrap() ^ 1);
                assert!(task.run(&|| true).is_err());
                assert!(!coordinator.finish_replenishment(task));
                if initial {
                    assert!(!directory.exists(), "even the pool lock would be a write");
                } else {
                    assert_eq!(fs::read(&file).unwrap(), b"existing damaged reserve");
                    assert!(!directory.join(".lock").exists());
                }

                // A task with a current witness can still create the missing
                // nested pool, and ordinary refill can repair the damaged slot.
                let mut fresh = if initial {
                    coordinator.prepare_initial_provision(&mount).unwrap()
                } else {
                    coordinator.prepare_replenishment(&mount).unwrap()
                };
                let report = fresh.run(&|| true).unwrap();
                assert!(report.errors.is_empty(), "{report:?}");
                assert_eq!(report.files_created, if initial { 3 } else { 1 });
                assert!(coordinator.finish_replenishment(fresh));
                assert_eq!(fs::metadata(file).unwrap().len(), 8192);
            }
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn refill_rejects_a_redirected_parent_on_another_device() {
            let (temp, _platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let Ok(destination) = tempfile::tempdir_in("/dev/shm") else {
                return;
            };
            if provision::mount_device(destination.path()) == provision::mount_device(&mount) {
                return;
            }
            // Both directories are private fixtures. No mount privileges
            // are needed to cross this real filesystem boundary.
            std::os::unix::fs::symlink(destination.path(), mount.join(".sbh")).unwrap();
            let directory = destination.path().join("ballast");
            let mut initial = coordinator.prepare_initial_provision(&mount).unwrap();
            assert!(initial.run(&|| true).is_err());
            assert!(!directory.exists());
            assert!(!coordinator.finish_replenishment(initial));

            fs::create_dir(&directory).unwrap();
            let file = directory.join("SBH_BALLAST_FILE_00001.dat");
            fs::write(&file, b"foreign damaged reserve").unwrap();
            let mut refill = coordinator.prepare_replenishment(&mount).unwrap();
            assert!(refill.run(&|| true).is_err());
            assert_eq!(fs::read(file).unwrap(), b"foreign damaged reserve");
            assert!(!directory.join(".lock").exists());
            assert!(!coordinator.finish_replenishment(refill));
        }

        #[test]
        fn synchronous_startup_rejects_changed_device_and_provisions_healthy_peer() {
            let (temp, platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let pool = coordinator.pools.get_mut(&mount).unwrap();
            pool.refill_device = Some(pool.refill_device.unwrap() ^ 1);
            let directory = pool.ballast_dir.clone();
            fs::create_dir_all(&directory).unwrap();
            let damaged = directory.join("SBH_BALLAST_FILE_00001.dat");
            fs::write(&damaged, b"existing damaged reserve").unwrap();

            let stop = std::sync::atomic::AtomicBool::new(false);
            let report = coordinator.provision_all_until(&platform, &stop).unwrap();
            assert!(report.skipped_volumes.iter().any(|(path, reason)| {
                path == &mount && reason.contains("discovered filesystem")
            }));
            assert_eq!(fs::read(damaged).unwrap(), b"existing damaged reserve");
            assert!(!directory.join(".lock").exists());
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                0
            );
            assert_eq!(report.total_files_created(), 3);
            let peer = coordinator
                .pool_for_mount(&temp.path().join("second"))
                .unwrap();
            assert_eq!(peer.available_count(), 3);
        }

        #[test]
        fn worker_snapshot_and_publication_do_not_rescan_storage() {
            let (temp, _platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let mut task = coordinator.prepare_replenishment(&mount).unwrap();
            assert_eq!(task.run(&|| true).unwrap().files_created, 1);
            let pool_dir = task.pool.ballast_dir.clone();
            fs::rename(&pool_dir, temp.path().join("retained-pool")).unwrap();
            fs::write(&pool_dir, b"replacement is not a pool").unwrap();

            // Completion consumes the worker's already observed result. The
            // next background attempt, not the monitor, validates storage.
            assert!(coordinator.finish_replenishment(task));
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                1
            );
            let snapshot = coordinator.prepare_replenishment(&mount).unwrap();
            assert_eq!(snapshot.pool.available_count(), 1);
            assert_eq!(snapshot.pool.ballast_dir, pool_dir);
            assert_eq!(fs::read(&pool_dir).unwrap(), b"replacement is not a pool");
            assert!(coordinator.prepare_replenishment(temp.path()).is_none());
        }

        #[test]
        fn late_worker_completion_cannot_resurrect_released_inventory() {
            let (temp, platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            assert_eq!(
                coordinator
                    .provision_all(&platform)
                    .unwrap()
                    .total_files_created(),
                6
            );
            coordinator.release_for_mount(&mount, 1).unwrap().unwrap();
            let mut task = coordinator.prepare_replenishment(&mount).unwrap();
            assert_eq!(task.run(&|| true).unwrap().files_created, 1);
            assert_eq!(task.pool.available_count(), 3);

            let released = coordinator.release_for_mount(&mount, 3).unwrap().unwrap();
            assert_eq!(released.files_released, 3, "{released:?}");
            assert!(!coordinator.finish_replenishment(task));
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                0
            );
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .releasable_bytes(),
                0
            );
        }

        #[test]
        fn pending_rediscovery_retains_only_enabled_unredirected_release_pools() {
            let (temp, platform, mut coordinator) = fixture();
            let first = temp.path().join("first");
            let second = temp.path().join("second");
            coordinator.provision_all(&platform).unwrap();
            let old_worker = coordinator.prepare_replenishment(&first).unwrap();
            let revision = coordinator.discovery_revision();
            assert!(coordinator.matches_discovery_revision(&revision));
            let mut updated = tiny_ballast_config();
            updated.file_count = 1;
            coordinator.retain_release_only(&updated, false);
            assert!(!coordinator.matches_discovery_revision(&revision));
            assert!(!coordinator.finish_replenishment(old_worker));
            assert_eq!(
                coordinator
                    .pool_for_mount(&first)
                    .unwrap()
                    .available_count(),
                3
            );
            assert_eq!(
                coordinator.pool_for_mount(&first).unwrap().expected_count(),
                3,
                "pending discovery preserves the old verified release view, without rescanning it"
            );
            updated.overrides.insert(
                first.display().to_string(),
                BallastVolumeOverride {
                    enabled: false,
                    ..BallastVolumeOverride::default()
                },
            );
            coordinator.retain_release_only(&updated, false);
            assert!(!coordinator.has_pool(&first));
            assert!(coordinator.has_pool(&second));
            coordinator.retain_release_only(&updated, true);
            assert_eq!(coordinator.pool_count(), 0);
        }

        #[test]
        fn config_and_floor_changes_reject_prior_worker_authority() {
            for change in ["config", "fixed floor", "floor rule"] {
                let (temp, _platform, mut coordinator) = fixture();
                let mount = temp.path().join("first");
                let mut task = coordinator.prepare_replenishment(&mount).unwrap();
                assert_eq!(task.run(&|| true).unwrap().files_created, 1);
                match change {
                    "config" => {
                        let mut config = tiny_ballast_config();
                        config.file_count = 0;
                        coordinator.update_config(&config);
                    }
                    "fixed floor" => coordinator.set_provision_floor(100.0),
                    "floor rule" => {
                        coordinator.set_provision_floor_rule(ProvisionFloor::Fixed(100.0));
                    }
                    _ => unreachable!(),
                }
                let count = coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count();
                assert!(!coordinator.finish_replenishment(task), "{change}");
                let pool = coordinator.pool_for_mount(&mount).unwrap();
                assert_eq!(pool.available_count(), count, "{change}");
                if change == "config" {
                    assert_eq!(pool.expected_count(), 0);
                    assert_eq!(count, 1, "disabled growth retains actual reserve");
                } else {
                    assert_eq!(pool.manager.provision_floor(), ProvisionFloor::Fixed(100.0));
                    assert_eq!(count, 0, "an unpublished result stays unpublished");
                }
            }
        }

        #[test]
        fn rediscovery_rejects_a_result_from_the_old_coordinator() {
            let (temp, platform, coordinator) = fixture();
            let mount = temp.path().join("first");
            let mut task = coordinator.prepare_replenishment(&mount).unwrap();
            let mut replacement = BallastPoolCoordinator::discover(
                &tiny_ballast_config(),
                &[mount.clone(), temp.path().join("second")],
                &platform,
            )
            .unwrap();
            assert_eq!(task.run(&|| true).unwrap().files_created, 1);
            assert!(!replacement.finish_replenishment(task));
            assert_eq!(
                replacement
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                0
            );
        }

        #[test]
        fn only_the_first_completion_can_publish_a_shared_revision() {
            let (temp, _platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let mut first = coordinator.prepare_replenishment(&mount).unwrap();
            let mut second = coordinator.prepare_replenishment(&mount).unwrap();
            assert_eq!(first.run(&|| true).unwrap().files_created, 1);
            assert_eq!(second.run(&|| true).unwrap().files_created, 1);
            assert_eq!(first.pool.available_count(), 1);
            assert_eq!(second.pool.available_count(), 2);

            assert!(coordinator.finish_replenishment(second));
            assert!(!coordinator.finish_replenishment(first));
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                2
            );
        }

        #[test]
        fn explicit_provision_prunes_surplus_but_guarded_growth_preserves_it() {
            let (temp, platform, mut coordinator) = fixture();
            let mount = temp.path().join("first");
            let original = coordinator.provision_all(&platform).unwrap();
            assert_eq!(original.total_files_created(), 6, "{original:?}");
            let mut config = tiny_ballast_config();
            config.file_count = 1;
            coordinator.update_config(&config);
            let pool_dir = coordinator
                .pool_for_mount(&mount)
                .unwrap()
                .ballast_dir
                .clone();
            let surplus = pool_dir.join("SBH_BALLAST_FILE_00003.dat");
            assert!(surplus.exists());

            let stop = std::sync::atomic::AtomicBool::new(false);
            let guarded = coordinator.provision_all_until(&platform, &stop).unwrap();
            assert!(!guarded.has_errors(), "{guarded:?}");
            assert_eq!(guarded.total_files_created(), 0);
            assert!(
                surplus.exists(),
                "background growth preserves emergency reserve"
            );

            let explicit = coordinator.provision_all(&platform).unwrap();
            assert!(!explicit.has_errors(), "{explicit:?}");
            assert_eq!(explicit.total_files_created(), 0);
            assert!(
                !surplus.exists(),
                "explicit provisioning applies the target count"
            );
            assert_eq!(
                coordinator
                    .pool_for_mount(&mount)
                    .unwrap()
                    .available_count(),
                1
            );
        }
    }

    #[test]
    fn inventory_returns_all_pools() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let config = tiny_ballast_config();

        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();

        let inv = coordinator.inventory();
        assert_eq!(inv.len(), 2);
        for item in &inv {
            assert_eq!(item.files_available, 3);
            assert_eq!(item.files_total, 3);
            assert!(!item.skipped);
        }
    }

    #[test]
    fn inventory_reports_configured_total_before_provision() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_a.path(), dir_b.path());

        let watched = vec![dir_a.path().to_path_buf(), dir_b.path().to_path_buf()];
        let config = tiny_ballast_config();

        // Discover but do NOT provision.
        let coordinator = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();

        let inv = coordinator.inventory();
        assert_eq!(inv.len(), 2);
        for item in &inv {
            // files_total must reflect configured count, not on-disk files.
            assert_eq!(item.files_total, 3);
            assert_eq!(item.files_available, 0);
        }
    }

    #[test]
    fn provision_strategy_detection() {
        assert_eq!(provision_strategy("ext4"), ProvisionStrategy::Fallocate);
        assert_eq!(provision_strategy("xfs"), ProvisionStrategy::Fallocate);
        assert_eq!(provision_strategy("apfs"), ProvisionStrategy::Fallocate);
        assert_eq!(strategy_for_fs("apfs"), Preallocate);
        assert_eq!(strategy_for_fs("ext4"), Preallocate);
        assert_eq!(provision_strategy("btrfs"), ProvisionStrategy::RandomData);
        assert_eq!(provision_strategy("zfs"), ProvisionStrategy::RandomData);
        assert_eq!(provision_strategy("tmpfs"), ProvisionStrategy::Skip);
        assert_eq!(provision_strategy("ramfs"), ProvisionStrategy::Skip);
        assert_eq!(provision_strategy("nfs"), ProvisionStrategy::Skip);
        assert_eq!(provision_strategy("nfs4"), ProvisionStrategy::Skip);
        // Unknown FS defaults to RandomData.
        assert_eq!(
            provision_strategy("foobarfs"),
            ProvisionStrategy::RandomData
        );
    }

    fn mock_mount(path: &Path, device: &str) -> MountPoint {
        MountPoint {
            path: path.to_path_buf(),
            device: device.to_string(),
            fs_type: "ext4".to_string(),
            is_ram_backed: false,
        }
    }

    fn mock_stats(mount_point: &Path, is_readonly: bool) -> FsStats {
        FsStats {
            total_bytes: 100_000_000_000,
            free_bytes: 50_000_000_000,
            available_bytes: 50_000_000_000,
            fs_type: "ext4".to_string(),
            mount_point: mount_point.to_path_buf(),
            is_readonly,
        }
    }

    fn mock_memory() -> MemoryInfo {
        MemoryInfo {
            total_bytes: 32_000_000_000,
            available_bytes: 16_000_000_000,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
        }
    }

    /// The installed service's own pool is live: a process with another
    /// config (a CLI or a test daemon) must not adopt it as a
    /// stranded reserve, by its literal path or a symlinked spelling. Other
    /// legacy pools are still adopted. (rch worker 2026-09-25: a test daemon
    /// running as root adopted the production daemon's 10 GiB pool.)
    #[cfg(unix)]
    #[test]
    fn the_installed_services_pool_is_never_stranded() {
        let mount = tempfile::tempdir().unwrap();
        let live = mount.path().join("root-home/.local/share/sbh/ballast");
        let former = mount.path().join("old-user/.local/share/sbh/ballast");
        for dir in [&live, &former] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(".lock"), b"").unwrap();
        }
        let live_alias = mount.path().join("live-link");
        std::os::unix::fs::symlink(&live, &live_alias).unwrap();
        let resolved = mount.path().join("test-daemon/ballast");
        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let mounts = platform.mount_points().unwrap();
        let legacy = vec![live.clone(), former.clone()];
        let stranded = |service: Option<&Path>| {
            stranded_pool_dirs(
                mount.path(),
                &HashMap::new(),
                &resolved,
                &InstalledService {
                    ballast_dir: service.map(Path::to_path_buf),
                    sandbox: None,
                },
                &legacy,
                &platform,
                &mounts,
            )
            .0
        };

        let without_service = stranded(None);
        assert!(without_service.contains(&live) && without_service.contains(&former));

        for service in [live.as_path(), live_alias.as_path()] {
            let dirs = stranded(Some(service));
            assert!(!dirs.contains(&live), "{service:?}: {dirs:?}");
            assert!(dirs.contains(&former), "{service:?}: {dirs:?}");
        }
    }

    /// Asking for one there would hold up the reserve of every other disk.
    #[test]
    fn no_reserve_is_looked_for_behind_a_home_on_a_server() {
        let mount = tempfile::tempdir().unwrap();
        let mount = mount.path().canonicalize().unwrap();
        let (home, in_home) = (mount.join("home"), mount.join("home/cache"));
        let legacy = [home.join("ballast"), mount.join("former/ballast")];
        // The disk of the pool is mounted in that home, too.
        let behind = in_home.join(BALLAST_SUBDIR);
        for dir in legacy.iter().chain([&behind]) {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(".lock"), b"").unwrap();
        }
        let platform = MockPlatform::new(
            vec![
                mock_mount(&mount, "/dev/sda1"),
                mock_mount(&in_home, "/dev/sda1"),
            ],
            HashMap::from([&mount, &in_home].map(|at| (at.clone(), mock_stats(at, false)))),
            mock_memory(),
            PlatformPaths::default(),
        );
        let mounts = platform.mount_points().unwrap();
        let aliases = HashMap::from([(in_home, mount.clone())]);
        let stranded = || {
            stranded_pool_dirs(
                &mount,
                &aliases,
                &mount.join("configured/ballast"),
                &InstalledService::default(),
                &legacy,
                &platform,
                &mounts,
            )
            .0
        };
        let mut everywhere = vec![behind, legacy[0].clone(), legacy[1].clone()];
        everywhere.sort();
        assert_eq!(stranded(), everywhere);
        let here = vec![legacy[1].clone()];
        let found = crate::daemon::coverage::with_a_network_disk(&home, stranded);
        assert_eq!(found, [here.clone(), here]);
    }

    /// A root `sbh ballast status` runs outside the service's sandbox and can
    /// write a reserve the service cannot (trj, 2026-10-16: `/.sbh/ballast`
    /// shown as 10.7 GB releasable while the daemon had nothing to release on
    /// `/`). Under the installed unit's `ProtectSystem=strict`, a reserve no
    /// `ReadWritePaths=` entry grants is named as unreachable, never adopted.
    #[cfg(unix)]
    #[test]
    fn reserve_outside_the_services_sandbox_is_not_adopted() {
        let mount = tempfile::tempdir().unwrap();
        let granted_root = mount.path().join("var/lib/sbh");
        let denied = mount.path().join(".sbh/ballast");
        let granted = granted_root.join("old/ballast");
        let denied_empty = mount.path().join("home/old/.local/share/sbh/ballast");
        for dir in [&denied, &granted, &denied_empty] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join(".lock"), b"").unwrap();
        }
        for dir in [&denied, &granted] {
            fs::write(dir.join("SBH_BALLAST_FILE_00001.dat"), b"former").unwrap();
        }
        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let mounts = platform.mount_points().unwrap();
        let legacy = vec![granted.clone(), denied_empty.clone()];
        let unit = format!(
            // The fixture may lie in a home, which strict mode alone leaves open.
            "[Service]\nProtectSystem=strict\nProtectHome=yes\nReadWritePaths=-{}\n",
            granted_root.display()
        );
        let sandbox = ServiceSandbox::from_unit_texts(&[unit]);
        let partition = |sandbox: Option<ServiceSandbox>| {
            stranded_pool_dirs(
                mount.path(),
                &HashMap::new(),
                &mount.path().join("configured/ballast"),
                &InstalledService {
                    ballast_dir: None,
                    sandbox,
                },
                &legacy,
                &platform,
                &mounts,
            )
        };

        let (stranded, unreachable) = partition(Some(sandbox));
        assert_eq!(stranded, vec![granted.clone()]);
        assert_eq!(unreachable, vec![denied.clone()]);

        // Without an installed sandbox, everything this process can write is
        // adopted, as before.
        let (stranded, unreachable) = partition(None);
        assert!(stranded.contains(&denied) && stranded.contains(&granted));
        assert!(stranded.contains(&denied_empty) && unreachable.is_empty());
    }

    /// A sandboxed systemd unit sees each `ReadWritePaths=` entry as a bind
    /// mount of the same device (read-only bind of `/` plus writable binds).
    /// One pool serves them all, on a writable entry, and a release asked of
    /// any of them reaches it.
    #[test]
    fn bind_mounts_of_one_device_share_one_writable_pool() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        let home = root.path().join("home");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(&home).unwrap();
        let platform = MockPlatform::new(
            vec![
                mock_mount(root.path(), "/dev/sda1"),
                mock_mount(&data, "/dev/sda1"),
                mock_mount(&home, "/dev/sda1"),
            ],
            HashMap::from([
                (root.path().to_path_buf(), mock_stats(root.path(), true)),
                (data.clone(), mock_stats(&data, false)),
                (home.clone(), mock_stats(&home, false)),
            ]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let watched = vec![root.path().to_path_buf(), home.clone(), data.clone()];
        let mut coordinator =
            BallastPoolCoordinator::discover(&tiny_ballast_config(), &watched, &platform).unwrap();

        assert_eq!(coordinator.pool_count(), 1);
        // Path order picks the first writable entry: `data` < `home`.
        let pool = coordinator.pool_for_mount(&home).unwrap();
        assert_eq!(pool.mount_point, data);
        assert!(coordinator.has_pool(root.path()));

        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();
        let released = coordinator.release_for_mount(&home, 1).unwrap();
        assert_eq!(released.map(|r| r.files_released), Some(1));

        let inventory = BallastPoolCoordinator::inventory_for_config(
            &tiny_ballast_config(),
            &watched,
            &platform,
            None,
        )
        .unwrap();
        let folded = inventory
            .iter()
            .filter(|v| {
                v.skip_reason
                    .as_deref()
                    .is_some_and(|r| r.starts_with("same filesystem as"))
            })
            .count();
        assert_eq!(folded, 2, "{inventory:?}");
    }

    /// The read-only bind of `/` under `ProtectSystem=strict` may own no
    /// watched path while the pool sits on a writable bind of the same
    /// device. Pressure reported on `/` must still reach that pool (trj: eight
    /// Critical episodes on `/`, "released 0 ballast file(s)" each time).
    #[test]
    fn pressure_on_an_unwatched_entry_of_the_pool_device_reaches_the_pool() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("var/lib/sbh");
        let scratch = root.path().join("var/tmp");
        let other = root.path().join("data");
        for dir in [&state, &scratch, &other] {
            fs::create_dir_all(dir).unwrap();
        }
        // A former pool on the read-only root entry: sbh cannot release it.
        let former = root.path().join(".sbh/ballast");
        fs::create_dir_all(&former).unwrap();
        fs::write(former.join("SBH_BALLAST_FILE_00001.dat"), b"former").unwrap();
        let platform = MockPlatform::new(
            vec![
                mock_mount(root.path(), "/dev/sda1"),
                mock_mount(&state, "/dev/sda1"),
                mock_mount(&scratch, "/dev/sda1"),
                mock_mount(&other, "/dev/sdb1"),
            ],
            HashMap::from([
                (root.path().to_path_buf(), mock_stats(root.path(), true)),
                (state.clone(), mock_stats(&state, false)),
                (scratch.clone(), mock_stats(&scratch, false)),
                (other.clone(), mock_stats(&other, false)),
            ]),
            mock_memory(),
            PlatformPaths::default(),
        );
        // Nothing watched is owned by the root entry itself.
        let watched = vec![scratch, state.join("ballast"), other.clone()];
        let mut coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &tiny_ballast_config(),
            &watched,
            &platform,
            Some(&state.join("ballast")),
        )
        .unwrap();

        assert_eq!(coordinator.pool_count(), 2);
        assert_eq!(
            coordinator.pool_for_mount(root.path()).unwrap().mount_point,
            state
        );
        // The read-only former pool is named, and not counted as releasable.
        let pooled = coordinator
            .inventory()
            .into_iter()
            .find(|volume| volume.mount_point == state)
            .unwrap();
        assert_eq!(pooled.unreachable_reserve, vec![former]);
        assert_eq!(pooled.releasable_bytes, 0);
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();
        let released = coordinator.release_for_mount(root.path(), 1).unwrap();
        assert_eq!(released.map(|r| r.files_released), Some(1));
        // A different device is not drawn into this pool.
        assert_eq!(
            coordinator.pool_for_mount(&other).unwrap().mount_point,
            other
        );
    }

    /// Distinct devices keep distinct pools even when one is mounted inside
    /// the other.
    #[test]
    fn distinct_devices_are_not_folded() {
        let root = tempfile::tempdir().unwrap();
        let data = root.path().join("data");
        fs::create_dir_all(&data).unwrap();
        let platform = MockPlatform::new(
            vec![
                mock_mount(root.path(), "/dev/sda1"),
                mock_mount(&data, "/dev/sdb1"),
            ],
            HashMap::from([
                (root.path().to_path_buf(), mock_stats(root.path(), false)),
                (data.clone(), mock_stats(&data, false)),
            ]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let watched = vec![root.path().to_path_buf(), data];
        let coordinator =
            BallastPoolCoordinator::discover(&tiny_ballast_config(), &watched, &platform).unwrap();
        assert_eq!(coordinator.pool_count(), 2);
    }

    /// macOS firmlinks: `/Users/...` is string-prefixed by the sealed,
    /// read-only `/` but lives on `/System/Volumes/Data`. The mount comes
    /// from the platform's `statfs` answer, so the pool lands on the Data
    /// volume at the configured directory instead of being skipped as
    /// read-only. (The mock reports stats per prefix-matched mount, so the
    /// "/" entry's stats carry the Data volume as the owning mount point,
    /// the way `statfs` answers for a firmlinked path.)
    #[test]
    fn firmlinked_ballast_dir_resolves_to_the_owning_data_volume() {
        let system = tempfile::tempdir().unwrap();
        let data_volume = tempfile::tempdir().unwrap();
        let user_dir = system
            .path()
            .join("Users/op/Library/Application Support/sbh");
        fs::create_dir_all(&user_dir).unwrap();
        let configured = user_dir.join("ballast.bin");
        let platform = MockPlatform::new(
            vec![
                mock_mount(system.path(), "/dev/disk3s1"),
                mock_mount(data_volume.path(), "/dev/disk3s5"),
            ],
            HashMap::from([
                (
                    system.path().to_path_buf(),
                    mock_stats(data_volume.path(), true),
                ),
                (
                    data_volume.path().to_path_buf(),
                    mock_stats(data_volume.path(), false),
                ),
            ]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &tiny_ballast_config(),
            std::slice::from_ref(&configured),
            &platform,
            Some(&configured),
        )
        .unwrap();
        let pool = coordinator
            .pool_for_mount(data_volume.path())
            .expect("pool on the Data volume");
        assert_eq!(pool.ballast_dir, configured);
    }

    #[test]
    fn discover_deduplicates_mount_points() {
        let dir_data = tempfile::tempdir().unwrap();
        let platform = {
            let mounts = vec![MountPoint {
                path: dir_data.path().to_path_buf(),
                device: "/dev/sda1".to_string(),
                fs_type: "ext4".to_string(),
                is_ram_backed: false,
            }];
            let stats = HashMap::from([(
                dir_data.path().to_path_buf(),
                FsStats {
                    total_bytes: 100_000_000_000,
                    free_bytes: 50_000_000_000,
                    available_bytes: 50_000_000_000,
                    fs_type: "ext4".to_string(),
                    mount_point: dir_data.path().to_path_buf(),
                    is_readonly: false,
                },
            )]);
            MockPlatform::new(
                mounts,
                stats,
                MemoryInfo {
                    total_bytes: 32_000_000_000,
                    available_bytes: 16_000_000_000,
                    swap_total_bytes: 0,
                    swap_free_bytes: 0,
                },
                PlatformPaths::default(),
            )
        };

        // Two watched paths on the same mount.
        let sub_a = dir_data.path().join("projects");
        let sub_b = dir_data.path().join("builds");
        std::fs::create_dir_all(&sub_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        let watched = vec![sub_a, sub_b];
        let config = tiny_ballast_config();

        let coordinator = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        // Only one pool even though two watched paths.
        assert_eq!(coordinator.pool_count(), 1);
    }

    #[test]
    fn resolve_ballast_dir_honors_configured_dir_on_owning_mount() {
        // Regression for issue #14: when an explicit ballast_dir is configured
        // and lives on this mount, it must be honored verbatim — NOT rewritten
        // to the hardcoded `<mount>/.sbh/ballast` default.
        let mount = Path::new("/data");
        let configured = Path::new("/data/sbh/ballast");
        assert_eq!(
            resolve_ballast_dir(mount, Some(configured)),
            PathBuf::from("/data/sbh/ballast"),
        );
        // Sanity: it must not be the hardcoded subdir default.
        assert_ne!(
            resolve_ballast_dir(mount, Some(configured)),
            mount.join(BALLAST_SUBDIR),
        );
    }

    #[test]
    fn resolve_ballast_dir_falls_back_to_subdir_when_unset() {
        let mount = Path::new("/data");
        assert_eq!(
            resolve_ballast_dir(mount, None),
            PathBuf::from("/data/.sbh/ballast"),
        );
    }

    #[test]
    fn resolve_ballast_dir_ignores_configured_dir_on_other_mount() {
        // The discover loop only passes `Some(configured)` to the owning mount;
        // every other mount receives `None` and must keep its subdir default.
        // This mirrors that contract: a non-owning mount sees `None`.
        let other_mount = Path::new("/");
        assert_eq!(
            resolve_ballast_dir(other_mount, None),
            PathBuf::from("/.sbh/ballast"),
        );
    }

    /// Retired default pools are reserve, without changing the managed dir.
    /// A same-named file without the ballast header is never touched.
    #[test]
    fn stranded_default_pool_is_adopted_and_released() {
        let mount = tempfile::tempdir().unwrap();
        let stranded_dir = mount.path().join(BALLAST_SUBDIR);
        let mut legacy = BallastManager::new(stranded_dir.clone(), tiny_ballast_config()).unwrap();
        legacy.set_provision_floor(0.0);
        legacy.provision(None).unwrap();
        assert_eq!(legacy.available_count(), 3);
        let impostor = stranded_dir.join("SBH_BALLAST_FILE_00099.dat");
        fs::write(&impostor, b"not ballast").unwrap();

        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let configured = mount.path().join("custom/ballast");
        let mut coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &tiny_ballast_config(),
            &[mount.path().to_path_buf()],
            &platform,
            Some(&configured),
        )
        .unwrap();

        let pool = coordinator.pool_for_mount(mount.path()).unwrap();
        assert_eq!(pool.ballast_dir, configured);
        assert_eq!(pool.stranded_files().len(), 3, "impostor excluded");
        assert_eq!(pool.available_count(), 3);
        assert_eq!(coordinator.inventory()[0].health, BallastHealth::Ok);
        let observed = BallastPoolCoordinator::inventory_for_config(
            &tiny_ballast_config(),
            &[mount.path().to_path_buf()],
            &platform,
            Some(&configured),
        )
        .unwrap();
        assert_eq!(observed[0].health, BallastHealth::Ok);
        assert_eq!(
            observed[0].releasable_bytes,
            3 * tiny_ballast_config().file_size_bytes
        );
        assert!(!configured.exists());

        let report = coordinator
            .release_for_mount(mount.path(), 2)
            .unwrap()
            .unwrap();
        assert_eq!(report.files_released, 2);
        assert_eq!(
            coordinator
                .pool_for_mount(mount.path())
                .unwrap()
                .available_count(),
            1
        );
        assert!(
            impostor.exists(),
            "files sbh did not create are never released"
        );
    }

    /// Early versions kept no lock file. Their reserve can never be released,
    /// so it must not count, fail each release or hold back the configured
    /// pool (bd-um89: trj, 347,643 failed releases of three 1 MiB files in two
    /// days, and no reserve at all).
    #[test]
    fn a_retired_pool_without_a_lock_neither_counts_nor_blocks_the_configured_pool() {
        let mount = tempfile::tempdir().unwrap();
        let retired = mount.path().join(BALLAST_SUBDIR);
        let mut legacy = BallastManager::new(retired.clone(), tiny_ballast_config()).unwrap();
        legacy.set_provision_floor(0.0);
        assert_eq!(legacy.provision(None).unwrap().files_created, 3);
        drop(legacy);
        fs::rename(retired.join(".lock"), mount.path().join("lock-kept-aside")).unwrap();

        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let configured = mount.path().join("custom/ballast");
        let watched = [mount.path().to_path_buf()];
        let observed = BallastPoolCoordinator::inventory_for_config(
            &tiny_ballast_config(),
            &watched,
            &platform,
            Some(&configured),
        )
        .unwrap();
        assert_eq!(observed[0].releasable_bytes, 0);
        assert_eq!(observed[0].unreachable_reserve, vec![retired.clone()]);

        let mut coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &tiny_ballast_config(),
            &watched,
            &platform,
            Some(&configured),
        )
        .unwrap();
        // Nothing to release yet, and nothing that fails.
        let empty = coordinator.release_for_mount(mount.path(), 1).unwrap();
        assert!(empty.is_none(), "{empty:?}");
        coordinator.set_provision_floor(0.0);
        let provisioned = coordinator.provision_all(&platform).unwrap();
        assert_eq!(provisioned.total_files_created(), 3);
        let pool = coordinator.pool_for_mount(mount.path()).unwrap();
        assert!(pool.stranded_files().is_empty());
        assert_eq!(pool.available_count(), 3);

        let report = coordinator
            .release_for_mount(mount.path(), 3)
            .unwrap()
            .unwrap();
        assert_eq!(report.files_released, 3);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(
            report
                .released
                .iter()
                .all(|(path, _)| path.starts_with(&configured))
        );
        for index in 1..=3 {
            assert!(
                retired
                    .join(format!("SBH_BALLAST_FILE_{index:05}.dat"))
                    .exists()
            );
        }
        assert!(!retired.join(".lock").exists());
    }

    #[test]
    fn discover_honors_configured_ballast_dir_not_hardcoded_default() {
        // End-to-end on the coordinator: a configured ballast_dir under the
        // watched mount must drive the pool's ballast_dir, proving the daemon's
        // `[paths] ballast_dir` reaches the provisioner (issue #14).
        let dir_data = tempfile::tempdir().unwrap();
        let configured = dir_data.path().join("custom").join("ballast");

        let platform = {
            let mounts = vec![MountPoint {
                path: dir_data.path().to_path_buf(),
                device: "/dev/sda1".to_string(),
                fs_type: "ext4".to_string(),
                is_ram_backed: false,
            }];
            let stats = HashMap::from([(
                dir_data.path().to_path_buf(),
                FsStats {
                    total_bytes: 100_000_000_000,
                    free_bytes: 50_000_000_000,
                    available_bytes: 50_000_000_000,
                    fs_type: "ext4".to_string(),
                    mount_point: dir_data.path().to_path_buf(),
                    is_readonly: false,
                },
            )]);
            MockPlatform::new(
                mounts,
                stats,
                MemoryInfo {
                    total_bytes: 32_000_000_000,
                    available_bytes: 16_000_000_000,
                    swap_total_bytes: 0,
                    swap_free_bytes: 0,
                },
                PlatformPaths::default(),
            )
        };

        let watched = vec![dir_data.path().to_path_buf()];
        let config = tiny_ballast_config();

        let coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &config,
            &watched,
            &platform,
            Some(configured.as_path()),
        )
        .unwrap();

        let pool = coordinator
            .pool_for_mount(dir_data.path())
            .expect("pool should exist for watched mount");
        assert_eq!(
            pool.ballast_dir, configured,
            "provisioner must resolve to the configured ballast_dir"
        );
        assert_ne!(
            pool.ballast_dir,
            dir_data.path().join(BALLAST_SUBDIR),
            "must not fall back to the hardcoded .sbh/ballast default when configured",
        );
    }

    #[test]
    fn discovery_hints_preserve_a_configured_pool_mounted_below_its_parent() {
        use crate::core::config::{Config, PathsConfig};
        use crate::monitor::special_locations::SpecialLocationRegistry;

        let directory = tempfile::tempdir().unwrap();
        let parent = fs::canonicalize(directory.path()).unwrap();
        let configured = parent.join("mounted-reserve");
        let mut config = Config::with_paths(PathsConfig {
            config_file: parent.join("config.toml"),
            ballast_dir: configured.clone(),
            state_file: parent.join("state.json"),
            sqlite_db: parent.join("activity.sqlite3"),
            jsonl_log: parent.join("activity.jsonl"),
        });
        config.scanner.root_paths = vec![parent.clone()];
        config.ballast = tiny_ballast_config();
        BallastManager::new_unfloored(configured.clone(), config.ballast.clone())
            .unwrap()
            .provision(None)
            .unwrap();
        let platform: Arc<dyn Platform> = Arc::new(mock_platform_two_volumes(&parent, &configured));
        let (bootstrap, owner) = BallastPoolCoordinator::discover_existing_configured_pool(
            &config.ballast,
            &platform,
            &configured,
        )
        .unwrap()
        .unwrap();
        assert_eq!(owner.path, configured);
        assert_eq!(
            bootstrap
                .pool_for_mount(&owner.path)
                .unwrap()
                .available_count(),
            3
        );

        let paths = ballast_discovery_paths(&config, &SpecialLocationRegistry::default());
        let complete = BallastPoolCoordinator::discover_inner(
            &config.ballast,
            &paths,
            platform.as_ref(),
            &platform,
            Some(&configured),
        )
        .unwrap();
        let reserve = complete
            .pool_for_mount(&owner.path)
            .expect("complete discovery must keep the bootstrap reserve's owner");
        assert_eq!(reserve.ballast_dir, configured);
        assert_eq!(reserve.available_count(), 3);
        let parent_pool = complete.pool_for_mount(&parent).unwrap();
        assert_eq!(parent_pool.ballast_dir, parent.join(BALLAST_SUBDIR));
        assert_eq!(parent_pool.available_count(), 0);
        assert_eq!(complete.pool_count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn discovery_hints_preserve_a_configured_alias_on_an_unwatched_volume() {
        use crate::core::config::{Config, PathsConfig};
        use crate::monitor::special_locations::SpecialLocationRegistry;
        use crate::platform::pal::ServiceManager;

        struct AliasPlatform {
            inner: MockPlatform,
            alias: PathBuf,
            target: PathBuf,
        }

        impl Platform for AliasPlatform {
            fn fs_stats(&self, path: &Path) -> Result<FsStats> {
                // MockPlatform uses lexical lookup; native statfs follows the
                // configured symlink and reports the target filesystem.
                self.inner.fs_stats(if path == self.alias {
                    &self.target
                } else {
                    path
                })
            }

            fn mount_points(&self) -> Result<Vec<MountPoint>> {
                self.inner.mount_points()
            }

            fn is_ram_backed(&self, path: &Path) -> Result<bool> {
                self.inner.is_ram_backed(path)
            }

            fn default_paths(&self) -> PlatformPaths {
                self.inner.default_paths()
            }

            fn memory_info(&self) -> Result<MemoryInfo> {
                self.inner.memory_info()
            }

            fn service_manager(&self) -> Box<dyn ServiceManager> {
                self.inner.service_manager()
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(directory.path()).unwrap();
        let parent = root.join("watched");
        let owner = root.join("unwatched-volume");
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&owner).unwrap();
        let reserve = owner.join("reserve");
        let alias = parent.join("configured-reserve");
        let mut config = Config::with_paths(PathsConfig {
            config_file: parent.join("config.toml"),
            ballast_dir: alias.clone(),
            state_file: parent.join("state.json"),
            sqlite_db: parent.join("activity.sqlite3"),
            jsonl_log: parent.join("activity.jsonl"),
        });
        config.scanner.root_paths = vec![parent.clone()];
        config.ballast = tiny_ballast_config();
        BallastManager::new_unfloored(reserve.clone(), config.ballast.clone())
            .unwrap()
            .provision(None)
            .unwrap();
        std::os::unix::fs::symlink(&reserve, &alias).unwrap();
        let platform: Arc<dyn Platform> = Arc::new(AliasPlatform {
            inner: mock_platform_two_volumes(&parent, &owner),
            alias: alias.clone(),
            target: reserve.clone(),
        });
        let (bootstrap, bootstrap_owner) =
            BallastPoolCoordinator::discover_existing_configured_pool(
                &config.ballast,
                &platform,
                &alias,
            )
            .unwrap()
            .unwrap();
        assert_eq!(bootstrap_owner.path, owner);
        assert_eq!(
            bootstrap.pool_for_mount(&owner).unwrap().available_count(),
            3
        );

        let paths = ballast_discovery_paths(&config, &SpecialLocationRegistry::default());
        let complete = BallastPoolCoordinator::discover_inner(
            &config.ballast,
            &paths,
            platform.as_ref(),
            &platform,
            Some(&alias),
        )
        .unwrap();
        let configured_pool = complete
            .pool_for_mount(&owner)
            .expect("complete discovery must retain the configured alias's target volume");
        assert_eq!(configured_pool.ballast_dir, reserve);
        assert_eq!(configured_pool.available_count(), 3);
        let parent_pool = complete.pool_for_mount(&parent).unwrap();
        assert_eq!(parent_pool.ballast_dir, parent.join(BALLAST_SUBDIR));
        assert_eq!(parent_pool.available_count(), 0);
        assert_eq!(complete.pool_count(), 2);
    }

    #[test]
    fn discover_redirects_only_the_owning_volume_to_configured_dir() {
        // Two volumes; the configured ballast_dir lives on dir_data only. The
        // dir_data pool must use the configured dir; the other volume keeps its
        // `.sbh/ballast` subdir default (preserves per-volume release).
        let dir_data = tempfile::tempdir().unwrap();
        let dir_other = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(dir_data.path(), dir_other.path());

        let configured = dir_data.path().join("explicit").join("ballast");
        let watched = vec![
            dir_data.path().to_path_buf(),
            dir_other.path().to_path_buf(),
        ];
        let config = tiny_ballast_config();

        let coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &config,
            &watched,
            &platform,
            Some(configured.as_path()),
        )
        .unwrap();

        let owning = coordinator.pool_for_mount(dir_data.path()).unwrap();
        assert_eq!(owning.ballast_dir, configured);

        let other = coordinator.pool_for_mount(dir_other.path()).unwrap();
        assert_eq!(other.ballast_dir, dir_other.path().join(BALLAST_SUBDIR));
    }

    #[test]
    fn discover_skips_readonly_volumes() {
        let dir_data = tempfile::tempdir().unwrap();

        let mounts = vec![MountPoint {
            path: dir_data.path().to_path_buf(),
            device: "/dev/sda1".to_string(),
            fs_type: "ext4".to_string(),
            is_ram_backed: false,
        }];
        let stats = HashMap::from([(
            dir_data.path().to_path_buf(),
            FsStats {
                total_bytes: 100_000_000_000,
                free_bytes: 50_000_000_000,
                available_bytes: 50_000_000_000,
                fs_type: "ext4".to_string(),
                mount_point: dir_data.path().to_path_buf(),
                is_readonly: true, // <-- read-only
            },
        )]);
        let platform = MockPlatform::new(
            mounts,
            stats,
            MemoryInfo {
                total_bytes: 32_000_000_000,
                available_bytes: 16_000_000_000,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        );

        let watched = vec![dir_data.path().to_path_buf()];
        let config = tiny_ballast_config();

        let coordinator = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        assert_eq!(coordinator.pool_count(), 0);
        let inv = coordinator.inventory();
        assert_eq!(inv.len(), 1);
        assert!(inv[0].skipped);
        assert!(
            inv[0]
                .skip_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("read-only"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn configured_directory_alias_does_not_double_count_managed_reserve() {
        let mount = tempfile::tempdir().unwrap();
        let original = mount.path().join(BALLAST_SUBDIR);
        let mut manager =
            BallastManager::new_unfloored(original.clone(), tiny_ballast_config()).unwrap();
        manager.provision(None).unwrap();
        let alias = mount.path().join("alias");
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &tiny_ballast_config(),
            &[mount.path().to_path_buf()],
            &platform,
            Some(&alias),
        )
        .unwrap();
        let pool = coordinator.pool_for_mount(mount.path()).unwrap();
        assert_eq!(pool.available_count(), 3);
        assert!(pool.stranded_files().is_empty());
        let observed = BallastPoolCoordinator::inventory_for_config(
            &tiny_ballast_config(),
            &[mount.path().to_path_buf()],
            &platform,
            Some(&alias),
        )
        .unwrap();
        assert_eq!(observed[0].files_available, 3);
    }

    #[cfg(unix)]
    #[test]
    fn configured_alias_to_a_non_default_reserve_binds_for_planning_and_observation() {
        // The alias names a reserve away from the default `.sbh/ballast`, so
        // ignoring the configured directory cannot pass by falling back to
        // the default. The mount is canonical so the alias target lies inside
        // it on macOS too (`/var` is a link to `/private/var`).
        let mount = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(mount.path()).unwrap();
        let reserve = root.join("reserve");
        BallastManager::new_unfloored(reserve.clone(), tiny_ballast_config())
            .unwrap()
            .provision(None)
            .unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&reserve, &alias).unwrap();
        assert_eq!(resolve_configured_pool_alias(&alias), reserve);
        assert_eq!(resolve_configured_pool_alias(&reserve), reserve);
        let dangling = root.join("dangling");
        std::os::unix::fs::symlink(root.join("absent"), &dangling).unwrap();
        assert_eq!(resolve_configured_pool_alias(&dangling), dangling);

        let platform = MockPlatform::new(
            vec![mock_mount(&root, "/dev/sda1")],
            HashMap::from([(root.clone(), mock_stats(&root, false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &tiny_ballast_config(),
            std::slice::from_ref(&root),
            &platform,
            Some(&alias),
        )
        .unwrap();
        let pool = coordinator.pool_for_mount(&root).unwrap();
        assert_eq!(pool.available_count(), 3);
        assert!(pool.stranded_files().is_empty());
        // The CLI's read-only observation sees the same reserve once bound.
        let observed = crate::ballast::manager::BallastAvailability::observe(
            &resolve_configured_pool_alias(&alias),
            &tiny_ballast_config(),
        );
        assert_eq!(observed.available_count, 3);
    }

    #[cfg(unix)]
    #[test]
    fn retired_release_progress_survives_failure_to_open_the_managed_pool_lock() {
        let mount = tempfile::tempdir().unwrap();
        let retired = mount.path().join(BALLAST_SUBDIR);
        let configured = mount.path().join("active");
        for dir in [&retired, &configured] {
            BallastManager::new_unfloored(dir.clone(), tiny_ballast_config())
                .unwrap()
                .provision(None)
                .unwrap();
        }
        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let mut coordinator = BallastPoolCoordinator::discover_with_configured_dir(
            &tiny_ballast_config(),
            &[mount.path().to_path_buf()],
            &platform,
            Some(&configured),
        )
        .unwrap();
        fs::remove_file(configured.join(".lock")).unwrap();
        fs::create_dir(configured.join(".lock")).unwrap();
        let report = coordinator
            .release_for_mount(mount.path(), 4)
            .unwrap()
            .unwrap();
        assert_eq!(report.files_released, 3);
        assert_eq!(
            report.bytes_freed,
            3 * tiny_ballast_config().file_size_bytes
        );
        assert!(!report.errors.is_empty());
        assert!(
            report
                .released
                .iter()
                .all(|(path, _)| path.starts_with(fs::canonicalize(&retired).unwrap()))
        );
        assert!(configured.join("SBH_BALLAST_FILE_00001.dat").exists());
    }

    #[test]
    fn legacy_binding_must_be_writable_and_on_the_same_device() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(first.path(), second.path());
        let mounts = platform.mount_points().unwrap();
        let aliases = HashMap::new();
        assert!(same_pool_filesystem(
            first.path(),
            first.path(),
            &aliases,
            &platform,
            &mounts
        ));
        assert!(!same_pool_filesystem(
            second.path(),
            first.path(),
            &aliases,
            &platform,
            &mounts
        ));
        assert!(!same_pool_filesystem(
            Path::new("/unknown"),
            first.path(),
            &aliases,
            &platform,
            &mounts
        ));
    }

    #[test]
    fn reserve_bands_use_authoritative_bytes_and_an_exact_quarter_boundary() {
        use BallastReserveState::{Critical, Depleted, Exhausted, Healthy, Unconfigured, Unknown};

        for (configured, present, authoritative, expected) in [
            (0, 0, true, Unconfigured),
            (0, 100, false, Unconfigured),
            (100, 0, false, Unknown),
            (100, 100, false, Unknown),
            (100, 0, true, Exhausted),
            (100, 1, true, Critical),
            (100, 25, true, Critical),
            (100, 26, true, Depleted),
            (100, 99, true, Depleted),
            (100, 100, true, Healthy),
            (100, 101, true, Healthy),
            (u64::MAX, u64::MAX / 4, true, Critical),
            (u64::MAX, u64::MAX / 4 + 1, true, Depleted),
            (u64::MAX, u64::MAX, true, Healthy),
        ] {
            assert_eq!(
                BallastReserveState::classify(configured, present, authoritative),
                expected,
                "configured={configured} present={present} authoritative={authoritative}",
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn reserve_snapshot_round_trips_native_paths_without_breaking_state_writes() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mount_point = PathBuf::from(OsString::from_vec(b"/volume-\xff".to_vec()));
        let snapshot = BallastReserveSnapshot {
            observed_at: "2026-11-12T12:00:00Z".into(),
            ballast_dir: mount_point.join(".sbh/ballast"),
            mount_point,
            files_available: 0,
            files_total: 10,
            releasable_bytes: 0,
            configured_bytes: 10 * 8192,
            state: BallastReserveState::Unknown,
            inventory_authoritative: false,
            unreadable_count: 1,
            headroom: None,
            headroom_error: None,
            refill_blockers: vec![BallastRefillBlocker::InventoryUnreadable],
            refill_in_progress: false,
        };
        let encoded = serde_json::to_value(&snapshot).unwrap();
        assert!(encoded["mount_point"]["unix_bytes"].is_array());
        assert!(encoded["ballast_dir"]["unix_bytes"].is_array());
        let decoded: BallastReserveSnapshot = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn reserve_observation_tracks_releases_recovery_and_restart_on_each_volume() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let platform = mock_platform_two_volumes(first.path(), second.path());
        let watched = vec![first.path().to_path_buf(), second.path().to_path_buf()];
        let config = BallastConfig {
            file_count: 4,
            ..tiny_ballast_config()
        };
        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        coordinator.set_provision_floor(0.0);
        assert_eq!(
            coordinator
                .provision_all(&platform)
                .unwrap()
                .total_files_created(),
            8,
        );
        let observe = |coordinator: &BallastPoolCoordinator| {
            coordinator.accept_reserve_observation(
                coordinator.prepare_reserve_observation().run(&platform),
            )
        };
        let snapshots = observe(&coordinator);
        assert_eq!(snapshots.len(), 2);
        assert!(snapshots.iter().all(|snapshot| {
            snapshot.state == BallastReserveState::Healthy
                && snapshot.inventory_authoritative
                && snapshot.files_available == 4
        }));

        coordinator.release_for_mount(first.path(), 2).unwrap();
        let snapshots = observe(&coordinator);
        let first_snapshot = snapshots
            .iter()
            .find(|snapshot| snapshot.mount_point == first.path())
            .unwrap();
        assert_eq!(first_snapshot.state, BallastReserveState::Depleted);
        coordinator.release_for_mount(first.path(), 1).unwrap();
        let snapshots = observe(&coordinator);
        assert_eq!(
            snapshots
                .iter()
                .find(|snapshot| snapshot.mount_point == first.path())
                .unwrap()
                .state,
            BallastReserveState::Critical,
        );
        coordinator.release_for_mount(first.path(), 1).unwrap();

        // Read-only restart discovery has no release history, yet establishes
        // that the first pool is empty and the second still protects its mount.
        let mut restarted = BallastPoolCoordinator::discover(&config, &watched, &platform).unwrap();
        restarted.set_provision_floor(0.0);
        for _ in 0..3 {
            for snapshot in observe(&restarted) {
                let expected = if snapshot.mount_point == first.path() {
                    BallastReserveState::Exhausted
                } else {
                    BallastReserveState::Healthy
                };
                assert_eq!(snapshot.state, expected);
                assert!(snapshot.headroom.unwrap().can_allocate);
            }
        }
        for _ in 0..4 {
            assert_eq!(
                restarted
                    .replenish_for_mount(first.path(), None)
                    .unwrap()
                    .unwrap()
                    .files_created,
                1,
            );
        }
        assert!(
            observe(&restarted)
                .iter()
                .all(|snapshot| snapshot.state == BallastReserveState::Healthy)
        );
    }

    #[test]
    fn reserve_observation_is_read_only_unknown_for_unreadable_and_deduplicates_aliases() {
        let mount = tempfile::tempdir().unwrap();
        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let mut coordinator = BallastPoolCoordinator::discover(
            &tiny_ballast_config(),
            &[mount.path().to_path_buf()],
            &platform,
        )
        .unwrap();
        let pool_dir = coordinator
            .pool_for_mount(mount.path())
            .unwrap()
            .ballast_dir
            .clone();
        coordinator
            .aliases
            .insert(mount.path().join("alias"), mount.path().to_path_buf());
        let snapshots = coordinator
            .accept_reserve_observation(coordinator.prepare_reserve_observation().run(&platform));
        assert_eq!(snapshots.len(), 1, "one observation per physical pool");
        assert_eq!(snapshots[0].state, BallastReserveState::Exhausted);
        assert!(
            !pool_dir.exists(),
            "observation does not create a missing pool"
        );
        std::fs::create_dir_all(pool_dir.parent().unwrap()).unwrap();
        // A regular file at the directory path deterministically makes the
        // inventory unreadable, including when the test runner is root.
        std::fs::write(&pool_dir, b"not a ballast directory").unwrap();
        let snapshots = coordinator
            .accept_reserve_observation(coordinator.prepare_reserve_observation().run(&platform));
        assert_eq!(snapshots[0].state, BallastReserveState::Unknown);
        assert!(!snapshots[0].inventory_authoritative);
        assert!(snapshots[0].unreadable_count > 0);
        assert_eq!(std::fs::read(pool_dir).unwrap(), b"not a ballast directory");
        assert!(
            !snapshots[0]
                .summary()
                .contains("no ballast reserve remains")
        );
    }

    #[test]
    fn reserve_on_a_newly_readonly_filesystem_is_observed_but_not_claimed_releasable() {
        let mount = tempfile::tempdir().unwrap();
        let platform = |readonly| {
            MockPlatform::new(
                vec![mock_mount(mount.path(), "/dev/sda1")],
                HashMap::from([(
                    mount.path().to_path_buf(),
                    mock_stats(mount.path(), readonly),
                )]),
                mock_memory(),
                PlatformPaths::default(),
            )
        };
        let writable = platform(false);
        let mut coordinator = BallastPoolCoordinator::discover(
            &tiny_ballast_config(),
            &[mount.path().to_path_buf()],
            &writable,
        )
        .unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&writable).unwrap();
        let snapshots = coordinator.accept_reserve_observation(
            coordinator
                .prepare_reserve_observation()
                .run(&platform(true)),
        );
        assert_eq!(snapshots.len(), 1);
        let snapshot = &snapshots[0];
        assert_eq!(snapshot.state, BallastReserveState::Unknown);
        assert!(!snapshot.inventory_authoritative);
        assert_eq!(
            snapshot.unreadable_count, 0,
            "inventory itself was readable"
        );
        assert!(snapshot.releasable_bytes > 0);
        assert!(snapshot.headroom.is_none());
        assert!(
            snapshot
                .refill_blockers
                .contains(&BallastRefillBlocker::ReadOnlyFilesystem)
        );
        let summary = snapshot.summary();
        assert!(summary.contains("bytes observed"));
        assert!(summary.contains("filesystem is read-only"));
        assert!(!summary.contains("bytes releasable"));
        assert!(!summary.contains("no ballast reserve remains"));

        // A zero target is Unconfigured even when surplus files remain, but
        // absent authority must still qualify those bytes as only observed.
        let mut unconfigured = snapshot.clone();
        unconfigured.configured_bytes = 0;
        unconfigured.files_total = 0;
        unconfigured.state = BallastReserveState::classify(0, unconfigured.releasable_bytes, false);
        assert_eq!(unconfigured.state, BallastReserveState::Unconfigured);
        assert!(unconfigured.summary().contains("bytes observed"));
        assert!(!unconfigured.summary().contains("bytes releasable"));
    }

    #[test]
    fn stale_reserve_observation_cannot_survive_release_or_configuration_change() {
        let mount = tempfile::tempdir().unwrap();
        let platform = MockPlatform::new(
            vec![mock_mount(mount.path(), "/dev/sda1")],
            HashMap::from([(mount.path().to_path_buf(), mock_stats(mount.path(), false))]),
            mock_memory(),
            PlatformPaths::default(),
        );
        let config = tiny_ballast_config();
        let mut coordinator =
            BallastPoolCoordinator::discover(&config, &[mount.path().to_path_buf()], &platform)
                .unwrap();
        coordinator.set_provision_floor(0.0);
        coordinator.provision_all(&platform).unwrap();
        let seeds = coordinator.reserve_observation_seeds();
        assert_eq!(seeds.len(), 1);
        assert!(
            coordinator
                .pool_for_mount(mount.path())
                .unwrap()
                .available_count()
                > 0
        );
        assert_eq!(seeds[0].state, BallastReserveState::Unknown);
        assert!(!seeds[0].inventory_authoritative);
        assert!(seeds[0].observed_at.is_empty());
        assert_eq!(seeds[0].releasable_bytes, 0);
        assert_eq!(seeds[0].files_available, 0);
        let prior = coordinator.prepare_reserve_observation().run(&platform);
        coordinator
            .release_for_mount(mount.path(), usize::MAX)
            .unwrap();
        assert!(coordinator.accept_reserve_observation(prior).is_empty());
        let prior = coordinator.prepare_reserve_observation().run(&platform);
        coordinator.set_provision_floor(15.0);
        assert!(coordinator.accept_reserve_observation(prior).is_empty());
        let prior = coordinator.prepare_reserve_observation().run(&platform);
        coordinator.update_config(&config);
        assert!(coordinator.accept_reserve_observation(prior).is_empty());
        let inventory = coordinator.inventory();
        assert_eq!(
            BallastReserveSnapshot::from_inventory(&inventory[0]).state,
            BallastReserveState::Unknown,
            "cached actuator inventory cannot establish current reserve availability",
        );
    }
}
