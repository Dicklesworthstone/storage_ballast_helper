//! Deletion executor: circuit-breaker-guarded recursive removal with dry-run support.
//!
//! Pipeline: scored candidates -> sort by score desc -> safety pre-flight
//! -> delete batch -> log results -> re-check pressure -> decide continue/stop.
//!
//! Safety pre-flight checks before each deletion:
//! 1. Path still exists (may have been cleaned by another process)
//! 2. Path is not currently open by any process (Linux: /proc/*/fd; macOS: PAL/libproc)
//! 3. Parent directory is writable
//! 4. Candidate does not contain Git metadata or tracked repository content
//! 5. Directory is not a Cargo source root misclassified as a target artifact
//! 6. Candidate identity still matches the object observed by the scanner
//! 7. Candidate is not covered by a kernel-held active-target lease
//! 8. Scoring vetoes, decision eligibility, and numeric evidence are still valid
//! 9. The configured scanner root permits reclamation under the live source-root policy
//!
//! Quarantine is a recoverability requirement, not a best-effort hint: a failed
//! quarantine never falls through to irreversible removal.
//!
//! Circuit breaker: `circuit_breaker_threshold` consecutive failures (see
//! `DeletionConfig::default`) halt the batch; the daemon retries next cycle.

#![allow(missing_docs)]
#![allow(clippy::cast_precision_loss)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

use crate::core::errors::{Result, SbhError};
use crate::logger::dual::{ActivityEvent, ActivityLoggerHandle};
use crate::logger::jsonl::ScoreFactorsRecord;
use crate::platform::pal::Platform;
use crate::platform::sacred_catalog::cross_platform_sacred_paths;
use crate::platform::types::SacredPath;
use crate::scanner::active_lease;
use crate::scanner::installed_programs;
use crate::scanner::patterns::{
    ArtifactCategory, ArtifactClassification, StructuralSignals,
    is_obvious_build_artifact_basename_given,
};
use crate::scanner::planner::{hard_veto, rejected_observations};
use crate::scanner::protection::{self, StowawayScanConfig};
use crate::scanner::quarantine::{self, QuarantineStore, QuarantineUnavailable};
use crate::scanner::scoring::{self, CandidacyScore, DecisionAction, ScoreFactors};
use crate::scanner::source_roots::SourceRootPolicy;
use crate::scanner::walker;

mod cargo_cache;
mod eligibility;
pub(crate) use cargo_cache::{managed_checkout_deadline, managed_checkout_marker};
mod incremental;
#[cfg(test)]
mod source_root_tests;

// ──────────────────── configuration ────────────────────

/// What `execute` does to an approved candidate (Layer 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeletionMode {
    /// Remove for good.
    #[default]
    Unlink,
    /// Rename into `<root>/.sbh/quarantine/<decision-id>/` on the same
    /// filesystem, restorable with `sbh undo`. If quarantine is unavailable,
    /// fail without unlinking the candidate. Irreversible removal requires
    /// an explicit `Unlink` plan or executor.
    Quarantine,
}

/// Configuration for the deletion executor.
#[derive(Debug, Clone)]
// Independent operator toggles on a config struct, not an encoded state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct DeletionConfig {
    /// Maximum candidates to delete in one batch before re-checking pressure.
    pub max_batch_size: usize,
    /// Whether to skip actual deletion (log what would be deleted).
    pub dry_run: bool,
    /// Minimum score threshold for deletion eligibility.
    pub min_score: f64,
    /// Number of consecutive failures before circuit breaker trips.
    pub circuit_breaker_threshold: u32,
    /// Cooldown duration after circuit breaker trips.
    pub circuit_breaker_cooldown: Duration,
    /// Whether to check platform open-file evidence before deleting.
    pub check_open_files: bool,
    /// Cumulative caller time allowed for fresh process-reference evidence in
    /// one requested batch, shared by admission, mutation renewals and accepted
    /// interactive items. Human confirmation and actual removals do not spend
    /// this allowance. Exhaustion retains the remaining candidates.
    pub reference_time_budget: Duration,
    /// Whether deletion candidates must carry a scanner-observed filesystem identity.
    pub require_identity: bool,
    /// Emergency escalation: also plan candidates whose decision-theoretic
    /// outcome is `Review` (score cleared `min_score`, no veto, but the
    /// keep-vs-delete loss margin was too ambiguous for automatic deletion).
    ///
    /// Normal `clean`/daemon runs keep this `false`: `Review` means "a human
    /// should look". `sbh emergency` sets it `true` — on a critically full disk
    /// the operator IS looking (interactive confirm or explicit `--yes`), and a
    /// corpus that is 100% `Review` must not make the last line of defence a
    /// no-op (#18). Every hard safety rail still applies: vetoes, sacred paths,
    /// `.sbh-protect` markers, and all pre-flight checks (`.git`, Cargo
    /// manifests, source-tree heuristics, open files, active leases).
    pub include_review: bool,
    /// Sacred-path catalog for the pre-flight containment check: a candidate
    /// that matches one of these, or that contains a sacred marker within
    /// `stowaway_scan.max_depth` levels (`.beads/`, `*.db`, `.sbh-protect`,
    /// operator `protected_paths` globs), is skipped with
    /// [`SkipReason::SacredStowaway`].
    ///
    /// Defaults to the cross-platform catalog so an executor built from
    /// `Default` still refuses the markers every route must honor; the daemon
    /// and CLI extend it with the platform catalog and operator patterns.
    pub sacred_paths: Vec<SacredPath>,
    /// Excluded paths, checked again before mutation. A candidate containing
    /// an excluded descendant is refused as well as candidates beneath one.
    /// Aliases are resolved afresh so queued plans cannot retain stale scope.
    pub excluded_paths: Vec<PathBuf>,
    /// Bounds for the pre-flight containment sub-walk. A walk that exhausts
    /// its budget before proving the subtree marker-free fails closed.
    pub stowaway_scan: StowawayScanConfig,
    /// Layer 7: what `execute` does by default; a plan may carry its own mode.
    pub mode: DeletionMode,
    /// How long a quarantined entry is held before it may be removed.
    pub quarantine_ttl: Duration,
    /// The scan roots whose `.sbh/quarantine` receives candidates beneath
    /// them (longest prefix wins); a candidate under none of them is
    /// quarantined under its mount point.
    pub quarantine_roots: Vec<PathBuf>,
    /// Root-level reclamation policy shared with startup/reload and scanner
    /// admission. Cloning this config shares live policy, not a stale snapshot.
    /// Install every configured scanner root, including roots excluded from
    /// the current scan pass. This can only veto; opt-in never bypasses the
    /// candidate checks. Ballast operations do not use this executor.
    pub source_roots: SourceRootPolicy,
}

impl Default for DeletionConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 10,
            dry_run: false,
            min_score: 0.5,
            circuit_breaker_threshold: 5,
            circuit_breaker_cooldown: Duration::from_secs(30),
            check_open_files: true,
            // A native survey can require descriptor/build, fresh build-scope,
            // executable and mapping phases, each with a 30-second allowance.
            // Bound their aggregate without reverting to the old 5-second
            // limit that prevented useful work under background CPU quotas.
            reference_time_budget: crate::platform::types::OPEN_FILES_SCAN_BUDGET * 4,
            require_identity: false,
            include_review: false,
            sacred_paths: cross_platform_sacred_paths().to_vec(),
            excluded_paths: Vec::new(),
            stowaway_scan: StowawayScanConfig::default(),
            mode: DeletionMode::Unlink,
            quarantine_ttl: Duration::from_secs(quarantine::DEFAULT_TTL_HOURS * 3600),
            quarantine_roots: Vec::new(),
            source_roots: SourceRootPolicy::default(),
        }
    }
}

// ──────────────────── report types ────────────────────

/// Plan produced before deletion begins.
#[derive(Debug, Clone)]
pub struct DeletionPlan {
    pub candidates: Vec<CandidacyScore>,
    pub total_reclaimable_bytes: u64,
    pub estimated_items: usize,
    /// What executing this plan does to each candidate.
    pub mode: DeletionMode,
    /// Candidates `plan()` refused at admission, with the reason. `execute`
    /// records each as a skip and backs it off, so a refusal is attributed
    /// in the report and the scanner index instead of being dropped silently
    /// and re-proposed every cycle.
    pub refused: Vec<(CandidacyScore, SkipReason)>,
}

impl DeletionPlan {
    /// A public plan can contain unfiltered observations, including vetoes
    /// after the batch limit and alias evidence in the refused list. Resolve
    /// the whole graph before the first prompt, process survey, or mutation.
    /// An empty mask means there was no supplied veto to propagate.
    fn scope_vetoes(&self) -> Vec<bool> {
        let observations = self
            .candidates
            .iter()
            .chain(self.refused.iter().map(|(candidate, _)| candidate));
        if self.candidates.is_empty() || !observations.clone().any(hard_veto) {
            return Vec::new();
        }
        rejected_observations(observations)
    }

    /// Refused candidates that must be backed off, by the same rule
    /// `execute` applies. A caller that skips `execute` because nothing was
    /// admitted still owes the scanner this feedback; otherwise the same
    /// refusals come back every pass.
    #[must_use]
    pub fn refusals_to_back_off(&self) -> Vec<&CandidacyScore> {
        self.refused
            .iter()
            .filter(|(_, reason)| should_backoff_skip(*reason))
            .map(|(candidate, _)| candidate)
            .collect()
    }

    /// Refusal counts by reason, most frequent first: `vetoed×7, below_threshold×2`.
    #[must_use]
    pub fn refusal_summary(&self) -> String {
        let mut counts: Vec<(&'static str, usize)> = Vec::new();
        for (_, reason) in &self.refused {
            match counts
                .iter_mut()
                .find(|(label, _)| *label == reason.as_str())
            {
                Some((_, n)) => *n += 1,
                None => counts.push((reason.as_str(), 1)),
            }
        }
        counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        counts
            .iter()
            .map(|(label, n)| format!("{label}\u{00d7}{n}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// How long a complete open-file sweep may supply positive vetoes to later
/// batches, measured from when it *started*.
///
/// A cached absence never authorizes a mutation. Reopening an existing file,
/// writing below existing subdirectories, or changing a process's cwd need
/// not change the candidate root's mtime. Any batch with an apparently idle
/// candidate therefore takes a fresh sweep. Reuse only saves work when the
/// old positive observations already require keeping every candidate.
pub const OPEN_SWEEP_REUSE_WINDOW: Duration = Duration::from_secs(20);

#[cfg(target_os = "linux")]
struct OpenSweep {
    started: Instant,
    targets: Arc<Vec<PathBuf>>,
}

/// Reuse is deny-only: every candidate must have a positive observation.
/// Pin those vetoes to the caller's original spellings as well as resolved
/// paths, so a parent alias changing later cannot turn a refusal into an
/// authorization based on stale negative evidence.
#[cfg(target_os = "linux")]
fn cached_open_vetoes(sweep: &OpenSweep, roots: &[PathBuf]) -> Option<HashSet<PathBuf>> {
    if sweep.started.elapsed() >= OPEN_SWEEP_REUSE_WINDOW {
        return None;
    }
    let mut paths = walker::open_path_ancestors_for_roots(&sweep.targets, roots);
    if !roots
        .iter()
        .all(|root| walker::is_path_open_by_ancestor(root, &paths))
    {
        return None;
    }
    paths.extend(roots.iter().cloned());
    Some(paths)
}

/// The last complete sweep; one executor thread uses it per process.
#[cfg(target_os = "linux")]
static LAST_OPEN_SWEEP: std::sync::Mutex<Option<OpenSweep>> = std::sync::Mutex::new(None);

/// Open paths for a batch over `roots`. A batch that could mutate gets a
/// fresh descriptor sweep; cached positives may only keep the entire batch.
/// Build-scope discovery remains fresh even when all descriptors are vetoes.
#[cfg(target_os = "linux")]
fn open_paths_for_batch(
    roots: &[PathBuf],
    continue_scan: &dyn Fn() -> bool,
) -> (HashSet<PathBuf>, bool) {
    if !continue_scan() {
        return (HashSet::new(), false);
    }
    let lock = || {
        LAST_OPEN_SWEEP
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    let reusable = lock().as_ref().and_then(|sweep| {
        cached_open_vetoes(sweep, roots).map(|vetoes| (Arc::clone(&sweep.targets), vetoes))
    });
    if let Some((targets, vetoes)) = reusable {
        let (mut paths, complete) =
            walker::checked_open_path_ancestors_for_roots(&targets, true, roots);
        paths.extend(vetoes);
        return (paths, complete);
    }
    let started = Instant::now();
    let (targets, complete) = walker::collect_open_file_targets_linux();
    if !continue_scan() {
        return (HashSet::new(), false);
    }
    let targets = Arc::new(targets);
    *lock() = complete.then(|| OpenSweep {
        started,
        targets: Arc::clone(&targets),
    });
    walker::checked_open_path_ancestors_for_roots(&targets, complete, roots)
}

/// Summary after a deletion batch completes.
#[derive(Debug, Clone)]
pub struct DeletionReport {
    /// Paths actually removed from the filesystem.
    pub items_deleted: usize,
    pub items_failed: usize,
    pub items_skipped: usize,
    /// Paths that passed all safety checks and would have been removed in dry-run mode.
    pub items_would_delete: usize,
    /// Sum of the removed candidates' sizes as the scanner estimated them
    /// (a lower bound where a size probe was truncated).
    pub bytes_freed: u64,
    /// Free space the filesystem actually gained across the unlinks, each
    /// measured (`statvfs` on the parent) just before and after its removal.
    /// Concurrent writers make it approximate, and on APFS a local snapshot
    /// holding the blocks correctly shows 0. `None` when any removal could
    /// not be measured, so a partial sum never poses as the whole.
    pub bytes_freed_observed: Option<u64>,
    /// The part of `bytes_freed` on filesystems that return an unlinked
    /// file's blocks only at their next commit (ext4 ~5 s, btrfs ~30 s), so
    /// the delta measured right after the unlink reads ~0 (bd-oj33).
    pub bytes_freed_at_commit: u64,
    /// The measured delta for those same removals (logging only).
    pub bytes_freed_at_commit_observed: u64,
    /// Some of those removals were on btrfs, where extents a snapshot or
    /// reflink shares free nothing: their estimate is only an upper bound.
    pub freed_at_commit_on_btrfs: bool,
    /// Bytes that would have been reclaimed in dry-run mode.
    pub bytes_would_free: u64,
    pub duration: Duration,
    pub errors: Vec<DeletionError>,
    pub dry_run: bool,
    pub circuit_breaker_tripped: bool,
    pub deleted_paths: Vec<PathBuf>,
    /// A live gate stopped recursive removal after at least one successful
    /// native unlink. These paths are a subset of `items_skipped`; their
    /// remaining contents survive, and no whole-candidate size is credited.
    pub interrupted_paths: Vec<PathBuf>,
    /// Paths skipped specifically because the executor cannot write to the
    /// parent directory. Almost always indicates a misconfigured systemd
    /// unit (`ProtectSystem=strict` + `ReadWritePaths=` whitelist that
    /// excludes the path). The daemon uses this list to emit a single
    /// actionable warning per batch instead of per-skip log noise.
    pub not_writable_paths: Vec<PathBuf>,
    /// Candidates that failed a safety/preflight/delete check and should be
    /// cooled down before retrying with identical evidence.
    pub backoff_candidates: Vec<CandidacyScore>,
    /// Histogram of *why* candidates were skipped, keyed by
    /// [`SkipReason::as_str`]. Sums to `items_skipped`.
    ///
    /// Without this, a run that finds N candidates and skips all N reports an
    /// unexplained `items_skipped: N`, which is indistinguishable from a bug
    /// even when every skip was a deliberate safety refusal. `BTreeMap` keeps
    /// JSON key order deterministic for golden-output tests.
    pub skipped_by_reason: BTreeMap<&'static str, usize>,
    /// Pre-flight sacred containment walks performed in this batch and their
    /// total wall time, so the cost of that rail is visible per batch.
    pub sacred_scans: usize,
    pub sacred_scan_ms: u64,
    /// Candidates whose filesystem answered EROFS: the mount needs recovery,
    /// not a retry. Disjoint from `not_writable_paths` (permission/sandbox).
    pub read_only_paths: Vec<PathBuf>,
    /// Candidates whose *deletion* failed with ENOSPC (no room for the
    /// metadata the removal needs): the mount needs recovery.
    pub no_space_paths: Vec<PathBuf>,
    /// Native filesystem incidents, captured before receipts, logging or work
    /// on another candidate. Their original timestamps survive batch delivery.
    pub recovery_incidents: Vec<DeletionRecoveryIncident>,
    /// Of `items_deleted`, how many went into quarantine (bytes held, not
    /// freed: see `bytes_quarantined`).
    pub items_quarantined: usize,
    pub bytes_quarantined: u64,
    /// Quarantine-mode mutation attempts that failed without falling back
    /// to irreversible removal. These also contribute to `items_failed`.
    pub quarantine_unavailable: usize,
}

impl DeletionReport {
    /// Paths whose mount should enter recovery: read-only or metadata-exhausted.
    pub fn recovery_paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.read_only_paths
            .iter()
            .chain(self.no_space_paths.iter())
    }

    /// The freed bytes to report, and how they are known: the measured gain
    /// where the filesystem frees blocks at once, the scanner's estimate
    /// where it frees them at commit or a removal went unmeasured (bd-oj33).
    /// Reporting only; no control decision reads it.
    #[must_use]
    pub fn reported_freed(&self) -> (u64, FreedBasis) {
        let estimated_now = self.bytes_freed.saturating_sub(self.bytes_freed_at_commit);
        let observed_now = self
            .bytes_freed_observed
            .map(|observed| observed.saturating_sub(self.bytes_freed_at_commit_observed));
        let bytes = observed_now
            .unwrap_or(estimated_now)
            .saturating_add(self.bytes_freed_at_commit);
        let basis = if self.freed_at_commit_on_btrfs {
            FreedBasis::EstimatedUpperBound
        } else if self.bytes_freed_at_commit > 0 || observed_now.is_none() {
            FreedBasis::Estimated
        } else {
            FreedBasis::Observed
        };
        (bytes, basis)
    }
}

/// How a reported freed-bytes figure is known (bd-oj33).
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    serde::Serialize,
    serde::Deserialize,
)]
pub enum FreedBasis {
    /// The free space measured around each removal.
    #[default]
    #[serde(rename = "observed")]
    Observed,
    /// The removed trees' allocated size: the filesystem returns blocks only
    /// at its next commit (ext4), or a removal was not measured.
    #[serde(rename = "estimated_allocated")]
    Estimated,
    /// The allocated size on btrfs, an upper bound: extents a snapshot or
    /// reflink shares free nothing.
    #[serde(rename = "estimated_upper_bound")]
    EstimatedUpperBound,
}

impl FreedBasis {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Estimated => "estimated_allocated",
            Self::EstimatedUpperBound => "estimated_upper_bound",
        }
    }

    /// The basis of a total over several figures: the weakest of them.
    #[must_use]
    pub fn combine(self, other: Self) -> Self {
        self.max(other)
    }

    /// `2.0 GB freed`, `~2.0 GB freed, estimated` or `up to 2.0 GB freed,
    /// estimated`, so an estimate never reads as a measurement.
    #[must_use]
    pub fn freed_phrase(self, bytes: u64) -> String {
        #[allow(clippy::cast_precision_loss)]
        let gb = bytes as f64 / 1_073_741_824.0;
        let amount = if gb < 0.1 {
            format!("{:.1} MB", gb * 1024.0)
        } else {
            format!("{gb:.1} GB")
        };
        match self {
            Self::Observed => format!("{amount} freed"),
            Self::Estimated => format!("~{amount} freed, estimated"),
            Self::EstimatedUpperBound => format!("up to {amount} freed, estimated"),
        }
    }
}

/// Filesystems that return an unlinked file's blocks only at their next
/// journal or transaction commit, so free space read right after an unlink
/// has not grown yet (bd-oj33).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum CommitFreeing {
    Ext4,
    Btrfs,
}

/// How the filesystem holding `path` frees blocks, from its parent's
/// `statfs` magic. `None` when it frees them at once or cannot be read.
#[cfg(target_os = "linux")]
fn commit_freeing_beside(path: &Path) -> Option<CommitFreeing> {
    const EXT4_SUPER_MAGIC: u32 = 0xEF53;
    const BTRFS_SUPER_MAGIC: u32 = 0x9123_683E;
    let f_type = rustix::fs::statfs(path.parent()?).ok()?.f_type;
    // The field is signed and word-sized on most targets; the magic is 32 bits.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let magic = f_type as u32;
    match magic {
        EXT4_SUPER_MAGIC => Some(CommitFreeing::Ext4),
        BTRFS_SUPER_MAGIC => Some(CommitFreeing::Btrfs),
        _ => None,
    }
}

#[cfg(not(target_os = "linux"))]
const fn commit_freeing_beside(_path: &Path) -> Option<CommitFreeing> {
    None
}

/// Per-batch bookkeeping for the pre-flight sacred containment check.
#[derive(Debug, Default)]
struct SacredScanStats {
    walks: usize,
    elapsed: Duration,
    /// Sacred paths matched earlier in this batch. A later candidate that
    /// contains one of them is refused without another walk.
    matched: Vec<PathBuf>,
}

impl SacredScanStats {
    /// Whether `path` is, or contains, a sacred path under `config`'s catalog
    /// and walk budget. Unreadable or budget-exhausted subtrees count as
    /// sacred (fail-closed).
    fn contains_sacred(&mut self, path: &Path, config: &DeletionConfig) -> bool {
        // Matched paths are stored normalized (resolve_absolute_path maps
        // /var -> /private/var on macOS), so the containment reuse must
        // compare normalized-to-normalized; otherwise the reuse silently
        // misses and every nested candidate pays its own walk.
        let path = &crate::core::paths::resolve_absolute_path(path);
        if self.matched.iter().any(|matched| matched.starts_with(path)) {
            return true;
        }
        let started = Instant::now();
        self.walks += 1;
        let verdict = match protection::find_sacred_overlaps_with_config(
            path,
            &config.sacred_paths,
            config.stowaway_scan,
        ) {
            Ok(overlaps) => {
                let found = !overlaps.is_empty();
                self.matched
                    .extend(overlaps.into_iter().map(|overlap| overlap.matched_path));
                found
            }
            Err(_) => true,
        };
        self.elapsed += started.elapsed();
        verdict
    }
}

impl DeletionReport {
    /// Record one skip against its reason, keeping `items_skipped` and the
    /// histogram in lockstep so they can never disagree.
    fn record_skip(&mut self, reason: SkipReason) {
        self.items_skipped += 1;
        *self.skipped_by_reason.entry(reason.as_str()).or_insert(0) += 1;
    }

    fn record_scope_veto(&mut self, candidate: &CandidacyScore) {
        self.record_skip(SkipReason::Vetoed);
        self.backoff_candidates.push(candidate.clone());
    }

    /// Accumulate disjoint executions from the same executor. Exhaustively
    /// destructure the report so a new accounting field cannot silently vanish
    /// from an interactive session. One unmeasured unlink makes the whole
    /// observed-byte total unknown, just as it does within a single batch.
    fn append(&mut self, other: Self) {
        let Self {
            items_deleted,
            items_failed,
            items_skipped,
            items_would_delete,
            bytes_freed,
            bytes_freed_observed,
            bytes_freed_at_commit,
            bytes_freed_at_commit_observed,
            freed_at_commit_on_btrfs,
            bytes_would_free,
            duration,
            errors,
            dry_run,
            circuit_breaker_tripped,
            deleted_paths,
            interrupted_paths,
            not_writable_paths,
            backoff_candidates,
            skipped_by_reason,
            sacred_scans,
            sacred_scan_ms,
            read_only_paths,
            no_space_paths,
            recovery_incidents,
            items_quarantined,
            bytes_quarantined,
            quarantine_unavailable,
        } = other;
        debug_assert_eq!(self.dry_run, dry_run);
        self.items_deleted = self.items_deleted.saturating_add(items_deleted);
        self.items_failed = self.items_failed.saturating_add(items_failed);
        self.items_skipped = self.items_skipped.saturating_add(items_skipped);
        self.items_would_delete = self.items_would_delete.saturating_add(items_would_delete);
        self.bytes_freed = self.bytes_freed.saturating_add(bytes_freed);
        self.bytes_freed_observed = self
            .bytes_freed_observed
            .zip(bytes_freed_observed)
            .map(|(left, right)| left.saturating_add(right));
        self.bytes_freed_at_commit = self
            .bytes_freed_at_commit
            .saturating_add(bytes_freed_at_commit);
        self.bytes_freed_at_commit_observed = self
            .bytes_freed_at_commit_observed
            .saturating_add(bytes_freed_at_commit_observed);
        self.freed_at_commit_on_btrfs |= freed_at_commit_on_btrfs;
        self.bytes_would_free = self.bytes_would_free.saturating_add(bytes_would_free);
        self.duration = self.duration.saturating_add(duration);
        self.errors.extend(errors);
        self.circuit_breaker_tripped |= circuit_breaker_tripped;
        self.deleted_paths.extend(deleted_paths);
        self.interrupted_paths.extend(interrupted_paths);
        self.not_writable_paths.extend(not_writable_paths);
        self.backoff_candidates.extend(backoff_candidates);
        for (reason, count) in skipped_by_reason {
            let total = self.skipped_by_reason.entry(reason).or_insert(0);
            *total = total.saturating_add(count);
        }
        self.sacred_scans = self.sacred_scans.saturating_add(sacred_scans);
        self.sacred_scan_ms = self.sacred_scan_ms.saturating_add(sacred_scan_ms);
        self.read_only_paths.extend(read_only_paths);
        self.no_space_paths.extend(no_space_paths);
        self.recovery_incidents.extend(recovery_incidents);
        self.items_quarantined = self.items_quarantined.saturating_add(items_quarantined);
        self.bytes_quarantined = self.bytes_quarantined.saturating_add(bytes_quarantined);
        self.quarantine_unavailable = self
            .quarantine_unavailable
            .saturating_add(quarantine_unavailable);
    }

    /// True when the executor had work queued but removed nothing at all.
    ///
    /// This is the signature of the "sbh looks broken" report: candidates were
    /// found, nothing was deleted, and no error was raised. It is frequently
    /// legitimate (everything was protected), but an operator staring at a full
    /// disk needs it called out either way.
    #[must_use]
    pub fn stalled(&self) -> bool {
        !self.dry_run
            && self.items_deleted == 0
            && self.interrupted_paths.is_empty()
            && self.bytes_freed == 0
            && (self.items_skipped > 0 || self.items_failed > 0)
    }

    /// The reason responsible for the most skips, if any.
    #[must_use]
    pub fn dominant_skip_reason(&self) -> Option<(&'static str, usize)> {
        self.skipped_by_reason
            .iter()
            .max_by_key(|(_, count)| **count)
            .map(|(reason, count)| (*reason, *count))
    }
}

/// A single deletion failure record.
#[derive(Debug, Clone)]
pub struct DeletionError {
    pub path: PathBuf,
    pub error: String,
    pub error_code: String,
    pub recoverable: bool,
}

/// Consent for one item in an interactive cleanup. Acceptance never bypasses
/// current pressure, identity, protection, lease or active-reference checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeletionConfirmation {
    /// Execute this candidate after refreshing every safety check.
    Accept,
    /// Retain this candidate and ask about the next one.
    Decline,
    /// Retain this candidate and every remaining item without further prompts.
    Stop,
}

/// A confirmation failure with the completed work preserved for reporting.
/// The unconfirmed candidate and all later candidates remain untouched.
#[derive(Debug)]
pub struct DeletionConfirmationError<E> {
    pub error: E,
    pub report: Box<DeletionReport>,
}

/// Reason a candidate was skipped during pre-flight checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The run stopped touching this candidate because the mount already has
    /// at least `--target-free` percent free. Not a refusal — a success.
    TargetFreeReached,
    PathGone,
    FileOpen,
    ContainsGit,
    NotWritable,
    Vetoed,
    BelowThreshold,
    Symlink,
    IdentityUnavailable,
    IdentityMismatch,
    ContainsCargoManifest,
    /// Path sits under a hardcoded source-tree location
    /// (`/data/projects/*`, `/home/*/projects/*`, `/Users/*/projects/*`) AND
    /// the candidate's basename does not match the obvious-build-artifact
    /// carve-out (`target`, `node_modules`, `__pycache__`, `.rch-target-*`, etc.).
    /// Also fires unconditionally for any path with a `.git` ancestor or that
    /// IS a `.git` directory.
    ///
    /// This is the carnage-prevention floor that overrides operator config.
    /// See `is_hardcoded_source_tree` and `is_obvious_build_artifact_basename`
    /// in this module for the exact predicates.
    HardcodedSourceTree,
    /// Directory contains source-code marker files (Cargo.toml, package.json,
    /// pyproject.toml, etc.) and so is treated as source code even if it lacks
    /// build-output markers. Catches synced source stubs that the cargo-only
    /// veto misses (root cause of the 2026-05-22 frankenterm crate deletions).
    LooksLikeSourceCode,
    /// Operator answered "no" (or quit) at an interactive prompt. Only ever
    /// produced by the interactive clean/emergency flows.
    UserDeclined,
    /// A build/test process holds an ephemeral kernel-backed lease on this
    /// candidate, an ancestor, or a contained target. The lease disappears with the
    /// process; unlike `.sbh-protect`, it is not permanent policy.
    ActiveLease,
    /// The candidate is, or contains within the bounded containment walk, a
    /// sacred path (`.beads/`, `*.db`, `.sbh-protect`, an operator
    /// `protected_paths` glob, ...), or the walk ran out of budget before it
    /// could prove the subtree marker-free (fail-closed). Checked at the
    /// executor so the daemon, `clean` and `emergency` share one rail
    /// regardless of what their scoring stage did.
    SacredStowaway,
    /// The filesystem holding the candidate is mounted read-only (EROFS from
    /// `access(2)` or `ST_RDONLY` from `statvfs`). Unlike [`Self::NotWritable`]
    /// this is not a permission or sandbox problem: nothing sbh does on that
    /// mount can succeed until it is remounted, so the daemon parks the mount
    /// in recovery instead of retrying.
    FilesystemReadOnly,
    /// Open file or process scan could not complete within the 5s deadline or
    /// 50,000 PID cap; the executor fails conservative (bd-rc-master-ajg1.10.2).
    OpenScanIncomplete,
    /// The category's live regret guard currently suspends deletion. This
    /// transient category decision must not create a per-path backoff.
    CategorySuspended,
    /// A configured root contains source without explicit authorization, could
    /// not be fully inspected, or was removed/retargeted after this candidate
    /// was queued. Root diagnostics identify the offending path/repository.
    SourceRootDenied,
    /// The daemon began shutting down mid-batch; the rest of the batch is
    /// left for the next run, with no per-path backoff.
    ShuttingDown,
    /// Live policy or dry-run settings no longer authorize a queued mutation.
    /// Resuming policy must not leave candidates in per-path backoff.
    PolicyChanged,
    /// Lossless compression has a bounded first chance on this filesystem.
    /// This live scheduling hold must not create a per-path refusal backoff.
    CompressionFirst,
    /// A target-driven cleanup cannot confirm the candidate filesystem's
    /// current capacity. Missing evidence must not authorize more removals.
    PressureUnavailable,
    /// The recursive repository/protection check could not inspect every
    /// directory entry, the mount table could not be read, or it is not known
    /// which programs are installed on this host. Missing evidence must not
    /// authorize either unlink or quarantine; a later pass may retry with a
    /// complete observation.
    ContainmentIncomplete,
    /// A standalone rustc cache can gain a new independently locked session.
    /// Whole-root quarantine cannot exclude that session; only guarded direct
    /// removal can honor the verified entry set. Never fall back to unlink.
    IncrementalQuarantineUnsupported,
    /// An earlier operation in this request found EROFS or ENOSPC on this
    /// filesystem. Further mutations wait for a new recovery observation.
    FilesystemRecovery,
    /// Reading other candidates used up the time one batch may spend on it.
    /// Nothing is known against this one, so it must not enter backoff: the
    /// slow candidates do, and leave it the next pass.
    BatchTimeSpent,
    /// Build output that changed after the scan, or has nothing beside it to be
    /// built from (`scoring::build_output_keep_reason`).
    BuildOutputNeeded,
    /// A link in a program folder, or a service, leads to a program in the
    /// candidate (`installed_programs`).
    InstalledProgram,
    /// Something is mounted on the candidate or in it (`mount_inside`).
    MountInside,
}

impl SkipReason {
    /// Every variant, in declaration order.
    ///
    /// Single source of truth for callers that must enumerate reasons — notably
    /// mapping a `skipped_by_reason` JSON key back to its prose. Previously this
    /// list was duplicated at each call site, so adding a variant silently left
    /// it unexplained. `all_covers_every_variant` guards completeness.
    pub const ALL: [Self; 31] = [
        Self::TargetFreeReached,
        Self::PathGone,
        Self::FileOpen,
        Self::ContainsGit,
        Self::NotWritable,
        Self::Vetoed,
        Self::BelowThreshold,
        Self::Symlink,
        Self::IdentityUnavailable,
        Self::IdentityMismatch,
        Self::ContainsCargoManifest,
        Self::HardcodedSourceTree,
        Self::LooksLikeSourceCode,
        Self::UserDeclined,
        Self::ActiveLease,
        Self::SacredStowaway,
        Self::FilesystemReadOnly,
        Self::OpenScanIncomplete,
        Self::CategorySuspended,
        Self::SourceRootDenied,
        Self::ShuttingDown,
        Self::PolicyChanged,
        Self::CompressionFirst,
        Self::PressureUnavailable,
        Self::ContainmentIncomplete,
        Self::IncrementalQuarantineUnsupported,
        Self::FilesystemRecovery,
        Self::BatchTimeSpent,
        Self::BuildOutputNeeded,
        Self::InstalledProgram,
        Self::MountInside,
    ];

    /// Resolve a `skipped_by_reason` key back to its variant.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == key)
    }

    /// Stable machine-readable key, used for `skipped_by_reason` histogram keys
    /// in JSON output. These are part of the robot-facing contract — renaming
    /// one is a breaking change for anything parsing `sbh clean --json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TargetFreeReached => "target_free_reached",
            Self::PathGone => "path_gone",
            Self::FileOpen => "file_open",
            Self::ContainsGit => "contains_git",
            Self::NotWritable => "not_writable",
            Self::Vetoed => "vetoed",
            Self::BelowThreshold => "below_threshold",
            Self::Symlink => "symlink",
            Self::IdentityUnavailable => "identity_unavailable",
            Self::IdentityMismatch => "identity_mismatch",
            Self::ContainsCargoManifest => "contains_cargo_manifest",
            Self::HardcodedSourceTree => "hardcoded_source_tree",
            Self::LooksLikeSourceCode => "looks_like_source_code",
            Self::UserDeclined => "user_declined",
            Self::ActiveLease => "active_lease",
            Self::SacredStowaway => "sacred_stowaway",
            Self::FilesystemReadOnly => "filesystem_read_only",
            Self::OpenScanIncomplete => "open_scan_incomplete",
            Self::CategorySuspended => "category_suspended",
            Self::SourceRootDenied => "source_root_denied",
            Self::ShuttingDown => "shutting_down",
            Self::PolicyChanged => "policy_changed",
            Self::CompressionFirst => "compression_first",
            Self::PressureUnavailable => "pressure_unavailable",
            Self::ContainmentIncomplete => "containment_incomplete",
            Self::IncrementalQuarantineUnsupported => "incremental_quarantine_unsupported",
            Self::FilesystemRecovery => "filesystem_recovery",
            Self::BatchTimeSpent => "batch_time_spent",
            Self::BuildOutputNeeded => "build_output_needed",
            Self::InstalledProgram => "installed_program",
            Self::MountInside => "mount_inside",
        }
    }

    /// One-line operator-facing explanation of why nothing was deleted.
    #[must_use]
    pub const fn explanation(self) -> &'static str {
        match self {
            Self::TargetFreeReached => "target free space already reached — stopped early",
            Self::PathGone => "path disappeared between scan and delete",
            Self::FileOpen => "a running process holds the path open",
            Self::ContainsGit => "contains Git metadata or tracked repository content",
            Self::NotWritable => {
                "parent directory not writable — usually a systemd ReadWritePaths= gap"
            }
            Self::Vetoed => {
                "candidate vetoed, suspended, ineligible, or carrying invalid decision evidence"
            }
            Self::BelowThreshold => "score below min_score, or score/threshold is invalid",
            Self::Symlink => "candidate is a symlink",
            Self::IdentityUnavailable => "filesystem identity could not be re-verified",
            Self::IdentityMismatch => "path now refers to a different inode than when scanned",
            Self::ContainsCargoManifest => "contains Cargo.toml without build-artifact markers",
            Self::HardcodedSourceTree => {
                "protected source tree (/data/projects, ~/projects) — carnage-prevention floor, \
                 cannot be disabled by config"
            }
            Self::LooksLikeSourceCode => "contains source-code marker files",
            Self::UserDeclined => "operator declined at the interactive prompt",
            Self::ActiveLease => "an active build/test process holds an ephemeral target lease",
            Self::SacredStowaway => {
                "is or contains a sacred path (.beads/, *.db, .sbh-protect, protected_paths), \
                 or the containment walk ran out of budget (fail-closed)"
            }
            Self::FilesystemReadOnly => {
                "filesystem is mounted read-only (EROFS) — remount or repair the volume; \
                 the daemon pauses deletions on it until a probe write succeeds"
            }
            Self::OpenScanIncomplete => {
                "open file or process scan incomplete (scan budget exceeded, or other users' \
                 processes cannot be inspected without root) — aborted batch for safety"
            }
            Self::CategorySuspended => "category deletion temporarily suspended after regrets",
            Self::SourceRootDenied => {
                "scanner root is blocked by source-tree policy; inspect doctor/status, narrow \
                 root_paths or explicitly authorize scanner.allow_source_tree_roots"
            }
            Self::ShuttingDown => "the daemon was shutting down — left for the next run",
            Self::PolicyChanged => "live policy or dry-run settings no longer permit changes",
            Self::CompressionFirst => "lossless compression is running before permanent cleanup",
            Self::PressureUnavailable => {
                "current filesystem capacity is unavailable — target-driven cleanup paused"
            }
            Self::ContainmentIncomplete => {
                "not everything that could keep it could be checked — retained for safety"
            }
            Self::IncrementalQuarantineUnsupported => {
                "standalone rustc incremental caches require guarded direct removal; \
                 quarantine retained the cache (review with clean --no-quarantine --dry-run)"
            }
            Self::FilesystemRecovery => {
                "an earlier operation found a read-only or metadata-exhausted filesystem — \
                 further removals on it are paused for recovery"
            }
            Self::BatchTimeSpent => {
                "reading other candidates used up this batch's time — left for the next pass"
            }
            Self::BuildOutputNeeded => {
                "build output that changed since the scan, or that nothing beside it can build again"
            }
            Self::InstalledProgram => {
                "a link in a program folder, or a service, runs a program from inside it"
            }
            Self::MountInside => "something is mounted on it or in it",
        }
    }
}

/// Why a mount needs recovery rather than another deletion attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCause {
    /// EROFS: the filesystem is mounted read-only.
    ReadOnly,
    /// ENOSPC on a *deletion*: the filesystem has no room for the metadata
    /// the operation needs (the btrfs metadata-exhaustion profile).
    NoSpace,
}

/// A filesystem failure observed during one cleanup request. This is a
/// revocation, never authority to remove more data or evidence of freed bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionRecoveryIncident {
    pub path: PathBuf,
    /// The device verified by the failed operation, if it reached that stage.
    /// Unknown identity conservatively holds the rest of the current request.
    pub device_id: Option<u64>,
    pub cause: RecoveryCause,
    pub failed_at: Instant,
}

/// Retain filesystem refusals across all items in one request, including
/// separate interactive confirmations. Successful work on a peer filesystem
/// cannot clear an incident or turn it into per-artifact failure debt.
#[derive(Default)]
struct BatchRecovery {
    incidents: RefCell<Vec<DeletionRecoveryIncident>>,
}

impl BatchRecovery {
    fn record(&self, incident: &DeletionRecoveryIncident) -> bool {
        let mut incidents = self.incidents.borrow_mut();
        if incidents.iter().any(|previous| {
            previous.path == incident.path
                || (incident.device_id.is_some() && previous.device_id == incident.device_id)
        }) {
            return false;
        }
        incidents.push(incident.clone());
        true
    }

    fn reason(&self, path: &Path) -> Option<SkipReason> {
        let incidents = self.incidents.borrow();
        if incidents.is_empty() {
            return None;
        }
        if incidents
            .iter()
            .any(|incident| incident.device_id.is_none())
        {
            return Some(SkipReason::FilesystemRecovery);
        }
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Some(SkipReason::PathGone);
            }
            Err(_) => return Some(SkipReason::PressureUnavailable),
        };
        Self::reason_for_metadata(&incidents, &metadata)
    }

    fn check_metadata(&self, metadata: &fs::Metadata) -> std::result::Result<(), SkipReason> {
        Self::reason_for_metadata(&self.incidents.borrow(), metadata).map_or(Ok(()), Err)
    }

    fn reason_for_metadata(
        incidents: &[DeletionRecoveryIncident],
        metadata: &fs::Metadata,
    ) -> Option<SkipReason> {
        let identity = walker::entry_metadata(metadata).identity();
        incidents
            .iter()
            .any(|incident| {
                incident.device_id.is_none_or(|device| {
                    device == identity.device_id || !identity_is_supported(identity)
                })
            })
            .then_some(SkipReason::FilesystemRecovery)
    }
}

/// Recovery cause carried by an I/O error, if any.
#[must_use]
pub fn io_error_recovery_cause(error: &std::io::Error) -> Option<RecoveryCause> {
    match error.raw_os_error() {
        Some(code) if code == libc::EROFS => Some(RecoveryCause::ReadOnly),
        Some(code) if code == libc::ENOSPC => Some(RecoveryCause::NoSpace),
        _ => None,
    }
}

/// Recovery cause carried by an `SbhError`, if it wraps such an I/O error.
#[must_use]
pub fn error_recovery_cause(error: &SbhError) -> Option<RecoveryCause> {
    match error {
        SbhError::Io { source, .. } => io_error_recovery_cause(source),
        _ => None,
    }
}

/// Whether a skipped candidate earns a per-path repeat-deletion backoff. A
/// read-only filesystem is a mount incident handled by mount recovery, and a
/// category or source-root restriction is live policy, not a fault in the path.
fn should_backoff_skip(reason: SkipReason) -> bool {
    !matches!(
        reason,
        SkipReason::PathGone
            | SkipReason::TargetFreeReached
            | SkipReason::BelowThreshold
            | SkipReason::UserDeclined
            | SkipReason::FilesystemReadOnly
            | SkipReason::FilesystemRecovery
            | SkipReason::OpenScanIncomplete
            | SkipReason::CategorySuspended
            | SkipReason::SourceRootDenied
            | SkipReason::ShuttingDown
            | SkipReason::PolicyChanged
            | SkipReason::CompressionFirst
            | SkipReason::PressureUnavailable
            | SkipReason::IncrementalQuarantineUnsupported
            | SkipReason::BatchTimeSpent
    )
}

/// Outcome of a single checked deletion (`delete_candidate_checked`):
/// either the candidate passed every pre-flight veto and was deleted, or a
/// veto fired and nothing was touched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckedDeletion {
    /// All pre-flight vetoes passed and the path was removed.
    Deleted,
    /// All pre-flight vetoes passed and the path was moved into quarantine
    /// (Layer 7), restorable with `sbh undo`.
    Quarantined,
    /// A pre-flight veto fired; the path was left untouched.
    Skipped(SkipReason),
}

/// Preserve the native classification across potentially blocking receipts.
/// Re-reading the namespace after observers run could turn a mount incident
/// into an artifact cooldown, or a sandbox refusal into a recovery hold.
struct MutationFailure {
    error: SbhError,
    recovery_cause: Option<RecoveryCause>,
}

enum DirectDeletion {
    Deleted,
    Stopped {
        reason: SkipReason,
        unlinked_entries: usize,
    },
}

/// Bound costly policy/capacity renewals independently of tree size. The
/// confined backend also checks during descent, so a wide or changing
/// directory cannot avoid renewal just by producing no successful unlinks.
const DIRECT_AUTHORITY_RECHECK_STEPS: usize = 64;

#[cfg(test)]
pub(crate) fn with_native_mutation_error<T>(
    mode: DeletionMode,
    path: &Path,
    errno: i32,
    run: impl FnOnce() -> T,
) -> T {
    tests::with_mutation_error(mode, path, errno, run)
}

// ──────────────────── executor ────────────────────

type AuthorizationCheck<'a> = &'a dyn Fn(&CandidacyScore) -> std::result::Result<(), SkipReason>;
type UnlinkObserver<'a> = &'a dyn Fn(&CandidacyScore, Instant);
/// A caller's per-candidate check run before preflight and renewed after
/// recursive inspection and during permanent recursive removal.
///
/// Returns the reason to leave this path alone now (target free
/// space reached, a protection refusal, a shutdown), or `None` to continue.
/// Repeated checks must not consume permission or prompt for confirmation.
/// Unless replaced by an explicit continuation in `execute_with_live_hooks`,
/// they must tolerate the executor's own removal of descendants; checks that
/// depend on the original artifact layout belong in admission authorization.
pub type SkipCheck<'a> = &'a dyn Fn(&Path) -> Option<SkipReason>;

type ReferenceStop<'a> = &'a dyn Fn() -> Option<SkipReason>;

/// Process observation is read-only, but a native syscall can block indefinitely.
/// A caller waits in short intervals and never joins a timed-out worker. Its
/// private result channel cannot deliver an old observation to another request.
const REFERENCE_WAIT_POLL: Duration = Duration::from_millis(100);

/// Looks at every process's references before a batch is refused for want of a
/// complete one. A single process that starts or exits meanwhile spoils a
/// look: 10 of 1,365 batches in one day on ten hosts (bd-pfh7). The daemon
/// comes back to such a batch; `sbh emergency` does not.
const REFERENCE_LOOKS: usize = 3;

struct ReferenceBudget {
    remaining: Cell<Duration>,
    now: Box<dyn Fn() -> Instant>,
}

impl ReferenceBudget {
    fn new(allowance: Duration) -> Self {
        Self {
            remaining: Cell::new(allowance),
            now: Box::new(Instant::now),
        }
    }

    fn observe<T>(
        &self,
        collect: impl FnOnce(Instant) -> std::result::Result<T, SkipReason>,
    ) -> std::result::Result<T, SkipReason> {
        let allowance = self.remaining.get();
        if allowance.is_zero() {
            return Err(SkipReason::OpenScanIncomplete);
        }
        let started = (self.now)();
        let deadline = Instant::now()
            .checked_add(allowance)
            .ok_or(SkipReason::OpenScanIncomplete)?;
        let result = collect(deadline);
        let elapsed = (self.now)().saturating_duration_since(started);
        self.remaining.set(allowance.saturating_sub(elapsed));
        result.and_then(|value| {
            if elapsed >= allowance {
                Err(SkipReason::OpenScanIncomplete)
            } else {
                Ok(value)
            }
        })
    }
}

struct ReferenceSurvey {
    deadline: Instant,
    cancelled: AtomicBool,
    completed: AtomicBool,
}

impl ReferenceSurvey {
    fn allowed(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && Instant::now() < self.deadline
    }
}

/// Keep an abandoned worker's slot across executor replacement. A normal peer
/// may wait for the active request; a timed-out or cancelled native call cannot
/// accumulate replacement workers while it is still inside the kernel.
#[derive(Default)]
struct ReferenceGate {
    active: parking_lot::Mutex<Weak<ReferenceSurvey>>,
}

impl ReferenceGate {
    fn admit(
        &self,
        deadline: Instant,
    ) -> std::result::Result<Option<Arc<ReferenceSurvey>>, SkipReason> {
        let mut slot = self.active.lock();
        if let Some(active) = slot.upgrade()
            && !active.completed.load(Ordering::Acquire)
        {
            return if active.allowed() {
                Ok(None)
            } else {
                Err(SkipReason::OpenScanIncomplete)
            };
        }
        let survey = Arc::new(ReferenceSurvey {
            deadline,
            cancelled: AtomicBool::new(false),
            completed: AtomicBool::new(false),
        });
        *slot = Arc::downgrade(&survey);
        drop(slot);
        Ok(Some(survey))
    }

    fn collect(
        self: &Arc<Self>,
        deadline: Instant,
        stop: Option<ReferenceStop<'_>>,
        collect: impl FnOnce(&ReferenceSurvey) -> (HashSet<PathBuf>, bool) + Send + 'static,
    ) -> std::result::Result<(HashSet<PathBuf>, bool), SkipReason> {
        let survey = loop {
            check_reference_wait(deadline, stop)?;
            if let Some(survey) = self.admit(deadline)? {
                break survey;
            }
            std::thread::sleep(
                REFERENCE_WAIT_POLL.min(deadline.saturating_duration_since(Instant::now())),
            );
        };
        let waiting = ReferenceWait(Arc::clone(&survey));
        let retained_gate = Arc::clone(self);
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("sbh-mutation-references".to_owned())
            .spawn(move || {
                let result = if survey.allowed() {
                    collect(&survey)
                } else {
                    (HashSet::new(), false)
                };
                // Native work and its captured data have finished. Release
                // admission before publishing so the next fresh request need
                // not wait for this thread's final channel teardown.
                survey.completed.store(true, Ordering::Release);
                drop(retained_gate);
                let _ = sender.send(result);
            })
            .map_err(|_| SkipReason::OpenScanIncomplete)?;
        drop(worker);
        loop {
            check_reference_wait(deadline, stop)?;
            let wait = REFERENCE_WAIT_POLL.min(deadline.saturating_duration_since(Instant::now()));
            match receiver.recv_timeout(wait) {
                Ok(result) => {
                    check_reference_wait(deadline, stop)?;
                    return if waiting.0.allowed() {
                        Ok(result)
                    } else {
                        Err(SkipReason::OpenScanIncomplete)
                    };
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(SkipReason::OpenScanIncomplete);
                }
            }
        }
    }
}

struct ReferenceWait(Arc<ReferenceSurvey>);

impl Drop for ReferenceWait {
    fn drop(&mut self) {
        self.0.cancelled.store(true, Ordering::Release);
    }
}

fn check_reference_wait(
    deadline: Instant,
    stop: Option<ReferenceStop<'_>>,
) -> std::result::Result<(), SkipReason> {
    if let Some(reason) = stop.and_then(|stop| stop()) {
        return Err(reason);
    }
    if Instant::now() >= deadline {
        return Err(SkipReason::OpenScanIncomplete);
    }
    Ok(())
}

type ReferenceGates = parking_lot::Mutex<HashMap<usize, Weak<ReferenceGate>>>;
static REFERENCE_GATES: OnceLock<ReferenceGates> = OnceLock::new();

fn reference_gate(platform: Option<&Arc<dyn Platform>>) -> Arc<ReferenceGate> {
    // Native executors share the zero key. Explicit platform instances have
    // independent native namespaces/test fixtures, but reusing an Arc retains
    // the same admission gate even after the old executor is dropped.
    let key = platform.map_or(0, |platform| Arc::as_ptr(platform).cast::<()>() as usize);
    let mut gates = REFERENCE_GATES.get_or_init(ReferenceGates::default).lock();
    gates.retain(|_, gate| gate.strong_count() != 0);
    if let Some(gate) = gates.get(&key).and_then(Weak::upgrade) {
        return gate;
    }
    let gate = Arc::new(ReferenceGate::default());
    gates.insert(key, Arc::downgrade(&gate));
    gate
}

#[derive(Clone, Copy)]
struct MutationChecks<'a> {
    authorize: Option<AuthorizationCheck<'a>>,
    stop_references: Option<ReferenceStop<'a>>,
    reference_budget: &'a ReferenceBudget,
    recovery: Option<&'a BatchRecovery>,
}

impl<'a> MutationChecks<'a> {
    const fn standalone(reference_budget: &'a ReferenceBudget) -> Self {
        Self {
            authorize: None,
            stop_references: None,
            reference_budget,
            recovery: None,
        }
    }
}

type ActivityObserver = Arc<dyn Fn(&ActivityEvent) + Send + Sync>;
type RecoveryObserver = Arc<dyn Fn(&DeletionRecoveryIncident) + Send + Sync>;

/// Auditable boundaries of one irreversible removal attempt.
///
/// Only `Completed` proves that the whole candidate was removed; a failed unlink may
/// already have removed children, and an unmatched `Attempt` is inconclusive.
#[derive(Debug, Clone, Copy)]
pub enum UnlinkReceiptOutcome<'a> {
    Attempt,
    Completed,
    Failed(&'a SbhError),
    /// Receipt I/O finished, but renewed safety or authority refused mutation.
    Cancelled(SkipReason),
}

type UnlinkReceipt =
    Arc<dyn Fn(&CandidacyScore, &fs::Metadata, &str, UnlinkReceiptOutcome<'_>) + Send + Sync>;

/// The deletion executor: takes scored candidates and deletes them safely.
pub struct DeletionExecutor {
    config: DeletionConfig,
    target_only_root: Option<PathBuf>,
    for_clean: bool,
    logger: Option<ActivityLoggerHandle>,
    activity_observer: Option<ActivityObserver>,
    recovery_observer: Option<RecoveryObserver>,
    unlink_receipt: Option<UnlinkReceipt>,
    platform: Option<Arc<dyn Platform>>,
    reference_gate: Arc<ReferenceGate>,
}

/// Activity-log code for a deletion batch aborted because the open-file or
/// process scan was incomplete. It used to be logged as SBH-3003, which the
/// error catalog gives to a closed daemon channel.
const INCOMPLETE_SCAN_CODE: &str = "SBH-3005";

/// The aborted-batch event, naming the cause. Without root the scan cannot
/// read other users' processes, so it is incomplete on every pass; with root
/// it ran into one of its limits or an unreadable process.
fn incomplete_scan_event(without_root: bool) -> ActivityEvent {
    let cause = if without_root {
        "other users' processes cannot be inspected without root"
    } else {
        "the scan could not read every process within its limits"
    };
    ActivityEvent::Error {
        code: INCOMPLETE_SCAN_CODE.to_string(),
        message: format!("open file scan incomplete ({cause}) - aborting batch for safety"),
    }
}

#[cfg(unix)]
fn scans_without_root() -> bool {
    !nix::unistd::Uid::effective().is_root()
}

#[cfg(not(unix))]
fn scans_without_root() -> bool {
    false
}

impl DeletionExecutor {
    /// Create a new executor with the given config and optional logger handle.
    pub fn new(config: DeletionConfig, logger: Option<ActivityLoggerHandle>) -> Self {
        Self {
            config,
            target_only_root: None,
            for_clean: false,
            logger,
            activity_observer: None,
            recovery_observer: None,
            unlink_receipt: None,
            platform: None,
            reference_gate: reference_gate(None),
        }
    }

    /// Record the physical root from a target-only batch. Only this executor's
    /// already authorized quarantine moves carry the tier's provenance.
    #[cfg(any(feature = "daemon", test))]
    pub(crate) fn with_target_only_root(mut self, root: Option<PathBuf>) -> Self {
        self.target_only_root = root;
        self
    }

    /// This executor works for `sbh clean`: its quarantined entries say so and
    /// may expire outside the folders the daemon watches. The daemon's own
    /// executors never set this.
    #[must_use]
    pub const fn for_clean(mut self) -> Self {
        self.for_clean = true;
        self
    }

    /// Observe execution events synchronously at their existing emission point.
    /// Manual cleanup uses this to persist receipts without starting another
    /// rotating JSONL writer beside the daemon. Observers must handle their own
    /// persistence failures: an already completed removal cannot be retried.
    #[must_use]
    pub fn with_activity_observer(
        mut self,
        observer: impl Fn(&ActivityEvent) + Send + Sync + 'static,
    ) -> Self {
        self.activity_observer = Some(Arc::new(observer));
        self
    }

    /// Publish a native EROFS/ENOSPC incident before receipt or activity I/O
    /// can delay revocation for concurrent workers. Read-only namespace binds
    /// are permission refusals and never invoke this observer. The callback
    /// must not perform native I/O; the completed report retains the same
    /// incident for eventual monitor delivery.
    #[must_use]
    pub fn with_recovery_observer(
        mut self,
        observer: impl Fn(&DeletionRecoveryIncident) + Send + Sync + 'static,
    ) -> Self {
        self.recovery_observer = Some(Arc::new(observer));
        self
    }

    // Recovery callbacks hand over owned incidents; this adapter only borrows them.
    #[allow(clippy::needless_pass_by_value)]
    fn note_recovery(&self, incident: DeletionRecoveryIncident, recovery: Option<&BatchRecovery>) {
        if recovery.is_some_and(|recovery| !recovery.record(&incident)) {
            return;
        }
        if let Some(observer) = &self.recovery_observer {
            observer(&incident);
        }
    }

    fn note_native_failure(
        &self,
        candidate: &CandidacyScore,
        metadata: &fs::Metadata,
        error: &SbhError,
        failed_at: Instant,
        recovery: Option<&BatchRecovery>,
    ) -> Option<RecoveryCause> {
        let cause = error_recovery_cause(error)?;
        let SbhError::Io { path, .. } = error else {
            return None;
        };
        if cause == RecoveryCause::ReadOnly && read_only_is_mount_local(path) {
            return None;
        }
        let identity = walker::entry_metadata(metadata).identity();
        let device_id = (path == &candidate.path && identity_is_supported(identity))
            .then_some(identity.device_id);
        self.note_recovery(
            DeletionRecoveryIncident {
                path: path.clone(),
                device_id,
                cause,
                failed_at,
            },
            recovery,
        );
        Some(cause)
    }

    /// Observe irreversible attempts and their outcomes with checked metadata.
    /// `Attempt` is delivered before mutation, followed by a fresh safety and
    /// authority check because a durable observer may block. The attempt ID
    /// correlates its completion, failure or cancellation; a missing outcome
    /// never proves success. Preflight refusals and previews produce no receipt.
    /// Recording errors must be handled by the observer without blocking recovery.
    #[must_use]
    pub fn with_unlink_receipt(
        mut self,
        observer: impl Fn(&CandidacyScore, &fs::Metadata, &str, UnlinkReceiptOutcome<'_>)
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.unlink_receipt = Some(Arc::new(observer));
        self
    }

    fn begin_unlink_receipt(
        &self,
        candidate: &CandidacyScore,
        metadata: &fs::Metadata,
    ) -> Option<String> {
        let observer = self.unlink_receipt.as_ref()?;
        let attempt_id = format!("{:032x}", rand::random::<u128>());
        observer(
            candidate,
            metadata,
            &attempt_id,
            UnlinkReceiptOutcome::Attempt,
        );
        Some(attempt_id)
    }

    fn finish_unlink_receipt(
        &self,
        candidate: &CandidacyScore,
        metadata: &fs::Metadata,
        attempt_id: Option<&str>,
        outcome: UnlinkReceiptOutcome<'_>,
    ) {
        if let (Some(observer), Some(attempt_id)) = (&self.unlink_receipt, attempt_id) {
            observer(candidate, metadata, attempt_id, outcome);
        }
    }

    /// Attach a platform instance to query open files, processes, and sacred paths.
    #[must_use]
    pub fn with_platform(mut self, platform: Arc<dyn Platform>) -> Self {
        self.reference_gate = reference_gate(Some(&platform));
        self.platform = Some(platform);
        self
    }

    /// Build a deletion plan from scored candidates.
    ///
    /// Filters to only actionable candidates (decision=Delete — plus Review
    /// when `include_review` is set for emergency escalation — not vetoed,
    /// above score threshold), then sorts unambiguous Delete decisions before
    /// Review escalations, by score descending within each group.
    pub fn plan(&self, candidates: Vec<CandidacyScore>) -> DeletionPlan {
        // Use the same eligibility rule as execution. A public plan is not
        // a capability to bypass vetoes or the receiving executor's policy.
        let mut refused = Vec::new();
        let candidates: Vec<_> = candidates
            .into_iter()
            .map(incremental::bind_owned)
            .collect();
        let vetoes = if candidates.iter().any(hard_veto) {
            rejected_observations(&candidates)
        } else {
            Vec::new()
        };
        let mut candidates: Vec<CandidacyScore> = candidates
            .into_iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                if vetoes.get(index) == Some(&true) {
                    refused.push((candidate, SkipReason::Vetoed));
                    return None;
                }
                match incremental::check_mode(&candidate, self.config.mode)
                    .and_then(|()| eligibility::check(&candidate, &self.config))
                {
                    Ok(()) => Some(candidate),
                    Err(reason) => {
                        refused.push((candidate, reason));
                        None
                    }
                }
            })
            .collect();

        // Sort: unambiguous Delete decisions first, then Review escalations,
        // score descending within each group (most obvious artifacts first) —
        // so a batch/target limit spends its budget on the safest candidates.
        candidates.sort_by(|a, b| {
            let rank =
                |c: &CandidacyScore| usize::from(c.decision.action != DecisionAction::Delete);
            rank(a).cmp(&rank(b)).then_with(|| {
                b.total_score
                    .partial_cmp(&a.total_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });

        let total_reclaimable_bytes = candidates
            .iter()
            .map(|candidate| candidate.size_bytes)
            .fold(0u64, u64::saturating_add);
        let estimated_items = candidates.len();

        DeletionPlan {
            candidates,
            total_reclaimable_bytes,
            estimated_items,
            mode: self.config.mode,
            refused,
        }
    }

    /// Execute a deletion plan, deleting up to `max_batch_size` candidates.
    ///
    /// Returns a report summarizing what was deleted, skipped, or failed.
    /// A candidate for which `should_skip` returns a reason is skipped with
    /// that reason.
    pub fn execute(
        &self,
        plan: &DeletionPlan,
        should_skip: Option<SkipCheck<'_>>,
    ) -> DeletionReport {
        self.execute_with_guard(plan, should_skip, None)
    }

    /// Execute a plan with per-item consent and fresh post-confirmation checks.
    ///
    /// Each accepted item uses the full batch executor, including a new open
    /// reference sweep, live pressure renewal, receipts and byte accounting.
    /// Human think time therefore cannot lend stale negative evidence to a
    /// later deletion. The original plan's mode, item limit and consecutive
    /// failure limit remain in force across individual answers.
    ///
    /// `confirm` receives the zero-based position in the original plan. A
    /// refusal or stop is reported as `UserDeclined`. Dry runs never prompt.
    /// A callback error stops execution immediately and returns the accumulated
    /// report alongside the error. Receipts for completed mutations have already
    /// been emitted; callers can still report those outcomes to the operator.
    pub fn execute_confirmed<E>(
        &self,
        plan: &DeletionPlan,
        should_skip: Option<SkipCheck<'_>>,
        confirm: impl FnMut(usize, &CandidacyScore) -> std::result::Result<DeletionConfirmation, E>,
    ) -> std::result::Result<DeletionReport, DeletionConfirmationError<E>> {
        self.execute_confirmed_with_budget(
            plan,
            should_skip,
            confirm,
            &ReferenceBudget::new(self.config.reference_time_budget),
        )
    }

    #[allow(clippy::too_many_lines)]
    fn execute_confirmed_with_budget<E>(
        &self,
        plan: &DeletionPlan,
        should_skip: Option<SkipCheck<'_>>,
        mut confirm: impl FnMut(usize, &CandidacyScore) -> std::result::Result<DeletionConfirmation, E>,
        reference_budget: &ReferenceBudget,
    ) -> std::result::Result<DeletionReport, DeletionConfirmationError<E>> {
        if self.config.dry_run {
            return Ok(self.execute(plan, should_skip));
        }
        let started = Instant::now();
        let empty = DeletionPlan {
            candidates: Vec::new(),
            total_reclaimable_bytes: 0,
            estimated_items: 0,
            mode: plan.mode,
            refused: plan.refused.clone(),
        };
        let recovery = BatchRecovery::default();
        let mut report =
            self.execute_with_budget(&empty, None, None, None, None, reference_budget, &recovery);
        let limit = plan.candidates.len().min(self.config.max_batch_size);
        let vetoes = plan.scope_vetoes();
        let mut consecutive_failures: u32 = 0;
        let mut reference_coverage_lost = false;
        for (index, candidate) in plan.candidates.iter().take(limit).enumerate() {
            if consecutive_failures >= self.config.circuit_breaker_threshold {
                report.circuit_breaker_tripped = true;
                self.log_event(ActivityEvent::Error {
                    code: "SBH-2003".to_string(),
                    message: format!(
                        "circuit breaker tripped after {consecutive_failures} consecutive failures, halting interactive cleanup"
                    ),
                });
                break;
            }
            if vetoes.get(index) == Some(&true) {
                report.record_scope_veto(candidate);
                consecutive_failures = 0;
                continue;
            }
            if reference_coverage_lost {
                report.record_skip(SkipReason::OpenScanIncomplete);
                continue;
            }
            if let Some(reason) = recovery.reason(&candidate.path) {
                report.record_skip(reason);
                continue;
            }
            let bound_candidate = incremental::bind(candidate);
            let candidate = bound_candidate.as_ref();
            // Avoid asking for work already unnecessary or unobservable. The
            // executor checks again after the answer and before mutation.
            if let Some(reason) = should_skip.and_then(|skip| skip(&candidate.path)) {
                report.record_skip(reason);
                if should_backoff_skip(reason) {
                    report.backoff_candidates.push(candidate.clone());
                }
                continue;
            }
            let confirmation = match confirm(index, candidate) {
                Ok(confirmation) => confirmation,
                Err(error) => {
                    report.duration = started.elapsed();
                    return Err(DeletionConfirmationError {
                        error,
                        report: Box::new(report),
                    });
                }
            };
            match confirmation {
                DeletionConfirmation::Decline => {
                    report.record_skip(SkipReason::UserDeclined);
                    continue;
                }
                DeletionConfirmation::Stop => {
                    for _ in index..limit {
                        report.record_skip(SkipReason::UserDeclined);
                    }
                    break;
                }
                DeletionConfirmation::Accept => {}
            }
            let one = DeletionPlan {
                candidates: vec![candidate.clone()],
                total_reclaimable_bytes: candidate.size_bytes,
                estimated_items: 1,
                mode: plan.mode,
                refused: Vec::new(),
            };
            let outcome = self.execute_with_budget(
                &one,
                should_skip,
                None,
                None,
                None,
                reference_budget,
                &recovery,
            );
            // Per-item confirmation still belongs to one requested batch.
            // Lost process visibility must not restart an expensive failing
            // survey for every remaining accepted item.
            reference_coverage_lost |= outcome
                .skipped_by_reason
                .contains_key("open_scan_incomplete");
            consecutive_failures =
                if outcome.items_failed > 0 && outcome.recovery_incidents.is_empty() {
                    consecutive_failures.saturating_add(1)
                } else if !outcome.interrupted_paths.is_empty() {
                    consecutive_failures
                } else {
                    0
                };
            report.append(outcome);
        }
        report.duration = started.elapsed();
        Ok(report)
    }

    /// Execute with a live per-candidate authorization check. The guard runs
    /// after expensive preflight and free-space observations, before either
    /// mutation backend or dry-run admission. It may refuse an otherwise
    /// eligible candidate, but cannot override any earlier safety veto.
    ///
    /// A refusal is a typed skip, never a failed deletion or reclaimed bytes.
    /// Authorization is renewed after recursive content inspection, followed
    /// by the final source-root, direct-protection, lease and identity checks.
    /// Quarantine renews it again after durable store preparation and before
    /// moving the source, so a slow fsync cannot extend queued permission.
    /// Guards may run more than once and must not consume quotas. They are
    /// admission checks; use `execute_with_live_hooks` to renew independent
    /// policy authority after recursive removal has begun. `should_skip`
    /// continues to run during that removal.
    pub fn execute_with_guard(
        &self,
        plan: &DeletionPlan,
        should_skip: Option<SkipCheck<'_>>,
        authorize: Option<AuthorizationCheck<'_>>,
    ) -> DeletionReport {
        self.execute_with_hooks(plan, should_skip, authorize, None)
    }

    /// Execute with live authorization and an immediate unlink observer.
    /// `on_unlinked` receives each successful permanent removal and the
    /// monotonic time its backend completed, before post-delete free-space
    /// observation, logging, or work on the next candidate. This lets a
    /// caller watch early removals while a long batch is still running.
    ///
    /// Dry-runs, quarantines, refusals, and failed removals never notify the
    /// observer. It cannot change whether a completed removal succeeded.
    pub fn execute_with_hooks(
        &self,
        plan: &DeletionPlan,
        should_skip: Option<SkipCheck<'_>>,
        authorize: Option<AuthorizationCheck<'_>>,
        on_unlinked: Option<UnlinkObserver<'_>>,
    ) -> DeletionReport {
        self.execute_with_live_hooks(plan, should_skip, authorize, None, on_unlinked)
    }

    /// Execute with separate admission evidence and ongoing mutation authority.
    ///
    /// When supplied, `during_removal` replaces `should_skip` during native
    /// traversal and must carry all ongoing policy, namespace, pressure and
    /// shutdown checks. Both original admission checks still run before any
    /// removal. Without an explicit continuation, `should_skip` stays live.
    /// Authority is renewed on the first checkpoint and after no more than
    /// 64 traversal/mutation checkpoints. A continuation need not require the
    /// original layout/mtime to survive its own successful child unlinks.
    /// Admission and every existing content/reference veto remain unchanged.
    /// A refusal preserves the remaining tree, records any partial removal,
    /// and never credits a completed artifact or spends a failure cooldown.
    pub fn execute_with_live_hooks(
        &self,
        plan: &DeletionPlan,
        should_skip: Option<SkipCheck<'_>>,
        authorize: Option<AuthorizationCheck<'_>>,
        during_removal: Option<AuthorizationCheck<'_>>,
        on_unlinked: Option<UnlinkObserver<'_>>,
    ) -> DeletionReport {
        self.execute_with_budget(
            plan,
            should_skip,
            authorize,
            during_removal,
            on_unlinked,
            &ReferenceBudget::new(self.config.reference_time_budget),
            &BatchRecovery::default(),
        )
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn execute_with_budget(
        &self,
        plan: &DeletionPlan,
        should_skip: Option<SkipCheck<'_>>,
        authorize: Option<AuthorizationCheck<'_>>,
        during_removal: Option<AuthorizationCheck<'_>>,
        on_unlinked: Option<UnlinkObserver<'_>>,
        reference_budget: &ReferenceBudget,
        recovery: &BatchRecovery,
    ) -> DeletionReport {
        let start = Instant::now();
        let first_incident = recovery.incidents.borrow().len();
        let mut report = DeletionReport {
            items_deleted: 0,
            items_failed: 0,
            items_skipped: 0,
            items_would_delete: 0,
            bytes_freed: 0,
            bytes_freed_observed: Some(0),
            bytes_freed_at_commit: 0,
            bytes_freed_at_commit_observed: 0,
            freed_at_commit_on_btrfs: false,
            bytes_would_free: 0,
            duration: Duration::ZERO,
            errors: Vec::new(),
            dry_run: self.config.dry_run,
            circuit_breaker_tripped: false,
            deleted_paths: Vec::new(),
            interrupted_paths: Vec::new(),
            not_writable_paths: Vec::new(),
            backoff_candidates: Vec::new(),
            skipped_by_reason: BTreeMap::new(),
            sacred_scans: 0,
            sacred_scan_ms: 0,
            read_only_paths: Vec::new(),
            no_space_paths: Vec::new(),
            recovery_incidents: Vec::new(),
            items_quarantined: 0,
            bytes_quarantined: 0,
            quarantine_unavailable: 0,
        };

        for (candidate, reason) in &plan.refused {
            report.record_skip(*reason);
            if should_backoff_skip(*reason) {
                report.backoff_candidates.push(candidate.clone());
            }
        }

        let mut consecutive_failures: u32 = 0;
        let mut sacred = SacredScanStats::default();
        let limit = plan.candidates.len().min(self.config.max_batch_size);
        if limit == 0 {
            report.duration = start.elapsed();
            return report;
        }
        let vetoes = plan.scope_vetoes();
        let batch = plan.candidates.iter().take(limit).enumerate();
        // A stopped or already-satisfied caller owes no native process work.
        // Preserve each refusal separately: one recovered filesystem must not
        // stop candidates on another filesystem that still needs relief.
        let early_skips: Vec<_> = if self.config.check_open_files && !self.config.dry_run {
            batch
                .clone()
                .map(|(index, candidate)| {
                    (vetoes.get(index) != Some(&true))
                        .then(|| should_skip.and_then(|skip| skip(&candidate.path)))
                        .flatten()
                })
                .collect()
        } else {
            Vec::new()
        };
        // Build an open-path ancestor index once per mutating batch to avoid
        // deep per-candidate inode-tree scans on large artifact directories.
        // Dry-run never mutates, so it must not pay a global process-fd scan
        // or fail a planning report because live process visibility was partial.
        let all_blocked = batch.clone().all(|(index, _)| {
            vetoes.get(index) == Some(&true) || early_skips.get(index).is_some_and(Option::is_some)
        });
        let early_skips = std::cell::RefCell::new(early_skips);
        let open_paths = if self.config.check_open_files && !self.config.dry_run && !all_blocked {
            let roots = batch
                .clone()
                .filter(|(index, _)| {
                    vetoes.get(*index) != Some(&true)
                        && !early_skips
                            .borrow()
                            .get(*index)
                            .is_some_and(Option::is_some)
                })
                .map(|(_, candidate)| candidate.path.clone())
                .collect::<Vec<_>>();
            let next_needed = Cell::new(0);
            let stop = || {
                let skip = should_skip?;
                // Inspect only until one candidate still needs the survey.
                // A global shutdown advances through the whole finite batch;
                // recovery on one mount leaves other mounts eligible.
                for (index, candidate) in batch.clone().skip(next_needed.get()) {
                    if vetoes.get(index) == Some(&true) || early_skips.borrow()[index].is_some() {
                        continue;
                    }
                    let Some(reason) = skip(&candidate.path) else {
                        next_needed.set(index);
                        return None;
                    };
                    early_skips.borrow_mut()[index] = Some(reason);
                }
                next_needed.set(limit);
                Some(SkipReason::OpenScanIncomplete)
            };
            let Ok(paths) = self.fresh_references_for_batch(&roots, reference_budget, Some(&stop))
            else {
                if batch.clone().any(|(index, _)| {
                    vetoes.get(index) != Some(&true) && early_skips.borrow()[index].is_none()
                }) {
                    self.log_event(incomplete_scan_event(scans_without_root()));
                }
                // Fail safe: abort the entire batch because we cannot guarantee
                // that any candidate is safe to delete. Every candidate is a
                // skip, not a failure, and is not backed off: the missing
                // evidence is the host's load, not the path's fault. Counting
                // aborts as failures raised the deletion-failure alarm
                // (SBH-2005 "delete_error") on busy hosts that had deleted
                // nothing wrong (css, 2026-09-24).
                report.duration = start.elapsed();
                for (index, candidate) in batch {
                    if vetoes.get(index) == Some(&true) {
                        report.record_scope_veto(candidate);
                    } else if let Some(reason) = early_skips.borrow().get(index).copied().flatten()
                    {
                        report.record_skip(reason);
                        if should_backoff_skip(reason) {
                            report.backoff_candidates.push(candidate.clone());
                        }
                    } else {
                        report.record_skip(SkipReason::OpenScanIncomplete);
                    }
                }
                return report;
            };
            Some(paths)
        } else {
            None
        };
        let early_skips = early_skips.into_inner();

        let mut reference_coverage_lost = false;
        for (index, candidate) in batch {
            // Circuit breaker: stop immediately on consecutive failures.
            // The daemon's next scan cycle can retry with fresh candidates.
            if consecutive_failures >= self.config.circuit_breaker_threshold {
                report.circuit_breaker_tripped = true;
                self.log_event(ActivityEvent::Error {
                    code: "SBH-2003".to_string(),
                    message: format!(
                        "circuit breaker tripped after {consecutive_failures} consecutive failures, \
                         halting batch"
                    ),
                });
                break;
            }

            if vetoes.get(index) == Some(&true) {
                report.record_scope_veto(candidate);
                consecutive_failures = 0;
                continue;
            }
            if let Some(reason) = early_skips.get(index).copied().flatten() {
                report.record_skip(reason);
                if should_backoff_skip(reason) {
                    report.backoff_candidates.push(candidate.clone());
                }
                continue;
            }
            // A late incomplete survey invalidates the remaining admission
            // evidence. Preserve those candidates without repeating a native
            // survey per item, including an unlimited emergency batch.
            if reference_coverage_lost {
                report.record_skip(SkipReason::OpenScanIncomplete);
                continue;
            }
            if let Some(reason) = recovery.reason(&candidate.path) {
                report.record_skip(reason);
                continue;
            }
            let bound_candidate = incremental::bind(candidate);
            let candidate = bound_candidate.as_ref();

            // Dynamic skip check: target free space met, a live protection
            // refusal, or a shutdown. Each is recorded under its own reason.
            if let Some(reason) = should_skip.and_then(|skip| skip(&candidate.path)) {
                report.record_skip(reason);
                if should_backoff_skip(reason) {
                    report.backoff_candidates.push(candidate.clone());
                }
                continue;
            }

            // A public plan can override the executor's default mode. Apply
            // the cache-specific recoverability rule to the actual plan,
            // including dry runs, before collecting deletion evidence.
            if let Err(reason) = incremental::check_mode(candidate, plan.mode) {
                report.record_skip(reason);
                consecutive_failures = 0;
                if should_backoff_skip(reason) {
                    report.backoff_candidates.push(candidate.clone());
                }
                continue;
            }

            // Pre-flight safety checks.
            let recover = |incident| self.note_recovery(incident, Some(recovery));
            match self.preflight_check(candidate, open_paths.as_ref(), &mut sacred, Some(&recover))
            {
                Ok(()) => {}
                Err(skip) => {
                    report.record_skip(skip);
                    // Reset consecutive failure counter on skip — a skipped candidate
                    // is not a failure and shouldn't let unrelated failures accumulate
                    // across different path prefixes (e.g. FUSE mount failures shouldn't
                    // trip the breaker for normal /tmp deletions).
                    consecutive_failures = 0;
                    // NotWritable goes into a dedicated bucket so the daemon can
                    // emit one actionable warning per batch (systemd unit fix)
                    // instead of one log line per skip.
                    if matches!(skip, SkipReason::NotWritable) {
                        report.not_writable_paths.push(candidate.path.clone());
                    }
                    if matches!(skip, SkipReason::FilesystemReadOnly) {
                        report.read_only_paths.push(candidate.path.clone());
                    }
                    if should_backoff_skip(skip) {
                        report.backoff_candidates.push(candidate.clone());
                    }
                    // Only log unexpected skip reasons. PathGone (parent deleted),
                    // ContainsGit, Cargo manifests, hardcoded source-tree refusal,
                    // and source-code-marker refusal are normal safety vetoes that
                    // produce excessive log noise when logged as errors.
                    if !matches!(
                        skip,
                        SkipReason::PathGone
                            | SkipReason::ContainsGit
                            | SkipReason::ContainsCargoManifest
                            | SkipReason::HardcodedSourceTree
                            | SkipReason::LooksLikeSourceCode
                            | SkipReason::UserDeclined
                            | SkipReason::SacredStowaway
                            | SkipReason::SourceRootDenied
                    ) {
                        eprintln!(
                            "[SBH-EXECUTOR] skip: {} ({:?})",
                            candidate.path.display(),
                            skip
                        );
                        self.log_event(ActivityEvent::ArtifactDeletionFailed {
                            path: candidate.path.to_string_lossy().to_string(),
                            error_code: "SBH-2003".to_string(),
                            error_message: format!("skipped: {skip:?}"),
                        });
                    }
                    continue;
                }
            }

            // Measure space before the live guard: an observation on a slow
            // filesystem must not leave authorization stale before mutation.
            let del_start = Instant::now();
            let free_before = (!self.config.dry_run && plan.mode == DeletionMode::Unlink)
                .then(|| available_bytes_beside(&candidate.path))
                .flatten();
            if let Some(authorize) = authorize
                && let Err(reason) = authorize(candidate)
            {
                report.record_skip(reason);
                consecutive_failures = 0;
                if should_backoff_skip(reason) {
                    report.backoff_candidates.push(candidate.clone());
                }
                continue;
            }

            // Hooks and filesystem observations can outlive the first
            // containment walk. Refresh the candidate's contents and live
            // rails before either backend, retaining the checked identity.
            // A new protection is a skip, never reclaimed bytes, a deletion
            // failure, or an unavailable quarantine store.
            let renew_authority = |candidate: &CandidacyScore| {
                if let Some(reason) = should_skip.and_then(|skip| skip(&candidate.path)) {
                    return Err(reason);
                }
                if let Some(authorize) = authorize {
                    authorize(candidate)?;
                }
                Ok(())
            };
            let renewal: Option<AuthorizationCheck<'_>> =
                if should_skip.is_some() || authorize.is_some() {
                    Some(&renew_authority)
                } else {
                    None
                };
            let stop_references = || should_skip.and_then(|skip| skip(&candidate.path));
            let checks = MutationChecks {
                authorize: renewal,
                stop_references: Some(&stop_references),
                reference_budget,
                recovery: Some(recovery),
            };
            let (mut metadata, mut incremental_guard) =
                match self.check_before_mutation(candidate, &mut sacred, checks) {
                    Ok(metadata) => metadata,
                    Err(reason) => {
                        reference_coverage_lost |= reason == SkipReason::OpenScanIncomplete;
                        report.record_skip(reason);
                        consecutive_failures = 0;
                        if should_backoff_skip(reason) {
                            report.backoff_candidates.push(candidate.clone());
                        }
                        continue;
                    }
                };

            if incremental_guard.is_some() && plan.mode == DeletionMode::Quarantine {
                report.record_skip(SkipReason::IncrementalQuarantineUnsupported);
                consecutive_failures = 0;
                continue;
            }

            if self.config.dry_run {
                report.items_would_delete += 1;
                report.bytes_would_free =
                    report.bytes_would_free.saturating_add(candidate.size_bytes);
                Self::log_dry_run(candidate);
                continue;
            }

            // Preserve intent before any irreversible unlink. The observer is
            // best-effort, but a successfully synced attempt survives process
            // interruption and never masquerades as a completed deletion.
            let attempt_id = (plan.mode == DeletionMode::Unlink)
                .then(|| self.begin_unlink_receipt(candidate, &metadata))
                .flatten();
            if attempt_id.is_some() {
                // Receipt I/O may outlive permission or the candidate's
                // identity. Release incremental session locks before renewing
                // them, then re-run every final rail without widening the
                // object identified by the durable attempt.
                drop(incremental_guard.take());
                let renewed = self
                    .check_before_mutation(candidate, &mut sacred, checks)
                    .and_then(|checked| {
                        if walker::entry_metadata(&metadata).identity()
                            == walker::entry_metadata(&checked.0).identity()
                        {
                            Ok(checked)
                        } else {
                            Err(SkipReason::IdentityMismatch)
                        }
                    });
                match renewed {
                    Ok((current, guard)) => {
                        metadata = current;
                        incremental_guard = guard;
                    }
                    Err(reason) => {
                        reference_coverage_lost |= reason == SkipReason::OpenScanIncomplete;
                        self.finish_unlink_receipt(
                            candidate,
                            &metadata,
                            attempt_id.as_deref(),
                            UnlinkReceiptOutcome::Cancelled(reason),
                        );
                        report.record_skip(reason);
                        consecutive_failures = 0;
                        if should_backoff_skip(reason) {
                            report.backoff_candidates.push(candidate.clone());
                        }
                        continue;
                    }
                }
            }

            // Actual deletion, or quarantine (Layer 7). Quarantine has no
            // successful-unlink outcome: failure cannot widen this plan.
            let renew_during_removal = |candidate: &CandidacyScore| {
                if let Some(authorize) = during_removal {
                    authorize(candidate)?;
                } else if let Some(reason) = should_skip.and_then(|skip| skip(&candidate.path)) {
                    return Err(reason);
                }
                recovery.check_metadata(&metadata)
            };
            let outcome = match plan.mode {
                DeletionMode::Unlink => {
                    match Self::delete_after_check(
                        candidate,
                        &metadata,
                        incremental_guard.as_ref(),
                        Some(&renew_during_removal),
                    ) {
                        Ok(DirectDeletion::Deleted) => Ok(CheckedDeletion::Deleted),
                        Ok(DirectDeletion::Stopped {
                            reason,
                            unlinked_entries,
                        }) => {
                            reference_coverage_lost |= reason == SkipReason::OpenScanIncomplete;
                            report.record_skip(reason);
                            if unlinked_entries == 0 {
                                consecutive_failures = 0;
                                self.finish_unlink_receipt(
                                    candidate,
                                    &metadata,
                                    attempt_id.as_deref(),
                                    UnlinkReceiptOutcome::Cancelled(reason),
                                );
                                if should_backoff_skip(reason) {
                                    report.backoff_candidates.push(candidate.clone());
                                }
                            } else {
                                // An interrupted tree is neither untouched nor
                                // a completed removal. Preserve exact native
                                // progress in both daemon and emergency trails.
                                report.interrupted_paths.push(candidate.path.clone());
                                report.bytes_freed_observed = None;
                                let decision_id =
                                    crate::scanner::decision_record::stable_decision_id(
                                        &candidate.path,
                                        candidate.identity,
                                        candidate.size_bytes,
                                    );
                                let detail = format!(
                                    "recursive removal interrupted after {unlinked_entries} native unlinks; \
                                     remaining entries retained: {}",
                                    reason.explanation(),
                                );
                                let error = SbhError::SafetyVeto {
                                    path: candidate.path.clone(),
                                    reason: detail.clone(),
                                };
                                self.finish_unlink_receipt(
                                    candidate,
                                    &metadata,
                                    attempt_id.as_deref(),
                                    UnlinkReceiptOutcome::Failed(&error),
                                );
                                self.log_event(ActivityEvent::Info {
                                    message: format!(
                                        "artifact_unlink_interrupted path={} decision_id={decision_id} \
                                         reason={} unlinked_entries={unlinked_entries}: {detail}",
                                        candidate.path.display(),
                                        reason.as_str(),
                                    ),
                                });
                            }
                            continue;
                        }
                        Err(error) => {
                            let recovery_cause = self.note_native_failure(
                                candidate,
                                &metadata,
                                &error,
                                Instant::now(),
                                Some(recovery),
                            );
                            Err(MutationFailure {
                                error,
                                recovery_cause,
                            })
                        }
                    }
                }
                DeletionMode::Quarantine => {
                    self.quarantine_after_check(candidate, &metadata, &mut sacred, checks)
                }
            };
            let completed_at = Instant::now();
            match outcome {
                Ok(CheckedDeletion::Skipped(reason)) => {
                    reference_coverage_lost |= reason == SkipReason::OpenScanIncomplete;
                    report.record_skip(reason);
                    consecutive_failures = 0;
                    if should_backoff_skip(reason) {
                        report.backoff_candidates.push(candidate.clone());
                    }
                }
                Ok(outcome) => {
                    let quarantined = outcome == CheckedDeletion::Quarantined;
                    #[allow(clippy::cast_possible_truncation)]
                    let duration_ms = completed_at.duration_since(del_start).as_millis() as u64;
                    // Record the successful mutation before observers or a
                    // slow free-space query. Restart backoff must not wait for
                    // the later regret outcome to know this deletion happened.
                    self.log_deletion_success(candidate, duration_ms, quarantined);
                    if !quarantined {
                        self.finish_unlink_receipt(
                            candidate,
                            &metadata,
                            attempt_id.as_deref(),
                            UnlinkReceiptOutcome::Completed,
                        );
                    }
                    if !quarantined && let Some(on_unlinked) = on_unlinked {
                        on_unlinked(candidate, completed_at);
                    }
                    report.items_deleted += 1;
                    report.deleted_paths.push(candidate.path.clone());
                    if quarantined {
                        report.items_quarantined += 1;
                        report.bytes_quarantined = report
                            .bytes_quarantined
                            .saturating_add(candidate.size_bytes);
                    } else {
                        report.bytes_freed =
                            report.bytes_freed.saturating_add(candidate.size_bytes);
                        let gained = free_before
                            .zip(available_bytes_beside(&candidate.path))
                            .map(|(before, after)| after.saturating_sub(before));
                        report.bytes_freed_observed = report
                            .bytes_freed_observed
                            .zip(gained)
                            .map(|(sum, bytes)| sum.saturating_add(bytes));
                        if let Some(freeing) = commit_freeing_beside(&candidate.path) {
                            report.bytes_freed_at_commit = report
                                .bytes_freed_at_commit
                                .saturating_add(candidate.size_bytes);
                            report.bytes_freed_at_commit_observed = report
                                .bytes_freed_at_commit_observed
                                .saturating_add(gained.unwrap_or(0));
                            report.freed_at_commit_on_btrfs |= freeing == CommitFreeing::Btrfs;
                        }
                    }
                    consecutive_failures = 0;
                }
                Err(MutationFailure {
                    error: e,
                    recovery_cause,
                }) => {
                    // Revocation and namespace classification already happened
                    // at the native failure, before quarantine rollback or any
                    // durable observer could delay or change that evidence.
                    self.finish_unlink_receipt(
                        candidate,
                        &metadata,
                        attempt_id.as_deref(),
                        UnlinkReceiptOutcome::Failed(&e),
                    );
                    report.items_failed += 1;
                    if plan.mode == DeletionMode::Quarantine {
                        report.quarantine_unavailable += 1;
                    }
                    consecutive_failures += 1;
                    let cause = error_recovery_cause(&e);
                    // EROFS from a read-only bind of this namespace (a systemd
                    // sandbox) is a unit fix, not a mount incident.
                    let sandboxed =
                        cause == Some(RecoveryCause::ReadOnly) && recovery_cause.is_none();
                    if recovery_cause.is_some() {
                        consecutive_failures = 0;
                    }
                    match cause {
                        Some(RecoveryCause::ReadOnly) if sandboxed => {
                            report.not_writable_paths.push(candidate.path.clone());
                        }
                        Some(RecoveryCause::ReadOnly) => {
                            report.read_only_paths.push(candidate.path.clone());
                        }
                        Some(RecoveryCause::NoSpace) => {
                            report.no_space_paths.push(candidate.path.clone());
                        }
                        None => {}
                    }
                    eprintln!("[SBH-EXECUTOR] fail: {} ({})", candidate.path.display(), e);
                    let error = DeletionError {
                        path: candidate.path.clone(),
                        error: e.to_string(),
                        error_code: e.code().to_string(),
                        recoverable: e.is_retryable(),
                    };

                    self.log_event(ActivityEvent::ArtifactDeletionFailed {
                        path: candidate.path.to_string_lossy().to_string(),
                        error_code: error.error_code.clone(),
                        error_message: error.error.clone(),
                    });

                    report.errors.push(error);
                    // A mount incident (EROFS/ENOSPC) is not the path's fault.
                    if cause.is_none() || sandboxed {
                        report.backoff_candidates.push(candidate.clone());
                    }
                }
            }
        }

        report.duration = start.elapsed();
        report.recovery_incidents = recovery.incidents.borrow()[first_incident..].to_vec();
        report.sacred_scans = sacred.walks;
        #[allow(clippy::cast_possible_truncation)]
        {
            report.sacred_scan_ms = sacred.elapsed.as_millis() as u64;
        }
        report
    }

    // The process inventory uses physical paths. Bind each candidate with a
    // fresh filesystem lookup so a scan-time cache of a retargeted ancestor
    // cannot turn a held subtree into a clear one. Pin refusals to both names.
    fn fresh_references_for_batch(
        &self,
        roots: &[PathBuf],
        budget: &ReferenceBudget,
        stop: Option<ReferenceStop<'_>>,
    ) -> std::result::Result<HashSet<PathBuf>, SkipReason> {
        // Without root some processes stay hidden however often one looks.
        let looks = if self.platform.is_none() && scans_without_root() {
            1
        } else {
            REFERENCE_LOOKS
        };
        for _ in 0..looks {
            let started = Instant::now();
            let roots = roots.to_vec();
            let platform = self.platform.clone();
            let (paths, complete) = budget.observe(|deadline| {
                self.reference_gate.collect(deadline, stop, move |survey| {
                    Self::collect_fresh_references(platform.as_deref(), &roots, survey)
                })
            })?;
            if complete {
                return Ok(paths);
            }
            // One that ran into its time limit would do so again.
            if started.elapsed() >= crate::platform::types::OPEN_FILES_SCAN_BUDGET / 2 {
                break;
            }
            std::thread::sleep(REFERENCE_WAIT_POLL);
        }
        Err(SkipReason::OpenScanIncomplete)
    }

    fn collect_fresh_references(
        platform: Option<&dyn Platform>,
        roots: &[PathBuf],
        survey: &ReferenceSurvey,
    ) -> (HashSet<PathBuf>, bool) {
        let mut held = HashSet::new();
        let mut bindings = Vec::with_capacity(roots.len());
        let mut scopes = Vec::with_capacity(roots.len());
        for root in roots {
            if !survey.allowed() {
                return (held, false);
            }
            match fs::canonicalize(root) {
                Ok(path) if crate::core::paths::resolve_absolute_path(&path) == path => {
                    scopes.push(walker::use_scope(&path).to_path_buf());
                    bindings.push((root, path));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    // Preflight reports PathGone for a vanished candidate.
                    // If the spelling reappears, this sweep cannot admit it.
                    held.insert(root.clone());
                }
                _ => return (held, false),
            }
        }
        if scopes.is_empty() {
            return (held, survey.allowed());
        }
        let native = crate::platform::current();
        let continue_scan = || survey.allowed();
        let descriptors = platform.map_or_else(
            || {
                #[cfg(target_os = "linux")]
                {
                    open_paths_for_batch(&scopes, &continue_scan)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    walker::collect_open_path_ancestors_with_check(&native, &scopes, &continue_scan)
                }
            },
            |platform| {
                walker::collect_open_path_ancestors_with_check(platform, &scopes, &continue_scan)
            },
        );
        let platform = platform.unwrap_or(&native);
        let (mut paths, mut complete) =
            walker::mutation_reference_paths(platform, &scopes, descriptors, &continue_scan);
        if roots.iter().any(|root| protection::is_next_build(root)) {
            match walker::serves_an_unknown_next_build(platform) {
                Ok(false) => {}
                Ok(true) => {
                    let builds = roots.iter().filter(|root| protection::is_next_build(root));
                    held.extend(builds.cloned());
                }
                Err(_) => complete = false,
            }
        }
        for ((original, physical), scope) in bindings.into_iter().zip(&scopes) {
            if !survey.allowed() {
                return (held, false);
            }
            if paths.contains(scope)
                || !fs::canonicalize(original).is_ok_and(|current| current == physical)
            {
                held.insert(original.clone());
            }
        }
        paths.extend(held);
        (paths, complete && survey.allowed())
    }

    /// Delete one candidate through the full batch-mode safety stack: the
    /// complete `preflight_check` veto suite (hardcoded source-tree floor,
    /// scoring eligibility, active lease, symlink, identity, source markers,
    /// open-file index) followed by fresh content, lease/symlink/identity
    /// and live configured-root rechecks at the mutation point.
    ///
    /// This low-level entry point keeps the same immutable safety rails.
    /// Prompt-driven cleanup should use [`Self::execute_confirmed`] to retain
    /// live pressure checks, complete accounting and the batch failure limit.
    ///
    /// `open_paths` carries a fresh, complete open-file ancestor index for the
    /// open-file veto. Missing evidence is refused when `check_open_files` is
    /// enabled. Before mutation the executor also renews native descriptor,
    /// executable, and mapping evidence for the candidate.
    pub fn delete_candidate_checked(
        &self,
        candidate: &CandidacyScore,
        open_paths: Option<&HashSet<PathBuf>>,
    ) -> Result<CheckedDeletion> {
        // Fail closed if a dry-run executor ever reaches a mutating entry
        // point: refuse rather than guess which mode the caller meant.
        if self.config.dry_run {
            return Err(SbhError::Runtime {
                details: "delete_candidate_checked called on a dry-run executor".to_string(),
            });
        }
        let reference_budget = ReferenceBudget::new(self.config.reference_time_budget);
        let bound_candidate = incremental::bind(candidate);
        let candidate = bound_candidate.as_ref();
        if let Err(reason) = incremental::check_mode(candidate, self.config.mode) {
            return Ok(CheckedDeletion::Skipped(reason));
        }
        let mut sacred = SacredScanStats::default();
        let recover = |incident| self.note_recovery(incident, None);
        if let Err(skip) = self.preflight_check(candidate, open_paths, &mut sacred, Some(&recover))
        {
            return Ok(CheckedDeletion::Skipped(skip));
        }
        if self.config.check_open_files {
            if open_paths.is_none() {
                return Ok(CheckedDeletion::Skipped(SkipReason::OpenScanIncomplete));
            }
            let paths = match self.fresh_references_for_batch(
                std::slice::from_ref(&candidate.path),
                &reference_budget,
                None,
            ) {
                Ok(paths) => paths,
                Err(reason) => return Ok(CheckedDeletion::Skipped(reason)),
            };
            if walker::is_path_open_by_ancestor(&candidate.path, &paths) {
                return Ok(CheckedDeletion::Skipped(SkipReason::FileOpen));
            }
        }
        let started = Instant::now();
        let quarantined = match self.config.mode {
            DeletionMode::Quarantine => {
                self.quarantine_path(candidate, &reference_budget)?;
                true
            }
            DeletionMode::Unlink => {
                self.delete_path(candidate, &reference_budget)?;
                false
            }
        };
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.log_deletion_success(candidate, duration_ms, quarantined);
        Ok(if quarantined {
            CheckedDeletion::Quarantined
        } else {
            CheckedDeletion::Deleted
        })
    }

    // ──────────────────── pre-flight checks ────────────────────

    /// Run the deletion preflight for one candidate without deleting
    /// anything: the ordered veto chain `sbh explain --why-not` reports. The
    /// first refusal wins, exactly as it would in a real batch.
    pub fn explain_preflight(
        &self,
        candidate: &CandidacyScore,
        open_paths: Option<&HashSet<PathBuf>>,
    ) -> std::result::Result<(), SkipReason> {
        incremental::check_mode(candidate, self.config.mode)?;
        let mut sacred = SacredScanStats::default();
        self.preflight_check(candidate, open_paths, &mut sacred, None)
    }

    /// Whether a deletion would refuse the candidate for what it is or holds.
    ///
    /// This is [`Self::explain_preflight`] without the answers that change by
    /// themselves or with the caller: who has it open now, whether this
    /// process may write there, and which source roots it was started for. A
    /// preview for a daemon running as another user needs it that way.
    pub fn explain_contents(
        &self,
        candidate: &CandidacyScore,
    ) -> std::result::Result<(), SkipReason> {
        self.check_admission(candidate)?;
        let meta = fs::symlink_metadata(&candidate.path).map_err(|_| SkipReason::PathGone)?;
        if meta.file_type().is_symlink() {
            return Err(SkipReason::Symlink);
        }
        self.check_contents(candidate, &meta, &mut SacredScanStats::default())
    }

    fn preflight_check(
        &self,
        candidate: &CandidacyScore,
        open_paths: Option<&HashSet<PathBuf>>,
        sacred: &mut SacredScanStats,
        recovery: Option<&dyn Fn(DeletionRecoveryIncident)>,
    ) -> std::result::Result<(), SkipReason> {
        let path = &candidate.path;
        self.check_admission(candidate)?;

        // 1. Path still exists (use symlink_metadata to not follow symlinks).
        let Ok(meta) = fs::symlink_metadata(path) else {
            return Err(SkipReason::PathGone);
        };

        // 2. Reject symlinks — remove_dir_all follows symlinks into the target,
        //    which could destroy data outside watched directories.
        if meta.file_type().is_symlink() {
            return Err(SkipReason::Symlink);
        }

        // Root policy is independent of the candidate's score, tracking state
        // or artifact name. An untracked sibling of a nested repository is
        // protected just as a target directory inside the repository is.
        self.config
            .source_roots
            .authorize(path)
            .map_err(|_| SkipReason::SourceRootDenied)?;

        // 3. Scanner-observed identity must still refer to this same entry.
        self.verify_candidate_identity(candidate, &meta)?;

        // 4. Parent directory is writable (effective permission for this
        //    process). A read-only filesystem is classified apart from a
        //    permission or sandbox refusal: the former needs recovery, the
        //    latter a config fix.
        if let Some(parent) = path.parent() {
            // Snapshot attribution before the native observation. Once it
            // refuses a mutation, another potentially blocking stat must not
            // delay revocation or adopt a replacement parent as its device.
            let parent_device = (recovery.is_some() && !self.config.dry_run)
                .then(|| fs::metadata(parent).ok())
                .flatten()
                .map(|metadata| walker::entry_metadata(&metadata).identity())
                .filter(|identity| identity_is_supported(*identity))
                .map(|identity| identity.device_id);
            match writability(parent) {
                Writability::Writable => {}
                Writability::ReadOnlyFilesystem => {
                    let failed_at = Instant::now();
                    if !self.config.dry_run
                        && let Some(recovery) = recovery
                    {
                        // Unlink changes the parent, which may be on a
                        // different device when the candidate is a mount root.
                        // Never assign this refusal the child's scan identity.
                        recovery(DeletionRecoveryIncident {
                            path: parent.to_path_buf(),
                            device_id: parent_device,
                            cause: RecoveryCause::ReadOnly,
                            failed_at,
                        });
                    }
                    return Err(SkipReason::FilesystemReadOnly);
                }
                Writability::NotWritable => return Err(SkipReason::NotWritable),
            }
        }

        self.check_contents(candidate, &meta, sacred)?;

        // 7. Not currently open by any process (Linux /proc check).
        if let Some(open) = open_paths
            && walker::is_path_open_by_ancestor(path, open)
        {
            return Err(SkipReason::FileOpen);
        }

        Ok(())
    }

    /// The first refusals of the preflight. They hold for every caller, and
    /// for a path that cannot be read as well.
    fn check_admission(&self, candidate: &CandidacyScore) -> std::result::Result<(), SkipReason> {
        let path = &candidate.path;
        // 0. Hardcoded source-tree refusal — runs BEFORE the existence check
        //    so the result holds even for stat-failing paths. This is the
        //    carnage-prevention floor: operators cannot disable it via config.
        //    Background: on 2026-05-16 sbh wiped ~87 working trees under
        //    /data/projects on trj when its scorer misclassified source crate
        //    directories as build artifacts. On 2026-05-22 the same scoring
        //    bug deleted synced frankenterm crate stubs across the vmi worker
        //    fleet. Hardcoded path refusal makes both impossible regardless
        //    of `root_paths` / `excluded_paths` config.
        if is_hardcoded_source_tree(path) {
            return Err(SkipReason::HardcodedSourceTree);
        }

        // 0b. A lease is acquired before the target directory is created, so
        // this check closes the register/scan race as well as the later
        // scan/delete race. Locked-but-expired or over-quota targets remain
        // protected until their watchdog terminates the owner and the kernel
        // releases the lock; they are never deleted in the same cycle.
        if active_lease::path_is_actively_leased(path)
            || active_lease::lease_sidecar_blocks_removal(path)
        {
            return Err(SkipReason::ActiveLease);
        }

        // Public plans and per-item callers can bypass `plan()`. Enforce the
        // receiving executor's policy here, including suspended categories.
        eligibility::check(candidate, &self.config)
    }

    /// Content evidence can expire without changing the candidate's inode.
    /// Repeat these bounded walks after authorization hooks. `SacredScanStats`
    /// only reuses positive vetoes; an earlier clear walk never grants reuse.
    fn check_contents(
        &self,
        candidate: &CandidacyScore,
        meta: &fs::Metadata,
        sacred: &mut SacredScanStats,
    ) -> std::result::Result<(), SkipReason> {
        let path = &candidate.path;
        if path
            .file_name()
            .is_some_and(protection::is_emergency_receipt_name)
        {
            return Err(SkipReason::SacredStowaway);
        }

        // 5. Does not contain a repository, protection marker, active lease
        //    or configured protected-path glob at any depth. The sacred walk
        //    in 6c stops at depth 3; whole-tree removal needs the deeper proof.
        if meta.is_dir() {
            self.check_descendant_protection(path)?;
        }

        // A deep source subtree need not contain its repository's .git marker.
        // This also covers linked worktrees, whose marker is an ancestor file.
        // Keep tracked content even when its name resembles a build artifact.
        if contains_tracked_git_content(path) {
            return Err(SkipReason::ContainsGit);
        }

        // 6. Does not look like a Cargo source root that a target-name
        //    heuristic misclassified. This final guard is intentionally
        //    independent of scoring so stale/buggy candidates cannot reach
        //    remove_dir_all.
        if meta.is_dir() && contains_cargo_manifest_without_artifact_markers(path) {
            return Err(SkipReason::ContainsCargoManifest);
        }

        // 6b. Source-code marker check — catches stubs that the cargo-only
        //     veto misses. Any directory containing Cargo.toml, package.json,
        //     pyproject.toml, go.mod, *.rs/*.py/*.ts/*.go source files is
        //     treated as source regardless of build-output markers.
        //
        //     Carve-out: a directory positively identified as a Go cache is
        //     exempt. Every cached module in a GOMODCACHE legitimately ships
        //     its own `go.mod` + `.go` files, which would otherwise trip this
        //     veto and make the (read-only, regenerable) module cache
        //     permanently unreclaimable. The structural GoCache identity
        //     (trim.txt + hex shards, or cache/download) cannot be produced by
        //     a real source tree, so the exemption is safe.
        if meta.is_dir()
            && candidate.classification.category != ArtifactCategory::GoCache
            && looks_like_source_code(path)
        {
            return Err(SkipReason::LooksLikeSourceCode);
        }

        // 6c. Sacred containment: the candidate must not be, or hold within
        //     the bounded walk, a sacred path (.beads/, *.db, .sbh-protect,
        //     operator protected_paths). The daemon's and CLI's scoring
        //     stages check this too, but the executor is the one route shared
        //     by the daemon, `clean` and `emergency`, so the rail lives here
        //     and does not depend on what any scoring stage did.
        if meta.is_dir() && sacred.contains_sacred(path, &self.config) {
            return Err(SkipReason::SacredStowaway);
        }

        // 6d. Build output that somebody made or moved here after the scan, or
        //     whose sources have gone since.
        if candidate.classification.category == ArtifactCategory::BuildOutput
            && scoring::build_output_keep_reason(path, Duration::MAX).is_some()
        {
            return Err(SkipReason::BuildOutputNeeded);
        }

        // 6e. A link or a service leads to a program in it. Nothing opens that
        //     program between two runs, so the open-file check cannot see it.
        if meta.is_dir() {
            match installed_programs::is_installed_from(path) {
                Some(false) => {}
                Some(true) => return Err(SkipReason::InstalledProgram),
                None => return Err(SkipReason::ContainmentIncomplete),
            }
        }

        Ok(())
    }

    /// Reuse the bounded containment pass for late leases and protections.
    /// A caller's authorization can yield or start work below an unchanged
    /// candidate inode, so its earlier clear pass is not reusable evidence.
    fn check_descendant_protection(&self, path: &Path) -> std::result::Result<(), SkipReason> {
        match deep_containment(path, DEEP_CONTAINMENT_MAX_DIRS, &self.config.sacred_paths) {
            DeepContainment::Clear => Ok(()),
            DeepContainment::Repository => Err(SkipReason::ContainsGit),
            DeepContainment::ProtectMarker
            | DeepContainment::ConfiguredPath
            | DeepContainment::Truncated => Err(SkipReason::SacredStowaway),
            DeepContainment::ActiveLease => Err(SkipReason::ActiveLease),
            DeepContainment::Incomplete => Err(SkipReason::ContainmentIncomplete),
        }
    }

    // ──────────────────── deletion ────────────────────

    fn verify_candidate_identity(
        &self,
        candidate: &CandidacyScore,
        metadata: &fs::Metadata,
    ) -> std::result::Result<(), SkipReason> {
        let Some(expected) = candidate.identity else {
            return if self.config.require_identity {
                Err(SkipReason::IdentityUnavailable)
            } else {
                Ok(())
            };
        };
        if !identity_is_supported(expected) {
            return Err(SkipReason::IdentityUnavailable);
        }

        let current = walker::entry_metadata(metadata).identity();
        if !identity_is_supported(current) {
            return Err(SkipReason::IdentityUnavailable);
        }
        if current != expected {
            return Err(SkipReason::IdentityMismatch);
        }

        Ok(())
    }

    /// Fresh content and policy checks shared by both mutation backends.
    /// The final direct-protection, lease and identity checks follow the
    /// recursive work. This narrows the observation window; it does not make
    /// concurrent filesystem or policy changes atomic with removal.
    fn check_before_mutation(
        &self,
        candidate: &CandidacyScore,
        sacred: &mut SacredScanStats,
        checks: MutationChecks<'_>,
    ) -> std::result::Result<(fs::Metadata, Option<incremental::Guard>), SkipReason> {
        let renew_authority = checks.authorize;
        let path = &candidate.path;
        eligibility::check(candidate, &self.config)?;
        self.config
            .source_roots
            .authorize(path)
            .map_err(|_| SkipReason::SourceRootDenied)?;
        let before = fs::symlink_metadata(path).map_err(|_| SkipReason::PathGone)?;
        if before.file_type().is_symlink() {
            return Err(SkipReason::Symlink);
        }
        self.verify_candidate_identity(candidate, &before)?;
        self.check_contents(candidate, &before, sacred)?;

        // The recursive inspection can outlive a policy change, shutdown or
        // recovery of the pressured filesystem. Earlier consent must not
        // authorize a mutation after that work. Keep the final binding checks
        // below: the renewal itself may also block or change the filesystem.
        if let Some(renew_authority) = renew_authority {
            renew_authority(candidate)?;
        }
        let renew_references = self.config.check_open_files && !self.config.dry_run;
        if renew_references {
            // Reopening an existing descendant need not change this root's
            // identity or mtime. Batch admission cannot authorize mutation
            // after a callback, receipt fsync, or quarantine preparation.
            let paths = self.fresh_references_for_batch(
                std::slice::from_ref(path),
                checks.reference_budget,
                checks.stop_references,
            )?;
            if walker::is_path_open_by_ancestor(path, &paths) {
                return Err(SkipReason::FileOpen);
            }
        }
        if renew_authority.is_some() || renew_references {
            // The callback and process probe can both outlive content
            // evidence. Renew every content veto before the final binding
            // checks, including databases and configured stowaway globs.
            self.check_contents(candidate, &before, sacred)?;
        }
        // Native process observation and the renewed containment walk can
        // outlive shutdown, pressure recovery, or policy demotion. Their
        // success supplies filesystem evidence, never continuing permission.
        // Keep the binding checks below after this potentially blocking hook.
        if let Some(renew_authority) = renew_authority {
            renew_authority(candidate)?;
        }

        // The shared policy can be replaced while the recursive work runs.
        // Renew scope before the final direct-protection and identity checks.
        self.config
            .source_roots
            .authorize(path)
            .map_err(|_| SkipReason::SourceRootDenied)?;

        // A direct or ancestor marker, source marker, or cache-layout change
        // can arise while the recursive checks run. Do not reuse admission's
        // unprotected verdict, even when the inode is unchanged.
        eligibility::check(candidate, &self.config)?;
        // Unlike the admission probe, these locks survive the entire removal.
        // New sessions are excluded by the confined traversal's entry guard.
        let incremental_guard = incremental::acquire(candidate)?;
        // Recheck immediately before mutation. A lease can begin after the
        // earlier preflight, and deleting despite the newly held lock would
        // recreate the exact scan/reap race this protection exists to close.
        if active_lease::path_is_actively_leased(path)
            || active_lease::lease_sidecar_blocks_removal(path)
        {
            return Err(SkipReason::ActiveLease);
        }
        let meta = fs::symlink_metadata(path).map_err(|_| SkipReason::PathGone)?;
        if meta.file_type().is_symlink() {
            return Err(SkipReason::Symlink);
        }
        self.verify_candidate_identity(candidate, &meta)?;
        // Even callers that do not require a scanner identity must mutate
        // the same object whose contents this final walk just inspected.
        if walker::entry_metadata(&before).identity() != walker::entry_metadata(&meta).identity() {
            return Err(SkipReason::IdentityMismatch);
        }
        if let Some(recovery) = checks.recovery {
            recovery.check_metadata(&meta)?;
        }
        Ok((meta, incremental_guard))
    }

    fn recheck_before_mutation(
        &self,
        candidate: &CandidacyScore,
        reference_budget: &ReferenceBudget,
    ) -> Result<(fs::Metadata, Option<incremental::Guard>)> {
        self.check_before_mutation(
            candidate,
            &mut SacredScanStats::default(),
            MutationChecks::standalone(reference_budget),
        )
        .map_err(|reason| SbhError::SafetyVeto {
            path: candidate.path.clone(),
            reason: reason.explanation().to_string(),
        })
    }

    fn delete_path(
        &self,
        candidate: &CandidacyScore,
        reference_budget: &ReferenceBudget,
    ) -> Result<()> {
        let (mut meta, mut incremental_guard) =
            self.recheck_before_mutation(candidate, reference_budget)?;
        let attempt_id = self.begin_unlink_receipt(candidate, &meta);
        if attempt_id.is_some() {
            drop(incremental_guard.take());
            let renewed = self
                .check_before_mutation(
                    candidate,
                    &mut SacredScanStats::default(),
                    MutationChecks::standalone(reference_budget),
                )
                .and_then(|checked| {
                    if walker::entry_metadata(&meta).identity()
                        == walker::entry_metadata(&checked.0).identity()
                    {
                        Ok(checked)
                    } else {
                        Err(SkipReason::IdentityMismatch)
                    }
                });
            match renewed {
                Ok((current, guard)) => {
                    meta = current;
                    incremental_guard = guard;
                }
                Err(reason) => {
                    self.finish_unlink_receipt(
                        candidate,
                        &meta,
                        attempt_id.as_deref(),
                        UnlinkReceiptOutcome::Cancelled(reason),
                    );
                    return Err(SbhError::SafetyVeto {
                        path: candidate.path.clone(),
                        reason: reason.explanation().to_string(),
                    });
                }
            }
        }
        let result = Self::delete_after_check(candidate, &meta, incremental_guard.as_ref(), None)
            .and_then(|outcome| match outcome {
                DirectDeletion::Deleted => Ok(()),
                DirectDeletion::Stopped { reason, .. } => Err(SbhError::SafetyVeto {
                    path: candidate.path.clone(),
                    reason: reason.explanation().to_string(),
                }),
            });
        if let Err(error) = &result {
            let _ = self.note_native_failure(candidate, &meta, error, Instant::now(), None);
        }
        let outcome = match &result {
            Ok(()) => UnlinkReceiptOutcome::Completed,
            Err(error) => UnlinkReceiptOutcome::Failed(error),
        };
        self.finish_unlink_receipt(candidate, &meta, attempt_id.as_deref(), outcome);
        result
    }

    fn delete_after_check(
        candidate: &CandidacyScore,
        metadata: &fs::Metadata,
        incremental_guard: Option<&incremental::Guard>,
        during_removal: Option<AuthorizationCheck<'_>>,
    ) -> Result<DirectDeletion> {
        let path = &candidate.path;
        #[cfg(test)]
        if let Some(error) = tests::injected_unlink_error(path) {
            return Err(SbhError::io(path, error));
        }
        // Reuse the confined quarantine traversal without creating a store or
        // recovery record: emergency removal must work at ENOSPC. The exact
        // metadata just checked remains the expected root identity. Only
        // recognized regenerable caches may widen directory permissions.
        let mut remaining = 0usize;
        let mut stopped = None;
        let mut gate = || {
            if stopped.is_some() {
                return false;
            }
            if remaining == 0 {
                if let Some(authorize) = during_removal
                    && let Err(reason) = authorize(candidate)
                {
                    stopped = Some(reason);
                    return false;
                }
                remaining = DIRECT_AUTHORITY_RECHECK_STEPS;
            }
            remaining -= 1;
            true
        };
        let outcome = if let Some(guard) = incremental_guard {
            quarantine::remove_direct_with_authority(
                path,
                metadata,
                false,
                Some(&|relative, device, inode, is_directory| {
                    guard.authorize_entry(relative, device, inode, is_directory)
                }),
                &mut gate,
            )
        } else {
            quarantine::remove_direct_with_authority(
                path,
                metadata,
                classification_allows_force_remove(&candidate.classification),
                None,
                &mut gate,
            )
        }
        .map_err(|e| SbhError::io(path, e))?;
        if !outcome.completed {
            let reason = stopped.ok_or_else(|| SbhError::Runtime {
                details: "recursive removal paused without an authority refusal".to_string(),
            })?;
            return Ok(DirectDeletion::Stopped {
                reason,
                unlinked_entries: outcome.unlinked_entries,
            });
        }

        // Post-deletion verification (symlink_metadata to avoid following dangling symlinks).
        if fs::symlink_metadata(path).is_ok() {
            return Err(SbhError::Runtime {
                details: format!("path still exists after deletion: {}", path.display()),
            });
        }

        Ok(DirectDeletion::Deleted)
    }

    /// Layer 7: move the candidate into the quarantine of the scan root it
    /// lives under (its mount point when no root matches). Failure never
    /// authorizes an unlink: a busy store or failed recovery record must not
    /// silently turn a recoverable cleanup into permanent data loss.
    fn quarantine_path(
        &self,
        candidate: &CandidacyScore,
        reference_budget: &ReferenceBudget,
    ) -> Result<()> {
        let (metadata, incremental_guard) =
            self.recheck_before_mutation(candidate, reference_budget)?;
        if incremental_guard.is_some() {
            return Err(SbhError::SafetyVeto {
                path: candidate.path.clone(),
                reason: SkipReason::IncrementalQuarantineUnsupported
                    .explanation()
                    .to_string(),
            });
        }
        match self
            .quarantine_after_check(
                candidate,
                &metadata,
                &mut SacredScanStats::default(),
                MutationChecks::standalone(reference_budget),
            )
            .map_err(|failure| failure.error)?
        {
            CheckedDeletion::Skipped(reason) => Err(SbhError::SafetyVeto {
                path: candidate.path.clone(),
                reason: reason.explanation().to_string(),
            }),
            CheckedDeletion::Deleted | CheckedDeletion::Quarantined => Ok(()),
        }
    }

    /// What a quarantine record keeps of the decision: the structural evidence
    /// for removal receipts and policy renewal even after the decision log ages
    /// out. A generic `CacheDir` classification alone cannot prove target-only
    /// admission.
    fn quarantine_evidence(&self, candidate: &CandidacyScore) -> serde_json::Value {
        let mut evidence = serde_json::json!({
            "category": format!("{:?}", candidate.classification.category),
            "certainty": format!("{:?}", candidate.decision.certainty),
            "score": candidate.total_score,
        });
        if let Some(root) = self.target_only_root.as_deref().and_then(Path::to_str) {
            evidence["target_only_root"] = serde_json::Value::from(root);
        }
        if self.for_clean {
            evidence[quarantine::MADE_BY_CLEAN] = serde_json::Value::from(true);
        }
        evidence
    }

    fn quarantine_after_check(
        &self,
        candidate: &CandidacyScore,
        metadata: &fs::Metadata,
        sacred: &mut SacredScanStats,
        checks: MutationChecks<'_>,
    ) -> std::result::Result<CheckedDeletion, MutationFailure> {
        // Even private callers arriving after a previously successful
        // preflight cannot rename a newly recognized incremental root.
        if let Err(reason) = incremental::check_mode(candidate, DeletionMode::Quarantine) {
            return Ok(CheckedDeletion::Skipped(reason));
        }
        let path = &candidate.path;
        let store = QuarantineStore::for_root(&quarantine::quarantine_root_for(
            path,
            &self.config.quarantine_roots,
        ));
        let decision_id = crate::scanner::decision_record::stable_decision_id(
            path,
            candidate.identity,
            candidate.size_bytes,
        );
        let sacred = std::cell::RefCell::new(sacred);
        let renew_authority = || {
            // Store preparation and fsync can outlive both the open-file
            // sweep and every earlier protection check. Renew the complete
            // mutation boundary, renewing the caller's live permission after
            // its process and containment observations as well:
            // a new ancestor marker, exclusion alias, nested database or
            // source-root restriction is just as binding as a new lease.
            let (_, incremental_guard) =
                self.check_before_mutation(candidate, &mut sacred.borrow_mut(), checks)?;
            if incremental_guard.is_some() {
                return Err(SkipReason::IncrementalQuarantineUnsupported);
            }
            Ok(())
        };
        let recover = |failure: &quarantine::QuarantineRecoveryFailure| {
            self.note_recovery(
                DeletionRecoveryIncident {
                    path: failure.path.clone(),
                    device_id: failure.device_id,
                    cause: failure.cause,
                    failed_at: failure.failed_at,
                },
                checks.recovery,
            );
        };
        match store.quarantine_checked(
            path,
            metadata,
            &decision_id,
            candidate.size_bytes,
            self.config.quarantine_ttl,
            Some(self.quarantine_evidence(candidate)),
            Some(&renew_authority),
            Some(&recover),
        ) {
            Ok(record) => {
                eprintln!(
                    "[SBH-QUARANTINE] held {} at {} (restore: sbh undo {decision_id})",
                    path.display(),
                    record.quarantine_path.display()
                );
                Ok(CheckedDeletion::Quarantined)
            }
            Err(QuarantineUnavailable::AuthorizationDenied(reason)) => {
                Ok(CheckedDeletion::Skipped(reason))
            }
            Err(QuarantineUnavailable::FilesystemFailure {
                path,
                errno,
                recovery_cause,
                ..
            }) => {
                let error = std::io::Error::from_raw_os_error(errno);
                Err(MutationFailure {
                    error: SbhError::io(path, error),
                    recovery_cause,
                })
            }
            Err(reason) => {
                let detail = match &reason {
                    QuarantineUnavailable::CrossDevice => "cross_device".to_string(),
                    other => other.to_string(),
                };
                eprintln!(
                    "[SBH-QUARANTINE] quarantine_unavailable for {} ({detail}); candidate retained",
                    path.display()
                );
                self.log_event(ActivityEvent::Info {
                    message: format!(
                        "quarantine_unavailable path={} decision_id={decision_id} reason={detail} action=retain",
                        path.display()
                    ),
                });
                Err(MutationFailure {
                    error: SbhError::Runtime {
                        details: format!(
                            "quarantine unavailable for {}: {detail}; candidate retained",
                            path.display()
                        ),
                    },
                    recovery_cause: None,
                })
            }
        }
    }

    // ──────────────────── logging helpers ────────────────────

    fn log_event(&self, event: ActivityEvent) {
        if let Some(observer) = &self.activity_observer {
            observer(&event);
        }
        if let Some(logger) = &self.logger {
            logger.send(event);
        }
    }

    fn log_deletion_success(
        &self,
        candidate: &CandidacyScore,
        duration_ms: u64,
        quarantined: bool,
    ) {
        self.log_event(ActivityEvent::ArtifactDeleted {
            path: candidate.path.to_string_lossy().to_string(),
            category: candidate.classification.category,
            completed_at: std::time::SystemTime::now(),
            size_bytes: candidate.size_bytes,
            score: candidate.total_score,
            factors: factors_to_record(&candidate.factors),
            pressure: String::new(), // Caller doesn't pass pressure level here
            free_pct: 0.0,
            duration_ms,
            decision_id: Some(crate::scanner::decision_record::stable_decision_id(
                &candidate.path,
                candidate.identity,
                candidate.size_bytes,
            )),
            quarantined,
        });
    }

    fn log_dry_run(_candidate: &CandidacyScore) {
        // Dry-run candidates are displayed at the CLI level; no audit event is
        // emitted to avoid polluting the stats engine (ScanCompleted counts, etc.).
    }
}

// ──────────────────── writable check ────────────────────

fn identity_is_supported(identity: walker::FsIdentity) -> bool {
    #[cfg(unix)]
    {
        let _ = identity;
        true
    }
    #[cfg(not(unix))]
    {
        // The non-Unix fallback currently cannot provide stable inode/device
        // identity. Treat a zero/zero identity as unavailable so v2 deletion
        // fails closed instead of comparing only the file kind.
        identity.device_id != 0 || identity.inode != 0
    }
}

/// Check if the current process can write to the given path.
///
/// Uses `access(W_OK)` on Unix which checks effective permissions (owner, group,
/// ACLs, and mount flags) — more reliable than `permissions().readonly()` which
/// only checks if any write bit is set.
/// Whether this process can write into a directory, and if not, why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Writability {
    Writable,
    /// The filesystem is mounted read-only: recovery, not a retry.
    ReadOnlyFilesystem,
    /// Permission, sandbox, or any other refusal.
    NotWritable,
}

#[cfg(unix)]
fn classify_access_error(errno: nix::errno::Errno) -> Writability {
    if errno == nix::errno::Errno::EROFS {
        Writability::ReadOnlyFilesystem
    } else {
        Writability::NotWritable
    }
}

pub(super) fn writability(path: &Path) -> Writability {
    match fs_writability(path) {
        // ProtectSystem=strict makes every path outside ReadWritePaths= a
        // read-only bind, which also answers EROFS: a sandbox refusal.
        Writability::ReadOnlyFilesystem if read_only_is_mount_local(path) => {
            Writability::NotWritable
        }
        other => other,
    }
}

/// Write flags of the most specific mount in an observed Linux namespace.
/// This does not establish directory permissions or authorize a mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountWriteState {
    /// Both the namespace mount and its superblock permit writes.
    Writable,
    /// This namespace made a writable filesystem read-only.
    NamespaceReadOnly,
    /// The filesystem's superblock is read-only.
    FilesystemReadOnly,
}

fn is_resolved_absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
}

/// The attachment of one mount in a namespace. A covered mount remains in
/// mountinfo, so pathname depth and record order cannot establish visibility.
struct MountWriteRecord {
    parent: u64,
    mount_point: PathBuf,
    view: MountView,
}

/// What a visible mount point leads to.
#[derive(Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct MountView {
    state: MountWriteState,
    /// `major:minor` of the superblock.
    filesystem: String,
    /// The directory of that filesystem found at the mount point, if the
    /// filesystem is one that says so.
    directory: Option<PathBuf>,
}

/// Filesystems whose mounts name the directory they show in mountinfo. The
/// kernel lets a filesystem write that field itself, and NFS always writes
/// `/`, so two NFS mounts that show the same folder look unrelated.
const NAMES_ITS_DIRECTORY: [&str; 10] = [
    "bcachefs", "btrfs", "ext2", "ext3", "ext4", "f2fs", "overlay", "tmpfs", "xfs", "zfs",
];

/// Parsed once per admission group. Ancestor lookups avoid re-parsing and
/// unescaping a potentially large container namespace for every candidate.
struct MountTable {
    mounts: BTreeMap<PathBuf, MountView>,
}

impl MountTable {
    fn parse(mountinfo: &str) -> Option<Self> {
        let read_only = |options: &str| {
            let ro = options.split(',').any(|option| option == "ro");
            let rw = options.split(',').any(|option| option == "rw");
            (ro != rw).then_some(ro)
        };
        let mut records = BTreeMap::new();
        for line in mountinfo.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let (mount_fields, super_fields) = line.split_once(" - ")?;
            let mut fields = mount_fields.split_whitespace();
            let id = fields.next()?.parse::<u64>().ok()?;
            let parent = fields.next()?.parse::<u64>().ok()?;
            let filesystem = fields.next()?.to_owned();
            let directory = fields.next()?;
            let mount_point = fields.next()?;
            let mount_options = fields.next()?;
            let mut super_fields = super_fields.split_whitespace();
            let fs_type = super_fields.next()?;
            let super_options = super_fields.nth(1)?;
            let mount_point =
                PathBuf::from(crate::relocate::survey::unescape_mountinfo(mount_point));
            if !is_resolved_absolute(&mount_point) {
                return None;
            }
            let mount_ro = read_only(mount_options)?;
            let super_ro = read_only(super_options)?;
            let state = if super_ro {
                MountWriteState::FilesystemReadOnly
            } else if mount_ro {
                MountWriteState::NamespaceReadOnly
            } else {
                MountWriteState::Writable
            };
            let record = MountWriteRecord {
                parent,
                mount_point,
                view: MountView {
                    state,
                    filesystem,
                    directory: NAMES_ITS_DIRECTORY
                        .contains(&fs_type)
                        .then(|| crate::relocate::survey::unescape_mountinfo(directory).into()),
                },
            };
            if records.insert(id, record).is_some() {
                return None;
            }
        }
        Self::from_records(&records)
    }

    fn from_records(records: &BTreeMap<u64, MountWriteRecord>) -> Option<Self> {
        let mut root = None;
        let mut children = BTreeMap::<u64, BTreeMap<&Path, u64>>::new();
        for (&id, record) in records {
            if record.parent == id || !records.contains_key(&record.parent) {
                // The process root may have an unlisted parent (chroot), or
                // name itself. A missing non-root parent is incomplete evidence.
                if record.mount_point != Path::new("/") || root.replace(id).is_some() {
                    return None;
                }
                continue;
            }
            let parent = records.get(&record.parent)?;
            if !record.mount_point.starts_with(&parent.mount_point)
                || children
                    .entry(record.parent)
                    .or_default()
                    .insert(record.mount_point.as_path(), id)
                    .is_some()
            {
                // Equal-point stacks must form a parent chain. Siblings at
                // the same point do not say which mount lookup would reach.
                return None;
            }
        }
        let root = root?;

        // Every node has one parent, so a disconnected parent cycle cannot
        // be reached from this root. Validate hidden nodes too: unknown
        // topology must not turn into a positive planning denial.
        let mut pending = vec![root];
        let mut reached = 0;
        while let Some(id) = pending.pop() {
            reached += 1;
            if let Some(attached) = children.get(&id) {
                pending.extend(attached.values().copied());
            }
        }
        if reached != records.len() {
            return None;
        }

        let mut mounts = BTreeMap::new();
        pending.push(root);
        while let Some(id) = pending.pop() {
            let record = records.get(&id)?;
            let attached = children.get(&id);
            if let Some(cover) =
                attached.and_then(|entries| entries.get(record.mount_point.as_path()))
            {
                // A mount stacked directly on this one hides both it and
                // all other submounts attached to it, regardless of line order.
                pending.push(*cover);
                continue;
            }
            mounts.insert(record.mount_point.clone(), record.view.clone());
            if let Some(attached) = attached {
                for (&point, &child) in attached {
                    // A sibling mounted at a strict ancestor covers this
                    // older attachment and its entire subtree. Follow only
                    // the mounts reached through the visible parent.
                    if !point
                        .ancestors()
                        .skip(1)
                        .any(|ancestor| attached.contains_key(ancestor))
                    {
                        pending.push(child);
                    }
                }
            }
        }
        Some(Self { mounts })
    }

    fn state_for(&self, path: &Path) -> Option<MountWriteState> {
        if !is_resolved_absolute(path) {
            return None;
        }
        path.ancestors()
            .find_map(|ancestor| self.mounts.get(ancestor).map(|view| view.state))
    }
}

/// Every mount a path can reach in this process's namespace, with the
/// directory it shows. `None` when the kernel's table is not a complete,
/// consistent snapshot.
#[cfg(target_os = "linux")]
pub(crate) fn mounted_directories() -> Option<Vec<crate::platform::pal::MountedDirectory>> {
    mounted_directories_in(&planning_mountinfo()?)
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn mounted_directories_in(
    mountinfo: &str,
) -> Option<Vec<crate::platform::pal::MountedDirectory>> {
    let table = MountTable::parse(mountinfo)?;
    Some(
        table
            .mounts
            .into_iter()
            .map(|(path, view)| crate::platform::pal::MountedDirectory {
                path,
                filesystem: view.filesystem,
                directory: view.directory,
            })
            .collect(),
    )
}

/// Classify an absolute, resolved path using a complete mountinfo snapshot.
/// Malformed entries or contradictory flags make the snapshot unknown.
#[must_use]
pub fn mount_write_state_in(mountinfo: &str, path: &Path) -> Option<MountWriteState> {
    MountTable::parse(mountinfo)?.state_for(path)
}

/// Whether the mount holding `path` is a read-only bind of this namespace.
///
/// Its mount entry is `ro` while the superblock is `rw`: the bind systemd's
/// `ProtectSystem=strict` applies to every path outside `ReadWritePaths=`.
/// A filesystem mounted or remounted read-only, including the error remounts
/// of ext4 and btrfs, has a read-only superblock instead. `None` when no
/// mount entry contains `path`.
#[must_use]
pub fn read_only_bind_in(mountinfo: &str, path: &Path) -> Option<bool> {
    mount_write_state_in(mountinfo, path).map(|state| state == MountWriteState::NamespaceReadOnly)
}

/// A positively observed access refusal, not uncertain filesystem evidence.
#[cfg(any(feature = "daemon", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanningWriteDenial {
    Permissions,
    NamespaceReadOnly,
}

/// Bounded diagnostic for an admission group; paths are not retained en masse.
#[cfg(any(feature = "daemon", test))]
#[derive(Debug, Default)]
pub(crate) struct PlanningWriteRefusals {
    permissions: usize,
    namespace_read_only: usize,
    first: Option<PathBuf>,
}

#[cfg(any(feature = "daemon", test))]
impl PlanningWriteRefusals {
    pub(crate) fn summary(&self) -> Option<String> {
        let count = self.permissions.saturating_add(self.namespace_read_only);
        (count > 0).then(|| {
            format!(
                "held {count} candidate(s) before planning: namespace_read_only={}, \
                 permission_denied={}; first={}. Inspect the daemon's sandbox \
                 grants and parent-directory permissions",
                self.namespace_read_only,
                self.permissions,
                self.first
                    .as_deref()
                    .map_or_else(String::new, |path| path.display().to_string()),
            )
        })
    }
}

/// Remove positively unwritable paths before risk/byte and Canary admission.
/// This is read-only and worker-only: native path probes must not run on the
/// pressure monitor or while holding policy/configuration locks.
///
/// Unknown observations and genuine read-only filesystems remain subject to
/// fresh executor preflight, which owns the mount-Recovery transition. A
/// retained candidate has NOT been proved writable or safe to remove.
#[cfg(any(feature = "daemon", test))]
pub(crate) fn retain_planning_write_access(
    candidates: &mut Vec<CandidacyScore>,
) -> PlanningWriteRefusals {
    let mountinfo = planning_mountinfo();
    retain_planning_write_access_in(candidates, mountinfo.as_deref())
}

#[cfg(any(feature = "daemon", target_os = "linux", test))]
fn planning_mountinfo() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;

        // A truncated namespace table could hide a more specific writable
        // mount. An oversized or unreadable snapshot is unknown, never a
        // permission to infer denials from its prefix.
        const MAX_BYTES: usize = 4 * 1024 * 1024;
        let limit = u64::try_from(MAX_BYTES).ok()?.checked_add(1)?;
        let mut reader = fs::File::open("/proc/self/mountinfo").ok()?.take(limit);
        let mut table = String::new();
        reader.read_to_string(&mut table).ok()?;
        drop(reader);
        (table.len() <= MAX_BYTES).then_some(table)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(any(feature = "daemon", test))]
fn resolved_mount_state(table: Option<&MountTable>, path: &Path) -> Option<MountWriteState> {
    let table = table?;
    let resolved = fs::canonicalize(path).ok()?;
    table.state_for(&resolved)
}

#[cfg(any(feature = "daemon", test))]
fn parent_write_denial(parent: &Path, table: Option<&MountTable>) -> Option<PlanningWriteDenial> {
    match resolved_mount_state(table, parent) {
        Some(MountWriteState::NamespaceReadOnly) => {
            return Some(PlanningWriteDenial::NamespaceReadOnly);
        }
        Some(MountWriteState::FilesystemReadOnly) => return None,
        Some(MountWriteState::Writable) | None => {}
    }
    #[cfg(unix)]
    {
        use nix::errno::Errno;
        use nix::unistd::{AccessFlags, access};

        // Unlinking requires both write and search permission on the parent.
        // EROFS, missing paths and observation failures are deliberately not
        // relabeled as sandbox drift.
        if matches!(
            access(parent, AccessFlags::W_OK | AccessFlags::X_OK),
            Err(Errno::EACCES | Errno::EPERM)
        ) {
            return Some(PlanningWriteDenial::Permissions);
        }
    }
    None
}

#[cfg(any(feature = "daemon", test))]
fn retain_planning_write_access_in(
    candidates: &mut Vec<CandidacyScore>,
    mountinfo: Option<&str>,
) -> PlanningWriteRefusals {
    const MAX_PARENTS: usize = 256;
    let table = mountinfo.and_then(MountTable::parse);
    let mut parents = BTreeMap::new();
    retain_planning_write_access_with(candidates, |path| {
        // A read-only bind may start at the candidate itself even though its
        // parent is writable. Checking only the parent misses that surface.
        match resolved_mount_state(table.as_ref(), path) {
            Some(MountWriteState::NamespaceReadOnly) => {
                return Some(PlanningWriteDenial::NamespaceReadOnly);
            }
            Some(MountWriteState::FilesystemReadOnly) => return None,
            Some(MountWriteState::Writable) | None => {}
        }
        let parent = path.parent()?;
        if let Some(denial) = parents.get(parent) {
            return *denial;
        }
        if parents.len() >= MAX_PARENTS {
            parents.clear();
        }
        let denial = parent_write_denial(parent, table.as_ref());
        parents.insert(parent.to_path_buf(), denial);
        denial
    })
}

#[cfg(any(feature = "daemon", test))]
fn retain_planning_write_access_with(
    candidates: &mut Vec<CandidacyScore>,
    mut denial_for: impl FnMut(&Path) -> Option<PlanningWriteDenial>,
) -> PlanningWriteRefusals {
    // Close safety vetoes over the COMPLETE identity/path graph first. Even
    // a denied non-veto candidate can be the alias bridge that protects an
    // otherwise writable observation of the same tree.
    *candidates = crate::scanner::planner::admit_candidates(std::mem::take(candidates));
    let mut refused = PlanningWriteRefusals::default();
    candidates.retain(|candidate| {
        if !matches!(
            candidate.decision.action,
            DecisionAction::Delete | DecisionAction::Review
        ) {
            return true;
        }
        let Some(denial) = denial_for(&candidate.path) else {
            return true;
        };
        match denial {
            PlanningWriteDenial::Permissions => refused.permissions += 1,
            PlanningWriteDenial::NamespaceReadOnly => refused.namespace_read_only += 1,
        }
        refused.first.get_or_insert_with(|| candidate.path.clone());
        false
    });
    refused
}

/// Whether something is mounted on `path` or in it.
///
/// Removal never goes through a mount, but it finds that out only after it
/// deleted what it met before, and a rename into quarantine takes the mount
/// along. This asks only the mount table, never the disk that is mounted.
/// Elsewhere than on Linux it always says no, and removal still stops there.
pub(crate) fn mount_inside(path: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        // Only the way to `path` is resolved. Asking for `path` would ask a
        // disk that is mounted on it, and nothing is mounted on a link.
        let resolved = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => fs::canonicalize(parent).map(|real| real.join(name)),
            _ => fs::canonicalize(path),
        };
        let resolved = match resolved {
            Ok(resolved) => resolved,
            // Nothing is mounted in what is gone.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        let table = fs::read("/proc/self/mountinfo")?;
        Ok(table
            .split(|byte| *byte == b'\n')
            .filter_map(|line| line.split(|byte| *byte == b' ').nth(4))
            .map(crate::platform::linux::disk::unescape_mount_path)
            .any(|point| point.starts_with(&resolved)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Ok(false)
    }
}

/// [`read_only_bind_in`] for this process; false when it cannot be decided,
/// which keeps the read-only filesystem classification.
pub(crate) fn read_only_is_mount_local(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        fs::read_to_string("/proc/self/mountinfo")
            .ok()
            .and_then(|table| read_only_bind_in(&table, &resolved))
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

fn fs_writability(path: &Path) -> Writability {
    #[cfg(unix)]
    {
        match nix::unistd::access(path, nix::unistd::AccessFlags::W_OK) {
            Ok(()) => {
                // Root passes access(W_OK) on a read-only mount on some
                // kernels; the mount flag is the authoritative answer.
                let read_only_mount = nix::sys::statvfs::statvfs(path).is_ok_and(|stats| {
                    stats
                        .flags()
                        .contains(nix::sys::statvfs::FsFlags::ST_RDONLY)
                });
                if read_only_mount {
                    Writability::ReadOnlyFilesystem
                } else {
                    Writability::Writable
                }
            }
            Err(errno) => classify_access_error(errno),
        }
    }
    #[cfg(not(unix))]
    {
        // Fallback: check write bit (same as old behavior).
        if path
            .metadata()
            .map(|m| !m.permissions().readonly())
            .unwrap_or(false)
        {
            Writability::Writable
        } else {
            Writability::NotWritable
        }
    }
}

#[cfg(test)]
fn is_writable(path: &Path) -> bool {
    writability(path) == Writability::Writable
}

// ──────────────────── read-only-cache removal ────────────────────

/// Categories/patterns whose directories the build toolchain marks read-only
/// and which are fully regenerable, so the executor may widen permissions
/// within the (already preflight-approved) subtree in order to remove them.
///
/// Kept deliberately narrow: for every other classification we keep the plain
/// `remove_dir_all`, so a read-only directory remains a natural brake on
/// deletion. The members here are all caches the owning tool rebuilds on demand:
///   * `GoCache` — GOCACHE/GOMODCACHE (dirs `0555`, files `0444`).
///   * cargo registry/git caches (`.cargo/registry/src` and git checkouts are
///     read-only) and rch's isolated `CARGO_HOME` staging dirs.
fn classification_allows_force_remove(c: &ArtifactClassification) -> bool {
    if c.category == ArtifactCategory::GoCache {
        return true;
    }
    matches!(
        c.pattern_name.as_ref(),
        "opaque-cargo-cache"
            | "cargo-home-prefix"
            | "rch-cargo-home"
            | "tmp-cargo-home"
            | "dot-cargo-prefix"
    )
}

/// Bytes available to unprivileged users on the filesystem holding `path`,
/// read from its parent (which outlives the removal). `None` when it cannot
/// be read.
fn available_bytes_beside(path: &Path) -> Option<u64> {
    let stat = nix::sys::statvfs::statvfs(path.parent()?).ok()?;
    // The field types differ by platform (u32 or u64); widen losslessly.
    #[allow(clippy::useless_conversion)]
    let (blocks, fragment) = (
        u64::from(stat.blocks_available()),
        u64::from(stat.fragment_size()),
    );
    Some(blocks.saturating_mul(fragment))
}

/// Levels below a candidate within which any `.git` entry vetoes it, as the
/// executor always has. Deeper, only a real repository does (see
/// [`deep_containment`]).
const NESTED_GIT_ANY_DEPTH: usize = 3;

/// Directory budget of [`deep_containment`]. Measured on real candidates
/// (2026-10): the largest cargo `target/` opened 18.5k directories, a
/// node_modules 11.3k, the cargo registry 35.7k and a Go module cache 54.3k.
/// Exhausting it fails closed.
const DEEP_CONTAINMENT_MAX_DIRS: usize = 250_000;

/// What [`deep_containment`] found inside a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeepContainment {
    Clear,
    Repository,
    ProtectMarker,
    /// A descendant matches a configured path glob, at any visited depth.
    ConfiguredPath,
    /// A target or acquisition within the candidate still owns its lease lock.
    ActiveLease,
    /// The directory budget ran out before the subtree was proven clear.
    Truncated,
    /// An entry could not be inspected, including a path that changed
    /// during the walk. Absence of evidence is not a marker-free verdict.
    Incomplete,
}

/// Whether a candidate holds a repository, protection marker, active lease
/// or configured path glob at any depth. The breadth-first walk is bounded
/// by `max_dirs` opened directories.
///
/// A Cargo checkout-store candidate may exempt its repositories only after
/// renewing the clean-checkout proof against the independent sibling database.
/// Removing an ancestor would consume that recovery database too, so neither
/// the directory layout nor Cargo's completion marker grants an exemption.
/// Otherwise every `.git` entry within [`NESTED_GIT_ANY_DEPTH`] levels counts.
/// Below that, directories, symlinks and `gitdir:` files still veto removal;
/// uv's empty `.git` bucket marker is distinguishable from a repository.
fn deep_containment(path: &Path, max_dirs: usize, catalog: &[SacredPath]) -> DeepContainment {
    deep_containment_with(
        path,
        max_dirs,
        catalog,
        |dir| fs::read_dir(dir),
        fs::DirEntry::file_type,
    )
}

/// Keep filesystem failures observable throughout the same bounded walk.
/// The hooks allow deterministic coverage of late iterator/type failures
/// without changing the production traversal or collecting its entries.
fn deep_containment_with<I>(
    path: &Path,
    max_dirs: usize,
    catalog: &[SacredPath],
    mut read_dir: impl FnMut(&Path) -> std::io::Result<I>,
    mut entry_type: impl FnMut(&fs::DirEntry) -> std::io::Result<fs::FileType>,
) -> DeepContainment
where
    I: Iterator<Item = std::io::Result<fs::DirEntry>>,
{
    let Ok(globs) = protection::DescendantGlobMatcher::for_root(path, catalog) else {
        return DeepContainment::Incomplete;
    };
    if globs.matches(globs.root(), true) {
        return DeepContainment::ConfiguredPath;
    }
    let managed_git_deadline = managed_checkout_deadline();
    let mut queue = std::collections::VecDeque::from([(globs.root().to_path_buf(), 0usize)]);
    let mut opened = 0usize;
    while let Some((dir, depth)) = queue.pop_front() {
        if opened >= max_dirs {
            return DeepContainment::Truncated;
        }
        let Ok(entries) = read_dir(&dir) else {
            return DeepContainment::Incomplete;
        };
        opened += 1;
        let child_depth = depth + 1;
        for entry in entries {
            let Ok(entry) = entry else {
                return DeepContainment::Incomplete;
            };
            let Ok(file_type) = entry_type(&entry) else {
                return DeepContainment::Incomplete;
            };
            let name = entry.file_name();
            // A bare repository or separate Git directory has no .git child.
            // Only descend into a .git directory after the checkout proof
            // below; its own HEAD must not reverse that scoped exemption.
            if name.as_encoded_bytes().eq_ignore_ascii_case(b"HEAD")
                && (dir == globs.root() || !dir.ends_with(".git"))
            {
                match standalone_git_database_blocks(path, &dir, managed_git_deadline) {
                    Ok(true) => return DeepContainment::Repository,
                    Ok(false) => {}
                    Err(_) => return DeepContainment::Incomplete,
                }
            }
            if !globs.is_empty() && globs.matches(&entry.path(), file_type.is_dir()) {
                return DeepContainment::ConfiguredPath;
            }
            if name == ".git" {
                if managed_checkout_marker(path, &entry.path(), managed_git_deadline) {
                    // Cargo metadata is regenerable, but markers, leases and
                    // configured protections inside it still apply.
                    queue.push_back((entry.path(), child_depth));
                    continue;
                }
                if child_depth <= NESTED_GIT_ANY_DEPTH {
                    return DeepContainment::Repository;
                }
                let Ok(repository) = is_repository_link(&entry.path(), file_type) else {
                    return DeepContainment::Incomplete;
                };
                if repository {
                    return DeepContainment::Repository;
                }
                continue;
            }
            if name == protection::MARKER_FILENAME || protection::is_emergency_receipt_name(&name) {
                return DeepContainment::ProtectMarker;
            }
            if active_lease::is_lease_sidecar_name(&name)
                && active_lease::lease_sidecar_blocks_removal(&entry.path())
            {
                return DeepContainment::ActiveLease;
            }
            if file_type.is_dir() && !file_type.is_symlink() {
                queue.push_back((entry.path(), child_depth));
            }
        }
    }
    DeepContainment::Clear
}

/// A `.git` entry that is, or points at, a repository: any directory or
/// symlink, or a file starting with `gitdir:`.
fn is_repository_link(path: &Path, file_type: fs::FileType) -> std::io::Result<bool> {
    if !file_type.is_file() {
        return Ok(true);
    }
    let mut head = [0u8; 7];
    match fs::File::open(path).and_then(|mut file| std::io::Read::read_exact(&mut file, &mut head))
    {
        Ok(()) => Ok(&head == b"gitdir:"),
        // uv's empty bucket marker is positively distinguishable from a
        // gitfile. Permission/I/O failures or a disappearing marker are not.
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// Fixed search paths for the tracked-content query: the daemon's inherited
/// PATH never chooses which `git` runs. A root daemon searches only
/// root-controlled directories (Homebrew prefixes belong to a regular user);
/// a non-root daemon may also use the usual package-manager prefixes.
#[cfg(target_os = "macos")]
const GIT_QUERY_PATH_ROOT: &str = "/usr/bin:/bin";
#[cfg(target_os = "macos")]
const GIT_QUERY_PATH_USER: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
#[cfg(not(target_os = "macos"))]
const GIT_QUERY_PATH_ROOT: &str = "/usr/bin:/bin:/usr/local/bin:/run/current-system/sw/bin";
#[cfg(not(target_os = "macos"))]
const GIT_QUERY_PATH_USER: &str =
    "/usr/bin:/bin:/usr/local/bin:/run/current-system/sw/bin:/home/linuxbrew/.linuxbrew/bin";

/// Git's own wording (under `LC_ALL=C`) for a pathspec it does not track.
/// Exit status 1 alone is not enough: a broken `git` shim can exit 1 too.
const GIT_UNMATCHED_PATHSPEC: &str = "did not match any file(s) known to git";

/// Git runs as a repository's owner, who also controls what it reads (a FIFO
/// in `.git`, an index that makes it print without end): bound both its run
/// time and how much of its stderr is kept. Hitting either keeps the candidate.
const GIT_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const GIT_QUERY_MAX_STDERR_BYTES: usize = 8192;

/// A gitfile is one `gitdir: <path>` line; anything larger is not one.
#[cfg(unix)]
const MAX_GITFILE_BYTES: u64 = 4096;

const fn git_query_path(euid_is_root: bool) -> &'static str {
    if euid_is_root {
        GIT_QUERY_PATH_ROOT
    } else {
        GIT_QUERY_PATH_USER
    }
}

/// A Git directory can be named anything (`git init --bare` or
/// `--separate-git-dir`). Match its HEAD, object store and ref namespace
/// together. Inspecting links without following them keeps inspection bounded
/// and preserves repositories using a linked HEAD or object directory.
fn is_standalone_git_database(dir: &Path) -> std::io::Result<bool> {
    fn marker(path: &Path, directory: bool) -> std::io::Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_symlink() => Ok(true),
            Ok(meta) => Ok(if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }
    if !marker(&dir.join("HEAD"), false)? {
        return Ok(false);
    }
    // A linked worktree keeps its own HEAD, index and in-progress state
    // here; its objects and refs may live in the other directory.
    Ok(
        (marker(&dir.join("commondir"), false)? && marker(&dir.join("gitdir"), false)?)
            || (marker(&dir.join("objects"), true)? && marker(&dir.join("refs"), true)?),
    )
}

pub(crate) fn standalone_git_database_blocks(
    scope: &Path,
    dir: &Path,
    deadline: Instant,
) -> std::io::Result<bool> {
    Ok(is_standalone_git_database(dir)? && !cargo_cache::managed_database(scope, dir, deadline))
}

/// Veto tracked subtrees independently of source extensions and artifact names.
/// Untracked build outputs inside a valid repository remain reclaimable. If a
/// repository marker exists but its index cannot be queried, keep the candidate:
/// unavailable evidence is never permission to delete possible source.
///
/// An empty `.git` directory is no such marker. It has no index, so nothing
/// below it is tracked, and Git itself calls it "not a git repository". One in
/// `/build/tmp` on ts2 kept everything there for seven days (bd-o79d).
fn contains_tracked_git_content(path: &Path) -> bool {
    let Ok(path) = fs::canonicalize(path) else {
        return true;
    };
    for root in path.ancestors().skip(1) {
        // A candidate inside the object/ref store may have no Git markers
        // among its own descendants. Check physical ancestors, including
        // when the scan root reached the database through an alias.
        if is_standalone_git_database(root).unwrap_or(true) {
            return true;
        }
        let dot_git = root.join(".git");
        let marker = match fs::symlink_metadata(&dot_git) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return true,
            Ok(marker) if marker.file_type().is_symlink() => return true,
            Ok(marker) => marker,
        };
        // One that cannot be listed goes on to Git, which then fails.
        if marker.is_dir()
            && fs::read_dir(&dot_git).is_ok_and(|mut entries| entries.next().is_none())
        {
            continue;
        }
        let Ok(relative) = path.strip_prefix(root) else {
            return true;
        };
        // Match the path literally but without regard to case. On a
        // case-insensitive volume (macOS APFS by default) a tracked `Build/`
        // renamed on disk to `build/` is still tracked as far as Git is
        // concerned, yet a case-sensitive query would call it unmatched. On a
        // case-sensitive volume this can keep an untracked `build/` beside a
        // tracked `Build/`, which errs toward keeping.
        let mut pathspec = std::ffi::OsString::from(":(literal,icase)");
        pathspec.push(relative);
        let Some(mut git) = git_query_command(root, &dot_git, &marker) else {
            return true;
        };
        git.args(["ls-files", "--cached", "--error-unmatch", "--"])
            .arg(pathspec);
        // Only Git's explicit unmatched-path result permits continuing.
        if !git_reports_unmatched(&mut git) {
            return true;
        }
    }
    false
}

/// Construct a read-only Git query with the same owner and environment
/// isolation used by tracked-source protection and managed-cache validation.
fn git_query_command(
    root: &Path,
    dot_git: &Path,
    marker: &fs::Metadata,
) -> Option<std::process::Command> {
    #[cfg(unix)]
    let euid = nix::unistd::geteuid().as_raw();
    #[cfg(not(unix))]
    let euid = u32::MAX;
    let mut git = std::process::Command::new("git");
    git.args(["--no-optional-locks", "-c", "core.fsmonitor=false", "-C"])
        .arg(root)
        .env_clear()
        .env("PATH", git_query_path(euid == 0))
        .env("HOME", "/nonexistent")
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .stdin(std::process::Stdio::null());
    if let Some(parent) = root.parent() {
        git.env("GIT_CEILING_DIRECTORIES", parent);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        if let Some((uid, gid)) = git_query_identity(euid, dot_git, marker).ok()? {
            git.uid(uid).gid(gid);
        }
    }
    #[cfg(not(unix))]
    let _ = (dot_git, marker);
    Some(git)
}

/// Only Git's explicit unmatched-path result permits reclaiming untracked
/// output. Errors, timeout, excessive output and an unfinished pipe hold it.
#[cfg(unix)]
fn git_reports_unmatched(git: &mut std::process::Command) -> bool {
    let Some(output) = git_query_output(
        git,
        Instant::now() + GIT_QUERY_TIMEOUT,
        GIT_QUERY_MAX_STDERR_BYTES,
    ) else {
        return false;
    };
    output.status.code() == Some(1)
        && String::from_utf8_lossy(&output.stderr).contains(GIT_UNMATCHED_PATHSPEC)
}

/// Drain both bounded pipes while polling. Large output cannot block on a
/// full pipe; waiting for EOF from an inherited pipe checks the same deadline.
#[cfg(unix)]
fn git_query_output(
    git: &mut std::process::Command,
    deadline: Instant,
    limit: usize,
) -> Option<std::process::Output> {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};

    if Instant::now() >= deadline {
        return None;
    }
    let mut child = git
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let output = (|| {
        let mut stdout = child.stdout.take()?;
        let mut stderr = child.stderr.take()?;
        for pipe in [
            std::os::fd::AsFd::as_fd(&stdout),
            std::os::fd::AsFd::as_fd(&stderr),
        ] {
            let flags = OFlag::from_bits_retain(fcntl(pipe, FcntlArg::F_GETFL).ok()?);
            fcntl(pipe, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).ok()?;
        }
        let mut out = Vec::new();
        let mut err = Vec::new();
        loop {
            let out_done = read_git_query_pipe(&mut stdout, &mut out, limit).ok()?;
            let err_done = read_git_query_pipe(&mut stderr, &mut err, limit).ok()?;
            if let Some(status) = child.try_wait().ok()?
                && out_done
                && err_done
            {
                return Some(std::process::Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    if output.is_none() {
        let _ = child.kill();
        // It does not die while a FUSE disk owes it an answer.
        let dead_by = Instant::now() + Duration::from_secs(1);
        while matches!(child.try_wait(), Ok(None)) {
            if Instant::now() >= dead_by {
                // Whenever it dies, somebody has to take note of it.
                let waits = std::thread::Builder::new().name("sbh-git-ends".to_string());
                let _ = waits.spawn(move || child.wait());
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    output
}

#[cfg(unix)]
fn read_git_query_pipe(
    pipe: &mut impl std::io::Read,
    bytes: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<bool> {
    use std::io::{Error, ErrorKind, Read as _};

    let remaining = u64::try_from(limit.saturating_sub(bytes.len()))
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let result = pipe.take(remaining).read_to_end(bytes);
    if bytes.len() > limit {
        return Err(Error::other("Git query output exceeded its allowance"));
    }
    match result {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(false),
        Err(error) => Err(error),
    }
}

// Preserve the existing tracked-source query on non-Unix platforms. The
// managed Cargo exemption itself is Unix-only.
#[cfg(not(unix))]
fn git_reports_unmatched(git: &mut std::process::Command) -> bool {
    use std::io::Read as _;

    let Ok(mut child) = git
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + GIT_QUERY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    };
    let mut stderr = Vec::new();
    let Some(pipe) = child.stderr.take() else {
        return false;
    };
    if pipe
        .take(GIT_QUERY_MAX_STDERR_BYTES as u64)
        .read_to_end(&mut stderr)
        .is_err()
    {
        return false;
    }
    status.code() == Some(1) && String::from_utf8_lossy(&stderr).contains(GIT_UNMATCHED_PATHSPEC)
}

/// Who runs the tracked-content query. A root daemon never runs Git as root on
/// a repository another user owns: Git refuses that as "dubious ownership"
/// (exit 128, which kept every candidate in users' repositories), and trusting
/// the repository instead would let user-controlled configuration run with
/// root's privileges. Git runs as the owner of the repository's real Git
/// directory, with that user's primary group from the user database; std's
/// `CommandExt::uid` also clears root's supplementary groups
/// (`setgroups(0, NULL)` before `setuid`), so a repository reachable only
/// through a supplementary group is kept. `Ok(None)` runs Git as the current
/// user; `Err(())` means the owner cannot be established, so the candidate is
/// kept. That is asked for every user: Git would hang on a repository whose
/// server is gone.
#[cfg(unix)]
fn git_query_identity(
    euid: u32,
    dot_git: &Path,
    marker: &fs::Metadata,
) -> std::result::Result<Option<(u32, u32)>, ()> {
    let uid = git_dir_owner(dot_git, marker).ok_or(())?;
    if euid != 0 || uid == 0 {
        return Ok(None);
    }
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .ok_or(())?;
    Ok(Some((uid, user.gid.as_raw())))
}

/// Owner uid of the Git directory that a `.git` marker names: the directory
/// itself, or the `gitdir:` target of a linked worktree's or submodule's
/// `.git` file. `None` for a symlinked marker, a gitfile that is unreadable,
/// malformed or replaced since `marker` was taken, a target that is not a
/// directory, or a gitfile and target with different owners (Git refuses
/// that mix for every user).
#[cfg(unix)]
fn git_dir_owner(dot_git: &Path, marker: &fs::Metadata) -> Option<u32> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file_type = marker.file_type();
    if file_type.is_dir() {
        return Some(marker.uid());
    }
    if !file_type.is_file() || marker.len() > MAX_GITFILE_BYTES {
        return None;
    }
    // The worktree's owner can swap `.git` after the lstat: never follow a
    // link, never block on a FIFO, and read only the file that was observed.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(dot_git)
        .ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file()
        || opened.dev() != marker.dev()
        || opened.ino() != marker.ino()
        || opened.uid() != marker.uid()
    {
        return None;
    }
    let mut contents = String::new();
    let read = file
        .take(MAX_GITFILE_BYTES + 1)
        .read_to_string(&mut contents)
        .ok()?;
    if read as u64 > MAX_GITFILE_BYTES {
        return None;
    }
    let target = contents.strip_prefix("gitdir:")?.trim();
    if target.is_empty() || target.contains('\n') {
        return None;
    }
    // The repository of a worktree can be on a server that is gone.
    let git_dir = dot_git.parent()?.join(target);
    let git_dir_meta = crate::daemon::coverage::ask(&git_dir, |git_dir| {
        fs::symlink_metadata(fs::canonicalize(git_dir)?)
    })
    .ok()?;
    (git_dir_meta.is_dir() && git_dir_meta.uid() == marker.uid()).then_some(git_dir_meta.uid())
}

/// Hardcoded refusal: paths inside well-known source-tree locations must
/// never be deleted, regardless of operator config — UNLESS the candidate's
/// basename clearly identifies it as a build/cache artifact (see
/// [`is_obvious_build_artifact_basename`]).
///
/// Covered locations (refused unless basename is artifact-like):
/// - `/data/projects/...`
/// - `/home/*/projects/...`
/// - `/Users/*/projects/...`
///
/// Plus an UNCONDITIONAL refusal (no artifact carve-out) for:
/// - any path with an ancestor directory literally named `.git`
/// - the path itself being named `.git`
///
/// This is the carnage-prevention floor that overrides any operator config.
/// The 2026-05-16 trj incident and the 2026-05-22 vmi rerun both deleted
/// source crate directories under `/data/projects/`; this function makes
/// arbitrary-name deletion there impossible while still letting the
/// scanner reclaim `target/`, `node_modules/`, etc.
///
/// Note: matching is case-sensitive and operates on the path's string form.
/// On case-insensitive filesystems (default APFS) a path entered as
/// `/Home/...` would not match `/home/...`; in practice operators use the
/// canonical case so this is acceptable. Windows-native paths
/// (`C:\Users\...`) are not currently covered — sbh's target deployments
/// are Linux and macOS only.
pub(crate) fn is_hardcoded_source_tree(path: &Path) -> bool {
    is_hardcoded_source_tree_given(path, false)
}

/// [`is_hardcoded_source_tree`] for the scorer, which holds the walker's
/// structural signals: `cargo_evidence` corroborates a suffix-only artifact
/// name (`<x>-target`, `<x>_target`) without another read of its root.
pub(crate) fn is_hardcoded_source_tree_given(path: &Path, cargo_evidence: bool) -> bool {
    let s = path.to_string_lossy();

    // Determine whether the candidate sits under a protected source-tree root.
    // `starts_with("/data/projects/")` also handles a trailing-slash variant
    // (`Path::new("/data/projects/").to_string_lossy()` preserves the slash).
    let in_protected_root = s == "/data/projects"
        || s.starts_with("/data/projects/")
        || is_under_user_projects(&s, "/home/")
        || is_under_user_projects(&s, "/Users/");

    if in_protected_root {
        // Carve-out: allow deletion if the candidate's basename clearly
        // identifies it as a disposable build/cache artifact. This is the
        // ONLY way to permit `target/`, `node_modules/`, etc. cleanup
        // inside operator-configured source roots. Arbitrary unknown
        // basenames (e.g., `src`, `docs`, or a misclassified crate name)
        // stay vetoed — that's the carnage-prevention guarantee.
        if !is_obvious_build_artifact_basename_given(path, cargo_evidence) {
            return true;
        }
    }

    // Walk the path AND every ancestor looking for a component literally
    // named `.git`. This catches both the deep case (`/repo/.git/objects/pack`)
    // and the leaf case (`/repo/.git` as the deletion target itself). It
    // runs UNCONDITIONALLY — there is no artifact carve-out for `.git`
    // metadata, even if the basename happens to look like an artifact.
    // (`deep_containment` only inspects DESCENDANTS of the candidate, so a
    // `.git` directory passed in directly would not be caught without this
    // loop checking the path itself.)
    for ancestor in path.ancestors() {
        if ancestor.file_name().and_then(|n| n.to_str()) == Some(".git") {
            return true;
        }
    }

    false
}

/// Helper for `is_hardcoded_source_tree`: matches `<root><user>/projects[/...]`
/// where `<root>` is `/home/` or `/Users/`. Splits on the first `/` after the
/// root prefix so a bare `/home/<user>` (no further components) does NOT match.
fn is_under_user_projects(path_str: &str, root: &str) -> bool {
    let Some(rest) = path_str.strip_prefix(root) else {
        return false;
    };
    // rest must have at least one `/` and the component after that `/` must
    // be `projects` exactly or `projects/...`.
    let Some((_, after_user)) = rest.split_once('/') else {
        return false;
    };
    after_user == "projects" || after_user.starts_with("projects/")
}

/// Returns true if `path` directly contains files that indicate it's a source
/// directory rather than a build artifact. Catches synced source stubs that
/// don't have build-output markers and so slip past
/// `contains_cargo_manifest_without_artifact_markers`.
///
/// We check direct children only (no recursion) to keep this O(dirsize). The
/// presence of even one source marker is enough to veto deletion — false
/// positives only mean keeping a few bytes of disk; false negatives mean
/// destroying source.
fn looks_like_source_code(path: &Path) -> bool {
    source_marker_within(path, usize::MAX)
}

/// [`looks_like_source_code`] over at most `max_entries` direct children.
///
/// The scorer's early copy of the executor check uses a bound: it runs on
/// every candidate each pass, and a flat directory can hold hundreds of
/// thousands of entries. Missing a marker there only costs a dispatch the
/// executor's unbounded check then refuses.
pub(crate) fn source_marker_within(path: &Path, max_entries: usize) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };

    for entry in entries.flatten().take(max_entries) {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();

        // Source extension match — only count regular files, never symlinks.
        let source = protection::is_source_entry(&name, false)
            || (protection::is_source_entry(&name, true)
                && entry.file_type().is_ok_and(|file_type| file_type.is_file()));
        if source && !protection::is_written_by_next_build(path, &name) {
            return true;
        }
    }

    false
}

/// Shallow check for Cargo source roots.
///
/// The scanner can legitimately reclaim cargo target directories named
/// `target`, `*_target`, or `*-target`, but real source crates can also have
/// those names. A direct child `Cargo.toml` without cargo build-output markers
/// is a hard final veto.
fn contains_cargo_manifest_without_artifact_markers(path: &Path) -> bool {
    let Ok(entries) = fs::read_dir(path) else {
        return false;
    };

    let mut signals = StructuralSignals::default();

    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();

        if name.eq_ignore_ascii_case("cargo.toml") {
            signals.has_cargo_toml = true;
        } else if name == "incremental" {
            signals.has_incremental = true;
        } else if name == "deps" {
            signals.has_deps = true;
        } else if name == "build" {
            signals.has_build = true;
        } else if name == ".fingerprint" {
            signals.has_fingerprint = true;
        }
    }

    signals.has_cargo_toml
        && !(signals.has_fingerprint
            || (signals.has_incremental && signals.has_deps)
            || (signals.has_build && signals.has_deps))
}

// ──────────────────── conversions ────────────────────

fn factors_to_record(f: &ScoreFactors) -> ScoreFactorsRecord {
    ScoreFactorsRecord {
        location: f.location,
        name: f.name,
        age: f.age,
        size: f.size,
        structure: f.structure,
    }
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::pal::{
        FsStats, MemoryInfo, MockPlatform, MountPoint, PlatformPaths, ServiceManager,
    };
    use crate::platform::types::{
        ExecutablesResult, MappedRegion, OpenFile, OpenFileKind, OpenFileMode, OpenFilesResult,
        ProcessInfo,
    };
    use crate::scanner::active_lease::{ActiveLease, LeasePolicy};
    use crate::scanner::patterns::is_obvious_build_artifact_basename;
    use crate::scanner::patterns::{ArtifactCategory, ArtifactClassification};
    use crate::scanner::scoring::{DecisionOutcome, EvidenceLedger, ScoreFactors};
    use std::borrow::Cow;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// For tests about planning and execution, not live process evidence. The
    /// live sweep reads every process on the machine and holds the batch when
    /// one is unreadable. In a container root lacks CAP_SYS_PTRACE and cannot
    /// read a concurrent test's child that runs under another uid.
    fn offline_config() -> DeletionConfig {
        DeletionConfig {
            check_open_files: false,
            ..Default::default()
        }
    }

    std::thread_local! {
        static UNLINK_ERROR: RefCell<Option<(PathBuf, i32)>> = const { RefCell::new(None) };
    }

    pub(super) fn injected_unlink_error(path: &Path) -> Option<std::io::Error> {
        UNLINK_ERROR.with(|fault| {
            let mut fault = fault.borrow_mut();
            if fault.as_ref().is_some_and(|(expected, _)| expected == path) {
                fault
                    .take()
                    .map(|(_, errno)| std::io::Error::from_raw_os_error(errno))
            } else {
                None
            }
        })
    }

    pub(super) fn with_mutation_error<T>(
        mode: DeletionMode,
        path: &Path,
        errno: i32,
        run: impl FnOnce() -> T,
    ) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                UNLINK_ERROR.with(|fault| *fault.borrow_mut() = None);
            }
        }
        if mode == DeletionMode::Quarantine {
            return quarantine::with_transfer_error(
                path,
                quarantine::TransferFailurePoint::PrepareSync,
                errno,
                run,
            );
        }
        UNLINK_ERROR.with(|fault| {
            assert!(fault.borrow().is_none(), "nested unlink fault");
            *fault.borrow_mut() = Some((path.to_path_buf(), errno));
        });
        let _reset = Reset;
        run()
    }

    fn recovery_candidate(root: &Path, name: &str, score: f64) -> CandidacyScore {
        let path = root.join(name).join("target");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("a.o"), b"obj").unwrap();
        make_identity_candidate(&path, 3, score)
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn filesystem_incidents_revoke_batch_and_interactive_work_before_receipts() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for errno in [libc::EROFS, libc::ENOSPC] {
                for confirmed in [false, true] {
                    let dir = scratch_dir();
                    let first = recovery_candidate(dir.path(), "first", 0.99);
                    let second = recovery_candidate(dir.path(), "second", 0.98);
                    let incidents = Arc::new(parking_lot::Mutex::new(Vec::new()));
                    let observed = Arc::clone(&incidents);
                    let receipt_observed = Arc::clone(&incidents);
                    let activity_observed = Arc::clone(&incidents);
                    let outcomes = Arc::new(parking_lot::Mutex::new(Vec::new()));
                    let recorded = Arc::clone(&outcomes);
                    let executor = DeletionExecutor::new(
                        DeletionConfig {
                            mode,
                            require_identity: true,
                            // Filesystem incidents must not spend this
                            // independent per-artifact failure allowance.
                            circuit_breaker_threshold: 1,
                            quarantine_roots: vec![dir.path().to_path_buf()],
                            ..offline_config()
                        },
                        None,
                    )
                    .with_recovery_observer(move |incident| {
                        observed.lock().push(incident.clone());
                    })
                    .with_unlink_receipt(move |_, _, _, outcome| match outcome {
                        UnlinkReceiptOutcome::Attempt => recorded.lock().push("attempt"),
                        UnlinkReceiptOutcome::Failed(error) => {
                            assert_eq!(receipt_observed.lock().len(), 1);
                            assert!(error_recovery_cause(error).is_some());
                            recorded.lock().push("failed");
                        }
                        other => panic!("unexpected receipt after injected failure: {other:?}"),
                    })
                    .with_activity_observer(move |event| {
                        if matches!(event, ActivityEvent::ArtifactDeletionFailed { .. }) {
                            assert_eq!(activity_observed.lock().len(), 1);
                        }
                    });
                    let plan = executor.plan(vec![first.clone(), second.clone()]);
                    let started = Instant::now();
                    let mut prompts = Vec::new();
                    let report = with_mutation_error(mode, &first.path, errno, || {
                        if confirmed {
                            executor
                                .execute_confirmed(&plan, None, |_, candidate| {
                                    prompts.push(candidate.path.clone());
                                    Ok::<_, ()>(DeletionConfirmation::Accept)
                                })
                                .unwrap()
                        } else {
                            executor.execute(&plan, None)
                        }
                    });
                    assert_eq!(report.items_failed, 1, "{mode:?}: {report:?}");
                    assert_eq!(report.items_deleted, 0);
                    assert_eq!(report.bytes_freed, 0);
                    assert_eq!(report.items_skipped, 1);
                    assert_eq!(
                        report.skipped_by_reason.get("filesystem_recovery"),
                        Some(&1)
                    );
                    assert_eq!(
                        report.quarantine_unavailable,
                        usize::from(mode == DeletionMode::Quarantine)
                    );
                    assert!(report.backoff_candidates.is_empty());
                    assert!(!report.circuit_breaker_tripped);
                    assert_eq!(report.recovery_incidents, *incidents.lock());
                    assert_eq!(report.recovery_incidents.len(), 1);
                    let incident = &report.recovery_incidents[0];
                    assert_eq!(
                        incident.device_id,
                        first.identity.map(|identity| identity.device_id)
                    );
                    assert_eq!(
                        incident.cause,
                        if errno == libc::EROFS {
                            RecoveryCause::ReadOnly
                        } else {
                            RecoveryCause::NoSpace
                        }
                    );
                    assert!(incident.failed_at >= started && incident.failed_at <= Instant::now());
                    if confirmed {
                        assert_eq!(
                            prompts,
                            std::slice::from_ref(&first.path),
                            "never ask about a held filesystem"
                        );
                    }
                    assert_eq!(
                        *outcomes.lock(),
                        if mode == DeletionMode::Unlink {
                            vec!["attempt", "failed"]
                        } else {
                            Vec::new()
                        }
                    );
                    for candidate in [&first, &second] {
                        assert_eq!(fs::read(candidate.path.join("a.o")).unwrap(), b"obj");
                    }
                    assert!(
                        QuarantineStore::under(dir.path())
                            .records()
                            .unwrap()
                            .is_empty()
                    );
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn filesystem_incidents_preserve_peer_mount_progress_in_both_execution_modes() {
        let dir = scratch_dir();
        let Ok(peer) = tempfile::tempdir_in("/dev/shm") else {
            eprintln!("peer filesystem fixture requires writable /dev/shm");
            return;
        };
        if walker::identity_for_path(dir.path(), false)
            .unwrap()
            .device_id
            == walker::identity_for_path(peer.path(), false)
                .unwrap()
                .device_id
        {
            eprintln!("peer filesystem fixture requires distinct native devices");
            return;
        }
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for confirmed in [false, true] {
                let suffix = format!("{mode:?}-{confirmed}");
                let first = recovery_candidate(dir.path(), &format!("first-{suffix}"), 0.99);
                let held = recovery_candidate(dir.path(), &format!("held-{suffix}"), 0.98);
                let other = recovery_candidate(peer.path(), &format!("peer-{suffix}"), 0.97);
                let held_after = recovery_candidate(dir.path(), &format!("later-{suffix}"), 0.96);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        mode,
                        require_identity: true,
                        circuit_breaker_threshold: 1,
                        quarantine_roots: vec![dir.path().to_path_buf(), peer.path().to_path_buf()],
                        ..offline_config()
                    },
                    None,
                );
                let plan = executor.plan(vec![
                    first.clone(),
                    held.clone(),
                    other.clone(),
                    held_after.clone(),
                ]);
                let mut prompts = Vec::new();
                let report = with_mutation_error(mode, &first.path, libc::ENOSPC, || {
                    if confirmed {
                        executor
                            .execute_confirmed(&plan, None, |_, candidate| {
                                prompts.push(candidate.path.clone());
                                Ok::<_, ()>(DeletionConfirmation::Accept)
                            })
                            .unwrap()
                    } else {
                        executor.execute(&plan, None)
                    }
                });
                assert_eq!(report.items_failed, 1, "{mode:?}: {report:?}");
                assert_eq!(report.deleted_paths, std::slice::from_ref(&other.path));
                assert_eq!(
                    report.skipped_by_reason.get("filesystem_recovery"),
                    Some(&2)
                );
                assert!(report.backoff_candidates.is_empty());
                assert!(!report.circuit_breaker_tripped);
                assert_eq!(report.recovery_incidents.len(), 1);
                if confirmed {
                    assert_eq!(prompts, [first.path.clone(), other.path.clone()]);
                }
                assert!(!other.path.exists());
                for candidate in [&first, &held, &held_after] {
                    assert_eq!(fs::read(candidate.path.join("a.o")).unwrap(), b"obj");
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_incidents_reach_checked_entry_observers_without_losing_errno() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for errno in [libc::EROFS, libc::ENOSPC] {
                let dir = scratch_dir();
                let candidate = recovery_candidate(dir.path(), "first", 0.99);
                let incidents = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let observed = Arc::clone(&incidents);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        mode,
                        require_identity: true,
                        quarantine_roots: vec![dir.path().to_path_buf()],
                        ..offline_config()
                    },
                    None,
                )
                .with_recovery_observer(move |incident| observed.lock().push(incident.clone()));
                let result = with_mutation_error(mode, &candidate.path, errno, || {
                    executor.delete_candidate_checked(&candidate, None)
                });
                let error = result.unwrap_err();
                assert_eq!(
                    error_recovery_cause(&error),
                    io_error_recovery_cause(&std::io::Error::from_raw_os_error(errno))
                );
                assert_eq!(incidents.lock().len(), 1);
                assert_eq!(fs::read(candidate.path.join("a.o")).unwrap(), b"obj");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_incidents_after_quarantine_move_preserve_accounting_and_restore() {
        for errno in [libc::EROFS, libc::ENOSPC] {
            for confirmed in [false, true] {
                let dir = scratch_dir();
                let first = recovery_candidate(dir.path(), "first", 0.99);
                let second = recovery_candidate(dir.path(), "second", 0.98);
                let incidents = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let observed = Arc::clone(&incidents);
                let success_observed = Arc::clone(&incidents);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        mode: DeletionMode::Quarantine,
                        require_identity: true,
                        quarantine_roots: vec![dir.path().to_path_buf()],
                        ..offline_config()
                    },
                    None,
                )
                .with_recovery_observer(move |incident| observed.lock().push(incident.clone()))
                .with_activity_observer(move |event| {
                    if matches!(event, ActivityEvent::ArtifactDeleted { .. }) {
                        assert_eq!(success_observed.lock().len(), 1);
                    }
                })
                .with_unlink_receipt(|_, _, _, _| panic!("quarantine is not an unlink"));
                let plan = executor.plan(vec![first.clone(), second.clone()]);
                let mut prompts = Vec::new();
                let report = quarantine::with_transfer_error(
                    &first.path,
                    quarantine::TransferFailurePoint::FinalizeSync,
                    errno,
                    || {
                        if confirmed {
                            executor
                                .execute_confirmed(&plan, None, |_, candidate| {
                                    prompts.push(candidate.path.clone());
                                    Ok::<_, ()>(DeletionConfirmation::Accept)
                                })
                                .unwrap()
                        } else {
                            executor.execute(&plan, None)
                        }
                    },
                );
                assert_eq!(report.items_deleted, 1, "{report:?}");
                assert_eq!(report.items_quarantined, 1);
                assert_eq!(report.bytes_quarantined, first.size_bytes);
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.quarantine_unavailable, 0);
                assert_eq!(
                    report.skipped_by_reason.get("filesystem_recovery"),
                    Some(&1)
                );
                assert!(report.backoff_candidates.is_empty());
                assert_eq!(report.recovery_incidents, *incidents.lock());
                assert_eq!(report.recovery_incidents.len(), 1);
                if confirmed {
                    assert_eq!(prompts, std::slice::from_ref(&first.path));
                }
                assert!(!first.path.exists());
                assert_eq!(fs::read(second.path.join("a.o")).unwrap(), b"obj");
                let store = QuarantineStore::under(dir.path());
                let records = store.records().unwrap();
                assert_eq!(records.len(), 1, "pending metadata must remain usable");
                assert_eq!(records[0].original_path, first.path);
                assert_eq!(
                    fs::read(records[0].quarantine_path.join("a.o")).unwrap(),
                    b"obj"
                );
                store.restore(&records[0].decision_id, false).unwrap();
                assert_eq!(fs::read(first.path.join("a.o")).unwrap(), b"obj");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn filesystem_incidents_keep_native_classification_when_receipts_rebind_paths() {
        let Some(read_only_bind) = [Path::new("/proc/sys"), Path::new("/sys")]
            .into_iter()
            .find(|path| read_only_is_mount_local(path))
        else {
            eprintln!("receipt rebind fixture requires a namespace-only read-only mount");
            return;
        };
        let dir = scratch_dir();
        let first = recovery_candidate(dir.path(), "first", 0.99);
        let second = recovery_candidate(dir.path(), "second", 0.98);
        let failed_path = first.path.clone();
        let retained = dir.path().join("retained-original");
        let saved = retained.clone();
        let executor = DeletionExecutor::new(
            DeletionConfig {
                mode: DeletionMode::Unlink,
                require_identity: true,
                ..offline_config()
            },
            None,
        )
        .with_unlink_receipt(move |_, _, _, outcome| {
            if matches!(outcome, UnlinkReceiptOutcome::Failed(_)) {
                // A receipt is allowed to block while another actor changes
                // the pathname. Its later namespace cannot rewrite the
                // failure already observed on the admitted native object.
                fs::rename(&failed_path, &saved).unwrap();
                std::os::unix::fs::symlink(read_only_bind, &failed_path).unwrap();
            }
        });
        let plan = executor.plan(vec![first.clone(), second.clone()]);
        let report = with_mutation_error(DeletionMode::Unlink, &first.path, libc::EROFS, || {
            executor.execute(&plan, None)
        });
        assert_eq!(report.items_failed, 1, "{report:?}");
        assert_eq!(report.read_only_paths, [first.path]);
        assert!(report.not_writable_paths.is_empty());
        assert!(report.backoff_candidates.is_empty());
        assert_eq!(
            report.skipped_by_reason.get("filesystem_recovery"),
            Some(&1)
        );
        assert_eq!(report.recovery_incidents.len(), 1);
        assert_eq!(report.recovery_incidents[0].cause, RecoveryCause::ReadOnly);
        assert_eq!(fs::read(retained.join("a.o")).unwrap(), b"obj");
        assert_eq!(fs::read(second.path.join("a.o")).unwrap(), b"obj");
    }

    /// `len` bytes that a compressing filesystem cannot shrink (omarchy mounts
    /// btrfs with `compress=zstd:3`, where 64 MiB of one repeated byte takes
    /// almost no blocks, so removing it frees almost nothing).
    fn incompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut bytes = Vec::with_capacity(len + 8);
        while bytes.len() < len {
            // xorshift64: cheap, and its output is not compressible.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.extend_from_slice(&state.to_le_bytes());
        }
        bytes.truncate(len);
        bytes
    }

    /// Commit everything pending on `path`'s filesystem. btrfs counts an
    /// allocation in statfs only when its transaction commits, so a blob
    /// written, fsynced (into the log tree) and removed inside one
    /// transaction never visibly takes space, nor gives any back.
    #[cfg(target_os = "linux")]
    fn commit_filesystem(path: &Path) {
        rustix::fs::syncfs(fs::File::open(path).unwrap()).unwrap();
    }

    #[cfg(not(target_os = "linux"))]
    const fn commit_filesystem(_path: &Path) {}

    /// Fixture root for deletion tests, guaranteed to sit OUTSIDE the
    /// hardcoded source-tree roots (`/data/projects`, `/home/<u>/projects`,
    /// `/Users/<u>/projects`). The preflight refuses to delete anything under
    /// those by design, so a fixture created under a `TMPDIR` that build
    /// tooling has redirected into a checkout is vetoed as
    /// `HardcodedSourceTree` and every deletion test fails for an
    /// environmental reason. Falls through the usual temp roots and fails
    /// loudly rather than asserting something the preflight forbids.
    fn scratch_dir() -> tempfile::TempDir {
        let bases = [
            std::env::temp_dir(),
            PathBuf::from("/tmp"),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/data/tmp"),
        ];
        for base in &bases {
            if base.is_dir()
                && !is_hardcoded_source_tree(base)
                && let Ok(dir) = tempfile::tempdir_in(base)
            {
                return dir;
            }
        }
        panic!(
            "no scratch base outside the protected source roots (tried {bases:?}); \
             point TMPDIR at a neutral directory"
        );
    }

    fn make_candidate(path: &Path, size: u64, score: f64) -> CandidacyScore {
        CandidacyScore {
            path: path.to_path_buf(),
            identity: None,
            total_score: score,
            factors: ScoreFactors {
                location: 0.8,
                name: 0.9,
                age: 0.7,
                size: 0.6,
                structure: 0.85,
                pressure_multiplier: 1.0,
            },
            vetoed: false,
            veto_reason: None,
            classification: ArtifactClassification {
                pattern_name: Cow::Borrowed("target"),
                category: ArtifactCategory::RustTarget,
                name_confidence: 0.95,
                structural_confidence: 0.90,
                combined_confidence: 0.92,
            },
            size_bytes: size,
            age: Duration::from_hours(1),
            decision: DecisionOutcome {
                action: DecisionAction::Delete,
                posterior_abandoned: 0.92,
                expected_loss_keep: 1.5,
                expected_loss_delete: 0.3,
                calibration_score: 0.85,
                fallback_active: false,
                certainty: crate::scanner::scoring::ArtifactCertainty::Definite,
                posterior_floor_applied: false,
                regret_calibration: 1.0,
                category_suspended: false,
            },
            ledger: EvidenceLedger {
                terms: Vec::new(),
                summary: "test candidate".to_string(),
            },
        }
    }

    fn make_identity_candidate(path: &Path, size: u64, score: f64) -> CandidacyScore {
        let mut candidate = make_candidate(path, size, score);
        candidate.identity = Some(walker::identity_for_path(path, false).unwrap());
        candidate
    }

    #[test]
    fn confirmed_execution_renews_pressure_after_the_answer() {
        for reason in [
            SkipReason::TargetFreeReached,
            SkipReason::PressureUnavailable,
        ] {
            let dir = scratch_dir();
            let target = dir.path().join("target");
            fs::create_dir(&target).unwrap();
            fs::write(target.join("a.o"), "obj").unwrap();
            let executor = DeletionExecutor::new(offline_config(), None);
            let plan = executor.plan(vec![make_identity_candidate(&target, 3, 0.9)]);
            let answered = std::cell::Cell::new(false);
            let pressure = |_: &Path| answered.get().then_some(reason);

            let report = executor
                .execute_confirmed(&plan, Some(&pressure), |_, _| {
                    answered.set(true);
                    Ok::<_, ()>(DeletionConfirmation::Accept)
                })
                .unwrap();

            assert!(answered.get(), "the first reading permits a prompt");
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(report.skipped_by_reason.get(reason.as_str()), Some(&1));
            assert_eq!(fs::read(target.join("a.o")).unwrap(), b"obj");
        }
    }

    #[test]
    fn confirmed_execution_keeps_fresh_protection_and_open_scan_vetoes() {
        for incomplete_open_scan in [false, true] {
            let dir = scratch_dir();
            let target = dir.path().join("target");
            fs::create_dir(&target).unwrap();
            fs::write(target.join("a.o"), "obj").unwrap();
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: incomplete_open_scan,
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(
                crate::platform::pal::MockPlatform::healthy().with_open_files_complete(false),
            ));
            let plan = executor.plan(vec![make_identity_candidate(&target, 3, 0.9)]);

            let report = executor
                .execute_confirmed(&plan, None, |_, _| {
                    if !incomplete_open_scan {
                        fs::write(target.join(protection::MARKER_FILENAME), "protected").unwrap();
                    }
                    Ok::<_, ()>(DeletionConfirmation::Accept)
                })
                .unwrap();

            let reason = if incomplete_open_scan {
                "open_scan_incomplete"
            } else {
                "sacred_stowaway"
            };
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.skipped_by_reason.get(reason), Some(&1));
            assert_eq!(fs::read(target.join("a.o")).unwrap(), b"obj");
        }
    }

    #[test]
    fn confirmed_execution_accumulates_failures_and_trips_the_breaker() {
        let dir = scratch_dir();
        let root = dir.path().join("project");
        fs::create_dir_all(root.join(".sbh")).unwrap();
        fs::write(root.join(".sbh/quarantine"), "not a directory").unwrap();
        let mut candidates = Vec::new();
        for (name, score) in [("first", 0.99), ("second", 0.98), ("third", 0.97)] {
            let target = root.join(name).join("target");
            fs::create_dir_all(&target).unwrap();
            fs::write(target.join("a.o"), "obj").unwrap();
            candidates.push(make_identity_candidate(&target, 3, score));
        }
        let executor = DeletionExecutor::new(
            DeletionConfig {
                mode: DeletionMode::Quarantine,
                quarantine_roots: vec![root],
                circuit_breaker_threshold: 2,
                ..offline_config()
            },
            None,
        );
        let plan = executor.plan(candidates);
        let mut prompts = 0;

        let report = executor
            .execute_confirmed(&plan, None, |_, _| {
                prompts += 1;
                Ok::<_, ()>(DeletionConfirmation::Accept)
            })
            .unwrap();

        assert_eq!(prompts, 2, "do not prompt after the failure limit");
        assert!(report.circuit_breaker_tripped);
        assert_eq!(report.items_failed, 2);
        assert_eq!(report.errors.len(), 2);
        assert_eq!(report.quarantine_unavailable, 2);
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.bytes_freed, 0);
        for candidate in &plan.candidates {
            assert_eq!(fs::read(candidate.path.join("a.o")).unwrap(), b"obj");
        }
    }

    #[test]
    fn confirmed_execution_preserves_completed_report_on_prompt_error() {
        let dir = scratch_dir();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        fs::write(&first, "obj").unwrap();
        fs::write(&second, "obj").unwrap();
        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(vec![
            make_identity_candidate(&first, 3, 0.99),
            make_identity_candidate(&second, 3, 0.98),
        ]);
        let failure = executor
            .execute_confirmed(&plan, None, |index, _| {
                if index == 0 {
                    Ok(DeletionConfirmation::Accept)
                } else {
                    Err("input disconnected")
                }
            })
            .unwrap_err();

        assert_eq!(failure.error, "input disconnected");
        assert_eq!(failure.report.items_deleted, 1);
        assert_eq!(failure.report.bytes_freed, 3);
        assert_eq!(failure.report.deleted_paths, vec![first.clone()]);
        assert!(!first.exists());
        assert_eq!(fs::read(second).unwrap(), b"obj");
    }

    #[test]
    fn confirmed_execution_preserves_quarantine_accounting_and_receipts() {
        let dir = scratch_dir();
        let root = dir.path().join("project");
        let mut candidates = Vec::new();
        for (name, score) in [("first", 0.99), ("second", 0.98)] {
            let target = root.join(name).join("target");
            fs::create_dir_all(&target).unwrap();
            fs::write(target.join("a.o"), "obj").unwrap();
            candidates.push(make_identity_candidate(&target, 3, score));
        }
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                mode: DeletionMode::Quarantine,
                quarantine_roots: vec![root.clone()],
                ..offline_config()
            },
            None,
        )
        .with_activity_observer(move |event| captured.lock().push(event.clone()));
        let plan = executor.plan(candidates);
        let report = executor
            .execute_confirmed(&plan, None, |_, _| {
                Ok::<_, ()>(DeletionConfirmation::Accept)
            })
            .unwrap();

        assert_eq!(report.items_deleted, 2);
        assert_eq!(report.items_quarantined, 2);
        assert_eq!(report.bytes_quarantined, 6);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_freed_observed, Some(0));
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.deleted_paths.len(), 2);
        assert!(report.sacred_scans > 0);
        let store = QuarantineStore::under(&root);
        for candidate in &plan.candidates {
            assert!(!candidate.path.exists());
            let id = crate::scanner::decision_record::stable_decision_id(
                &candidate.path,
                candidate.identity,
                candidate.size_bytes,
            );
            let record = store.record(&id).unwrap().unwrap();
            assert_eq!(
                fs::read(record.quarantine_path.join("a.o")).unwrap(),
                b"obj"
            );
        }
        let events = events.lock();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| matches!(
            event,
            ActivityEvent::ArtifactDeleted {
                quarantined: true,
                ..
            }
        )));
        drop(events);
    }

    #[test]
    fn confirmed_execution_preserves_plan_limits_refusals_and_dry_run() {
        for dry_run in [false, true] {
            let dir = scratch_dir();
            let first = dir.path().join("first");
            let second = dir.path().join("second");
            let refused = dir.path().join("refused");
            for path in [&first, &second, &refused] {
                fs::write(path, "obj").unwrap();
            }
            let mut vetoed = make_identity_candidate(&refused, 3, 0.97);
            vetoed.vetoed = true;
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    dry_run,
                    max_batch_size: 1,
                    ..offline_config()
                },
                None,
            );
            let plan = executor.plan(vec![
                make_identity_candidate(&first, 3, 0.99),
                make_identity_candidate(&second, 3, 0.98),
                vetoed,
            ]);
            let mut prompts = 0;
            let report = executor
                .execute_confirmed(&plan, None, |_, _| {
                    prompts += 1;
                    Ok::<_, ()>(DeletionConfirmation::Accept)
                })
                .unwrap();

            assert_eq!(prompts, usize::from(!dry_run));
            assert_eq!(report.items_deleted, usize::from(!dry_run));
            assert_eq!(report.items_would_delete, usize::from(dry_run));
            assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
            assert_eq!(first.exists(), dry_run);
            assert!(second.exists());
            assert!(refused.exists());
        }
    }

    #[test]
    fn plan_filters_and_sorts_candidates() {
        let dir = scratch_dir();
        let p1 = dir.path().join("a");
        let p2 = dir.path().join("b");
        let p3 = dir.path().join("c");

        let mut c1 = make_candidate(&p1, 1000, 0.7);
        let c2 = make_candidate(&p2, 2000, 0.9);
        let c3 = make_candidate(&p3, 500, 0.3); // below threshold

        // c1: vetoed
        c1.vetoed = true;

        let executor = DeletionExecutor::new(
            DeletionConfig {
                min_score: 0.5,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![c1, c2, c3]);

        // Only c2 should survive (c1 vetoed, c3 below threshold).
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].path, p2);
        assert_eq!(plan.total_reclaimable_bytes, 2000);
    }

    // --- emergency escalation of Review decisions (#18) --------------------
    //
    // Regression cover for: `sbh emergency` finding candidates and freeing 0
    // bytes because every candidate's decision-theoretic outcome was `Review`
    // and the planner only admitted `Delete`. Emergency mode sets
    // `include_review` so a 100%-Review corpus cannot no-op the last line of
    // defence; clean keeps the conservative default.

    fn make_review_candidate(path: &Path, size: u64, score: f64) -> CandidacyScore {
        let mut candidate = make_candidate(path, size, score);
        candidate.decision.action = DecisionAction::Review;
        candidate
    }

    #[test]
    fn plan_excludes_review_decisions_by_default() {
        let dir = scratch_dir();
        let candidate = make_review_candidate(&dir.path().join("ambiguous"), 4096, 0.85);

        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        let plan = executor.plan(vec![candidate]);

        assert!(
            plan.candidates.is_empty(),
            "clean/daemon planning must keep holding Review candidates for a human"
        );
        assert_eq!(plan.total_reclaimable_bytes, 0);
    }

    /// An all-refused plan never reaches `execute`, so the caller reads the
    /// backoff and the reasons from the plan itself.
    #[test]
    fn refused_plan_names_its_reasons_and_what_to_back_off() {
        let dir = scratch_dir();
        let review = make_review_candidate(&dir.path().join("ambiguous"), 4096, 0.85);
        let mut low = make_candidate(&dir.path().join("low"), 4096, 0.10);
        low.decision.action = DecisionAction::Delete;
        let mut vetoed = make_candidate(&dir.path().join("vetoed"), 4096, 0.90);
        vetoed.vetoed = true;

        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        let plan = executor.plan(vec![review, low, vetoed]);

        assert!(plan.candidates.is_empty());
        assert_eq!(
            plan.refusal_summary(),
            "vetoed\u{00d7}2, below_threshold\u{00d7}1"
        );
        let backed_off: Vec<_> = plan
            .refusals_to_back_off()
            .iter()
            .map(|c| c.path.file_name().unwrap().to_owned())
            .collect();
        // A below-threshold score can rise with pressure: it is not backed off.
        assert_eq!(backed_off.len(), 2, "{backed_off:?}");
        assert!(!backed_off.iter().any(|name| name == "low"));
    }

    #[test]
    fn emergency_plan_includes_review_and_orders_delete_first() {
        let dir = scratch_dir();
        let review_path = dir.path().join("ambiguous");
        let delete_path = dir.path().join("obvious");

        // Review outscores Delete — ordering must still put the unambiguous
        // Delete decision first so a batch/target limit spends its budget on
        // the safest candidate.
        let review = make_review_candidate(&review_path, 4096, 0.95);
        let delete = make_candidate(&delete_path, 1024, 0.80);

        let executor = DeletionExecutor::new(
            DeletionConfig {
                include_review: true,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![review, delete]);

        assert_eq!(plan.candidates.len(), 2);
        assert_eq!(plan.candidates[0].path, delete_path);
        assert_eq!(plan.candidates[0].decision.action, DecisionAction::Delete);
        assert_eq!(plan.candidates[1].path, review_path);
        assert_eq!(plan.candidates[1].decision.action, DecisionAction::Review);
        assert_eq!(plan.total_reclaimable_bytes, 4096 + 1024);
    }

    #[test]
    fn emergency_escalation_never_plans_vetoed_keep_or_subthreshold() {
        let dir = scratch_dir();

        let mut vetoed = make_review_candidate(&dir.path().join("vetoed"), 4096, 0.9);
        vetoed.vetoed = true;

        let mut keep = make_candidate(&dir.path().join("keep"), 4096, 0.9);
        keep.decision.action = DecisionAction::Keep;

        let subthreshold = make_review_candidate(&dir.path().join("weak"), 4096, 0.2);

        let executor = DeletionExecutor::new(
            DeletionConfig {
                include_review: true,
                min_score: 0.5,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![vetoed, keep, subthreshold]);

        assert!(
            plan.candidates.is_empty(),
            "escalation must widen only the Review gate, never vetoes, Keep, or min_score"
        );
    }

    #[test]
    fn emergency_execute_frees_bytes_from_review_candidates() {
        let dir = scratch_dir();

        // A real artifact tree whose only classification is Review.
        let target_dir = dir.path().join("stale_target");
        fs::create_dir_all(target_dir.join("debug")).unwrap();
        fs::write(target_dir.join("debug/build.o"), "object file").unwrap();
        let candidate = make_review_candidate(&target_dir, 11, 0.85);

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                include_review: true,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate]);
        assert_eq!(plan.estimated_items, 1);

        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 1);
        assert_eq!(report.items_skipped, 0);
        assert_eq!(report.bytes_freed, 11);
        assert!(!target_dir.exists());
        assert!(report.skipped_by_reason.is_empty());
        assert!(!report.stalled());
    }

    // --- skip attribution (#18) -------------------------------------------
    //
    // Regression cover for: a run that finds N candidates, skips all N, and
    // reports an unexplained `items_skipped: N`. That shape is
    // indistinguishable from a malfunction even when every skip was a
    // deliberate safety refusal, so the reason must always be attributed.

    #[test]
    fn skip_reason_keys_are_unique_and_stable() {
        let all = SkipReason::ALL;
        let keys: std::collections::HashSet<&str> = all.iter().map(|r| r.as_str()).collect();
        assert_eq!(keys.len(), all.len(), "skip reason keys must be unique");
        for r in all {
            assert_ne!(r.as_str(), "");
            assert_ne!(r.explanation(), "");
            // Keys are a machine contract: lowercase snake_case only.
            assert!(
                r.as_str()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_'),
                "{} is not snake_case",
                r.as_str()
            );
        }
    }

    #[test]
    fn mount_incidents_get_no_per_path_backoff() {
        assert!(!should_backoff_skip(SkipReason::FilesystemReadOnly));
        assert!(!should_backoff_skip(SkipReason::FilesystemRecovery));
        assert!(!should_backoff_skip(SkipReason::CategorySuspended));
        assert!(!should_backoff_skip(SkipReason::PolicyChanged));
        assert!(!should_backoff_skip(SkipReason::CompressionFirst));
        assert!(!should_backoff_skip(SkipReason::PressureUnavailable));
        assert!(!should_backoff_skip(
            SkipReason::IncrementalQuarantineUnsupported
        ));
        assert!(!should_backoff_skip(SkipReason::SourceRootDenied));
        assert!(should_backoff_skip(SkipReason::Symlink));
        assert!(!should_backoff_skip(SkipReason::PathGone));
    }

    #[test]
    fn all_covers_every_variant() {
        // Exhaustive match: adding a variant fails to COMPILE here, which is the
        // point — the author is then standing next to SkipReason::ALL and must
        // extend it. If they extend the match but forget ALL, the index lands
        // outside `seen` and this test panics instead of silently passing.
        const fn idx(r: SkipReason) -> usize {
            match r {
                SkipReason::TargetFreeReached => 0,
                SkipReason::PathGone => 1,
                SkipReason::FileOpen => 2,
                SkipReason::ContainsGit => 3,
                SkipReason::NotWritable => 4,
                SkipReason::Vetoed => 5,
                SkipReason::BelowThreshold => 6,
                SkipReason::Symlink => 7,
                SkipReason::IdentityUnavailable => 8,
                SkipReason::IdentityMismatch => 9,
                SkipReason::ContainsCargoManifest => 10,
                SkipReason::HardcodedSourceTree => 11,
                SkipReason::LooksLikeSourceCode => 12,
                SkipReason::UserDeclined => 13,
                SkipReason::ActiveLease => 14,
                SkipReason::SacredStowaway => 15,
                SkipReason::FilesystemReadOnly => 16,
                SkipReason::OpenScanIncomplete => 17,
                SkipReason::CategorySuspended => 18,
                SkipReason::SourceRootDenied => 19,
                SkipReason::ShuttingDown => 20,
                SkipReason::PolicyChanged => 21,
                SkipReason::CompressionFirst => 22,
                SkipReason::PressureUnavailable => 23,
                SkipReason::ContainmentIncomplete => 24,
                SkipReason::IncrementalQuarantineUnsupported => 25,
                SkipReason::FilesystemRecovery => 26,
                SkipReason::BatchTimeSpent => 27,
                SkipReason::BuildOutputNeeded => 28,
                SkipReason::InstalledProgram => 29,
                SkipReason::MountInside => 30,
            }
        }
        let mut seen = [false; SkipReason::ALL.len()];
        for r in SkipReason::ALL {
            let i = idx(r);
            assert!(
                !seen[i],
                "duplicate variant in SkipReason::ALL at index {i}"
            );
            seen[i] = true;
        }
        assert!(
            seen.iter().all(|s| *s),
            "SkipReason::ALL is missing a variant"
        );
    }

    #[test]
    fn from_key_roundtrips_every_variant() {
        for r in SkipReason::ALL {
            assert_eq!(SkipReason::from_key(r.as_str()), Some(r));
        }
        assert_eq!(SkipReason::from_key("not_a_real_reason"), None);
    }

    #[test]
    fn record_skip_keeps_counter_and_histogram_in_lockstep() {
        let mut report = DeletionReport {
            items_deleted: 0,
            items_failed: 0,
            items_skipped: 0,
            items_would_delete: 0,
            bytes_freed: 0,
            bytes_freed_observed: None,
            bytes_freed_at_commit: 0,
            bytes_freed_at_commit_observed: 0,
            freed_at_commit_on_btrfs: false,
            bytes_would_free: 0,
            duration: Duration::ZERO,
            errors: Vec::new(),
            dry_run: false,
            circuit_breaker_tripped: false,
            deleted_paths: Vec::new(),
            interrupted_paths: Vec::new(),
            not_writable_paths: Vec::new(),
            backoff_candidates: Vec::new(),
            skipped_by_reason: BTreeMap::new(),
            sacred_scans: 0,
            sacred_scan_ms: 0,
            read_only_paths: Vec::new(),
            no_space_paths: Vec::new(),
            recovery_incidents: Vec::new(),
            items_quarantined: 0,
            bytes_quarantined: 0,
            quarantine_unavailable: 0,
        };
        report.record_skip(SkipReason::HardcodedSourceTree);
        report.record_skip(SkipReason::HardcodedSourceTree);
        report.record_skip(SkipReason::FileOpen);

        assert_eq!(report.items_skipped, 3);
        let summed: usize = report.skipped_by_reason.values().sum();
        assert_eq!(
            summed, report.items_skipped,
            "histogram must sum to counter"
        );
        assert_eq!(report.skipped_by_reason["hardcoded_source_tree"], 2);
        assert_eq!(report.skipped_by_reason["file_open"], 1);
        assert_eq!(
            report.dominant_skip_reason(),
            Some(("hardcoded_source_tree", 2))
        );
    }

    #[test]
    fn execute_attributes_every_skip_and_flags_stall() {
        // A candidate whose path no longer exists is skipped as PathGone.
        let dir = scratch_dir();
        let gone = dir.path().join("never-created");
        let candidate = make_candidate(&gone, 4096, 0.95);

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                require_identity: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate]);
        assert_eq!(plan.candidates.len(), 1);

        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        // The whole point: the skip carries a reason.
        assert_eq!(
            report.skipped_by_reason.values().sum::<usize>(),
            report.items_skipped
        );
        assert!(report.dominant_skip_reason().is_some());
        // Candidates existed, nothing freed -> stalled.
        assert!(report.stalled(), "report should flag a no-progress run");
    }

    #[test]
    fn stalled_is_false_for_productive_and_dry_runs() {
        let base = DeletionReport {
            items_deleted: 0,
            items_failed: 0,
            items_skipped: 0,
            items_would_delete: 0,
            bytes_freed: 0,
            bytes_freed_observed: None,
            bytes_freed_at_commit: 0,
            bytes_freed_at_commit_observed: 0,
            freed_at_commit_on_btrfs: false,
            bytes_would_free: 0,
            duration: Duration::ZERO,
            errors: Vec::new(),
            dry_run: false,
            circuit_breaker_tripped: false,
            deleted_paths: Vec::new(),
            interrupted_paths: Vec::new(),
            not_writable_paths: Vec::new(),
            backoff_candidates: Vec::new(),
            skipped_by_reason: BTreeMap::new(),
            sacred_scans: 0,
            sacred_scan_ms: 0,
            read_only_paths: Vec::new(),
            no_space_paths: Vec::new(),
            recovery_incidents: Vec::new(),
            items_quarantined: 0,
            bytes_quarantined: 0,
            quarantine_unavailable: 0,
        };

        // Nothing queued at all is not a stall.
        assert!(!base.stalled());

        // Deleted something despite skips -> not a stall.
        let mut productive = base.clone();
        productive.items_deleted = 1;
        productive.bytes_freed = 10;
        productive.items_skipped = 5;
        assert!(!productive.stalled());

        // Dry runs never delete by definition -> never a stall.
        let mut dry = base;
        dry.dry_run = true;
        dry.items_skipped = 5;
        assert!(!dry.stalled());
    }

    /// Where a filesystem frees blocks at commit the measured gain reads ~0,
    /// so the report carries the estimate and says so; btrfs's estimate is
    /// an upper bound (bd-oj33).
    #[test]
    fn reported_freed_says_how_each_part_is_known() {
        let mut report = executor_report_template();
        report.bytes_freed = 300;
        report.bytes_freed_observed = Some(180);
        assert_eq!(report.reported_freed(), (180, FreedBasis::Observed));
        // An unmeasured removal falls back to the estimate.
        report.bytes_freed_observed = None;
        assert_eq!(report.reported_freed(), (300, FreedBasis::Estimated));
        // 200 of the 300 estimated bytes went on ext4, measured as 0: the
        // rest stays measured (180 - 0), the ext4 part is the estimate.
        report.bytes_freed_observed = Some(180);
        report.bytes_freed_at_commit = 200;
        report.bytes_freed_at_commit_observed = 0;
        assert_eq!(report.reported_freed(), (380, FreedBasis::Estimated));
        report.freed_at_commit_on_btrfs = true;
        assert_eq!(
            report.reported_freed(),
            (380, FreedBasis::EstimatedUpperBound)
        );
        // Totals take the weakest basis; phrases never pass an estimate off
        // as a measurement.
        assert_eq!(
            FreedBasis::Observed.combine(FreedBasis::Estimated),
            FreedBasis::Estimated
        );
        assert_eq!(
            FreedBasis::EstimatedUpperBound.combine(FreedBasis::Observed),
            FreedBasis::EstimatedUpperBound
        );
        let gib = 2 * 1_073_741_824;
        assert_eq!(FreedBasis::Observed.freed_phrase(gib), "2.0 GB freed");
        assert_eq!(
            FreedBasis::Estimated.freed_phrase(gib),
            "~2.0 GB freed, estimated"
        );
        assert_eq!(
            FreedBasis::EstimatedUpperBound.freed_phrase(gib),
            "up to 2.0 GB freed, estimated"
        );
        // Sixteen folders of 7 KiB were announced as "up to 0.0 GB freed".
        assert_eq!(
            FreedBasis::EstimatedUpperBound.freed_phrase(16 * 7 * 1024),
            "up to 0.1 MB freed, estimated"
        );
        assert_eq!(
            FreedBasis::Observed.freed_phrase(81_264_640),
            "77.5 MB freed"
        );
        assert_eq!(
            serde_json::to_string(&FreedBasis::Estimated).unwrap(),
            "\"estimated_allocated\""
        );
    }

    fn executor_report_template() -> DeletionReport {
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        executor.execute(&executor.plan(Vec::new()), None)
    }

    #[test]
    fn plan_sorts_by_score_descending() {
        let dir = scratch_dir();
        let p1 = dir.path().join("a");
        let p2 = dir.path().join("b");
        let p3 = dir.path().join("c");

        let c1 = make_candidate(&p1, 1000, 0.7);
        let c2 = make_candidate(&p2, 2000, 0.9);
        let c3 = make_candidate(&p3, 1500, 0.8);

        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        let plan = executor.plan(vec![c1, c2, c3]);

        assert_eq!(plan.candidates.len(), 3);
        assert_eq!(plan.candidates[0].path, p2); // score 0.9
        assert_eq!(plan.candidates[1].path, p3); // score 0.8
        assert_eq!(plan.candidates[2].path, p1); // score 0.7
    }

    #[test]
    fn execute_deletes_files_and_dirs() {
        let dir = scratch_dir();

        // Create a file.
        let file_path = dir.path().join("deleteme.txt");
        fs::write(&file_path, "artifact data").unwrap();

        // Create a directory tree.
        let dir_path = dir.path().join("target_dir");
        fs::create_dir_all(dir_path.join("subdir")).unwrap();
        fs::write(dir_path.join("build.o"), "object file").unwrap();
        fs::write(dir_path.join("subdir/lib.rlib"), "rlib").unwrap();

        let c1 = make_candidate(&file_path, 13, 0.85);
        let c2 = make_candidate(&dir_path, 100, 0.90);

        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(vec![c1, c2]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 2);
        assert_eq!(report.items_failed, 0);
        assert!(!file_path.exists());
        assert!(!dir_path.exists());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn recursive_unlink_renews_live_authority_and_records_partial_progress() {
        const FILES: usize = 128;
        for use_skip in [false, true] {
            for reason in [
                SkipReason::PolicyChanged,
                SkipReason::ShuttingDown,
                SkipReason::TargetFreeReached,
                SkipReason::FilesystemRecovery,
            ] {
                let dir = scratch_dir();
                let target = dir.path().join("target");
                fs::create_dir(&target).unwrap();
                for index in 0..FILES {
                    fs::write(target.join(format!("object-{index}.o")), b"object").unwrap();
                }
                let candidate = make_identity_candidate(&target, 768, 0.95);
                let receipts = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let captured = Arc::clone(&receipts);
                let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let activity = Arc::clone(&events);
                let executor = DeletionExecutor::new(offline_config(), None)
                    .with_unlink_receipt(move |_, _, id, outcome| {
                        let (phase, detail) = match outcome {
                            UnlinkReceiptOutcome::Attempt => ("attempted", String::new()),
                            UnlinkReceiptOutcome::Failed(error) => {
                                ("interrupted", error.to_string())
                            }
                            other => panic!("partial removal cannot claim completion: {other:?}"),
                        };
                        captured.lock().push((id.to_owned(), phase, detail));
                    })
                    .with_activity_observer(move |event| activity.lock().push(event.clone()));
                let admission_calls = Cell::new(0usize);
                let admit = |_: &CandidacyScore| {
                    admission_calls.set(admission_calls.get() + 1);
                    assert_eq!(
                        fs::read_dir(&target).unwrap().count(),
                        FILES,
                        "original-layout admission must not run after our own child unlinks"
                    );
                    Ok(())
                };
                // Permission changes only after an actual native unlink, so
                // this cannot accidentally pass by refusing during preflight.
                let skip =
                    |_: &Path| (fs::read_dir(&target).unwrap().count() < FILES).then_some(reason);
                let ongoing = |_: &CandidacyScore| skip(&target).map_or(Ok(()), Err);
                let on_unlinked = |_: &CandidacyScore, _: Instant| {
                    panic!("an interrupted root must not notify successful completion");
                };
                let plan = executor.plan(vec![candidate]);
                let report = if use_skip {
                    executor.execute_with_hooks(
                        &plan,
                        Some(&skip),
                        Some(&admit),
                        Some(&on_unlinked),
                    )
                } else {
                    executor.execute_with_live_hooks(
                        &plan,
                        None,
                        Some(&admit),
                        Some(&ongoing),
                        Some(&on_unlinked),
                    )
                };

                let remaining = fs::read_dir(&target).unwrap().count();
                let removed = FILES - remaining;
                assert!(remaining > 0 && remaining < FILES, "{reason:?}: {report:?}");
                assert!(
                    removed <= DIRECT_AUTHORITY_RECHECK_STEPS,
                    "revocation must bound subsequent native removals"
                );
                assert!(admission_calls.get() > 0);
                assert_eq!(report.interrupted_paths, vec![target.clone()]);
                assert_eq!(report.items_skipped, 1);
                assert_eq!(report.skipped_by_reason.get(reason.as_str()), Some(&1));
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_freed_observed, None);
                assert_eq!(report.reported_freed(), (0, FreedBasis::Estimated));
                assert!(report.deleted_paths.is_empty());
                assert!(report.errors.is_empty());
                assert!(report.backoff_candidates.is_empty());
                assert!(report.recovery_incidents.is_empty());
                assert!(!report.circuit_breaker_tripped);
                assert!(
                    !report.stalled(),
                    "partial removals must not claim no progress"
                );
                let receipts = receipts.lock();
                assert_eq!(receipts.len(), 2);
                assert_eq!(receipts[0].1, "attempted");
                assert_eq!(receipts[1].1, "interrupted");
                assert_eq!(receipts[0].0, receipts[1].0);
                assert!(receipts[1].2.contains(&format!("{removed} native unlinks")));
                drop(receipts);
                let events = events.lock();
                assert!(events.iter().any(|event| matches!(
                    event,
                    ActivityEvent::Info { message }
                        if message.contains("artifact_unlink_interrupted")
                            && message.contains(target.to_string_lossy().as_ref())
                            && message.contains(reason.as_str())
                            && message.contains(&format!("unlinked_entries={removed}"))
                )));
                assert!(
                    !events
                        .iter()
                        .any(|event| matches!(event, ActivityEvent::ArtifactDeleted { .. }))
                );
                drop(events);
            }
        }
    }

    #[test]
    fn recursive_unlink_refused_before_progress_is_cancelled_without_partial_credit() {
        let dir = scratch_dir();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("a.o"), b"keep object").unwrap();
        let receipts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let captured = Arc::clone(&receipts);
        let executor = DeletionExecutor::new(offline_config(), None).with_unlink_receipt(
            move |_, _, id, outcome| {
                let phase = match outcome {
                    UnlinkReceiptOutcome::Attempt => "attempted",
                    UnlinkReceiptOutcome::Cancelled(SkipReason::ShuttingDown) => "cancelled",
                    other => panic!("no native progress was authorized: {other:?}"),
                };
                captured.lock().push((id.to_owned(), phase));
            },
        );
        let plan = executor.plan(vec![make_identity_candidate(&target, 11, 0.95)]);
        let report = executor.execute_with_live_hooks(
            &plan,
            None,
            None,
            Some(&|_| Err(SkipReason::ShuttingDown)),
            None,
        );

        assert_eq!(fs::read(target.join("a.o")).unwrap(), b"keep object");
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.bytes_freed, 0);
        assert!(report.interrupted_paths.is_empty());
        assert!(report.backoff_candidates.is_empty());
        assert!(report.stalled());
        let receipts = receipts.lock();
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[0].1, "attempted");
        assert_eq!(receipts[1].1, "cancelled");
        assert_eq!(receipts[0].0, receipts[1].0);
    }

    #[test]
    fn recursive_unlink_completes_without_reusing_destroyed_admission_evidence() {
        let dir = scratch_dir();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        for index in 0..128 {
            fs::write(target.join(format!("object-{index}.o")), b"object").unwrap();
        }
        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(vec![make_identity_candidate(&target, 768, 0.95)]);
        let content_checks = Cell::new(0usize);
        let inspect_contents = |_: &Path| {
            content_checks.set(content_checks.get() + 1);
            assert_eq!(
                fs::read_dir(&target).unwrap().count(),
                128,
                "full content inspection must remain before recursive removal"
            );
            None
        };
        let admit = |_: &CandidacyScore| {
            assert_eq!(fs::read_dir(&target).unwrap().count(), 128);
            Ok(())
        };
        let renewals = Cell::new(0usize);
        let ongoing = |_: &CandidacyScore| {
            assert!(
                target.is_dir(),
                "authority is renewed before the root unlink"
            );
            renewals.set(renewals.get() + 1);
            Ok(())
        };
        let completed = Cell::new(0usize);
        let on_unlinked = |_: &CandidacyScore, _: Instant| {
            assert!(!target.exists());
            completed.set(completed.get() + 1);
        };
        let report = executor.execute_with_live_hooks(
            &plan,
            Some(&inspect_contents),
            Some(&admit),
            Some(&ongoing),
            Some(&on_unlinked),
        );

        assert!(!target.exists());
        assert!(
            content_checks.get() > 0,
            "original content checks still run"
        );
        assert!(
            renewals.get() > 1,
            "the tree must span multiple authority renewals"
        );
        assert_eq!(completed.get(), 1);
        assert_eq!(report.items_deleted, 1);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 0);
        assert_eq!(report.bytes_freed, 768);
        assert!(report.interrupted_paths.is_empty());
    }

    #[test]
    fn interrupted_recursive_unlink_preserves_independent_work_and_confirmed_reporting() {
        for confirmed in [false, true] {
            let dir = scratch_dir();
            let target = dir.path().join("target");
            fs::create_dir(&target).unwrap();
            for index in 0..128 {
                fs::write(target.join(format!("object-{index}.o")), b"object").unwrap();
            }
            let peer = dir.path().join("peer.o");
            fs::write(&peer, b"peer").unwrap();
            // A deletion on Btrfs may only drop one reference to shared
            // extents. The four planned bytes are then an upper bound.
            let expected_basis = match commit_freeing_beside(&peer) {
                Some(CommitFreeing::Btrfs) => FreedBasis::EstimatedUpperBound,
                Some(CommitFreeing::Ext4) | None => FreedBasis::Estimated,
            };
            let executor = DeletionExecutor::new(offline_config(), None);
            let plan = executor.plan(vec![
                make_identity_candidate(&target, 768, 0.95),
                make_identity_candidate(&peer, 4, 0.9),
            ]);
            let skip = |path: &Path| {
                (path == target && fs::read_dir(&target).unwrap().count() < 128)
                    .then_some(SkipReason::PolicyChanged)
            };
            let report = if confirmed {
                executor
                    .execute_confirmed(&plan, Some(&skip), |_, _| {
                        Ok::<_, ()>(DeletionConfirmation::Accept)
                    })
                    .unwrap()
            } else {
                executor.execute(&plan, Some(&skip))
            };

            assert!(target.is_dir());
            assert!(!peer.exists());
            assert_eq!(report.interrupted_paths, vec![target]);
            assert_eq!(report.deleted_paths, vec![peer]);
            assert_eq!(report.items_skipped, 1);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.items_deleted, 1);
            assert_eq!(report.bytes_freed, 4);
            assert_eq!(report.bytes_freed_observed, None);
            assert_eq!(report.reported_freed(), (4, expected_basis));
            assert!(report.backoff_candidates.is_empty());
        }
    }

    #[test]
    fn unlink_audit_orders_attempt_and_completion_for_each_execution_route() {
        for route in ["batch", "confirmed", "checked"] {
            let dir = scratch_dir();
            let target = dir.path().join("target");
            fs::create_dir_all(target.join("deps")).unwrap();
            fs::write(target.join("deps/a.o"), "obj").unwrap();
            let candidate = make_identity_candidate(&target, 3, 0.9);
            let expected_identity = candidate.identity.unwrap();
            let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let captured = Arc::clone(&events);
            let observed = target.clone();
            let executor = DeletionExecutor::new(offline_config(), None).with_unlink_receipt(
                move |_, metadata, id, outcome| {
                    assert_eq!(
                        walker::entry_metadata(metadata).identity(),
                        expected_identity
                    );
                    let phase = match outcome {
                        UnlinkReceiptOutcome::Attempt => {
                            assert!(observed.exists(), "attempt must precede mutation");
                            "attempted"
                        }
                        UnlinkReceiptOutcome::Completed => {
                            assert!(!observed.exists(), "completion must follow mutation");
                            "completed"
                        }
                        other => panic!("unexpected unlink outcome: {other:?}"),
                    };
                    captured.lock().push((id.to_owned(), phase));
                },
            );
            if route == "checked" {
                assert_eq!(
                    executor.delete_candidate_checked(&candidate, None).unwrap(),
                    CheckedDeletion::Deleted,
                );
            } else {
                let plan = executor.plan(vec![candidate]);
                let report = if route == "confirmed" {
                    executor
                        .execute_confirmed(&plan, None, |_, _| {
                            Ok::<_, ()>(DeletionConfirmation::Accept)
                        })
                        .unwrap()
                } else {
                    executor.execute(&plan, None)
                };
                assert_eq!(report.items_deleted, 1);
                assert_eq!(report.items_failed, 0);
            }
            let events = events.lock();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].1, "attempted");
            assert_eq!(events[1].1, "completed");
            assert_eq!(events[0].0, events[1].0);
            assert_eq!(events[0].0.len(), 32);
        }
    }

    #[test]
    fn unlink_audit_renews_protection_identity_and_authority_after_intent() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for change in ["marker", "identity", "policy"] {
            let dir = scratch_dir();
            let target = dir.path().join("target");
            let saved = dir.path().join("original");
            fs::create_dir(&target).unwrap();
            fs::write(target.join("a.o"), "obj").unwrap();
            let mut candidate = make_identity_candidate(&target, 3, 0.9);
            if change == "identity" {
                // Even callers without a scan identity cannot swap the object
                // after its checked identity has been captured for the intent.
                candidate.identity = None;
            }
            let revoked = Arc::new(AtomicBool::new(false));
            let revoke = Arc::clone(&revoked);
            let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let captured = Arc::clone(&events);
            let mutated = target.clone();
            let preserved = saved.clone();
            let executor = DeletionExecutor::new(offline_config(), None).with_unlink_receipt(
                move |_, _, id, outcome| {
                    let phase = match outcome {
                        UnlinkReceiptOutcome::Attempt => {
                            match change {
                                "marker" => {
                                    fs::write(mutated.join(protection::MARKER_FILENAME), "")
                                        .unwrap();
                                }
                                "identity" => {
                                    fs::rename(&mutated, &preserved).unwrap();
                                    fs::create_dir(&mutated).unwrap();
                                    fs::write(mutated.join("a.o"), "replacement").unwrap();
                                }
                                _ => revoke.store(true, Ordering::SeqCst),
                            }
                            "attempted"
                        }
                        UnlinkReceiptOutcome::Cancelled(reason) => {
                            if change == "identity" {
                                assert_eq!(reason, SkipReason::IdentityMismatch);
                            } else if change == "policy" {
                                assert_eq!(reason, SkipReason::PolicyChanged);
                            }
                            "cancelled"
                        }
                        other => panic!("renewed refusal must not remove contents: {other:?}"),
                    };
                    captured.lock().push((id.to_owned(), phase));
                },
            );
            let policy = |_: &Path| {
                revoked
                    .load(Ordering::SeqCst)
                    .then_some(SkipReason::PolicyChanged)
            };
            let report = executor.execute(&executor.plan(vec![candidate]), Some(&policy));
            assert_eq!(report.items_skipped, 1);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.bytes_freed, 0);
            assert!(target.join("a.o").exists());
            if change == "identity" {
                assert_eq!(fs::read(saved.join("a.o")).unwrap(), b"obj");
                assert_eq!(fs::read(target.join("a.o")).unwrap(), b"replacement");
            }
            let events = events.lock();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].1, "attempted");
            assert_eq!(events[1].1, "cancelled");
            assert_eq!(events[0].0, events[1].0);
        }
    }

    #[test]
    fn unlink_audit_records_partial_removal_without_success_credit() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::Uid::effective().is_root() {
            // Root bypasses the parent permission that causes the final rmdir
            // to fail after the writable candidate's children are removed.
            return;
        }
        let dir = scratch_dir();
        let parent = dir.path().join("parent");
        let target = parent.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("a.o"), "obj").unwrap();
        let candidate = make_identity_candidate(&target, 3, 0.9);
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let protected_parent = parent.clone();
        let executor = DeletionExecutor::new(offline_config(), None).with_unlink_receipt(
            move |_, _, id, outcome| {
                let phase = match outcome {
                    UnlinkReceiptOutcome::Attempt => {
                        fs::set_permissions(&protected_parent, fs::Permissions::from_mode(0o555))
                            .unwrap();
                        "attempted"
                    }
                    UnlinkReceiptOutcome::Failed(_) => "incomplete",
                    other => panic!("expected a partial unlink failure: {other:?}"),
                };
                captured.lock().push((id.to_owned(), phase));
            },
        );
        let report = executor.execute(&executor.plan(vec![candidate]), None);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(target.is_dir());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        assert_eq!(report.items_failed, 1);
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.bytes_freed, 0);
        assert!(report.deleted_paths.is_empty());
        let events = events.lock();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].1, "attempted");
        assert_eq!(events[1].1, "incomplete");
        assert_eq!(events[0].0, events[1].0);
    }

    #[test]
    fn unlink_audit_does_not_record_previews_or_preflight_refusals() {
        for dry_run in [false, true] {
            let dir = scratch_dir();
            let target = dir.path().join("target");
            fs::create_dir(&target).unwrap();
            fs::write(target.join("a.o"), "obj").unwrap();
            let candidate = make_identity_candidate(&target, 3, 0.9);
            if !dry_run {
                fs::write(target.join(protection::MARKER_FILENAME), "").unwrap();
            }
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    dry_run,
                    ..offline_config()
                },
                None,
            )
            .with_unlink_receipt(|_, _, _, outcome| {
                panic!("no authorized mutation attempt occurred: {outcome:?}");
            });
            let report = executor.execute(&executor.plan(vec![candidate]), None);
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(fs::read(target.join("a.o")).unwrap(), b"obj");
        }
    }

    #[test]
    fn activity_observer_records_batch_and_checked_unlinks_once() {
        for single in [false, true] {
            let dir = scratch_dir();
            let target = dir.path().join("target");
            fs::create_dir_all(target.join("deps")).unwrap();
            fs::write(target.join("deps/a.o"), "obj").unwrap();
            let candidate = make_identity_candidate(&target, 3, 0.9);
            let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let captured = Arc::clone(&events);
            let receipt_path = target.clone();
            let executor = DeletionExecutor::new(offline_config(), None).with_activity_observer(
                move |event| {
                    if matches!(event, ActivityEvent::ArtifactDeleted { .. }) {
                        assert!(
                            !receipt_path.exists(),
                            "success must follow the filesystem mutation"
                        );
                    }
                    captured.lock().push(event.clone());
                },
            );
            let started = std::time::SystemTime::now();

            if single {
                assert_eq!(
                    executor.delete_candidate_checked(&candidate, None).unwrap(),
                    CheckedDeletion::Deleted
                );
            } else {
                let on_unlinked = |_: &CandidacyScore, _: Instant| {
                    assert_eq!(
                        events.lock().len(),
                        1,
                        "the receipt precedes any unlink observer work"
                    );
                };
                let report = executor.execute_with_hooks(
                    &executor.plan(vec![candidate.clone()]),
                    None,
                    None,
                    Some(&on_unlinked),
                );
                assert_eq!(report.items_deleted, 1);
                assert_eq!(report.items_failed, 0);
            }

            assert!(!target.exists());
            let events = events.lock();
            let [
                ActivityEvent::ArtifactDeleted {
                    path,
                    category,
                    completed_at,
                    size_bytes,
                    decision_id,
                    quarantined,
                    ..
                },
            ] = events.as_slice()
            else {
                panic!("expected exactly one successful mutation receipt: {events:?}");
            };
            let expected_id = crate::scanner::decision_record::stable_decision_id(
                &target,
                candidate.identity,
                candidate.size_bytes,
            );
            assert_eq!(path.as_str(), target.to_string_lossy().as_ref());
            assert_eq!(*category, ArtifactCategory::RustTarget);
            assert_eq!(*size_bytes, 3);
            assert_eq!(decision_id.as_deref(), Some(expected_id.as_str()));
            assert!(completed_at.duration_since(started).is_ok());
            assert!(
                std::time::SystemTime::now()
                    .duration_since(*completed_at)
                    .is_ok()
            );
            assert!(!*quarantined);
            drop(events);
        }
    }

    #[test]
    fn activity_observer_marks_batch_and_checked_quarantines() {
        for single in [false, true] {
            let dir = scratch_dir();
            let root = dir.path().join("project");
            let target = root.join("target");
            fs::create_dir_all(target.join("deps")).unwrap();
            fs::write(target.join("deps/a.o"), "obj").unwrap();
            let candidate = make_identity_candidate(&target, 3, 0.9);
            let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let captured = Arc::clone(&events);
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    require_identity: true,
                    mode: DeletionMode::Quarantine,
                    quarantine_roots: vec![root.clone()],
                    ..offline_config()
                },
                None,
            )
            .with_activity_observer(move |event| captured.lock().push(event.clone()));

            if single {
                assert_eq!(
                    executor.delete_candidate_checked(&candidate, None).unwrap(),
                    CheckedDeletion::Quarantined
                );
            } else {
                let report = executor.execute(&executor.plan(vec![candidate.clone()]), None);
                assert_eq!(report.items_deleted, 1);
                assert_eq!(report.items_quarantined, 1);
                assert_eq!(report.bytes_freed, 0);
            }

            assert!(!target.exists());
            let id = crate::scanner::decision_record::stable_decision_id(
                &target,
                candidate.identity,
                candidate.size_bytes,
            );
            let record = QuarantineStore::under(&root)
                .record(&id)
                .unwrap()
                .expect("the payload remains restorable");
            assert_eq!(
                fs::read(record.quarantine_path.join("deps/a.o")).unwrap(),
                b"obj"
            );
            assert_eq!(
                record.decision,
                Some(serde_json::json!({
                    "category": "RustTarget",
                    "certainty": "Definite",
                    "score": candidate.total_score,
                })),
                "both batch and checked quarantine retain their admitted evidence",
            );
            let events = events.lock();
            let [
                ActivityEvent::ArtifactDeleted {
                    decision_id,
                    quarantined,
                    ..
                },
            ] = events.as_slice()
            else {
                panic!("expected exactly one quarantine receipt: {events:?}");
            };
            assert_eq!(decision_id.as_deref(), Some(id.as_str()));
            assert!(*quarantined, "a rename must not be replayed as an unlink");
            drop(events);
        }
    }

    #[test]
    fn activity_observer_ignores_dry_runs_and_preflight_refusals() {
        for dry_run in [false, true] {
            for single in [false, true] {
                let dir = scratch_dir();
                let target = dir.path().join("target");
                fs::create_dir_all(&target).unwrap();
                fs::write(target.join("a.o"), "obj").unwrap();
                let candidate = make_identity_candidate(&target, 3, 0.9);
                let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
                let captured = Arc::clone(&events);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        dry_run,
                        ..offline_config()
                    },
                    None,
                )
                .with_activity_observer(move |event| captured.lock().push(event.clone()));
                let plan = executor.plan(vec![candidate.clone()]);
                if !dry_run {
                    fs::write(target.join(protection::MARKER_FILENAME), "protected").unwrap();
                }

                if single {
                    let outcome = executor.delete_candidate_checked(&candidate, None);
                    if dry_run {
                        assert!(outcome.is_err());
                    } else {
                        assert!(matches!(outcome, Ok(CheckedDeletion::Skipped(_))));
                    }
                } else {
                    let report = executor.execute(&plan, None);
                    assert_eq!(report.items_deleted, 0);
                    assert_eq!(report.items_failed, 0);
                    assert_eq!(report.items_would_delete, usize::from(dry_run));
                    assert_eq!(report.items_skipped, usize::from(!dry_run));
                }

                assert_eq!(fs::read(target.join("a.o")).unwrap(), b"obj");
                assert!(events.lock().is_empty(), "no mutation means no receipt");
            }
        }
    }

    #[test]
    fn activity_observer_does_not_claim_failed_quarantines() {
        for single in [false, true] {
            let dir = scratch_dir();
            let root = dir.path().join("project");
            let target = root.join("target");
            fs::create_dir_all(&target).unwrap();
            fs::write(target.join("a.o"), "obj").unwrap();
            fs::create_dir_all(root.join(".sbh")).unwrap();
            fs::write(
                root.join(".sbh").join(quarantine::QUARANTINE_DIR_NAME),
                "not a directory",
            )
            .unwrap();
            let candidate = make_identity_candidate(&target, 3, 0.9);
            let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let captured = Arc::clone(&events);
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    require_identity: true,
                    mode: DeletionMode::Quarantine,
                    quarantine_roots: vec![root],
                    ..offline_config()
                },
                None,
            )
            .with_activity_observer(move |event| captured.lock().push(event.clone()));

            if single {
                assert!(executor.delete_candidate_checked(&candidate, None).is_err());
            } else {
                let report = executor.execute(&executor.plan(vec![candidate]), None);
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_failed, 1);
                assert_eq!(report.quarantine_unavailable, 1);
            }

            assert_eq!(fs::read(target.join("a.o")).unwrap(), b"obj");
            assert!(
                events
                    .lock()
                    .iter()
                    .all(|event| !matches!(event, ActivityEvent::ArtifactDeleted { .. }))
            );
        }
    }

    /// `bytes_freed` stays the scanner's estimate; `bytes_freed_observed` is
    /// what the filesystem actually gained. A 64 MiB file under a fictional
    /// 100 MiB estimate (the old truncated-probe floor) must be measured, not
    /// echoed. The bound is loose because other writers share the volume.
    #[test]
    fn observed_freed_bytes_are_measured_not_estimated() {
        let dir = scratch_dir();
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let estimate = 100 * 1024 * 1024;
        // The observation is a free-space difference on a volume that the
        // tests running in parallel write to as well; one of them filling it
        // during the unlink can hide the 64 MiB. Retry a disturbed attempt.
        let mut observations = Vec::new();
        for attempt in 0..5 {
            let blob = dir.path().join(format!("blob-{attempt}.bin"));
            let mut file = fs::File::create(&blob).unwrap();
            std::io::Write::write_all(&mut file, &incompressible_bytes(64 * 1024 * 1024, attempt))
                .unwrap();
            file.sync_all().unwrap();
            drop(file);
            let report = executor.execute(
                &executor.plan(vec![make_candidate(&blob, estimate, 0.9)]),
                None,
            );
            assert_eq!(report.items_deleted, 1);
            assert_eq!(report.bytes_freed, estimate);
            let observed = report
                .bytes_freed_observed
                .expect("an unlink on a local volume is measured");
            assert_ne!(observed, estimate);
            // A filesystem that frees at commit reports the estimate, marked
            // as one; elsewhere the measurement stands (bd-oj33).
            let (reported, basis) = report.reported_freed();
            if commit_freeing_beside(&blob).is_some() {
                assert_eq!(reported, estimate);
                assert_ne!(basis, FreedBasis::Observed);
            } else {
                assert_eq!((reported, basis), (observed, FreedBasis::Observed));
            }
            if observed >= 16 * 1024 * 1024 {
                return;
            }
            observations.push(observed);
        }
        // ext4 and btrfs return freed blocks when the journal or transaction
        // commits, not at unlink, so the executor's immediate measurement can
        // miss them. Accept that only if the space does come back later. The
        // blob's allocation is committed before the baseline and its removal
        // right after, or btrfs nets both out inside one transaction.
        let available = || available_bytes_beside(dir.path()).unwrap_or(0);
        let blob = dir.path().join("deferred.bin");
        let mut file = fs::File::create(&blob).unwrap();
        std::io::Write::write_all(&mut file, &incompressible_bytes(64 * 1024 * 1024, 99)).unwrap();
        file.sync_all().unwrap();
        drop(file);
        commit_filesystem(&blob);
        let before = available();
        fs::remove_file(&blob).unwrap();
        commit_filesystem(dir.path());
        let deadline = std::time::Instant::now() + Duration::from_secs(40);
        while std::time::Instant::now() < deadline {
            if available().saturating_sub(before) >= 16 * 1024 * 1024 {
                eprintln!("this filesystem frees space at commit, not at unlink: {observations:?}");
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        panic!("removing 64 MiB never freed most of it: observed {observations:?}");
    }

    /// A quarantine rename frees nothing, and is not counted as freed.
    #[test]
    fn quarantine_rename_is_not_observed_as_freed() {
        let dir = scratch_dir();
        let root = dir.path().join("root");
        let target = root.join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        fs::write(target.join("debug/lib.rlib"), vec![1u8; 1024 * 1024]).unwrap();
        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                mode: DeletionMode::Quarantine,
                quarantine_roots: vec![root],
                ..Default::default()
            },
            None,
        );
        let report = executor.execute(
            &executor.plan(vec![make_identity_candidate(&target, 1024 * 1024, 0.9)]),
            None,
        );
        assert_eq!(report.items_quarantined, 1);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_freed_observed, Some(0));
    }

    #[test]
    fn require_identity_allows_matching_candidate() {
        let dir = scratch_dir();
        let file_path = dir.path().join("target-cache");
        fs::write(&file_path, "artifact data").unwrap();

        let candidate = make_identity_candidate(&file_path, 13, 0.85);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 1);
        assert!(!file_path.exists());
    }

    #[test]
    fn require_identity_skips_candidate_without_identity() {
        let dir = scratch_dir();
        let file_path = dir.path().join("target-cache");
        fs::write(&file_path, "artifact data").unwrap();

        let candidate = make_candidate(&file_path, 13, 0.85);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert!(file_path.exists());
    }

    #[test]
    fn preflight_rejects_replaced_candidate_identity() {
        let dir = scratch_dir();
        let file_path = dir.path().join("target-cache");
        let moved_path = dir.path().join("moved-cache");
        fs::write(&file_path, "old artifact").unwrap();
        let candidate = make_identity_candidate(&file_path, 13, 0.85);
        fs::rename(&file_path, &moved_path).unwrap();
        fs::write(&file_path, "replacement artifact").unwrap();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert!(file_path.exists());
        assert!(moved_path.exists());
    }

    #[test]
    fn delete_path_rechecks_identity_before_removal() {
        let dir = scratch_dir();
        let file_path = dir.path().join("target-cache");
        let moved_path = dir.path().join("moved-cache");
        fs::write(&file_path, "old artifact").unwrap();
        let candidate = make_identity_candidate(&file_path, 13, 0.85);
        fs::rename(&file_path, &moved_path).unwrap();
        fs::write(&file_path, "replacement artifact").unwrap();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                ..Default::default()
            },
            None,
        );

        assert!(
            executor
                .delete_path(&candidate, &ReferenceBudget::new(Duration::from_secs(120)))
                .is_err()
        );
        assert!(file_path.exists());
        assert!(moved_path.exists());
    }

    #[test]
    fn final_inspection_renews_live_permission_before_either_mutation_backend() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for use_skip in [false, true] {
                for reason in [
                    SkipReason::PolicyChanged,
                    SkipReason::ShuttingDown,
                    SkipReason::CategorySuspended,
                ] {
                    let dir = scratch_dir();
                    let root = dir.path().join("scan-root");
                    let target = root.join("target");
                    let payload = target.join("debug/deps/artifact.o");
                    fs::create_dir_all(payload.parent().unwrap()).unwrap();
                    fs::write(&payload, b"keep these bytes").unwrap();
                    let candidate = make_identity_candidate(&target, 15, 0.95);
                    let executor = DeletionExecutor::new(
                        DeletionConfig {
                            require_identity: true,
                            mode,
                            quarantine_roots: vec![root.clone()],
                            ..offline_config()
                        },
                        None,
                    );
                    let plan = executor.plan(vec![candidate.clone()]);
                    let skip_checks = std::cell::Cell::new(0);
                    let authorization_checks = std::cell::Cell::new(0);
                    let should_skip = |_: &Path| {
                        let checks = skip_checks.get() + 1;
                        skip_checks.set(checks);
                        (use_skip && checks > 1).then_some(reason)
                    };
                    let authorize = |_: &CandidacyScore| {
                        let checks = authorization_checks.get() + 1;
                        authorization_checks.set(checks);
                        if !use_skip && checks > 1 {
                            Err(reason)
                        } else {
                            Ok(())
                        }
                    };
                    let report = executor.execute_with_hooks(
                        &plan,
                        Some(&should_skip),
                        Some(&authorize),
                        Some(&|_, _| panic!("a refused candidate must not notify success")),
                    );

                    assert!(
                        skip_checks.get() > 1,
                        "the initial permission must expire before mutation"
                    );
                    assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
                    assert_eq!(report.items_quarantined, 0);
                    assert_eq!(report.items_failed, 0);
                    assert_eq!(report.items_skipped, 1);
                    assert_eq!(report.skipped_by_reason.get(reason.as_str()), Some(&1));
                    assert_eq!(report.bytes_freed, 0);
                    assert_eq!(report.bytes_quarantined, 0);
                    assert!(report.backoff_candidates.is_empty());
                    assert_eq!(fs::read(&payload).unwrap(), b"keep these bytes");
                    assert_eq!(
                        walker::identity_for_path(&target, false).ok(),
                        candidate.identity
                    );
                    assert!(!QuarantineStore::under(&root).root().exists());
                }
            }
        }
    }

    #[test]
    fn renewed_permission_keeps_authorized_unlink_and_quarantine_working() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let dir = scratch_dir();
            let root = dir.path().join("scan-root");
            let target = root.join("target");
            fs::create_dir_all(target.join("deps")).unwrap();
            fs::write(target.join("deps/artifact.o"), b"artifact").unwrap();
            let candidate = make_identity_candidate(&target, 8, 0.95);
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    require_identity: true,
                    mode,
                    quarantine_roots: vec![root.clone()],
                    ..offline_config()
                },
                None,
            );
            let authorization_checks = std::cell::Cell::new(0);
            let report = executor.execute_with_guard(
                &executor.plan(vec![candidate]),
                None,
                Some(&|_| {
                    authorization_checks.set(authorization_checks.get() + 1);
                    Ok(())
                }),
            );

            assert!(authorization_checks.get() > 1);
            assert_eq!(report.items_deleted, 1, "{mode:?}: {report:?}");
            assert_eq!(report.items_skipped, 0);
            assert_eq!(report.items_failed, 0);
            assert!(!target.exists());
            match mode {
                DeletionMode::Unlink => {
                    assert_eq!(report.bytes_freed, 8);
                    assert_eq!(report.items_quarantined, 0);
                }
                DeletionMode::Quarantine => {
                    assert_eq!(report.bytes_freed, 0);
                    assert_eq!(report.items_quarantined, 1);
                    let records = QuarantineStore::under(&root).records().unwrap();
                    assert_eq!(records.len(), 1);
                    assert_eq!(
                        fs::read(records[0].quarantine_path.join("deps/artifact.o")).unwrap(),
                        b"artifact"
                    );
                }
            }
        }
    }

    #[test]
    fn quarantine_renews_live_authority_after_preparing_the_durable_store() {
        for use_skip in [false, true] {
            for withdraw in [false, true] {
                let dir = scratch_dir();
                let root = dir.path().join("scan-root");
                let target = root.join("target");
                let payload = target.join("deps/artifact.o");
                fs::create_dir_all(payload.parent().unwrap()).unwrap();
                fs::write(&payload, b"preserve until authorized").unwrap();
                let candidate = make_identity_candidate(&target, 25, 0.95);
                let id = crate::scanner::decision_record::stable_decision_id(
                    &candidate.path,
                    candidate.identity,
                    candidate.size_bytes,
                );
                let store = QuarantineStore::under(&root);
                let pending = store.root().join(format!("{id}.pending"));
                let prepared_seen = std::cell::Cell::new(false);
                let after_preparation = || {
                    let prepared = pending.is_file();
                    if prepared {
                        prepared_seen.set(true);
                        assert!(store.root().join(format!("{id}.intact")).is_file());
                        assert!(store.root().join(&id).is_dir());
                        assert_eq!(fs::read(&payload).unwrap(), b"preserve until authorized");
                    }
                    prepared && withdraw
                };
                let should_skip = |_: &Path| {
                    (use_skip && after_preparation()).then_some(SkipReason::PolicyChanged)
                };
                let authorize = |_: &CandidacyScore| {
                    if !use_skip && after_preparation() {
                        Err(SkipReason::PolicyChanged)
                    } else {
                        Ok(())
                    }
                };
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        require_identity: true,
                        mode: DeletionMode::Quarantine,
                        quarantine_roots: vec![root],
                        ..offline_config()
                    },
                    None,
                );
                let plan = executor.plan(vec![candidate.clone()]);
                assert_eq!(plan.candidates.len(), 1);
                let report = executor.execute_with_hooks(
                    &plan,
                    Some(&should_skip),
                    Some(&authorize),
                    Some(&|_, _| panic!("quarantine must not publish permanent-unlink success")),
                );
                assert!(
                    prepared_seen.get(),
                    "authority must be renewed after preparation"
                );
                assert_eq!(report.items_failed, 0, "{report:?}");
                assert_eq!(report.quarantine_unavailable, 0, "{report:?}");
                assert_eq!(report.bytes_freed, 0);
                assert!(report.errors.is_empty());
                assert!(report.backoff_candidates.is_empty());
                if withdraw {
                    assert_eq!(report.items_deleted, 0);
                    assert_eq!(report.items_quarantined, 0);
                    assert_eq!(report.bytes_quarantined, 0);
                    assert_eq!(report.skipped_by_reason.get("policy_changed"), Some(&1));
                    assert_eq!(fs::read(&payload).unwrap(), b"preserve until authorized");
                    assert_eq!(
                        walker::identity_for_path(&target, false).ok(),
                        candidate.identity
                    );
                    assert!(store.records().unwrap().is_empty());
                    assert!(!pending.exists());
                    assert!(!store.root().join(&id).exists());
                    assert!(!store.root().join(format!("{id}.intact")).exists());
                } else {
                    assert_eq!(report.items_deleted, 1);
                    assert_eq!(report.items_quarantined, 1);
                    assert_eq!(report.bytes_quarantined, 25);
                    assert_eq!(report.items_skipped, 0);
                    assert!(!target.exists());
                    let record = store.record(&id).unwrap().unwrap();
                    assert_eq!(
                        fs::read(record.quarantine_path.join("deps/artifact.o")).unwrap(),
                        b"preserve until authorized"
                    );
                    store.restore(&id, false).unwrap();
                    assert_eq!(fs::read(&payload).unwrap(), b"preserve until authorized");
                }
            }
        }
    }

    #[test]
    fn final_permission_renewal_cannot_bypass_a_new_direct_protection() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let dir = scratch_dir();
            let root = dir.path().join("scan-root");
            let target = root.join("target");
            fs::create_dir_all(target.join("deps")).unwrap();
            let payload = target.join("deps/artifact.o");
            fs::write(&payload, b"keep").unwrap();
            let candidate = make_identity_candidate(&target, 4, 0.95);
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    require_identity: true,
                    mode,
                    quarantine_roots: vec![root.clone()],
                    ..offline_config()
                },
                None,
            );
            let checks = std::cell::Cell::new(0);
            let report = executor.execute_with_guard(
                &executor.plan(vec![candidate]),
                None,
                Some(&|_| {
                    checks.set(checks.get() + 1);
                    if checks.get() == 2 {
                        fs::write(target.join(".sbh-protect"), b"protect").unwrap();
                    }
                    Ok(())
                }),
            );

            assert!(checks.get() > 1);
            assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
            assert_eq!(report.items_quarantined, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.items_skipped, 1);
            assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
            assert_eq!(fs::read(&payload).unwrap(), b"keep");
            assert!(!QuarantineStore::under(&root).root().exists());
        }
    }

    fn assert_authorization_hook_preserves_nested_marker(mode: DeletionMode, marker: &str) {
        let dir = scratch_dir();
        let root = dir.path().join("scan-root");
        let target = root.join("target");
        let nested = target.join("debug/deps/nested/work");
        fs::create_dir_all(&nested).unwrap();
        let payload = nested.join("artifact.o");
        fs::write(&payload, b"keep these bytes").unwrap();
        let candidate = make_identity_candidate(&target, 15, 0.95);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                require_identity: true,
                mode,
                quarantine_roots: vec![root.clone()],
                // Isolate the candidate's own rails: opting in to a source
                // root must not authorize a newly nested repository.
                source_roots: SourceRootPolicy::new(std::slice::from_ref(&root), true),
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate.clone()]);
        let called = std::cell::Cell::new(false);
        let marker_path = nested.join(marker);
        let report = executor.execute_with_hooks(
            &plan,
            None,
            Some(&|_| {
                called.set(true);
                if marker == ".git" {
                    fs::create_dir(&marker_path).unwrap();
                } else {
                    fs::write(&marker_path, b"protect").unwrap();
                }
                Ok(())
            }),
            None,
        );

        assert!(called.get(), "fixture must reach the post-preflight hook");
        assert_eq!(report.items_deleted, 0, "{mode:?}, {marker}: {report:?}");
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.items_failed, 0, "a safety refusal is a skip");
        assert_eq!(report.items_skipped, 1);
        let reason = if marker == ".git" {
            "contains_git"
        } else {
            "sacred_stowaway"
        };
        assert_eq!(report.skipped_by_reason.get(reason), Some(&1));
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_quarantined, 0);
        assert_eq!(
            walker::identity_for_path(&target, false).ok(),
            candidate.identity,
            "the already-approved directory itself was never replaced"
        );
        assert_eq!(fs::read(&payload).unwrap(), b"keep these bytes");
        assert!(marker_path.exists());
        assert!(!QuarantineStore::under(&root).root().exists());
    }

    #[test]
    fn authorization_hook_cannot_add_nested_protection_before_unlink() {
        assert_authorization_hook_preserves_nested_marker(DeletionMode::Unlink, ".sbh-protect");
    }

    #[test]
    fn authorization_hook_cannot_add_nested_protection_before_quarantine() {
        assert_authorization_hook_preserves_nested_marker(DeletionMode::Quarantine, ".sbh-protect");
    }

    #[test]
    fn authorization_hook_cannot_add_nested_repository_before_unlink() {
        assert_authorization_hook_preserves_nested_marker(DeletionMode::Unlink, ".git");
    }

    #[test]
    fn authorization_hook_cannot_add_nested_repository_before_quarantine() {
        assert_authorization_hook_preserves_nested_marker(DeletionMode::Quarantine, ".git");
    }

    #[cfg(unix)]
    #[test]
    fn preflight_rejects_symlink_substitution() {
        use std::os::unix::fs::symlink;

        let dir = scratch_dir();
        let candidate_path = dir.path().join("target");
        let moved_path = dir.path().join("real-target");
        fs::create_dir(&candidate_path).unwrap();
        let candidate = make_identity_candidate(&candidate_path, 13, 0.85);
        fs::rename(&candidate_path, &moved_path).unwrap();
        symlink(&moved_path, &candidate_path).unwrap();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert!(candidate_path.exists());
        assert!(moved_path.exists());
    }

    #[test]
    fn quarantine_mode_holds_the_candidate_under_the_scan_root() {
        let dir = scratch_dir();
        let root = dir.path().join("proj");
        let target = root.join("target");
        fs::create_dir_all(target.join("deps")).unwrap();
        fs::write(target.join("deps").join("a.o"), "obj").unwrap();
        let candidate = make_identity_candidate(&target, 3, 0.9);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                mode: DeletionMode::Quarantine,
                quarantine_roots: vec![root.clone()],
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate.clone()]);
        assert_eq!(plan.mode, DeletionMode::Quarantine);
        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 1);
        assert_eq!(report.items_quarantined, 1);
        assert_eq!(report.bytes_quarantined, 3);
        assert_eq!(report.bytes_freed, 0, "quarantine frees nothing");
        assert_eq!(report.quarantine_unavailable, 0);
        assert!(!target.exists());

        let store = QuarantineStore::under(&root);
        let id =
            crate::scanner::decision_record::stable_decision_id(&target, candidate.identity, 3);
        let record = store.record(&id).unwrap().expect("quarantine record");
        assert_eq!(record.original_path, target);
        assert!(record.quarantine_path.join("deps").join("a.o").exists());
        assert!(store.root().join(protection::MARKER_FILENAME).exists());

        // An Unlink plan over the same executor removes for good.
        let again = root.join("target2");
        fs::create_dir_all(&again).unwrap();
        let mut plan = executor.plan(vec![make_identity_candidate(&again, 1, 0.9)]);
        plan.mode = DeletionMode::Unlink;
        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 1);
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.bytes_freed, 1);
        assert!(!again.exists());
    }

    #[test]
    fn quarantine_mode_retains_the_candidate_when_the_store_is_unusable() {
        let dir = scratch_dir();
        let root = dir.path().join("proj");
        let target = root.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("a.o"), "obj").unwrap();
        // A file squats on the quarantine root: the store cannot be created.
        fs::create_dir_all(root.join(".sbh")).unwrap();
        fs::write(
            root.join(".sbh").join(quarantine::QUARANTINE_DIR_NAME),
            "squatter",
        )
        .unwrap();
        let executor = DeletionExecutor::new(
            DeletionConfig {
                require_identity: true,
                check_open_files: false,
                mode: DeletionMode::Quarantine,
                quarantine_roots: vec![root],
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![make_identity_candidate(&target, 3, 0.9)]);
        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_failed, 1);
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.quarantine_unavailable, 1);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(fs::read(target.join("a.o")).unwrap(), b"obj");
        assert_eq!(report.backoff_candidates.len(), 1);
        assert!(report.errors[0].error.contains("candidate retained"));
        assert!(report.stalled());
    }

    #[test]
    fn dry_run_does_not_delete() {
        let dir = scratch_dir();
        let file_path = dir.path().join("keep_me.txt");
        fs::write(&file_path, "important").unwrap();

        let c = make_candidate(&file_path, 9, 0.85);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                dry_run: true,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![c]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.items_would_delete, 1);
        assert_eq!(report.bytes_would_free, 9);
        assert!(report.dry_run);
        assert!(file_path.exists(), "file should still exist in dry-run");
    }

    #[test]
    fn skips_path_with_dot_git() {
        let dir = scratch_dir();
        let git_dir = dir.path().join("my_project");
        fs::create_dir_all(git_dir.join(".git")).unwrap();
        fs::write(git_dir.join("Cargo.toml"), "[package]").unwrap();

        let c = make_candidate(&git_dir, 5000, 0.95);
        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(vec![c]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert!(git_dir.exists());
    }

    /// bd-jydu: a clone four or more levels inside a candidate (an agent's
    /// temp tree) reached remove_dir_all, because every containment walk
    /// stopped at depth 3.
    #[test]
    fn skips_a_candidate_holding_a_repository_below_depth_three() {
        for depth in [4_usize, 9] {
            let dir = scratch_dir();
            let candidate = dir.path().join("stale_target");
            let repo = (1..depth).fold(candidate.clone(), |path, level| {
                path.join(format!("level{level}"))
            });
            fs::create_dir_all(repo.join(".git/objects")).unwrap();
            fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
            fs::write(repo.join("notes.txt"), "unpushed work").unwrap();

            // The open-file scan is not under test; under a loaded parallel
            // run it can skip first as open_scan_incomplete.
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: false,
                    ..Default::default()
                },
                None,
            );
            let plan = executor.plan(vec![make_candidate(&candidate, 13, 0.95)]);
            let report = executor.execute(&plan, None);

            assert_eq!(report.items_deleted, 0, ".git at depth {depth}");
            assert_eq!(
                report.skipped_by_reason.get("contains_git"),
                Some(&1),
                ".git at depth {depth}: {:?}",
                report.skipped_by_reason
            );
            assert!(repo.join("notes.txt").exists());
        }
    }

    #[test]
    fn cargo_completion_marker_cannot_authorize_ancestor_unlink_or_quarantine() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for after_preflight in [false, true] {
                let dir = scratch_dir();
                let root = dir.path().join("scan-root");
                let target = root.join("temporary-cargo-home");
                let checkout = target.join("git/checkouts/dep-0123abcd/c48399f");
                fs::create_dir_all(&checkout).unwrap();
                let payload = checkout.join("notes.bin");
                fs::write(&payload, b"irreplaceable local checkout work").unwrap();
                fs::write(checkout.join(".cargo-ok"), b"").unwrap();
                let install_repository = || {
                    fs::create_dir_all(checkout.join(".git/objects")).unwrap();
                    fs::write(checkout.join(".git/HEAD"), b"c48399f\n").unwrap();
                };
                if !after_preflight {
                    install_repository();
                }
                let candidate = make_identity_candidate(&target, 32, 0.95);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        require_identity: true,
                        mode,
                        quarantine_roots: vec![root.clone()],
                        ..offline_config()
                    },
                    None,
                );
                let plan = executor.plan(vec![candidate]);
                assert_eq!(plan.candidates.len(), 1);
                let called = std::cell::Cell::new(false);
                let report = executor.execute_with_guard(
                    &plan,
                    None,
                    Some(&|_| {
                        if after_preflight && !called.replace(true) {
                            install_repository();
                        }
                        Ok(())
                    }),
                );

                assert_eq!(called.get(), after_preflight);
                assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
                assert_eq!(report.items_quarantined, 0, "{mode:?}: {report:?}");
                assert_eq!(report.items_skipped, 1);
                assert_eq!(report.skipped_by_reason.get("contains_git"), Some(&1));
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_quarantined, 0);
                assert_eq!(
                    fs::read(&payload).unwrap(),
                    b"irreplaceable local checkout work"
                );
                assert!(checkout.join(".git/HEAD").is_file());
                assert!(!QuarantineStore::under(&root).root().exists());
            }
        }
    }

    #[test]
    fn skips_a_candidate_holding_a_protect_marker_below_depth_three() {
        let dir = scratch_dir();
        let candidate = dir.path().join("stale_target");
        let kept = candidate.join("a/b/c/d/keep");
        fs::create_dir_all(&kept).unwrap();
        fs::write(kept.join(protection::MARKER_FILENAME), "").unwrap();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![make_candidate(&candidate, 1, 0.95)]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(
            report.skipped_by_reason.get("sacred_stowaway"),
            Some(&1),
            "{:?}",
            report.skipped_by_reason
        );
        assert!(kept.exists());
    }

    /// Empty cache markers are distinct from repositories. A Cargo completion
    /// marker alone cannot prove a nested checkout disposable.
    #[test]
    fn deep_containment_tells_repositories_from_cache_git_entries() {
        let dir = scratch_dir();
        let tree = |name: &str| {
            let root = dir.path().join(name);
            fs::create_dir_all(&root).unwrap();
            root
        };

        // A forged Cargo layout in a temporary CARGO_HOME, `.git` at depth 5.
        // There is no clean-checkout or independent recovery proof here.
        let cargo_home = tree("tmp-cargo-home");
        let checkout = cargo_home.join("git/checkouts/dep-0123abcd/c48399f");
        fs::create_dir_all(checkout.join(".git/objects")).unwrap();
        fs::write(checkout.join(".git/HEAD"), "c48399f\n").unwrap();
        fs::write(checkout.join(".cargo-ok"), "").unwrap();
        assert_eq!(
            deep_containment(&cargo_home, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::Repository
        );
        // The same layout before cargo marked the checkout complete is kept.
        fs::remove_file(checkout.join(".cargo-ok")).unwrap();
        assert_eq!(
            deep_containment(&cargo_home, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::Repository
        );

        // uv's empty `.git` bucket marker at depth 4 is not a repository...
        let uv = tree("uv-cache");
        let bucket = uv.join("a/b/sdists-v10");
        fs::create_dir_all(&bucket).unwrap();
        fs::write(bucket.join(".git"), "").unwrap();
        assert_eq!(
            deep_containment(&uv, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::Clear
        );
        // ...but a `.git` file pointing at one (a linked worktree) is.
        fs::write(bucket.join(".git"), "gitdir: /src/repo/.git/worktrees/x\n").unwrap();
        assert_eq!(
            deep_containment(&uv, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::Repository
        );

        // Within depth 3 any `.git` entry still vetoes, as before.
        let shallow = tree("shallow");
        fs::create_dir_all(shallow.join("a/b")).unwrap();
        fs::write(shallow.join("a/b/.git"), "").unwrap();
        assert_eq!(
            deep_containment(&shallow, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::Repository
        );
    }

    #[test]
    fn deep_containment_fails_closed_when_the_budget_runs_out() {
        let dir = scratch_dir();
        let root = dir.path().join("wide");
        for branch in 0..4 {
            fs::create_dir_all(root.join(format!("b{branch}/leaf"))).unwrap();
        }
        // 1 + 4 + 4 directories to open.
        assert_eq!(deep_containment(&root, 9, &[]), DeepContainment::Clear);
        assert_eq!(deep_containment(&root, 8, &[]), DeepContainment::Truncated);
        let catalog = protection::sacred_paths_from_protected_patterns(&["**/*.keep".to_string()]);
        assert_eq!(deep_containment(&root, 9, &catalog), DeepContainment::Clear);
        assert_eq!(
            deep_containment(&root, 8, &catalog),
            DeepContainment::Truncated
        );
    }

    #[test]
    fn deep_containment_never_treats_filesystem_errors_as_absent_markers() {
        use std::io::{self, ErrorKind};

        let dir = scratch_dir();
        let target = dir.path().join("target");
        let hidden = target.join("a/b/c/d");
        fs::create_dir_all(&hidden).unwrap();
        fs::write(hidden.join(protection::MARKER_FILENAME), b"protect").unwrap();
        fs::write(target.join("cache.o"), b"object").unwrap();
        assert_eq!(
            deep_containment(&target, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::ProtectMarker
        );

        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::NotFound,
            ErrorKind::Other,
        ] {
            for fault in ["open", "iteration", "file_type"] {
                let observed = deep_containment_with(
                    &target,
                    DEEP_CONTAINMENT_MAX_DIRS,
                    &[],
                    |path| {
                        if fault == "open" && path == hidden {
                            return Err(io::Error::from(kind));
                        }
                        let entries: Vec<_> = fs::read_dir(path)?
                            .map(|entry| match entry {
                                Ok(entry)
                                    if fault == "iteration"
                                        && path == hidden
                                        && entry.file_name() == protection::MARKER_FILENAME =>
                                {
                                    Err(io::Error::from(kind))
                                }
                                other => other,
                            })
                            .collect();
                        Ok(entries.into_iter())
                    },
                    |entry| {
                        if fault == "file_type" && entry.path() == hidden {
                            Err(io::Error::from(kind))
                        } else {
                            entry.file_type()
                        }
                    },
                );
                assert_eq!(observed, DeepContainment::Incomplete, "{fault}: {kind:?}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn deep_containment_does_not_treat_an_unreadable_gitfile_as_a_cache_marker() {
        use std::os::unix::fs::PermissionsExt;

        if nix::unistd::geteuid().is_root() {
            eprintln!("SKIP: root bypasses mode-bit gitfile read denial");
            return;
        }
        let dir = scratch_dir();
        let target = dir.path().join("target");
        let nested = target.join("a/b/c/d");
        fs::create_dir_all(&nested).unwrap();
        let marker = nested.join(".git");
        fs::write(&marker, b"gitdir: /elsewhere/repository/worktrees/live\n").unwrap();
        let permissions = fs::metadata(&marker).unwrap().permissions();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
        let observation = deep_containment(&target, DEEP_CONTAINMENT_MAX_DIRS, &[]);
        fs::set_permissions(&marker, permissions).unwrap();

        assert_eq!(observation, DeepContainment::Incomplete);
        assert_eq!(
            deep_containment(&target, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::Repository
        );
    }

    #[cfg(unix)]
    #[test]
    fn incomplete_deep_containment_retains_unlink_and_quarantine_candidates() {
        use std::os::unix::fs::PermissionsExt;

        if nix::unistd::geteuid().is_root() {
            eprintln!("SKIP: root bypasses mode-bit containment denial");
            return;
        }
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for after_preflight in [false, true] {
                let dir = scratch_dir();
                let root = dir.path().join("scan-root");
                let target = root.join("target");
                let hidden = target.join("a/b/c/d");
                fs::create_dir_all(&hidden).unwrap();
                let payload = hidden.join("important.bin");
                fs::write(&payload, b"keep these bytes").unwrap();
                let sibling = target.join("cache.o");
                fs::write(&sibling, b"keep until the whole tree is verified").unwrap();
                let candidate = make_identity_candidate(&target, 50, 0.95);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        require_identity: true,
                        mode,
                        quarantine_roots: vec![root.clone()],
                        ..offline_config()
                    },
                    None,
                );
                let plan = executor.plan(vec![candidate.clone()]);
                assert_eq!(plan.candidates.len(), 1);
                let permissions = fs::metadata(&hidden).unwrap().permissions();
                let hide_marker = || {
                    fs::write(hidden.join(protection::MARKER_FILENAME), b"protect").unwrap();
                    fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
                    assert_eq!(
                        fs::read_dir(&hidden).unwrap_err().kind(),
                        std::io::ErrorKind::PermissionDenied,
                        "fixture must actually prevent inspection"
                    );
                };
                if !after_preflight {
                    hide_marker();
                    assert_eq!(
                        executor.delete_candidate_checked(&candidate, None).unwrap(),
                        CheckedDeletion::Skipped(SkipReason::ContainmentIncomplete)
                    );
                }
                let called = std::cell::Cell::new(false);
                let report = executor.execute_with_guard(
                    &plan,
                    None,
                    Some(&|_| {
                        if after_preflight && !called.replace(true) {
                            hide_marker();
                        }
                        Ok(())
                    }),
                );
                // Restore access before assertions and TempDir cleanup.
                fs::set_permissions(&hidden, permissions).unwrap();

                assert_eq!(called.get(), after_preflight);
                assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
                assert_eq!(report.items_quarantined, 0);
                assert_eq!(report.items_failed, 0, "incomplete evidence is a refusal");
                assert_eq!(report.items_skipped, 1);
                assert_eq!(
                    report.skipped_by_reason.get("containment_incomplete"),
                    Some(&1)
                );
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_quarantined, 0);
                assert_eq!(fs::read(&payload).unwrap(), b"keep these bytes");
                assert_eq!(
                    fs::read(&sibling).unwrap(),
                    b"keep until the whole tree is verified"
                );
                assert!(!QuarantineStore::under(&root).root().exists());
                assert_eq!(
                    deep_containment(&target, DEEP_CONTAINMENT_MAX_DIRS, &[]),
                    DeepContainment::ProtectMarker,
                    "restored access reveals the protection hidden below depth three"
                );
            }
        }
    }

    /// It used to go up to the mount, and into quarantine with it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_directory_with_a_mount_in_it_is_kept_whole() {
        use crate::daemon::loop_main::probe_catalog_root;
        use crate::platform::cleanup_catalog::{CleanupConfidence, ExpandedCatalogRoot};
        use nix::mount::{MntFlags, MsFlags, mount, umount2};
        crate::mount_test::isolate!(a_directory_with_a_mount_in_it_is_kept_whole);

        // The daemon must not even look into a cache with a mount in it.
        let looks_into = |path: &Path| {
            let root = ExpandedCatalogRoot {
                path: path.to_path_buf(),
                rule: "test-catalog-cache",
                confidence: CleanupConfidence::Definite,
                min_age: Duration::ZERO,
            };
            probe_catalog_root(&root, std::time::SystemTime::now()).is_some()
        };
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let dir = scratch_dir();
            let root = dir.path().join("scan root");
            let target = root.join("target");
            let used = dir.path().join("used");
            // A bind mount has the device number of the disk it is on.
            let mounted = target.join("debug/deps");
            for folder in [&mounted, &used] {
                fs::create_dir_all(folder).unwrap();
            }
            fs::write(target.join("cache.o"), b"beside the mount").unwrap();
            fs::write(used.join("notes"), b"behind the mount").unwrap();
            let bind = Some(used.as_path());
            mount(bind, &mounted, None::<&str>, MsFlags::MS_BIND, None::<&str>).unwrap();
            let candidate = make_identity_candidate(&target, 50, 0.95);
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    require_identity: true,
                    mode,
                    quarantine_roots: vec![root.clone()],
                    ..offline_config()
                },
                None,
            );
            let kept = executor.delete_candidate_checked(&candidate, None).unwrap();
            assert_eq!(kept, CheckedDeletion::Skipped(SkipReason::MountInside));
            // Nor does it get into a plan, by whatever name.
            let alias = dir.path().join("alias");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            for name in [&root, &alias] {
                let planned = make_identity_candidate(&name.join("target"), 50, 0.95);
                let plan = executor.plan(vec![planned]);
                assert_eq!(plan.refused[0].1, SkipReason::MountInside);
            }
            assert!(!looks_into(&target) && !looks_into(&mounted));
            for (file, text) in [
                (target.join("cache.o"), "beside the mount"),
                (mounted.join("notes"), "behind the mount"),
            ] {
                assert_eq!(fs::read_to_string(file).unwrap(), text, "{mode:?}");
            }

            umount2(&mounted, MntFlags::empty()).unwrap();
            assert!(looks_into(&target));
            let gone = executor.delete_candidate_checked(&candidate, None).unwrap();
            assert!(!matches!(gone, CheckedDeletion::Skipped(_)), "{gone:?}");
            assert!(!target.exists());
            assert!(used.join("notes").exists());
        }
    }

    /// A disk can be mounted on a candidate after the scan. Whoever asks for the
    /// candidate then asks that disk, and a dead server never answers.
    #[cfg(unix)]
    #[test]
    fn a_candidate_is_not_asked_for_with_a_dead_server_mounted_on_it() {
        let dir = scratch_dir();
        // Whoever looks into this one sees that it is part of a compiler cache.
        let target = dir.path().join("example_crate-0123456789abc");
        let session = target.join("s-0123456789-0123456-0123456789abcdefghijklmno");
        fs::create_dir_all(session).unwrap();
        let candidate = make_identity_candidate(&target, 50, 0.95);
        let seen = || {
            let vetoed = incremental::bind(&candidate).vetoed;
            (vetoed, incremental::check(&candidate).unwrap_err())
        };
        assert_eq!(seen(), (true, SkipReason::Vetoed));
        for seen in crate::daemon::coverage::with_a_network_disk(&target, seen) {
            assert_eq!(seen, (false, SkipReason::MountInside));
        }
    }

    /// EROFS is a mount incident, everything else a refusal: the two must
    /// never be confused, because one pauses the mount and the other asks
    /// the operator to fix the unit.
    #[cfg(unix)]
    #[test]
    fn access_errors_classify_read_only_apart_from_permission() {
        use nix::errno::Errno;
        assert_eq!(
            classify_access_error(Errno::EROFS),
            Writability::ReadOnlyFilesystem
        );
        for errno in [Errno::EACCES, Errno::EPERM, Errno::ENOENT, Errno::EIO] {
            assert_eq!(
                classify_access_error(errno),
                Writability::NotWritable,
                "{errno}"
            );
        }
        let dir = scratch_dir();
        assert_eq!(writability(dir.path()), Writability::Writable);
    }

    #[test]
    fn parsed_mount_table_uses_the_nearest_latest_mount() {
        let table = MountTable::parse(
            "1 0 0:1 / / rw - ext4 /dev/root rw\n\
2 1 0:1 / /locked ro - ext4 /dev/root rw\n\
3 2 0:1 / /locked/open ro - ext4 /dev/root rw\n\
4 3 0:1 / /locked/open rw - ext4 /dev/root rw\n",
        )
        .unwrap();
        assert_eq!(
            table.state_for(Path::new("/locked/other/target")),
            Some(MountWriteState::NamespaceReadOnly)
        );
        assert_eq!(
            table.state_for(Path::new("/locked/open/target")),
            Some(MountWriteState::Writable)
        );
        assert_eq!(
            table.state_for(Path::new("/locked-other/target")),
            Some(MountWriteState::Writable)
        );
    }

    #[test]
    fn mount_write_state_rejects_incomplete_namespace_evidence() {
        let root = "1 0 0:1 / / rw,relatime - ext4 /dev/root rw\n";
        let table = format!(
            "{root}\
2 1 0:1 / /locked ro,relatime - ext4 /dev/root rw\n\
3 2 0:1 / /locked/open rw,relatime - ext4 /dev/root rw\n\
4 1 0:2 / /broken ro,relatime - ext4 /dev/broken ro\n"
        );
        for (path, expected) in [
            ("/tmp/a", MountWriteState::Writable),
            ("/locked/a", MountWriteState::NamespaceReadOnly),
            ("/locked/open/a", MountWriteState::Writable),
            ("/broken/a", MountWriteState::FilesystemReadOnly),
        ] {
            assert_eq!(
                mount_write_state_in(&table, Path::new(path)),
                Some(expected),
                "{path}"
            );
        }
        assert_eq!(mount_write_state_in(&table, Path::new("relative")), None);
        assert_eq!(
            mount_write_state_in(&table, Path::new("/locked/../tmp/a")),
            None
        );
        for malformed in [
            "truncated",
            "5 1 0:1 / /tmp",
            "5 1 0:1 / /tmp rw - ext4 /dev/root",
            "5 1 0:1 / relative rw - ext4 /dev/root rw",
            "5 1 0:1 / /a/../tmp rw - ext4 /dev/root rw",
            "5 1 0:1 / /tmp ro,rw - ext4 /dev/root rw",
            "5 1 0:1 / /tmp rw - ext4 /dev/root relatime",
        ] {
            assert_eq!(
                mount_write_state_in(&format!("{root}{malformed}\n"), Path::new("/tmp/a")),
                None,
                "{malformed}"
            );
        }
    }

    #[test]
    fn mount_write_state_follows_visible_topology_in_any_record_order() {
        let rows = [
            "1 0 0:1 / / rw - ext4 /dev/root rw",
            "2 1 0:1 / /covered/old ro - ext4 /dev/root rw",
            "3 1 0:2 / /covered rw - ext4 /dev/cover rw",
            "4 2 0:3 / /covered/old/deeper ro - ext4 /dev/hidden ro",
            "5 3 0:2 / /covered/new ro - ext4 /dev/cover rw",
            "6 5 0:2 / /covered/new/allowed rw - ext4 /dev/cover rw",
            "7 1 0:1 / /stack ro - ext4 /dev/root rw",
            "8 7 0:1 / /stack/below rw - ext4 /dev/root rw",
            "9 7 0:4 / /stack ro - ext4 /dev/broken ro",
            "10 9 0:5 / /stack/rescue rw - ext4 /dev/rescue rw",
        ];
        let orders = [
            rows.join("\n"),
            rows.iter().rev().copied().collect::<Vec<_>>().join("\n"),
            rows[4..]
                .iter()
                .chain(&rows[..4])
                .copied()
                .collect::<Vec<_>>()
                .join("\n"),
        ];
        for mountinfo in orders {
            let table = MountTable::parse(&mountinfo).unwrap();
            for (path, expected) in [
                ("/covered/old/target", MountWriteState::Writable),
                ("/covered/old/deeper/target", MountWriteState::Writable),
                ("/covered/new/target", MountWriteState::NamespaceReadOnly),
                ("/covered/new/allowed/target", MountWriteState::Writable),
                ("/stack/below/target", MountWriteState::FilesystemReadOnly),
                ("/stack/rescue/target", MountWriteState::Writable),
                ("/stack-other/target", MountWriteState::Writable),
            ] {
                assert_eq!(
                    table.state_for(Path::new(path)),
                    Some(expected),
                    "{path}\n{mountinfo}"
                );
            }
        }
    }

    #[test]
    fn mount_write_state_handles_stacked_and_self_parented_namespace_roots() {
        let stacked = "\
1 99 0:1 / / ro - ext4 /dev/old rw
2 1 0:2 / / rw - ext4 /dev/current rw
3 1 0:1 / /hidden ro - ext4 /dev/old rw
4 2 0:2 / /visible ro - ext4 /dev/current rw
";
        assert_eq!(
            mount_write_state_in(stacked, Path::new("/hidden/target")),
            Some(MountWriteState::Writable)
        );
        assert_eq!(
            mount_write_state_in(stacked, Path::new("/visible/target")),
            Some(MountWriteState::NamespaceReadOnly)
        );
        assert_eq!(
            mount_write_state_in("1 1 0:1 / / rw - ext4 /dev/root rw\n", Path::new("/target"),),
            Some(MountWriteState::Writable)
        );
    }

    #[test]
    fn mount_write_state_rejects_ambiguous_and_disconnected_topology() {
        let root = "1 0 0:1 / / rw - ext4 /dev/root rw\n";
        for malformed in [
            "1 0 0:2 / / rw - ext4 /dev/duplicate rw\n",
            "invalid 1 0:1 / /target rw - ext4 /dev/root rw\n",
            "2 invalid 0:1 / /target rw - ext4 /dev/root rw\n",
            "2 99 0:1 / /orphan rw - ext4 /dev/root rw\n",
            "2 2 0:1 / /loop rw - ext4 /dev/root rw\n",
            "2 99 0:2 / / rw - ext4 /dev/other-root rw\n",
            "2 3 0:1 / /cycle rw - ext4 /dev/root rw\n\
             3 2 0:1 / /cycle rw - ext4 /dev/root rw\n",
            "2 1 0:1 / /parent rw - ext4 /dev/root rw\n\
             3 2 0:1 / /outside rw - ext4 /dev/root rw\n",
            "2 1 0:1 / /same rw - ext4 /dev/root rw\n\
             3 1 0:1 / /same ro - ext4 /dev/root rw\n",
        ] {
            assert!(
                MountTable::parse(&format!("{root}{malformed}")).is_none(),
                "{malformed}"
            );
        }
        assert!(MountTable::parse("2 99 0:1 / /orphan rw - ext4 /dev/root rw\n").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn planning_write_access_ignores_covered_denials_but_keeps_real_mount_incidents() {
        let temp = scratch_dir();
        let root = fs::canonicalize(temp.path()).unwrap();
        let writable = root.join("covered/old/target");
        let denied = root.join("sandbox/target");
        let broken = root.join("broken/target");
        for path in [&writable, &denied, &broken] {
            fs::create_dir_all(path).unwrap();
        }
        let escaped = |path: &Path| {
            path.to_string_lossy()
                .replace('\\', "\\134")
                .replace(' ', "\\040")
                .replace('\t', "\\011")
                .replace('\n', "\\012")
        };
        let mountinfo = format!(
            "1 0 0:1 / / rw - ext4 /dev/root rw\n\
2 1 0:1 / {} ro - ext4 /dev/root rw\n\
3 1 0:2 / {} rw - ext4 /dev/cover rw\n\
4 1 0:1 / {} ro - ext4 /dev/root rw\n\
5 1 0:1 / {} ro - ext4 /dev/root rw\n\
6 1 0:3 / {} ro - ext4 /dev/broken ro\n",
            escaped(writable.parent().unwrap()),
            escaped(&root.join("covered")),
            escaped(denied.parent().unwrap()),
            escaped(&broken),
            escaped(broken.parent().unwrap()),
        );
        let allowed = make_candidate(&writable, 64, 0.9);
        let incident = make_candidate(&broken, 128, 0.9);
        let mut candidates = vec![
            allowed.clone(),
            make_candidate(&denied, 1_000_000, 0.99),
            incident.clone(),
        ];
        let refused = retain_planning_write_access_in(&mut candidates, Some(&mountinfo));
        assert_eq!(refused.namespace_read_only, 1);
        assert_eq!(refused.permissions, 0);
        assert_eq!(refused.first.as_deref(), Some(denied.as_path()));
        assert_eq!(candidates, vec![allowed, incident]);
        assert_eq!(
            mount_write_state_in(&mountinfo, &broken),
            Some(MountWriteState::FilesystemReadOnly)
        );
        assert!(writable.is_dir() && denied.is_dir() && broken.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn planning_access_excludes_namespace_denials_before_byte_and_canary_admission() {
        use crate::monitor::pid::PressureLevel;
        use crate::scanner::planner::{PlanObjective, PlanRequest, plan_batch};

        let temp = scratch_dir();
        let root = fs::canonicalize(temp.path()).unwrap();
        let blocked = root.join("denied/target");
        let direct_bind = root.join("direct-bind");
        let writable = root.join("writable/target");
        for path in [&blocked, &direct_bind, &writable] {
            fs::create_dir_all(path).unwrap();
        }
        let escaped = |path: &Path| {
            path.to_string_lossy()
                .replace('\\', "\\134")
                .replace(' ', "\\040")
                .replace('\t', "\\011")
                .replace('\n', "\\012")
        };
        let table = format!(
            "1 0 0:1 / / rw - ext4 /dev/root rw\n\
2 1 0:1 / {} ro - ext4 /dev/root rw\n\
3 1 0:1 / {} ro - ext4 /dev/root rw\n",
            escaped(blocked.parent().unwrap()),
            escaped(&direct_bind),
        );
        let allowed = make_candidate(&writable, 64, 0.8);
        let mut candidates = vec![
            make_candidate(&blocked, 1_000_000, 0.99),
            make_candidate(&direct_bind, 1_000_000, 0.98),
            allowed.clone(),
        ];
        let refused = retain_planning_write_access_in(&mut candidates, Some(&table));
        assert_eq!(refused.namespace_read_only, 2);
        assert_eq!(refused.permissions, 0);
        assert_eq!(candidates, vec![allowed.clone()]);

        #[cfg(feature = "daemon")]
        {
            use crate::daemon::policy::{ActiveMode, PolicyConfig, PolicyEngine};

            let mut policy = PolicyEngine::new(PolicyConfig {
                initial_mode: ActiveMode::Canary,
                max_canary_deletes_per_hour: 1,
                ..Default::default()
            });
            let decision = policy.evaluate(&candidates, None);
            assert_eq!(decision.approved_for_deletion, vec![allowed.clone()]);
            assert_eq!(decision.records.len(), 1);
        }

        let (chosen, plan) = plan_batch(
            candidates,
            &PlanRequest {
                level: PressureLevel::Critical,
                objective: PlanObjective::Bytes,
                target_bytes: Some(64),
                max_items: 1,
                risk_budget: Some(10.0),
                false_positive_loss: 50.0,
                include_review: false,
            },
        );
        assert_eq!(chosen, vec![allowed]);
        assert_eq!(plan.planned_bytes, 64);
        assert_eq!(plan.chosen.len(), 1);
        assert!(plan.skipped_for_budget.is_empty());
        assert!(blocked.is_dir() && direct_bind.is_dir() && writable.is_dir());
    }

    #[test]
    fn planning_access_applies_hard_vetoes_before_write_filtering() {
        use crate::monitor::pid::PressureLevel;
        use crate::scanner::planner::{PlanObjective, PlanRequest, plan_batch};

        for suspended in [false, true] {
            let parent = Path::new("/fixture/container");
            let protected = parent.join("protected");
            let denied = Path::new("/fixture/permission-denied");
            let safe = make_candidate(Path::new("/fixture/safe"), 64, 0.8);
            let mut veto = make_candidate(&protected, 32, 0.95);
            veto.vetoed = !suspended;
            veto.decision.category_suspended = suspended;
            let mut candidates = vec![
                make_candidate(parent, 1_000_000, 0.99),
                veto,
                make_candidate(denied, 1_000_000, 0.99),
                safe.clone(),
            ];
            let refused = retain_planning_write_access_with(&mut candidates, |path| {
                (path == denied || path == protected).then_some(PlanningWriteDenial::Permissions)
            });
            assert_eq!(refused.permissions, 1);
            assert!(
                candidates
                    .iter()
                    .all(|candidate| candidate.path != protected && candidate.path != parent)
            );
            let (chosen, plan) = plan_batch(
                candidates,
                &PlanRequest {
                    level: PressureLevel::Critical,
                    objective: PlanObjective::Bytes,
                    target_bytes: None,
                    max_items: 4,
                    risk_budget: None,
                    false_positive_loss: 50.0,
                    include_review: false,
                },
            );
            assert_eq!(chosen, vec![safe], "suspended={suspended}");
            assert_eq!(plan.planned_bytes, 64, "suspended={suspended}");
        }
    }

    #[test]
    fn planning_access_closes_alias_vetoes_before_removing_a_denied_bridge() {
        use crate::monitor::pid::PressureLevel;
        use crate::scanner::planner::{PlanObjective, PlanRequest, plan_batch};

        for action in [DecisionAction::Delete, DecisionAction::Keep] {
            let left = Path::new("/fixture/a");
            let right = Path::new("/fixture/b");
            let identity = walker::FsIdentity {
                device_id: 1,
                inode: 42,
                kind: walker::FsEntryKind::Directory,
            };
            let mut denied_alias = make_candidate(left, 1_000_000, 0.99);
            denied_alias.identity = Some(identity);
            denied_alias.decision.action = action;
            let mut writable_alias = make_candidate(right, 1_000_000, 0.99);
            writable_alias.identity = Some(identity);
            let mut protected = make_candidate(&left.join("protected"), 32, 0.95);
            protected.vetoed = true;
            let safe = make_candidate(Path::new("/fixture/safe"), 64, 0.8);
            let mut candidates = vec![denied_alias, writable_alias, protected, safe.clone()];
            let refused = retain_planning_write_access_with(&mut candidates, |path| {
                (path == left).then_some(PlanningWriteDenial::NamespaceReadOnly)
            });
            // Safety admission precedes the write screen, including when the
            // bridge itself would not be selectable by the optimizer.
            assert_eq!(candidates, vec![safe.clone()], "bridge action={action:?}");
            assert!(refused.summary().is_none());
            let (chosen, plan) = plan_batch(
                candidates,
                &PlanRequest {
                    level: PressureLevel::Critical,
                    objective: PlanObjective::Bytes,
                    target_bytes: None,
                    max_items: 4,
                    risk_budget: None,
                    false_positive_loss: 50.0,
                    include_review: false,
                },
            );
            assert_eq!(chosen, vec![safe], "bridge action={action:?}");
            assert_eq!(plan.planned_bytes, 64);
        }
    }

    #[cfg(unix)]
    #[test]
    fn planning_access_leaves_filesystem_incidents_and_unknowns_to_fresh_preflight() {
        let temp = scratch_dir();
        let root = fs::canonicalize(temp.path()).unwrap();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        let known = make_candidate(&target, 100, 0.9);
        let unknown = make_candidate(&root.join("missing-parent/target"), 100, 0.9);
        // A globally read-only filesystem must still reach the executor's
        // typed failure reporting, which parks the affected mount in Recovery.
        let table = "1 0 0:1 / / ro - ext4 /dev/root ro\n";
        let mut candidates = vec![known.clone(), unknown.clone()];
        let refused = retain_planning_write_access_in(&mut candidates, Some(table));
        assert!(refused.summary().is_none());
        assert_eq!(candidates, vec![known.clone(), unknown.clone()]);
        let refused = retain_planning_write_access_in(&mut candidates, None);
        assert!(refused.summary().is_none());
        assert_eq!(candidates, vec![known, unknown]);
    }

    #[cfg(unix)]
    #[test]
    fn planning_permission_denials_refresh_after_access_is_repaired() {
        use std::os::unix::fs::PermissionsExt;

        if nix::unistd::geteuid().is_root() {
            eprintln!("SKIP: root bypasses mode-bit permission denial");
            return;
        }
        let temp = scratch_dir();
        let parent = temp.path().join("parent");
        let target = parent.join("target");
        fs::create_dir_all(&target).unwrap();
        let candidate = make_candidate(&target, 64, 0.9);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o500)).unwrap();
        let mut before = vec![candidate.clone()];
        let refused = retain_planning_write_access(&mut before);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(before.is_empty());
        assert_eq!(refused.permissions, 1);
        let mut repaired = vec![candidate.clone()];
        let refused = retain_planning_write_access(&mut repaired);
        assert!(refused.summary().is_none());
        assert_eq!(repaired, vec![candidate]);
    }

    /// bd-i9uh: under `ProtectSystem=strict` every path outside
    /// `ReadWritePaths=` answers EROFS, and trj's daemon parked `/` in
    /// recovery every hour for it. Only a read-only superblock is a mount
    /// incident; a read-only bind over a writable superblock is the sandbox.
    #[test]
    fn read_only_bind_is_told_apart_from_a_read_only_filesystem() {
        // The sbh unit's own namespace on trj (2026-11-12), plus a filesystem
        // that really is read-only and one remounted read-only after errors.
        let table = "\
10663 149 0:35 / / ro,nosuid,noatime shared:255 master:1 - btrfs /dev/nvme0n1p6 rw,ssd,discard=async,space_cache=v2,commit=120,subvolid=5,subvol=/
11614 10663 0:38 / /tmp rw,nosuid,nodev shared:783 master:19 - tmpfs tmpfs rw,size=134217728k,nr_inodes=10485760,inode64
11615 10663 259:7 / /scratch ro,nosuid,noatime shared:784 master:127 - xfs /dev/nvme0n1p4 rw,inode64,logbufs=8,logbsize=32k,noquota
11617 10663 0:51 / /data rw,nosuid,noatime shared:792 master:135 - btrfs /dev/nvme3n1 rw,compress=zstd:1,ssd,space_cache=v2
11620 11617 0:60 / /data/archive ro,relatime shared:800 - ext4 /dev/sdc1 ro,errors=remount-ro
11621 10663 0:61 / /mnt/cd\\040rom ro,relatime shared:801 - iso9660 /dev/sr0 ro
";
        let bind = |path: &str| read_only_bind_in(table, Path::new(path));
        assert_eq!(bind("/scratch/cargo-targets/debug"), Some(true));
        assert_eq!(bind("/home/ubuntu/.cache/x"), Some(true));
        assert_eq!(bind("/tmp/x"), Some(false));
        assert_eq!(bind("/data/tmp/x"), Some(false));
        assert_eq!(bind("/data/archive/x"), Some(false));
        assert_eq!(bind("/mnt/cd rom/x"), Some(false));
        assert_eq!(read_only_bind_in("", Path::new("/x")), None);
        assert_eq!(read_only_bind_in("garbage line\n", Path::new("/x")), None);
    }

    /// Deletion errors carrying EROFS or ENOSPC name a recovery cause; the
    /// rest (ENOTEMPTY, EIO, ...) stay ordinary failures.
    #[test]
    fn io_errors_map_to_recovery_causes() {
        let cases = [
            (libc::EROFS, Some(RecoveryCause::ReadOnly)),
            (libc::ENOSPC, Some(RecoveryCause::NoSpace)),
            (libc::ENOTEMPTY, None),
            (libc::EIO, None),
            (libc::EACCES, None),
        ];
        for (code, expected) in cases {
            let io = std::io::Error::from_raw_os_error(code);
            assert_eq!(io_error_recovery_cause(&io), expected, "errno {code}");
            let wrapped = SbhError::io(Path::new("/x"), std::io::Error::from_raw_os_error(code));
            assert_eq!(error_recovery_cause(&wrapped), expected, "errno {code}");
        }
        let other = SbhError::Runtime {
            details: "not io".to_string(),
        };
        assert_eq!(error_recovery_cause(&other), None);
    }

    /// Every route to the executor gets the sacred containment rail: a
    /// `.beads/` three levels down refuses the candidate even though the
    /// candidate arrives scored Delete (scoring may have run elsewhere, on
    /// stale evidence, or not at all).
    #[test]
    fn preflight_refuses_candidate_with_sacred_marker_three_levels_down() {
        let dir = scratch_dir();
        let candidate = dir.path().join("build-cache");
        let marker = candidate.join("a").join("b").join(".beads");
        fs::create_dir_all(&marker).unwrap();
        fs::write(candidate.join("a").join("junk.o"), b"x").unwrap();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![make_candidate(&candidate, 4096, 0.95)]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
        assert_eq!(report.sacred_scans, 1);
        assert!(marker.exists(), "the protected subtree must be untouched");
    }

    /// Nested candidates share the batch's sacred matches: once the outer
    /// candidate's walk found the marker, an inner candidate that contains
    /// it is refused without another walk.
    #[test]
    fn nested_candidates_reuse_a_sacred_match_without_rescanning() {
        let dir = scratch_dir();
        let outer = dir.path().join("cache");
        let inner = outer.join("a");
        let marker = inner.join("b").join(".beads");
        fs::create_dir_all(&marker).unwrap();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        // The outer candidate scores higher, so its walk runs first.
        let plan = executor.plan(vec![
            make_candidate(&outer, 4096, 0.95),
            make_candidate(&inner, 2048, 0.90),
        ]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_skipped, 2);
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&2));
        assert_eq!(
            report.sacred_scans, 1,
            "the inner candidate must reuse the outer match instead of walking again"
        );
        assert!(marker.exists());
    }

    /// A containment walk that exhausts its budget cannot prove the subtree
    /// marker-free, so the candidate is refused, never deleted.
    #[test]
    fn exhausted_sacred_walk_fails_closed() {
        let dir = scratch_dir();
        let candidate = dir.path().join("cache");
        for i in 0..8 {
            fs::create_dir_all(candidate.join(format!("d{i}")).join("x")).unwrap();
        }

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                stowaway_scan: StowawayScanConfig {
                    max_dirs: 2,
                    ..StowawayScanConfig::default()
                },
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![make_candidate(&candidate, 4096, 0.95)]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
        assert!(candidate.exists());
    }

    /// Operator `protected_paths` globs reach the executor through the same
    /// catalog, so a direct match refuses even a clean artifact tree.
    #[test]
    fn operator_protected_pattern_refuses_at_the_executor() {
        let dir = scratch_dir();
        let candidate = dir.path().join("keep-me-target");
        fs::create_dir_all(candidate.join("debug")).unwrap();
        let pattern = dir.path().join("keep-*").to_string_lossy().to_string();
        let mut sacred_paths = cross_platform_sacred_paths().to_vec();
        sacred_paths.extend(protection::sacred_paths_from_protected_patterns(&[pattern]));

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                sacred_paths,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![make_candidate(&candidate, 4096, 0.95)]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
        assert!(candidate.exists());
    }

    /// A clean artifact tree passes both preflight and the final refresh;
    /// the report accounts for both containment walks.
    #[test]
    fn clean_artifact_tree_passes_the_sacred_rail() {
        let dir = scratch_dir();
        let candidate = dir.path().join("target");
        fs::create_dir_all(candidate.join("debug").join("deps")).unwrap();
        fs::write(candidate.join("debug").join("deps").join("libx.rlib"), b"x").unwrap();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![make_candidate(&candidate, 4096, 0.95)]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 1);
        assert_eq!(report.sacred_scans, 2);
        assert!(!candidate.exists());
    }

    #[test]
    fn skips_scored_delete_for_cargo_manifest_source_root() {
        let dir = scratch_dir();
        let crate_dir = dir
            .path()
            .join("asupersync_ansi_c")
            .join("tools")
            .join("rust_fuzz_target");
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"rust_fuzz_target\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        fs::write(crate_dir.join("Cargo.lock"), "# lockfile").unwrap();
        fs::write(crate_dir.join("src/main.rs"), "fn main() {}\n").unwrap();

        let c = make_candidate(&crate_dir, 5000, 0.99);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..DeletionConfig::default()
            },
            None,
        );
        let plan = executor.plan(vec![c]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert!(crate_dir.exists());
        assert!(crate_dir.join("Cargo.toml").exists());
        assert!(crate_dir.join("src/main.rs").exists());
    }

    #[test]
    fn skips_nonexistent_path() {
        let dir = scratch_dir();
        let gone = dir.path().join("already_gone");

        let c = make_candidate(&gone, 1000, 0.85);
        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(vec![c]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
    }

    #[cfg(unix)]
    #[test]
    fn active_lease_skips_then_releases_the_exact_deletion_candidate() {
        let root = scratch_dir();
        let target = root.path().join("leased-target");
        let policy = LeasePolicy {
            max_active_leases_per_root: 1,
            max_bytes_per_lease: 1024 * 1024,
            max_reserved_bytes_per_root: 1024 * 1024,
            max_lifetime: Duration::from_secs(60),
            emergency_reserve_bytes: 0,
            watch_interval: Duration::from_millis(10),
            termination_grace: Duration::from_millis(20),
        };
        let lease = ActiveLease::acquire_with_policy(
            &[root.path().to_path_buf()],
            &target,
            Duration::from_secs(30),
            4096,
            policy,
        )
        .unwrap();
        let candidate = make_candidate(&target, 4096, 0.99);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..DeletionConfig::default()
            },
            None,
        );
        let plan = executor.plan(vec![candidate.clone()]);

        let protected = executor.execute(&plan, None);
        assert_eq!(protected.items_deleted, 0);
        assert_eq!(protected.items_skipped, 1);
        assert_eq!(protected.skipped_by_reason["active_lease"], 1);
        assert!(target.exists());

        drop(lease);
        let released = executor.execute(&executor.plan(vec![candidate]), None);
        assert_eq!(released.items_deleted, 1);
        assert_eq!(released.items_skipped, 0);
        assert!(!target.exists());
    }

    #[test]
    fn respects_batch_size_limit() {
        let dir = scratch_dir();
        let mut candidates = Vec::new();
        for i in 0..10 {
            let p = dir.path().join(format!("file_{i}.txt"));
            fs::write(&p, format!("data {i}")).unwrap();
            candidates.push(make_candidate(&p, 100, 0.8));
        }

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                max_batch_size: 3,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(candidates);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 3);
        // 7 files should remain.
        let remaining = fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(remaining, 7);
    }

    #[test]
    fn pressure_check_stops_early() {
        let dir = scratch_dir();
        let mut candidates = Vec::new();
        for i in 0..5 {
            let p = dir.path().join(format!("file_{i}.txt"));
            fs::write(&p, format!("data {i}")).unwrap();
            candidates.push(make_candidate(&p, 100, 0.8));
        }

        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(candidates);

        // Pressure check: resolved once the first deletion has happened. The
        // executor consults it before each candidate and again right before
        // the mutation (bd-h7ya), so key it on state, not on a call count.
        let first = plan.candidates[0].path.clone();
        let retained: Vec<_> = plan.candidates[1..]
            .iter()
            .map(|candidate| (candidate.path.clone(), fs::read(&candidate.path).unwrap()))
            .collect();
        let report = executor.execute(
            &plan,
            Some(&|_path| (!first.exists()).then_some(SkipReason::TargetFreeReached)),
        );

        // Should delete 1, then stop.
        assert_eq!(report.items_deleted, 1);
        assert_eq!(
            report.skipped_by_reason.get("target_free_reached"),
            Some(&4)
        );
        // Recovery is not a defect in these artifacts. They stay available
        // for a later pressure episode without a per-path failure cooldown.
        assert!(report.backoff_candidates.is_empty());
        for (path, contents) in retained {
            assert_eq!(fs::read(path).unwrap(), contents);
        }
    }

    /// A hook's refusal is recorded under the hook's own reason, and a
    /// shutdown leaves the rest of the batch without per-path backoff
    /// (bd-drua: protection refusals were reported as target free reached).
    #[test]
    fn hook_skips_keep_their_reason_and_shutdown_has_no_backoff() {
        let dir = scratch_dir();
        let candidates = (0..3)
            .map(|i| {
                let p = dir.path().join(format!("hook_{i}.txt"));
                fs::write(&p, "x").unwrap();
                make_candidate(&p, 10, 0.8)
            })
            .collect::<Vec<_>>();
        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(candidates);

        let protected = executor.execute(&plan, Some(&|_| Some(SkipReason::SacredStowaway)));
        assert_eq!(protected.items_deleted, 0);
        assert_eq!(protected.skipped_by_reason.get("sacred_stowaway"), Some(&3));
        assert_eq!(protected.skipped_by_reason.get("target_free_reached"), None);
        assert_eq!(protected.backoff_candidates.len(), 3);

        let stopping = executor.execute(&plan, Some(&|_| Some(SkipReason::ShuttingDown)));
        assert_eq!(stopping.items_deleted, 0);
        assert_eq!(stopping.skipped_by_reason.get("shutting_down"), Some(&3));
        assert!(stopping.backoff_candidates.is_empty());
    }

    #[test]
    fn successful_batch_does_not_trip_breaker() {
        let dir = scratch_dir();
        let mut candidates = Vec::new();
        // Create paths that don't exist (will fail deletion) but pass preflight
        // by creating them first, then making parent read-only... actually that
        // would also fail preflight. Let's test the plan + report structure instead.
        for i in 0..5 {
            let p = dir.path().join(format!("f{i}.txt"));
            fs::write(&p, "x").unwrap();
            candidates.push(make_candidate(&p, 10, 0.8));
        }

        // With a valid setup, all should succeed.
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                circuit_breaker_threshold: 3,
                circuit_breaker_cooldown: Duration::from_millis(10),
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(candidates);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 5);
        assert!(!report.circuit_breaker_tripped);
    }

    #[test]
    fn deletion_error_records_details() {
        let dir = scratch_dir();
        // File that will succeed.
        let good = dir.path().join("good.txt");
        fs::write(&good, "ok").unwrap();
        // A path that we remove between planning and execution.
        let gone = dir.path().join("vanishes.txt");
        fs::write(&gone, "bye").unwrap();

        let c1 = make_candidate(&good, 2, 0.85);
        let c2 = make_candidate(&gone, 3, 0.80);

        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(vec![c1, c2]);

        // Remove the file before execution to trigger skip.
        fs::remove_file(&gone).unwrap();

        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 1);
        assert_eq!(report.items_skipped, 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn circuit_breaker_halts_batch_on_consecutive_failures() {
        use std::os::unix::fs::PermissionsExt;

        // Missing write permissions do not stop root, so no mutation would
        // fail and the breaker would never trip.
        if crate::platform::running_as_root() {
            eprintln!(
                "SKIP: running as root (circuit_breaker_halts_batch_on_consecutive_failures)"
            );
            return;
        }

        let dir = scratch_dir();
        let mut candidates = Vec::new();

        // The subtree remains readable so containment can prove it clear.
        // Removing its files still fails: their parent lacks write permission.
        // An unreadable subtree is now refused by preflight, not a mutation failure.
        for i in 0..5 {
            let d = dir.path().join(format!("dir_{i}"));
            let sub = d.join("locked_sub");
            fs::create_dir_all(&sub).unwrap();
            fs::write(sub.join("data.txt"), "x").unwrap();
            fs::set_permissions(&sub, fs::Permissions::from_mode(0o500)).unwrap();
            candidates.push(make_candidate(&d, 100, 0.8));
        }

        let executor = DeletionExecutor::new(
            DeletionConfig {
                circuit_breaker_threshold: 3,
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(candidates);
        let report = executor.execute(&plan, None);

        assert!(
            report.circuit_breaker_tripped,
            "circuit breaker should have tripped"
        );
        // Should have attempted exactly 3 (threshold) before halting.
        assert_eq!(report.items_failed, 3);
        // Remaining 2 candidates were never attempted.
        assert_eq!(report.items_deleted, 0);

        // Restore permissions so tempdir cleanup works.
        for i in 0..5 {
            let sub = dir.path().join(format!("dir_{i}")).join("locked_sub");
            let _ = fs::set_permissions(&sub, fs::Permissions::from_mode(0o755));
        }
    }

    #[cfg(unix)]
    #[test]
    fn is_writable_detects_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;

        // Root bypasses mode bits, so `access(W_OK)` correctly reports a
        // 0o555 directory as writable and the precondition cannot hold.
        if crate::platform::running_as_root() {
            eprintln!("SKIP: running as root (is_writable_detects_read_only_directory)");
            return;
        }

        let dir = scratch_dir();
        let readonly_dir = dir.path().join("readonly");
        fs::create_dir(&readonly_dir).unwrap();

        assert!(is_writable(&readonly_dir), "should be writable initially");

        fs::set_permissions(&readonly_dir, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(
            !is_writable(&readonly_dir),
            "should not be writable after chmod 555"
        );

        // Restore for cleanup.
        fs::set_permissions(&readonly_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_open_file_is_detected_for_parent_directory() {
        use crate::scanner::walker;

        let dir = scratch_dir();
        let nested = dir.path().join("a").join("b").join("c");
        fs::create_dir_all(&nested).unwrap();
        let file_path = nested.join("in_use.bin");
        fs::write(&file_path, "payload").unwrap();

        let handle = fs::File::open(&file_path).unwrap();

        let (open_paths, _) = walker::collect_open_path_ancestors(&[dir.path().to_path_buf()]);

        // Guard: skip if /proc doesn't expose our own fds (hidepid=2, containers)
        // or if budget limits produce no ancestor data for this path.
        if !open_paths.contains(&file_path) {
            drop(handle);
            return;
        }

        assert!(
            walker::is_path_open_by_ancestor(dir.path(), &open_paths),
            "open file in nested subtree should mark parent as open"
        );
        drop(handle);
    }

    #[test]
    fn deletion_report_tracks_deleted_paths() {
        let dir = scratch_dir();

        let file1 = dir.path().join("a.txt");
        let file2 = dir.path().join("b.txt");
        let file3 = dir.path().join("c.txt");
        fs::write(&file1, "data1").unwrap();
        fs::write(&file2, "data2").unwrap();
        fs::write(&file3, "data3").unwrap();

        let c1 = make_candidate(&file1, 5, 0.85);
        let c2 = make_candidate(&file2, 5, 0.80);
        let c3 = make_candidate(&file3, 5, 0.75);

        let executor = DeletionExecutor::new(offline_config(), None);
        let plan = executor.plan(vec![c1, c2, c3]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 3);
        assert_eq!(report.deleted_paths.len(), 3);
        assert!(report.deleted_paths.contains(&file1));
        assert!(report.deleted_paths.contains(&file2));
        assert!(report.deleted_paths.contains(&file3));
    }

    #[cfg(unix)]
    #[test]
    fn deletion_report_tracks_not_writable_paths() {
        // Regression: when systemd ProtectSystem=strict + ReadWritePaths
        // omits a path, preflight returns NotWritable. The daemon needs
        // these paths separately so it can emit a single actionable
        // warning per batch instead of one log line per skip.
        use std::os::unix::fs::PermissionsExt;

        // Skip when running as root: root bypasses unix mode bits, so
        // chmod 555 doesn't actually deny write and the preflight check
        // would succeed unexpectedly. CI runs as non-root so this still
        // exercises the path; on dev hosts and root-owned shells we just
        // skip cleanly to avoid a false-positive failure.
        if crate::platform::running_as_root() {
            eprintln!("SKIP: running as root (deletion_report_tracks_not_writable_paths)");
            return;
        }

        let dir = scratch_dir();
        let readonly_parent = dir.path().join("readonly");
        fs::create_dir(&readonly_parent).unwrap();
        let target = readonly_parent.join("artifact");
        fs::write(&target, "data").unwrap();

        // Strip write permission from the parent so preflight returns
        // NotWritable. (Unix-only; Windows ACLs differ.)
        fs::set_permissions(&readonly_parent, fs::Permissions::from_mode(0o555)).unwrap();

        let cand = make_candidate(&target, 4, 0.9);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..DeletionConfig::default()
            },
            None,
        );
        let plan = executor.plan(vec![cand]);
        let report = executor.execute(&plan, None);

        // Restore perms so tempdir cleanup can proceed.
        fs::set_permissions(&readonly_parent, fs::Permissions::from_mode(0o755)).ok();

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.not_writable_paths.len(), 1);
        assert_eq!(report.not_writable_paths[0], target);
    }

    // ──────────────────── hardcoded safety floor ────────────────────

    #[test]
    fn hardcoded_source_tree_matches_data_projects() {
        assert!(is_hardcoded_source_tree(Path::new("/data/projects")));
        assert!(is_hardcoded_source_tree(Path::new("/data/projects/")));
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/frankenterm"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/frankenterm/crates/frankenterm-core"
        )));
    }

    #[test]
    fn hardcoded_source_tree_matches_home_projects() {
        assert!(is_hardcoded_source_tree(Path::new("/home/ubuntu/projects")));
        assert!(is_hardcoded_source_tree(Path::new(
            "/home/ubuntu/projects/sbh"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/home/jeff/projects/something/deep"
        )));
    }

    #[test]
    fn hardcoded_source_tree_matches_users_projects() {
        assert!(is_hardcoded_source_tree(Path::new(
            "/Users/jemanuel/projects"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/Users/jemanuel/projects/storage_ballast_helper"
        )));
    }

    #[test]
    fn hardcoded_source_tree_skips_unrelated_paths() {
        assert!(!is_hardcoded_source_tree(Path::new("/tmp/junk")));
        assert!(!is_hardcoded_source_tree(Path::new("/data/tmp/build")));
        assert!(!is_hardcoded_source_tree(Path::new("/var/tmp/cache")));
        assert!(!is_hardcoded_source_tree(Path::new("/home/ubuntu/.cache")));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/dataset/something"
        )));
        // `/home/ubuntu/project` (singular) should NOT match
        assert!(!is_hardcoded_source_tree(Path::new("/home/ubuntu/project")));
    }

    #[test]
    fn hardcoded_source_tree_matches_git_ancestor() {
        // Any path with a `.git` ancestor (including the path itself) is refused.
        assert!(is_hardcoded_source_tree(Path::new(
            "/some/repo/.git/objects/pack"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/srv/code/.git/refs/heads"
        )));
        // Leaf case: the candidate itself IS a .git directory.
        assert!(is_hardcoded_source_tree(Path::new("/srv/code/.git")));
        assert!(is_hardcoded_source_tree(Path::new("/.git")));
    }

    #[test]
    fn looks_like_source_code_detects_cargo_toml() {
        let dir = scratch_dir();
        fs::write(dir.path().join("Cargo.toml"), "[package]\nname=\"x\"").unwrap();
        assert!(looks_like_source_code(dir.path()));
    }

    #[test]
    fn looks_like_source_code_detects_rust_files() {
        let dir = scratch_dir();
        fs::write(dir.path().join("lib.rs"), "pub fn x() {}").unwrap();
        assert!(looks_like_source_code(dir.path()));
    }

    #[test]
    fn looks_like_source_code_detects_package_json() {
        let dir = scratch_dir();
        fs::write(dir.path().join("package.json"), "{}").unwrap();
        assert!(looks_like_source_code(dir.path()));
    }

    #[test]
    fn looks_like_source_code_detects_python_files() {
        let dir = scratch_dir();
        fs::write(dir.path().join("main.py"), "x = 1").unwrap();
        assert!(looks_like_source_code(dir.path()));
    }

    /// midas_edge's tracked scripts/build holds only `.mjs` files; it passed
    /// this veto and was deleted from repo copies on ts2 (bd-8nol).
    #[test]
    fn looks_like_source_code_detects_esm_and_commonjs_modules() {
        for name in ["cjs-shim.mjs", "loader.cjs", "types.mts", "config.cts"] {
            let dir = scratch_dir();
            fs::write(dir.path().join(name), "export {};\n").unwrap();
            assert!(looks_like_source_code(dir.path()), "{name}");
        }
    }

    #[test]
    fn looks_like_source_code_ignores_build_artifacts() {
        let dir = scratch_dir();
        // A pure cargo target/ would contain these but no source manifests.
        fs::create_dir_all(dir.path().join("debug/deps")).unwrap();
        fs::create_dir_all(dir.path().join(".fingerprint")).unwrap();
        fs::write(dir.path().join(".rustc_info.json"), "{}").unwrap();
        assert!(!looks_like_source_code(dir.path()));
    }

    #[test]
    fn preflight_vetoes_hardcoded_source_tree() {
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        // A real path is not required — the hardcoded check runs before stat.
        let candidate = make_candidate(
            Path::new("/data/projects/frankenterm/crates/frankenterm-core"),
            1,
            1.0,
        );
        let result =
            executor.preflight_check(&candidate, None, &mut SacredScanStats::default(), None);
        assert_eq!(result, Err(SkipReason::HardcodedSourceTree));
    }

    #[test]
    fn preflight_vetoes_source_code_dir() {
        // Even outside known source roots, a dir containing source markers
        // vetoes. We use package.json + a .ts file rather than Cargo.toml so
        // the existing ContainsCargoManifest check (step 5) doesn't fire
        // first — this test specifically validates step 5b (LooksLikeSourceCode)
        // catches non-cargo source projects that the older veto missed.
        let dir = scratch_dir();
        fs::write(dir.path().join("package.json"), "{\"name\":\"x\"}").unwrap();
        fs::write(dir.path().join("index.ts"), "export const x = 1;").unwrap();

        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        let candidate = make_candidate(dir.path(), 1, 1.0);
        let result =
            executor.preflight_check(&candidate, None, &mut SacredScanStats::default(), None);
        assert_eq!(result, Err(SkipReason::LooksLikeSourceCode));
    }

    /// bd-huis: a site served by `next start` shows only that a process works
    /// in its project folder. The build of the same project goes once it ends.
    #[test]
    fn a_finished_next_build_goes_once_no_process_works_in_its_project() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let project = dir.path().join("site");
        let build = project.join(".next");
        fs::create_dir_all(build.join("server")).unwrap();
        fs::create_dir(project.join("app")).unwrap();
        fs::write(build.join("package.json"), r#"{"type": "commonjs"}"#).unwrap();
        fs::write(build.join("required-server-files.js"), "self.x={}").unwrap();
        scoring::HOURS_AHEAD.set(13);

        let executor = DeletionExecutor::new(offline_config(), None);
        let mut candidate = make_identity_candidate(&build, 1, 0.95);
        candidate.classification.category = ArtifactCategory::BuildOutput;
        // Both ways to look: Linux's own sweep, and the one other systems use.
        let native = crate::platform::current();
        let preflight = || {
            [None, Some(&native as &dyn Platform)].map(|platform| {
                let survey = ReferenceSurvey {
                    deadline: Instant::now() + Duration::from_secs(60),
                    cancelled: AtomicBool::new(false),
                    completed: AtomicBool::new(false),
                };
                let roots = std::slice::from_ref(&build);
                let (held, _) =
                    DeletionExecutor::collect_fresh_references(platform, roots, &survey);
                let mut stats = SacredScanStats::default();
                executor.preflight_check(&candidate, Some(&held), &mut stats, None)
            })
        };
        // A shell that waits for its input, under a name of its own if given.
        let while_running = |name: &str, folder: &Path| {
            use std::io::{Read as _, Write as _};
            let mut server = std::process::Command::new("sh")
                .current_dir(folder)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let commands = server.stdin.as_mut().unwrap();
            if !name.is_empty() {
                writeln!(commands, "printf '{name}' >/proc/$$/comm").unwrap();
            }
            writeln!(commands, "echo").unwrap();
            let ready = server.stdout.as_mut().unwrap().read_exact(&mut [0]);
            let result = preflight();
            server.kill().unwrap();
            server.wait().unwrap();
            ready.unwrap();
            result
        };
        // While another suite on this machine runs the server below, every build
        // is in use here, too. So a look that finds more use is repeated.
        let settles = |look: &dyn Fn() -> [std::result::Result<(), SkipReason>; 2], wanted| {
            (0..30).any(|_| look() == wanted)
        };
        let free = [Ok(()); 2];
        let in_use = [Err(SkipReason::FileOpen); 2];
        assert!(settles(&|| while_running("", dir.path()), free));
        // `next start DIR`. macOS does not show the name that Next.js takes.
        #[cfg(target_os = "linux")]
        assert_eq!(while_running("next-server (v1", dir.path()), in_use);
        assert!(settles(&preflight, free));

        // Since the scan somebody built the site again, or moved it here, or
        // took away what it is built from.
        let needed = [Err(SkipReason::BuildOutputNeeded); 2];
        scoring::HOURS_AHEAD.set(11);
        assert!(settles(&preflight, needed));
        scoring::HOURS_AHEAD.set(13);
        fs::rename(project.join("app"), dir.path().join("app")).unwrap();
        assert!(settles(&preflight, needed));

        // Last, because a sweep that saw every process keeps what it saw in
        // use for `OPEN_SWEEP_REUSE_WINDOW`.
        fs::rename(dir.path().join("app"), project.join("app")).unwrap();
        assert!(settles(&preflight, free));
        assert_eq!(while_running("", &project), in_use);
    }

    /// bd-m5gu: `ln -s …/target/release/tool ~/.local/bin/tool`. Whatever chose
    /// the build, it stays as long as the link leads into it.
    #[cfg(unix)]
    #[test]
    fn a_build_an_installed_program_runs_from_goes_only_without_the_link() {
        let (builds, home) = (scratch_dir(), scratch_dir());
        let target = builds.path().join("target");
        fs::create_dir_all(target.join("release")).unwrap();
        fs::write(target.join("release/tool"), b"program").unwrap();
        let programs = home.path().join(".local/bin");
        fs::create_dir_all(&programs).unwrap();
        let link = programs.join("tool");
        std::os::unix::fs::symlink(target.join("release/tool"), &link).unwrap();

        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        let candidate = make_candidate(&target, 1, 1.0);
        let preflight =
            || executor.preflight_check(&candidate, None, &mut SacredScanStats::default(), None);
        installed_programs::TEST_HOME.set(Some(home.path().to_path_buf()));
        let linked = preflight();
        // A copy does not need the build it came from.
        fs::remove_file(&link).unwrap();
        fs::write(&link, b"program").unwrap();
        let copied = preflight();
        // A home whose server never answered may hold such a link.
        installed_programs::TEST_HOME.set(Some("/sbh-silent/home".into()));
        let unknown = preflight();
        let scanned = [builds.path().to_path_buf()];
        let index = walker::collect_active_reference_index(&MockPlatform::healthy(), &scanned);
        installed_programs::TEST_HOME.set(None);
        assert_eq!(linked, Err(SkipReason::InstalledProgram));
        assert_eq!(copied, Ok(()));
        assert_eq!(unknown, Err(SkipReason::ContainmentIncomplete));
        let why = index.incomplete_reason().unwrap();
        assert!(why.contains("no answer from /sbh-silent/home"), "{why}");
    }

    #[test]
    fn preflight_cargo_manifest_still_takes_precedence_over_source_marker() {
        // Defensive: if a dir has BOTH Cargo.toml and a .rs file, the older
        // ContainsCargoManifest veto fires first (step 5 before 5b). Either
        // skip is a successful veto — we just lock down which one fires so a
        // future refactor that swaps the order is visible in test diffs.
        let dir = scratch_dir();
        fs::write(dir.path().join("Cargo.toml"), "[package]\nname=\"x\"").unwrap();

        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        let candidate = make_candidate(dir.path(), 1, 1.0);
        let result =
            executor.preflight_check(&candidate, None, &mut SacredScanStats::default(), None);
        assert_eq!(result, Err(SkipReason::ContainsCargoManifest));
    }

    #[test]
    fn looks_like_source_code_detects_go_files() {
        let dir = scratch_dir();
        fs::write(dir.path().join("main.go"), "package main").unwrap();
        assert!(looks_like_source_code(dir.path()));
    }

    #[test]
    fn preflight_keeps_lean_sources_outside_a_repository() {
        let dir = scratch_dir();
        fs::write(dir.path().join("Build.LEAN"), "def kept : Nat := 7").unwrap();
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        assert_eq!(
            executor.explain_preflight(&make_candidate(dir.path(), 1, 1.0), None),
            Err(SkipReason::LooksLikeSourceCode)
        );
    }

    #[test]
    fn preflight_keeps_tracked_worktree_subtrees_but_allows_untracked_artifacts() {
        let dir = scratch_dir();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("vendor/lean4-src/src/lake/Lake/Build")).unwrap();
        fs::create_dir_all(repo.join("vendor/assets/build")).unwrap();
        fs::write(
            repo.join("vendor/lean4-src/src/lake/Lake/Build/Job.lean"),
            "def job := 7",
        )
        .unwrap();
        // Protection must not rely on a known language extension.
        fs::write(
            repo.join("vendor/assets/build/spec.payload"),
            "useful source",
        )
        .unwrap();
        let git = |arguments: &[&str]| {
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "--initial-branch=main"]);
        git(&["add", "vendor"]);
        git(&[
            "-c",
            "user.name=SBH regression",
            "-c",
            "user.email=sbh-regression@example.invalid",
            "commit",
            "-m",
            "tracked source control",
        ]);
        let worktree = dir.path().join("worktree");
        git(&[
            "worktree",
            "add",
            "--detach",
            worktree.to_str().unwrap(),
            "HEAD",
        ]);
        assert!(worktree.join(".git").is_file());
        let artifact = worktree.join("target/debug/build");
        fs::create_dir_all(&artifact).unwrap();
        fs::write(artifact.join("generated.o"), "object bytes").unwrap();
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        for (relative, first_veto) in [
            (
                "vendor/lean4-src/src/lake/Lake/Build",
                SkipReason::LooksLikeSourceCode,
            ),
            ("vendor/assets/build", SkipReason::ContainsGit),
        ] {
            let path = worktree.join(relative);
            assert!(
                contains_tracked_git_content(&path),
                "tracked subtree {relative}"
            );
            assert_eq!(
                executor.explain_preflight(&make_candidate(&path, 1, 1.0), None),
                Err(first_veto),
                "tracked subtree {relative}"
            );
        }
        assert_eq!(
            executor.explain_preflight(&make_candidate(&artifact, 1, 1.0), None),
            Ok(())
        );
        assert_eq!(
            executor.explain_preflight(
                &make_candidate(&repo.join("vendor/assets/build/spec.payload"), 1, 1.0),
                None
            ),
            Err(SkipReason::ContainsGit)
        );
    }

    #[test]
    fn an_aborted_batch_has_its_own_code_and_names_its_cause() {
        for (without_root, cause) in [
            (true, "cannot be inspected without root"),
            (false, "within its limits"),
        ] {
            let ActivityEvent::Error { code, message } = incomplete_scan_event(without_root) else {
                panic!("an aborted batch is logged as an error");
            };
            assert_eq!(code, "SBH-3005");
            assert!(message.contains(cause), "{message}");
            assert!(message.ends_with("aborting batch for safety"), "{message}");
        }
    }

    #[test]
    fn tracked_content_check_ignores_case_drift_between_disk_and_index() {
        // A case-only rename on disk (`Build/` to `build/`) leaves the files
        // tracked, and on case-insensitive APFS `git status` stays clean. A
        // case-sensitive query called the renamed subtree unmatched, so an
        // artifact-looking `build/` full of tracked files was reclaimable.
        let dir = scratch_dir();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("vendor/Build")).unwrap();
        fs::write(repo.join("vendor/Build/spec.payload"), "useful source").unwrap();
        let git = |arguments: &[&str]| {
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "--initial-branch=main"]);
        git(&["add", "vendor"]);
        git(&[
            "-c",
            "user.name=SBH regression",
            "-c",
            "user.email=sbh-regression@example.invalid",
            "commit",
            "-m",
            "tracked source control",
        ]);
        fs::rename(repo.join("vendor/Build"), repo.join("vendor/build")).unwrap();
        assert!(contains_tracked_git_content(&repo.join("vendor/build")));
        assert!(contains_tracked_git_content(
            &repo.join("vendor/build/spec.payload")
        ));
        // Untracked output in the same repository stays reclaimable.
        let artifact = repo.join("target/debug");
        fs::create_dir_all(&artifact).unwrap();
        fs::write(artifact.join("generated.o"), "object bytes").unwrap();
        assert!(!contains_tracked_git_content(&artifact));
    }

    #[cfg(unix)]
    #[test]
    fn git_query_identity_switches_root_to_a_non_root_owner() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = scratch_dir();
        let dot_git = dir.path().join(".git");
        fs::create_dir(&dot_git).unwrap();
        let running_as_root = nix::unistd::geteuid().is_root();
        if running_as_root {
            // The suite itself runs as root on some hosts: give the fixture
            // the non-root owner this case is about, and a group that is not
            // that owner's primary group.
            std::os::unix::fs::chown(&dot_git, Some(65534), Some(12345)).unwrap();
        }
        let marker = fs::symlink_metadata(&dot_git).unwrap();
        let uid = marker.uid();
        assert_ne!(uid, 0);
        // The owner's primary group comes from the user database, not from
        // the directory's group.
        let primary_gid = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
            .ok()
            .flatten()
            .map(|user| user.gid.as_raw());
        if running_as_root && let Some(gid) = primary_gid {
            assert_ne!(gid, marker.gid());
        }
        let expected = primary_gid.map(|gid| Some((uid, gid))).ok_or(());
        assert_eq!(git_query_identity(0, &dot_git, &marker), expected);
        // A non-root daemon always runs Git as itself.
        assert_eq!(git_query_identity(uid, &dot_git, &marker), Ok(None));
        assert_eq!(git_query_identity(1, &dot_git, &marker), Ok(None));
    }

    #[cfg(unix)]
    #[test]
    fn git_query_identity_keeps_root_for_a_root_owned_repository() {
        // `/` is root-owned on every host this suite runs on.
        let root = Path::new("/");
        let marker = fs::symlink_metadata(root).unwrap();
        assert_eq!(git_dir_owner(root, &marker), Some(0));
        assert_eq!(git_query_identity(0, root, &marker), Ok(None));
    }

    #[test]
    fn git_query_path_for_root_names_only_root_controlled_directories() {
        let root = git_query_path(true);
        assert!(
            !root.contains("homebrew") && !root.contains("linuxbrew"),
            "{root}"
        );
        assert!(
            git_query_path(false)
                .split(':')
                .any(|dir| dir == "/usr/bin")
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_query_identity_follows_a_gitfile_to_its_git_dir() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = scratch_dir();
        let git_dir = dir.path().join("main/.git/worktrees/linked");
        fs::create_dir_all(&git_dir).unwrap();
        let worktree = dir.path().join("linked");
        fs::create_dir(&worktree).unwrap();
        let dot_git = worktree.join(".git");
        let owner = Some(fs::metadata(&git_dir).unwrap().uid());
        // Git resolves a relative gitdir against the gitfile's directory.
        fs::write(&dot_git, "gitdir: ../main/.git/worktrees/linked\n").unwrap();
        let marker = fs::symlink_metadata(&dot_git).unwrap();
        assert_eq!(git_dir_owner(&dot_git, &marker), owner);
        fs::write(&dot_git, format!("gitdir: {}\n", git_dir.display())).unwrap();
        let marker = fs::symlink_metadata(&dot_git).unwrap();
        assert_eq!(git_dir_owner(&dot_git, &marker), owner);
        // The main repository can be on a server, and that can be gone.
        let main = dir.path().canonicalize().unwrap().join("main");
        let far = crate::daemon::coverage::with_a_network_disk(&main, || {
            (
                git_dir_owner(&dot_git, &marker),
                git_query_identity(1, &dot_git, &marker),
            )
        });
        assert_eq!(far, [(owner, Ok(None)), (None, Err(()))]);
    }

    #[cfg(unix)]
    #[test]
    fn git_query_identity_refuses_when_the_owner_cannot_be_established() {
        let dir = scratch_dir();
        let real = dir.path().join("real-git-dir");
        fs::create_dir(&real).unwrap();
        let plain_file = dir.path().join("plain-file");
        fs::write(&plain_file, "x").unwrap();
        let check = |name: &str, setup: &dyn Fn(&Path)| {
            let worktree = dir.path().join(name);
            fs::create_dir(&worktree).unwrap();
            let dot_git = worktree.join(".git");
            setup(&dot_git);
            let marker = fs::symlink_metadata(&dot_git).unwrap();
            assert_eq!(git_dir_owner(&dot_git, &marker), None, "{name}");
            for euid in [0, 1] {
                let identity = git_query_identity(euid, &dot_git, &marker);
                assert_eq!(identity, Err(()), "{name} {euid}");
            }
        };
        check("symlinked", &|dot_git: &Path| {
            std::os::unix::fs::symlink(&real, dot_git).unwrap();
        });
        check("not-a-gitfile", &|dot_git: &Path| {
            fs::write(dot_git, "nonsense\n").unwrap();
        });
        check("empty-gitdir", &|dot_git: &Path| {
            fs::write(dot_git, "gitdir:   \n").unwrap();
        });
        check("two-lines", &|dot_git: &Path| {
            fs::write(dot_git, format!("gitdir: {}\nextra\n", real.display())).unwrap();
        });
        check("missing-target", &|dot_git: &Path| {
            fs::write(dot_git, "gitdir: ../does-not-exist\n").unwrap();
        });
        check("file-target", &|dot_git: &Path| {
            fs::write(dot_git, format!("gitdir: {}\n", plain_file.display())).unwrap();
        });
        check("oversized", &|dot_git: &Path| {
            let padding = " ".repeat(5000);
            fs::write(dot_git, format!("gitdir: {}{padding}\n", real.display())).unwrap();
        });
        // `/` is root-owned: a gitfile with any other owner must not borrow it.
        check("owner-mismatch", &|dot_git: &Path| {
            fs::write(dot_git, "gitdir: /\n").unwrap();
            if nix::unistd::geteuid().is_root() {
                std::os::unix::fs::chown(dot_git, Some(65534), Some(65534)).unwrap();
            }
        });
    }

    /// Root only (skipped otherwise; run the test binary under sudo): a root
    /// daemon gets Git's answer for a repository another user owns, so
    /// untracked build output there is eligible again while tracked content
    /// stays protected.
    #[cfg(target_os = "linux")]
    #[test]
    fn root_queries_a_user_owned_repository_as_its_owner() {
        if !nix::unistd::geteuid().is_root() {
            eprintln!("skipped: needs root");
            return;
        }
        // Directly under /tmp, so every ancestor is traversable by nobody.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("vendor/assets/build")).unwrap();
        fs::write(
            repo.join("vendor/assets/build/spec.payload"),
            "useful source",
        )
        .unwrap();
        let git = |arguments: &[&str]| {
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "--initial-branch=main"]);
        git(&["add", "vendor"]);
        git(&[
            "-c",
            "user.name=SBH regression",
            "-c",
            "user.email=sbh-regression@example.invalid",
            "commit",
            "-m",
            "tracked source control",
        ]);
        let artifact = repo.join("target/debug/build");
        fs::create_dir_all(&artifact).unwrap();
        fs::write(artifact.join("generated.o"), "object bytes").unwrap();
        // Hand the whole fixture to an unprivileged owner (nobody:nogroup).
        let chown = std::process::Command::new("chown")
            .args(["-R", "65534:65534"])
            .arg(dir.path())
            .status()
            .unwrap();
        assert!(chown.success());

        assert!(
            !contains_tracked_git_content(&artifact),
            "untracked build output in a user-owned repository must be eligible"
        );
        let tracked = repo.join("vendor/assets/build");
        assert!(
            contains_tracked_git_content(&tracked),
            "tracked content must stay protected"
        );
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        assert_eq!(
            executor.explain_preflight(&make_candidate(&artifact, 1, 1.0), None),
            Ok(())
        );
        assert_eq!(
            executor.explain_preflight(&make_candidate(&tracked, 1, 1.0), None),
            Err(SkipReason::ContainsGit)
        );
    }

    #[test]
    fn preflight_keeps_content_when_ancestor_git_evidence_is_broken() {
        let dir = scratch_dir();
        fs::write(
            dir.path().join(".git"),
            "gitdir: /missing/sbh-regression-gitdir\n",
        )
        .unwrap();
        let artifact = dir.path().join("target/debug/build");
        fs::create_dir_all(&artifact).unwrap();
        fs::write(artifact.join("generated.o"), "object bytes").unwrap();
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        assert_eq!(
            executor.explain_preflight(&make_candidate(&artifact, 1, 1.0), None),
            Err(SkipReason::ContainsGit)
        );
    }

    /// bd-o79d: an empty `.git` in a temp root kept everything below it.
    #[cfg(unix)]
    #[test]
    fn an_empty_git_directory_above_a_build_tree_does_not_keep_it() {
        type MakeMarker = fn(&Path);

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let build_tree = |root: &Path| {
            let artifact = root.join("job/target/debug/build");
            fs::create_dir_all(&artifact).unwrap();
            fs::write(artifact.join("generated.o"), "object bytes").unwrap();
            artifact
        };

        let dir = scratch_dir();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let artifact = build_tree(dir.path());
        let plan = executor.plan(vec![make_candidate(&artifact, 13, 0.95)]);
        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 1, "{report:?}");
        assert!(!artifact.exists());
        assert!(dir.path().join(".git").is_dir());

        // Anything else Git cannot read still keeps the tree.
        let unreadable: [(&str, MakeMarker); 6] = [
            ("an objects directory alone", |git| {
                fs::create_dir_all(git.join("objects")).unwrap();
            }),
            ("one hidden file", |git| {
                fs::create_dir(git).unwrap();
                fs::write(git.join(".keep"), "").unwrap();
            }),
            ("an index without HEAD", |git| {
                fs::create_dir(git).unwrap();
                fs::write(git.join("index"), "DIRC").unwrap();
            }),
            ("a dangling entry", |git| {
                fs::create_dir(git).unwrap();
                std::os::unix::fs::symlink("/missing/sbh-head", git.join("HEAD")).unwrap();
            }),
            ("an empty file", |git| fs::write(git, "").unwrap()),
            ("a link to an empty directory", |git| {
                let empty = git.with_file_name("empty");
                fs::create_dir(&empty).unwrap();
                std::os::unix::fs::symlink(&empty, git).unwrap();
            }),
        ];
        for (what, make) in unreadable {
            let dir = scratch_dir();
            make(&dir.path().join(".git"));
            let artifact = build_tree(dir.path());
            assert_eq!(
                executor.explain_preflight(&make_candidate(&artifact, 13, 0.95), None),
                Err(SkipReason::ContainsGit),
                "{what}"
            );
        }

        // A repository further up still answers for what it tracks.
        let dir = scratch_dir();
        let artifact = build_tree(dir.path());
        for arguments in [
            &["init", "--quiet"][..],
            &["add", "--force", "job/target/debug/build"][..],
        ] {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(arguments)
                .status()
                .unwrap();
            assert!(status.success(), "git {arguments:?}");
        }
        fs::create_dir(dir.path().join("job/.git")).unwrap();
        assert_eq!(
            executor.explain_preflight(&make_candidate(&artifact, 13, 0.95), None),
            Err(SkipReason::ContainsGit)
        );
    }

    #[test]
    fn looks_like_source_code_skips_unreadable_dir() {
        // Documented behavior: if read_dir fails, this returns false. This is
        // intentionally consistent with contains_cargo_manifest_without_artifact_markers
        // and is safe because remove_dir_all on the same unreadable dir will
        // also fail. A nonexistent path triggers the read_dir failure path.
        assert!(!looks_like_source_code(Path::new(
            "/__sbh_definitely_not_a_real_path_for_test"
        )));
    }

    // ──────────────────── artifact-basename carve-out ────────────────────

    #[test]
    fn obvious_build_artifact_basename_exact_matches() {
        // Each of these basenames represents a known disposable build/cache
        // directory and must be exempted from the broad source-tree refusal.
        // The bare `rch-target` / `rch_target` (with and without leading dot)
        // entries cover rch deployments that don't use per-job suffixes.
        for name in [
            "target",
            ".target",
            ".cargo-target",
            "node_modules",
            "__pycache__",
            ".pytest_cache",
            ".next",
            ".nuxt",
            ".turbo",
            ".parcel-cache",
            "dist",
            "build",
            ".venv",
            "venv",
            ".tox",
            ".rch-target",
            ".rch_target",
            "rch-target",
            "rch_target",
        ] {
            // Test that an arbitrary parent prefix doesn't affect basename matching.
            let p = PathBuf::from(format!("/data/projects/foo/{name}"));
            assert!(
                is_obvious_build_artifact_basename(&p),
                "expected `{name}` to be recognized as a build artifact"
            );
        }
    }

    #[test]
    fn obvious_build_artifact_basename_prefix_matches() {
        // Prefix matches cover per-job and per-config suffix patterns produced
        // by cargo and rch. Each prefix REQUIRES the separator (`-` or `_`)
        // before the suffix — see the negative tests below for the false
        // positives this guards against.
        for name in [
            "target-foo",
            "target-debug-build",
            "target_release",
            "target_my_special_build",
            ".rch-target-job-42",
            ".rch-target-vmi1149989-job-12345-67890-0",
            ".rch_target_job_999",
            "rch-target-something",
            "rch_target_my_project",
            ".cargo-target-rusticmill",
        ] {
            let p = PathBuf::from(format!("/Users/foo/projects/repo/{name}"));
            assert!(
                is_obvious_build_artifact_basename(&p),
                "expected `{name}` to be recognized as a build artifact"
            );
        }
    }

    #[test]
    fn obvious_build_artifact_basename_suffix_matches() {
        // Descriptive `CARGO_TARGET_DIR` names (`<prefix>-target` /
        // `<prefix>_target`) count when the directory carries cargo's root
        // markers: that keeps a stranded `/root/cass-ft-target` (241 GB)
        // reclaimable. Without them the name alone proves nothing (issue
        // #34: `invalid_target` / `ambient-target` evidence fixtures on ts2).
        let base = tempfile::tempdir().unwrap();
        for name in [
            "cass-ft-target",
            "cass_ft_target",
            "foo_target",
            "hfdt-release-target",
            "my-target",
            "my_target",
        ] {
            let p = base.path().join(name);
            fs::create_dir_all(&p).unwrap();
            assert!(
                !is_obvious_build_artifact_basename(&p),
                "`{name}` without cargo markers must not pass on its name"
            );
            fs::write(p.join(".rustc_info.json"), "{}").unwrap();
            assert!(
                is_obvious_build_artifact_basename(&p),
                "expected `{name}` with cargo markers to be a build artifact"
            );
        }
        // Inside a project root the floor refuses the evidence shapes outright.
        for path in [
            "/data/projects/hfdt-release-v0.3.15/publish-gates-v1/sanitizer-wrapper-controls-v1/invalid_target",
            "/data/projects/hfdt-fon4nq/baseline/ambient-target",
        ] {
            assert!(is_hardcoded_source_tree(Path::new(path)), "{path}");
            assert!(
                !is_hardcoded_source_tree_given(Path::new(path), true),
                "{path}"
            );
        }
    }

    #[test]
    fn obvious_build_artifact_basename_suffix_requires_nonempty_prefix() {
        // A bare separator-then-target has no descriptive prefix and must not
        // match; `target` itself is covered by the exact list, not the suffix.
        for name in ["-target", "_target"] {
            let p = PathBuf::from(format!("/data/projects/foo/{name}"));
            assert!(
                !is_obvious_build_artifact_basename(&p),
                "expected `{name}` (empty prefix) to NOT match the suffix rule"
            );
        }
    }

    #[test]
    fn obvious_build_artifact_basename_negatives() {
        // These should NOT match — operators must never see source-like names
        // exempted from the broad refusal.
        for name in [
            // Real source-tree subdirs
            "src",
            "lib",
            "tests",
            "bin",
            "docs",
            "examples",
            "benches",
            "scripts",
            "crates",
            // Real crate names (would have been deleted in the 2026-05-22 incident)
            "frankenterm-core",
            "frankenterm-alloc",
            "frankenterm-topo",
            "franken_node",
            // Confusables: similar names that don't match our list
            "targets",      // plural of `target` is not on the list
            "mytarget",     // ends with `target` but has no `-`/`_` separator
            "untargeted",   // contains `target` mid-string
            "nodemodules",  // missing underscore; only `node_modules` exact match
            "deno-modules", // similar shape to `node_modules`, but not in the list
            "project",      // singular form; not a build-artifact name
            "projects",     // singular dir name; not a build-artifact name
            // Sensitive root-owned dirs that the `/root` is_system_path carve-out
            // must NEVER treat as artifacts (these keep their hard protection).
            ".ssh",
            ".gnupg",
            ".rustup",
            ".cargo",
            ".config",
            ".local",
            // Top-level dirs that look ambiguous
            "tmp",
            "data",
            "var",
            // Regression: prefix-without-separator false positives. Each of
            // these starts with an artifact-name prefix but has no `-` or `_`
            // separator before the trailing characters, so it must NOT be
            // classified as a build artifact. Earlier versions of the prefix
            // check used `starts_with(".rch-target")` (no trailing `-`), which
            // matched `.rch-targetfoo` and exempted unrelated dirs from the
            // protection.
            "targetfoo",
            ".rch-targetfoo",
            "rch-targetfoo",
            "rch_targetfoo",
            ".cargo-targetfoo",
        ] {
            let p = PathBuf::from(format!("/data/projects/foo/{name}"));
            assert!(
                !is_obvious_build_artifact_basename(&p),
                "expected `{name}` to NOT be classified as a build artifact"
            );
        }
    }

    #[test]
    fn obvious_build_artifact_basename_handles_no_basename() {
        // Edge cases: root path, empty path. Neither has a meaningful basename
        // and should not be classified as an artifact.
        assert!(!is_obvious_build_artifact_basename(Path::new("/")));
        assert!(!is_obvious_build_artifact_basename(Path::new("")));
    }

    // ──────────────────── hybrid behavior (broad + carve-out) ────────────────────

    #[test]
    fn hardcoded_source_tree_allows_target_under_data_projects() {
        // The carve-out: `target/` and friends under /data/projects/ are now
        // allowed to be deleted. This is the wizard's primary use case.
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/target"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/node_modules"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/.next"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/__pycache__"
        )));
    }

    #[test]
    fn hardcoded_source_tree_allows_rch_targets_under_data_projects() {
        // The rch worker per-job target dirs under /data/projects/ are the
        // single largest disk hog in practice, so sbh must be able to clean
        // them up.
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/.rch-target-vmi1149989-job-29843600204366645-1779389660177931125-0"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/foo/rch-target-anything"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/foo/rch_target_something"
        )));
    }

    #[test]
    fn hardcoded_source_tree_allows_target_under_users_projects() {
        // Carve-out applies equally to /Users/<user>/projects/ on macOS.
        assert!(!is_hardcoded_source_tree(Path::new(
            "/Users/jemanuel/projects/sbh/target"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/Users/jemanuel/projects/sbh/node_modules"
        )));
    }

    #[test]
    fn hardcoded_source_tree_allows_target_under_home_projects() {
        // Carve-out applies equally to /home/<user>/projects/ on Linux.
        assert!(!is_hardcoded_source_tree(Path::new(
            "/home/ubuntu/projects/franken_node/target"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/home/ubuntu/projects/franken_node/.pytest_cache"
        )));
    }

    #[test]
    fn hardcoded_source_tree_allows_target_debug_and_release_under_projects() {
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/target/debug"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/target/release"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/target/doc"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/target/x86_64-unknown-linux-gnu"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/target/criterion"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/.mypy_cache"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/.astro"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/home/ubuntu/projects/franken_node/target/debug"
        )));
        assert!(!is_hardcoded_source_tree(Path::new(
            "/Users/jemanuel/projects/sbh/target/release"
        )));

        // Standalone debug/release or under non-artifact directories remain vetoed.
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/debug"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/src/debug"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/home/ubuntu/projects/franken_node/release"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/doc"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/x86_64-unknown-linux-gnu"
        )));
    }

    #[test]
    fn hardcoded_source_tree_still_vetoes_source_basenames_under_protected_root() {
        // The carve-out is narrow — anything NOT on the artifact list is
        // still vetoed. This protects against scorer misclassification.
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/src"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/docs"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node/legacy_code"
        )));
        // The actual carnage targets — synced source crate stubs.
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/frankenterm/crates/frankenterm-core"
        )));
        // The working tree root itself.
        assert!(is_hardcoded_source_tree(Path::new(
            "/data/projects/franken_node"
        )));
        // "projects always vetoed" also holds under /home/<user>/projects: a
        // non-artifact basename there is refused (this is the guarantee the
        // is_system_path unit test defers to, since /home is not a system path).
        assert!(is_hardcoded_source_tree(Path::new(
            "/home/alice/projects/foo"
        )));
        assert!(is_hardcoded_source_tree(Path::new(
            "/Users/alice/projects/foo"
        )));
    }

    #[test]
    fn hardcoded_source_tree_git_check_overrides_artifact_carveout() {
        // If a `.git` directory or anything inside it somehow ends up as a
        // candidate, the `.git` ancestor check must veto it regardless of
        // whether the basename happens to match an artifact pattern. (E.g.
        // a user-created `.git/target/` directory inside a real git repo.)
        assert!(is_hardcoded_source_tree(Path::new("/srv/code/.git/target")));
        // Even though `target` is an artifact name, the `.git` ancestor
        // wins.
        assert!(is_hardcoded_source_tree(Path::new(
            "/srv/code/.git/objects/pack/target"
        )));
    }

    // ──────────────── Go cache (read-only) reclaim ────────────────

    fn go_cache_classification() -> ArtifactClassification {
        ArtifactClassification {
            pattern_name: Cow::Borrowed("opaque-go-mod-cache"),
            category: ArtifactCategory::GoCache,
            name_confidence: 0.93,
            structural_confidence: 1.0,
            combined_confidence: 0.93,
        }
    }

    #[test]
    fn force_remove_gate_selects_only_readonly_caches() {
        assert!(classification_allows_force_remove(
            &go_cache_classification()
        ));
        // cargo registry/home caches are also read-only & regenerable.
        let cargo = ArtifactClassification {
            pattern_name: Cow::Borrowed("opaque-cargo-cache"),
            category: ArtifactCategory::CacheDir,
            name_confidence: 0.92,
            structural_confidence: 1.0,
            combined_confidence: 0.92,
        };
        assert!(classification_allows_force_remove(&cargo));
        // A plain rust target is removed conservatively (writable anyway).
        let target = ArtifactClassification {
            pattern_name: Cow::Borrowed("cargo-target"),
            category: ArtifactCategory::RustTarget,
            name_confidence: 0.9,
            structural_confidence: 0.9,
            combined_confidence: 0.9,
        };
        assert!(!classification_allows_force_remove(&target));
    }

    #[cfg(unix)]
    #[test]
    fn confined_removal_defeats_readonly_module_cache_tree() {
        use std::os::unix::fs::PermissionsExt;

        let dir = scratch_dir();
        let root = dir.path().join("gomodcache");
        // Mimic GOMODCACHE: a module dir (0555) holding a 0444 go.mod + .go.
        let module = root.join("github.com").join("foo").join("bar@v1.2.3");
        fs::create_dir_all(&module).unwrap();
        fs::write(module.join("go.mod"), "module bar\n").unwrap();
        fs::write(module.join("lib.go"), "package bar\n").unwrap();
        // Lock down files first, then the directories (innermost last).
        fs::set_permissions(module.join("go.mod"), fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(module.join("lib.go"), fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&module, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(module.parent().unwrap(), fs::Permissions::from_mode(0o555)).unwrap();

        // Sanity (non-root only): the plain variant cannot remove this tree.
        // Root bypasses mode bits, so skip the negative assertion there.
        if crate::platform::running_as_root() {
            eprintln!(
                "SKIP: running as root (confined_removal_defeats_readonly_module_cache_tree: negative half only)"
            );
        } else {
            assert!(
                fs::remove_dir_all(&root).is_err(),
                "plain remove_dir_all should fail on a 0555 module dir"
            );
            assert!(root.exists());
        }

        // Only verified directory handles gain the permission needed to unlink.
        quarantine::remove_direct(&root, &fs::symlink_metadata(&root).unwrap(), true)
            .expect("confined cache removal should defeat read-only directory bits");
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn go_cache_candidate_is_not_vetoed_as_source_despite_go_mod() {
        // A real GOMODCACHE root holds module source (go.mod, *.go) BELOW
        // its root, which the source veto must not treat as a source tree.
        let dir = scratch_dir();

        // Positive case: a structurally verified module cache deletes.
        let go_dir = dir.path().join("gomodcache");
        fs::create_dir_all(go_dir.join("cache/download/example.com/m/@v")).unwrap();
        let module = go_dir.join("example.com/m@v1.0.0");
        fs::create_dir_all(&module).unwrap();
        fs::write(module.join("go.mod"), "module m\n").unwrap();
        fs::write(module.join("lib.go"), "package m\n").unwrap();
        let mut go_candidate = make_candidate(&go_dir, 4096, 0.93);
        go_candidate.classification = go_cache_classification();

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: false,
                ..Default::default()
            },
            None,
        );
        let report = executor.execute(&executor.plan(vec![go_candidate]), None);
        assert_eq!(
            report.items_deleted, 1,
            "go cache must not be source-vetoed"
        );
        assert!(!go_dir.exists());

        // A GoCache label on a directory with go.mod AT its root is not a
        // module cache: the label grants no exemption (source stays put).
        let labeled = dir.path().join("m@v1.0.0");
        fs::create_dir_all(&labeled).unwrap();
        fs::write(labeled.join("go.mod"), "module m\n").unwrap();
        fs::write(labeled.join("lib.go"), "package m\n").unwrap();
        let mut labeled_candidate = make_candidate(&labeled, 4096, 0.93);
        labeled_candidate.classification = go_cache_classification();
        let report = executor.execute(&executor.plan(vec![labeled_candidate]), None);
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert!(labeled.join("go.mod").exists());

        // Control: same shape, non-GoCache category → vetoed as source.
        let src_dir = dir.path().join("real_src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("go.mod"), "module m\n").unwrap();
        fs::write(src_dir.join("lib.go"), "package m\n").unwrap();
        let src_candidate = make_candidate(&src_dir, 4096, 0.93); // RustTarget by default
        let report = executor.execute(&executor.plan(vec![src_candidate]), None);
        assert_eq!(report.items_deleted, 0, "real source must stay vetoed");
        assert_eq!(report.items_skipped, 1);
        assert!(src_dir.exists());
    }

    #[test]
    fn incomplete_open_files_scan_vetoes_batch_and_records_skip_reason() {
        let dir = scratch_dir();
        let target_dir = dir.path().join("target");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("artifact.bin"), b"artifact data").unwrap();

        let candidate = make_candidate(&target_dir, 1024, 0.95);
        let mock_platform =
            Arc::new(crate::platform::pal::MockPlatform::healthy().with_open_files_complete(false));

        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                dry_run: false,
                ..Default::default()
            },
            None,
        )
        .with_platform(mock_platform);

        let plan = executor.plan(vec![candidate]);
        let report = executor.execute(&plan, None);

        // Entire batch must be vetoed / skipped safely. An abort is a skip,
        // not a deletion failure (it must not feed the failure alarm), and
        // the candidate is not backed off for the host's load.
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.items_failed, 0);
        assert!(report.errors.is_empty());
        assert!(report.backoff_candidates.is_empty());
        assert_eq!(
            report.skipped_by_reason.get("open_scan_incomplete"),
            Some(&1),
            "candidate must be attributed to SkipReason::OpenScanIncomplete"
        );
        assert!(target_dir.exists(), "candidate must not be deleted");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_sweep_reuse_only_vetoes_all_positively_observed_candidates() {
        let dir = scratch_dir();
        let held = dir.path().join("held/target");
        let idle = dir.path().join("idle/target");
        fs::create_dir_all(&held).unwrap();
        fs::create_dir_all(&idle).unwrap();
        let artifact = held.join("existing.o");
        fs::write(&artifact, b"object").unwrap();
        let sweep = OpenSweep {
            started: Instant::now(),
            targets: Arc::new(vec![artifact]),
        };

        let vetoes = cached_open_vetoes(&sweep, std::slice::from_ref(&held)).unwrap();
        assert!(walker::is_path_open_by_ancestor(&held, &vetoes));
        assert!(
            cached_open_vetoes(&sweep, &[held.clone(), idle]).is_none(),
            "one positive veto cannot authorize another candidate from cached absence"
        );
        let empty = OpenSweep {
            started: Instant::now(),
            targets: Arc::new(Vec::new()),
        };
        assert!(cached_open_vetoes(&empty, std::slice::from_ref(&held)).is_none());
        let expired = OpenSweep {
            started: Instant::now().checked_sub(OPEN_SWEEP_REUSE_WINDOW).unwrap(),
            targets: sweep.targets,
        };
        assert!(cached_open_vetoes(&expired, std::slice::from_ref(&held)).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cached_open_veto_survives_a_parent_alias_change() {
        use std::os::unix::fs::symlink;

        let dir = scratch_dir();
        let original = dir.path().join("original");
        let replacement = dir.path().join("replacement");
        fs::create_dir_all(original.join("target")).unwrap();
        fs::create_dir_all(replacement.join("target")).unwrap();
        let artifact = original.join("target/existing.o");
        fs::write(&artifact, b"object").unwrap();
        let alias = dir.path().join("alias");
        symlink(&original, &alias).unwrap();
        let candidate = alias.join("target");
        let sweep = OpenSweep {
            started: Instant::now(),
            targets: Arc::new(vec![artifact]),
        };
        let vetoes = cached_open_vetoes(&sweep, std::slice::from_ref(&candidate)).unwrap();

        fs::rename(&alias, dir.path().join("old-alias")).unwrap();
        symlink(&replacement, &alias).unwrap();
        assert!(
            walker::is_path_open_by_ancestor(&candidate, &vetoes),
            "a reused positive remains a veto under the original candidate spelling"
        );
    }

    /// Reopening existing output leaves the candidate root's mtime alone.
    /// An earlier empty snapshot must not authorize deleting that live output.
    #[cfg(target_os = "linux")]
    #[test]
    fn reopening_an_existing_file_after_a_sweep_blocks_deletion() {
        let dir = scratch_dir();
        let target = dir.path().join("target");
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        let artifact = target.join("debug/deps/existing.o");
        fs::write(&artifact, b"live object").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(60);
        fs::File::open(&target)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(old))
            .unwrap();
        let root_mtime = fs::symlink_metadata(&target).unwrap().modified().unwrap();

        // Seed the completed, empty observation from before the reopen. This
        // makes the unsafe cached-negative branch reproducible without
        // depending on a preceding host-wide sweep's process visibility.
        *LAST_OPEN_SWEEP.lock().unwrap() = Some(OpenSweep {
            started: Instant::now(),
            targets: Arc::new(Vec::new()),
        });
        let handle = fs::File::open(&artifact).unwrap();
        assert_eq!(
            fs::symlink_metadata(&target).unwrap().modified().unwrap(),
            root_mtime
        );
        let (observed, complete) = open_paths_for_batch(std::slice::from_ref(&target), &|| true);
        assert!(
            !complete || walker::is_path_open_by_ancestor(&artifact, &observed),
            "a completed observation must include the reopened descriptor, not reuse its earlier absence"
        );
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                require_identity: true,
                ..Default::default()
            },
            None,
        );
        let plan = executor.plan(vec![make_identity_candidate(&target, 11, 0.95)]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0, "{report:?}");
        assert!(
            report.skipped_by_reason.contains_key("file_open")
                || report
                    .skipped_by_reason
                    .contains_key("open_scan_incomplete"),
            "a fresh scan must observe the open descriptor or refuse incomplete evidence: {report:?}"
        );
        assert_eq!(fs::read(&artifact).unwrap(), b"live object");
        drop(handle);
    }

    /// A file created and opened after a previous batch's sweep still vetoes
    /// deletion. Earlier absence cannot authorize a subsequent batch.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_opened_after_the_last_sweep_still_blocks_deletion() {
        let dir = scratch_dir();
        let first = dir.path().join("first").join("target");
        let second = dir.path().join("second").join("target");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::write(first.join("a.o"), b"object").unwrap();
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                dry_run: false,
                ..Default::default()
            },
            None,
        );

        // Batch 1 takes (or reuses) a sweep and deletes `first`.
        let report = executor.execute(&executor.plan(vec![make_candidate(&first, 6, 0.95)]), None);
        if report
            .skipped_by_reason
            .contains_key("open_scan_incomplete")
        {
            // A user who cannot read other users' processes never gets a
            // complete sweep, so every batch is held: nothing to prove here.
            eprintln!("skipped: this user cannot see every process");
            return;
        }
        assert_eq!(report.items_deleted, 1, "{report:?}");

        // A build starts in `second` after that sweep: a new file is held
        // open by this process. This covers creating output as well as the
        // existing-file reopen regression above.
        let live = second.join("build.lock");
        let mut handle = fs::File::create(&live).unwrap();
        std::io::Write::write_all(&mut handle, b"lock").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        let marker = second.join("started");
        fs::write(&marker, b"").unwrap();
        fs::remove_file(&marker).unwrap();
        let (visible, _) = walker::collect_open_path_ancestors(std::slice::from_ref(&second));
        if !visible.contains(&live) {
            // /proc hides our own fds here (hidepid, containers): nothing to prove.
            drop(handle);
            return;
        }

        let report = executor.execute(&executor.plan(vec![make_candidate(&second, 4, 0.95)]), None);
        assert_eq!(report.items_deleted, 0, "{report:?}");
        assert_eq!(
            report.skipped_by_reason.get("file_open"),
            Some(&1),
            "{report:?}"
        );
        assert!(second.exists());
        drop(handle);
    }

    struct LateReferenceState {
        artifact: PathBuf,
        held: parking_lot::Mutex<Option<fs::File>>,
        incomplete: AtomicBool,
        probes: AtomicUsize,
        incomplete_probes: AtomicUsize,
        executable_probes: AtomicUsize,
        mapping_probes: AtomicUsize,
    }

    impl LateReferenceState {
        fn reopen(&self) {
            *self.held.lock() = Some(fs::File::open(&self.artifact).unwrap());
        }
    }

    /// Supply deterministic process evidence while hooks open a real, existing
    /// descendant. Native collector behavior is covered by the reopen tests
    /// above; these tests isolate when the executor renews that evidence.
    struct LateReferencePlatform {
        inner: MockPlatform,
        state: Arc<LateReferenceState>,
        before_probe: Option<Box<dyn Fn(usize) + Send + Sync>>,
    }

    impl LateReferencePlatform {
        fn on_probe(mut self, callback: impl Fn(usize) + Send + Sync + 'static) -> Self {
            self.before_probe = Some(Box::new(callback));
            self
        }
    }

    impl Platform for LateReferencePlatform {
        fn fs_stats(&self, path: &Path) -> Result<FsStats> {
            self.inner.fs_stats(path)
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

        fn process_list(&self) -> Result<Vec<ProcessInfo>> {
            self.inner.process_list()
        }

        fn open_files_under(&self, path: &Path) -> Result<OpenFilesResult> {
            let probe = self.state.probes.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(callback) = &self.before_probe {
                callback(probe);
            }
            let files = if self.state.held.lock().is_some() && self.state.artifact.starts_with(path)
            {
                vec![OpenFile {
                    pid: 42,
                    path: self.state.artifact.clone(),
                    fd: None,
                    kind: OpenFileKind::Regular,
                    mode: OpenFileMode::Read,
                }]
            } else {
                Vec::new()
            };
            Ok(if self.state.incomplete.load(Ordering::SeqCst) {
                self.state.incomplete_probes.fetch_add(1, Ordering::SeqCst);
                OpenFilesResult::incomplete(files)
            } else {
                OpenFilesResult::complete(files)
            })
        }

        fn executables_under(&self, path: &Path) -> Result<ExecutablesResult> {
            self.state.executable_probes.fetch_add(1, Ordering::SeqCst);
            self.inner.executables_under(path)
        }

        fn mmap_regions_under_fresh(&self, path: &Path) -> Result<Vec<MappedRegion>> {
            self.state.mapping_probes.fetch_add(1, Ordering::SeqCst);
            self.inner.mmap_regions_under_fresh(path)
        }
    }

    fn late_reference_fixture() -> (tempfile::TempDir, CandidacyScore, LateReferencePlatform) {
        let dir = scratch_dir();
        let target = dir.path().join("target");
        let artifact = target.join("debug/deps/existing.o");
        fs::create_dir_all(artifact.parent().unwrap()).unwrap();
        fs::write(&artifact, b"retain live artifact").unwrap();
        let candidate = make_identity_candidate(&target, 20, 0.95);
        let platform = LateReferencePlatform {
            inner: MockPlatform::healthy(),
            state: Arc::new(LateReferenceState {
                artifact: fs::canonicalize(artifact).unwrap(),
                held: parking_lot::Mutex::new(None),
                incomplete: AtomicBool::new(false),
                probes: AtomicUsize::new(0),
                incomplete_probes: AtomicUsize::new(0),
                executable_probes: AtomicUsize::new(0),
                mapping_probes: AtomicUsize::new(0),
            }),
            before_probe: None,
        };
        (dir, candidate, platform)
    }

    fn assert_late_reference_retained(
        candidate: &CandidacyScore,
        state: &LateReferenceState,
        root_mtime: std::time::SystemTime,
    ) {
        assert_eq!(fs::read(&state.artifact).unwrap(), b"retain live artifact");
        assert_eq!(
            walker::identity_for_path(&candidate.path, false).ok(),
            candidate.identity,
        );
        assert_eq!(
            fs::symlink_metadata(&candidate.path)
                .unwrap()
                .modified()
                .unwrap(),
            root_mtime,
            "reopening a descendant must not rely on a root mtime change",
        );
    }

    #[test]
    fn mutation_reference_renewal_after_authorization_preserves_descendants() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for incomplete in [false, true] {
                let (dir, candidate, platform) = late_reference_fixture();
                let state = Arc::clone(&platform.state);
                let root_mtime = fs::symlink_metadata(&candidate.path)
                    .unwrap()
                    .modified()
                    .unwrap();
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        check_open_files: true,
                        require_identity: true,
                        mode,
                        quarantine_roots: vec![dir.path().to_path_buf()],
                        ..offline_config()
                    },
                    None,
                )
                .with_platform(Arc::new(platform));
                let authorizations = std::cell::Cell::new(0);
                let report = executor.execute_with_guard(
                    &executor.plan(vec![candidate.clone()]),
                    None,
                    Some(&|_| {
                        authorizations.set(authorizations.get() + 1);
                        if authorizations.get() > 1 {
                            if incomplete {
                                state.incomplete.store(true, Ordering::SeqCst);
                            } else {
                                state.reopen();
                            }
                        }
                        Ok(())
                    }),
                );
                let reason = if incomplete {
                    "open_scan_incomplete"
                } else {
                    "file_open"
                };
                assert!(authorizations.get() > 1);
                assert_eq!(report.skipped_by_reason.get(reason), Some(&1), "{report:?}");
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_quarantined, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_quarantined, 0);
                assert!(report.errors.is_empty());
                if incomplete {
                    assert!(report.backoff_candidates.is_empty());
                }
                assert!(!QuarantineStore::under(dir.path()).root().exists());
                assert_late_reference_retained(&candidate, &state, root_mtime);
            }
        }
    }

    /// bd-pfh7: `sbh emergency` freed nothing because one process ended while
    /// it looked, and a one-off command has no later pass.
    #[test]
    fn a_batch_looks_again_after_an_incomplete_look_at_open_files() {
        for (spoiled, reopens, deleted, reason) in [
            (REFERENCE_LOOKS - 1, false, 1, None),
            (REFERENCE_LOOKS, false, 0, Some("open_scan_incomplete")),
            // What a later look finds counts like what the first one finds.
            (1, true, 0, Some("file_open")),
        ] {
            let (_dir, candidate, platform) = late_reference_fixture();
            let state = Arc::clone(&platform.state);
            let process = Arc::clone(&state);
            let platform = platform.on_probe(move |probe| {
                process.incomplete.store(probe <= spoiled, Ordering::SeqCst);
                if reopens && probe > spoiled {
                    process.reopen();
                }
            });
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: true,
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(platform));
            let report = executor.execute(&executor.plan(vec![candidate.clone()]), None);
            assert_eq!(report.items_deleted, deleted, "{report:?}");
            assert_eq!(candidate.path.exists(), deleted == 0);
            if let Some(reason) = reason {
                assert_eq!(report.skipped_by_reason.get(reason), Some(&1), "{report:?}");
            }
            assert_eq!(state.incomplete_probes.load(Ordering::SeqCst), spoiled);
        }
    }

    #[test]
    fn mutation_reference_renewal_rechecks_the_checked_entry() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let (dir, candidate, platform) = late_reference_fixture();
            let state = Arc::clone(&platform.state);
            let reopened = Arc::clone(&state);
            let platform = platform.on_probe(move |probe| {
                if probe > 1 {
                    reopened.reopen();
                }
            });
            let root_mtime = fs::symlink_metadata(&candidate.path)
                .unwrap()
                .modified()
                .unwrap();
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: true,
                    require_identity: true,
                    mode,
                    quarantine_roots: vec![dir.path().to_path_buf()],
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(platform));
            let error = executor
                .delete_candidate_checked(&candidate, Some(&HashSet::new()))
                .unwrap_err();
            assert!(matches!(error, SbhError::SafetyVeto { reason, .. }
                if reason == SkipReason::FileOpen.explanation()));
            assert_late_reference_retained(&candidate, &state, root_mtime);
            assert!(!QuarantineStore::under(dir.path()).root().exists());
        }
    }

    #[test]
    fn mutation_reference_renewal_cancels_receipts_after_descendants_reopen() {
        for checked in [false, true] {
            let (_dir, candidate, platform) = late_reference_fixture();
            let state = Arc::clone(&platform.state);
            let reopened = Arc::clone(&state);
            let root_mtime = fs::symlink_metadata(&candidate.path)
                .unwrap()
                .modified()
                .unwrap();
            let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
            let captured = Arc::clone(&events);
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: true,
                    require_identity: true,
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(platform))
            .with_unlink_receipt(move |_, _, id, outcome| {
                let phase = match outcome {
                    UnlinkReceiptOutcome::Attempt => {
                        reopened.reopen();
                        "attempted"
                    }
                    UnlinkReceiptOutcome::Cancelled(SkipReason::FileOpen) => "cancelled",
                    other => panic!("a reopened descendant must cancel the attempt: {other:?}"),
                };
                captured.lock().push((id.to_owned(), phase));
            });
            if checked {
                assert!(matches!(
                    executor.delete_candidate_checked(&candidate, Some(&HashSet::new())),
                    Err(SbhError::SafetyVeto { reason, .. })
                        if reason == SkipReason::FileOpen.explanation(),
                ));
            } else {
                let report = executor.execute(&executor.plan(vec![candidate.clone()]), None);
                assert_eq!(
                    report.skipped_by_reason.get("file_open"),
                    Some(&1),
                    "{report:?}"
                );
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.bytes_freed, 0);
            }
            let events = events.lock();
            assert_eq!(events.len(), 2);
            assert_eq!(events[0].1, "attempted");
            assert_eq!(events[1].1, "cancelled");
            assert_eq!(events[0].0, events[1].0);
            assert_late_reference_retained(&candidate, &state, root_mtime);
        }
    }

    #[test]
    fn mutation_reference_renewal_after_quarantine_preparation_retains_source() {
        let (dir, candidate, platform) = late_reference_fixture();
        let state = Arc::clone(&platform.state);
        let reopened = Arc::clone(&state);
        let root_mtime = fs::symlink_metadata(&candidate.path)
            .unwrap()
            .modified()
            .unwrap();
        let store = QuarantineStore::under(dir.path());
        let id = crate::scanner::decision_record::stable_decision_id(
            &candidate.path,
            candidate.identity,
            candidate.size_bytes,
        );
        let pending = store.root().join(format!("{id}.pending"));
        let prepared_seen = Arc::new(AtomicBool::new(false));
        let prepared = Arc::clone(&prepared_seen);
        let during_preparation = pending.clone();
        let platform = platform.on_probe(move |_| {
            if during_preparation.is_file() {
                prepared.store(true, Ordering::SeqCst);
                reopened.reopen();
            }
        });
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                require_identity: true,
                mode: DeletionMode::Quarantine,
                quarantine_roots: vec![dir.path().to_path_buf()],
                ..offline_config()
            },
            None,
        )
        .with_platform(Arc::new(platform));
        let report = executor.execute(&executor.plan(vec![candidate.clone()]), None);
        assert!(prepared_seen.load(Ordering::SeqCst));
        assert_eq!(
            report.skipped_by_reason.get("file_open"),
            Some(&1),
            "{report:?}"
        );
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.quarantine_unavailable, 0);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_quarantined, 0);
        assert!(report.errors.is_empty());
        assert!(store.records().unwrap().is_empty());
        assert!(!pending.exists());
        assert_late_reference_retained(&candidate, &state, root_mtime);
    }

    #[test]
    fn mutation_authority_renewal_after_native_observation_preserves_source() {
        for (mode, phase) in [
            (DeletionMode::Unlink, "boundary"),
            (DeletionMode::Quarantine, "boundary"),
            (DeletionMode::Unlink, "receipt"),
            (DeletionMode::Quarantine, "quarantine"),
        ] {
            for reason in [
                SkipReason::PolicyChanged,
                SkipReason::ShuttingDown,
                SkipReason::TargetFreeReached,
            ] {
                assert_authority_withdrawn_during_reference_probe(mode, phase, reason);
            }
        }
    }

    fn assert_authority_withdrawn_during_reference_probe(
        mode: DeletionMode,
        phase: &'static str,
        reason: SkipReason,
    ) {
        let (dir, candidate, platform) = late_reference_fixture();
        let state = Arc::clone(&platform.state);
        let root_mtime = fs::metadata(&candidate.path).unwrap().modified().unwrap();
        let store = QuarantineStore::under(dir.path());
        let id = crate::scanner::decision_record::stable_decision_id(
            &candidate.path,
            candidate.identity,
            candidate.size_bytes,
        );
        let pending = store.root().join(format!("{id}.pending"));
        let revoked = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&revoked);
        let attempted = Arc::new(AtomicBool::new(false));
        let attempted_probe = Arc::clone(&attempted);
        let platform = platform.on_probe(move |probe| {
            let at_boundary = match phase {
                "receipt" => attempted_probe.load(Ordering::SeqCst),
                "quarantine" => pending.is_file(),
                _ => probe > 1,
            };
            if at_boundary {
                observed.store(true, Ordering::SeqCst);
            }
        });
        let mut executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                require_identity: true,
                mode,
                quarantine_roots: vec![dir.path().to_path_buf()],
                ..offline_config()
            },
            None,
        )
        .with_platform(Arc::new(platform));
        let receipts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        if phase == "receipt" {
            let captured = Arc::clone(&receipts);
            executor = executor.with_unlink_receipt(move |_, _, id, outcome| {
                let event = match outcome {
                    UnlinkReceiptOutcome::Attempt => {
                        attempted.store(true, Ordering::SeqCst);
                        "attempted"
                    }
                    UnlinkReceiptOutcome::Cancelled(actual) if actual == reason => "cancelled",
                    other => panic!("revoked authority must cancel the attempt: {other:?}"),
                };
                captured.lock().push((id.to_owned(), event));
            });
        }
        let skip = |_: &Path| {
            (reason != SkipReason::PolicyChanged && revoked.load(Ordering::SeqCst))
                .then_some(reason)
        };
        let authorize = |_: &CandidacyScore| {
            if reason == SkipReason::PolicyChanged && revoked.load(Ordering::SeqCst) {
                Err(reason)
            } else {
                Ok(())
            }
        };
        let report = executor.execute_with_guard(
            &executor.plan(vec![candidate.clone()]),
            Some(&skip),
            Some(&authorize),
        );
        assert!(revoked.load(Ordering::SeqCst), "{mode:?}/{phase}");
        assert_eq!(
            report.skipped_by_reason.get(reason.as_str()),
            Some(&1),
            "{report:?}"
        );
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.quarantine_unavailable, 0);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_quarantined, 0);
        assert!(report.backoff_candidates.is_empty());
        assert!(store.records().unwrap().is_empty());
        assert_late_reference_retained(&candidate, &state, root_mtime);
        if phase == "receipt" {
            let receipts = receipts.lock();
            assert_eq!(receipts.len(), 2);
            assert_eq!(receipts[0].1, "attempted");
            assert_eq!(receipts[1].1, "cancelled");
            assert_eq!(receipts[0].0, receipts[1].0);
        }
    }

    #[test]
    fn mutation_authority_renewal_skips_native_work_for_initial_refusals() {
        for include_live_candidate in [false, true] {
            let (dir, candidate, platform) = late_reference_fixture();
            let state = Arc::clone(&platform.state);
            state.incomplete.store(true, Ordering::SeqCst);
            let plan = late_coverage_plan(dir.path(), candidate, DeletionMode::Unlink);
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: true,
                    require_identity: true,
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(platform));
            let skip = |path: &Path| {
                if include_live_candidate && path == plan.candidates[2].path {
                    None
                } else {
                    Some(SkipReason::TargetFreeReached)
                }
            };
            let report = executor.execute(&plan, Some(&skip));
            assert_eq!(report.items_skipped, 4, "{report:?}");
            assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
            assert_eq!(
                report.skipped_by_reason.get("target_free_reached"),
                Some(&if include_live_candidate { 2 } else { 3 }),
            );
            assert_eq!(
                report
                    .skipped_by_reason
                    .get("open_scan_incomplete")
                    .copied()
                    .unwrap_or(0),
                usize::from(include_live_candidate),
            );
            assert_eq!(
                state.probes.load(Ordering::SeqCst),
                if include_live_candidate {
                    REFERENCE_LOOKS
                } else {
                    0
                },
            );
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(
                report.backoff_candidates.len(),
                1,
                "only the hard veto backs off"
            );
            assert!(
                plan.candidates
                    .iter()
                    .all(|candidate| candidate.path.is_dir())
            );
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mutation_reference_budget_counts_complete_surveys_across_the_requested_batch() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for confirmed in [false, true] {
                let (dir, candidate, platform) = late_reference_fixture();
                let state = Arc::clone(&platform.state);
                let elapsed_seconds = Arc::new(AtomicUsize::new(0));
                let elapsed_probe = Arc::clone(&elapsed_seconds);
                let platform = platform.on_probe(move |_| {
                    // Charge a complete native observation without making the
                    // test depend on scheduler speed or sleeping processes.
                    elapsed_probe.fetch_add(1, Ordering::SeqCst);
                });
                let plan = late_coverage_plan(dir.path(), candidate, mode);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        max_batch_size: usize::MAX,
                        circuit_breaker_threshold: u32::MAX,
                        check_open_files: true,
                        require_identity: true,
                        mode,
                        quarantine_roots: vec![dir.path().to_path_buf()],
                        ..offline_config()
                    },
                    None,
                )
                .with_platform(Arc::new(platform));
                let successful_surveys = if mode == DeletionMode::Quarantine {
                    3
                } else {
                    2
                };
                let mut budget =
                    ReferenceBudget::new(Duration::from_millis(successful_surveys * 1000 + 500));
                let epoch = Instant::now();
                let elapsed_clock = Arc::clone(&elapsed_seconds);
                budget.now = Box::new(move || {
                    epoch
                        + Duration::from_secs(
                            u64::try_from(elapsed_clock.load(Ordering::SeqCst)).unwrap(),
                        )
                });
                let mut prompts = 0;
                let report = if confirmed {
                    executor
                        .execute_confirmed_with_budget(
                            &plan,
                            None,
                            |_, _| {
                                prompts += 1;
                                // Human think time lies outside observations
                                // and must not exhaust a fresh safety survey.
                                elapsed_seconds.fetch_add(1000, Ordering::SeqCst);
                                Ok::<_, ()>(DeletionConfirmation::Accept)
                            },
                            &budget,
                        )
                        .unwrap()
                } else {
                    executor.execute_with_budget(
                        &plan,
                        None,
                        None,
                        None,
                        None,
                        &budget,
                        &BatchRecovery::default(),
                    )
                };
                assert_eq!(report.items_deleted, 1, "{mode:?}/{confirmed}: {report:?}");
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.items_skipped, 3);
                assert_eq!(
                    report.skipped_by_reason.get("open_scan_incomplete"),
                    Some(&2)
                );
                assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
                assert_eq!(report.backoff_candidates.len(), 1);
                assert!(!report.circuit_breaker_tripped);
                assert_eq!(state.incomplete_probes.load(Ordering::SeqCst), 0);
                assert_eq!(
                    state.probes.load(Ordering::SeqCst),
                    usize::try_from(successful_surveys + 1).unwrap(),
                );
                assert!(budget.remaining.get().is_zero());
                assert!(!plan.candidates[0].path.exists());
                assert!(
                    plan.candidates[1..]
                        .iter()
                        .all(|candidate| candidate.path.is_dir())
                );
                if mode == DeletionMode::Quarantine {
                    assert_eq!(report.items_quarantined, 1);
                    assert_eq!(report.bytes_quarantined, 20);
                    assert_eq!(report.bytes_freed, 0);
                    assert_eq!(
                        QuarantineStore::under(dir.path()).records().unwrap().len(),
                        1
                    );
                } else {
                    assert_eq!(report.bytes_freed, 20);
                    assert_eq!(report.items_quarantined, 0);
                }
                if confirmed {
                    assert_eq!(prompts, 2, "budget exhaustion stops later prompts");
                }
            }
        }
    }

    #[test]
    fn mutation_reference_budget_never_starts_native_work_without_an_allowance() {
        let (_dir, candidate, platform) = late_reference_fixture();
        let state = Arc::clone(&platform.state);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                reference_time_budget: Duration::ZERO,
                ..offline_config()
            },
            None,
        )
        .with_platform(Arc::new(platform));
        let report = executor.execute(&executor.plan(vec![candidate.clone()]), None);
        assert_eq!(
            report.skipped_by_reason.get("open_scan_incomplete"),
            Some(&1)
        );
        assert_eq!(state.probes.load(Ordering::SeqCst), 0);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.bytes_freed, 0);
        assert!(report.backoff_candidates.is_empty());
        assert!(candidate.path.is_dir());
    }

    fn await_reference_worker(gate: &ReferenceGate) {
        let Some(survey) = gate.active.lock().upgrade() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_mins(1);
        while !survey.completed.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "released native worker did not finish"
            );
            std::thread::yield_now();
        }
    }

    #[test]
    fn mutation_reference_wait_timeout_retains_worker_and_discards_late_result() {
        let gate = Arc::new(ReferenceGate::default());
        let (release, blocked) = mpsc::sync_channel(1);
        let entered = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&entered);
        let returned = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&returned);
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = gate.collect(deadline, None, move |_| {
            observed.store(true, Ordering::SeqCst);
            // A native call may return a complete observation after its
            // caller has already timed out. That success has no authority.
            let _ = blocked.recv_timeout(Duration::from_mins(1));
            ended.store(true, Ordering::SeqCst);
            (HashSet::from([PathBuf::from("/old-result")]), true)
        });
        assert_eq!(result, Err(SkipReason::OpenScanIncomplete));
        assert!(entered.load(Ordering::SeqCst));
        assert!(
            !returned.load(Ordering::SeqCst),
            "the deadline waited for the native call"
        );
        let next = gate.collect(Instant::now() + Duration::from_secs(5), None, |_| {
            panic!("a cancelled native call must retain its worker slot")
        });
        assert_eq!(next, Err(SkipReason::OpenScanIncomplete));
        release.send(()).unwrap();
        await_reference_worker(&gate);
        let (paths, complete) = gate
            .collect(Instant::now() + Duration::from_secs(5), None, |_| {
                (HashSet::from([PathBuf::from("/new-result")]), true)
            })
            .unwrap();
        assert!(complete);
        assert_eq!(paths, HashSet::from([PathBuf::from("/new-result")]));
    }

    #[test]
    fn mutation_reference_wait_observes_stop_at_each_mutation_boundary() {
        for (mode, phase) in [
            (DeletionMode::Unlink, "admission"),
            (DeletionMode::Unlink, "boundary"),
            (DeletionMode::Unlink, "receipt"),
            (DeletionMode::Quarantine, "boundary"),
            (DeletionMode::Quarantine, "quarantine"),
        ] {
            for reason in [SkipReason::ShuttingDown, SkipReason::TargetFreeReached] {
                assert_native_wait_cancellation(mode, phase, reason);
            }
        }
    }

    #[allow(clippy::too_many_lines)] // one blocked native operation through each real mutation route
    fn assert_native_wait_cancellation(
        mode: DeletionMode,
        phase: &'static str,
        reason: SkipReason,
    ) {
        let (dir, candidate, platform) = late_reference_fixture();
        let state = Arc::clone(&platform.state);
        let root_mtime = fs::metadata(&candidate.path).unwrap().modified().unwrap();
        let store = QuarantineStore::under(dir.path());
        let id = crate::scanner::decision_record::stable_decision_id(
            &candidate.path,
            candidate.identity,
            candidate.size_bytes,
        );
        let pending = store.root().join(format!("{id}.pending"));
        let entered = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&entered);
        let returned = Arc::new(AtomicBool::new(false));
        let ended = Arc::clone(&returned);
        let attempted = Arc::new(AtomicBool::new(false));
        let receipt_seen = Arc::clone(&attempted);
        let (release, blocked) = mpsc::sync_channel(1);
        let blocked = parking_lot::Mutex::new(blocked);
        let platform: Arc<dyn Platform> = Arc::new(platform.on_probe(move |probe| {
            let at_boundary = match phase {
                "admission" => probe == 1,
                "receipt" => receipt_seen.load(Ordering::SeqCst),
                "quarantine" => pending.is_file(),
                _ => probe == 2,
            };
            if at_boundary {
                observed.store(true, Ordering::SeqCst);
                let _ = blocked.lock().recv_timeout(Duration::from_mins(1));
                ended.store(true, Ordering::SeqCst);
            }
        }));
        let config = DeletionConfig {
            check_open_files: true,
            require_identity: true,
            mode,
            quarantine_roots: vec![dir.path().to_path_buf()],
            ..offline_config()
        };
        let mut executor =
            DeletionExecutor::new(config.clone(), None).with_platform(Arc::clone(&platform));
        let receipts = Arc::new(parking_lot::Mutex::new(Vec::new()));
        if phase == "receipt" {
            let captured = Arc::clone(&receipts);
            executor = executor.with_unlink_receipt(move |_, _, id, outcome| {
                let event = match outcome {
                    UnlinkReceiptOutcome::Attempt => {
                        attempted.store(true, Ordering::SeqCst);
                        "attempted"
                    }
                    UnlinkReceiptOutcome::Cancelled(actual) if actual == reason => "cancelled",
                    other => panic!("a stopped observation must cancel its receipt: {other:?}"),
                };
                captured.lock().push((id.to_owned(), event));
            });
        }
        let skip = |_: &Path| entered.load(Ordering::SeqCst).then_some(reason);
        let report = executor.execute(&executor.plan(vec![candidate.clone()]), Some(&skip));
        assert!(entered.load(Ordering::SeqCst));
        assert!(
            !returned.load(Ordering::SeqCst),
            "the stop waited for the native call"
        );
        assert_eq!(
            report.skipped_by_reason.get(reason.as_str()),
            Some(&1),
            "{report:?}"
        );
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.quarantine_unavailable, 0);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_quarantined, 0);
        assert!(report.backoff_candidates.is_empty());
        assert_late_reference_retained(&candidate, &state, root_mtime);
        assert!(store.records().unwrap().is_empty());
        if phase == "receipt" {
            let receipts = receipts.lock();
            assert_eq!(receipts.len(), 2);
            assert_eq!(receipts[0].1, "attempted");
            assert_eq!(receipts[1].1, "cancelled");
            assert_eq!(receipts[0].0, receipts[1].0);
        }
        let probes = state.probes.load(Ordering::SeqCst);
        let executable_probes = state.executable_probes.load(Ordering::SeqCst);
        let mapping_probes = state.mapping_probes.load(Ordering::SeqCst);
        drop(executor);
        let replacement = DeletionExecutor::new(config, None).with_platform(platform);
        let held = replacement.execute(&replacement.plan(vec![candidate]), None);
        assert_eq!(held.skipped_by_reason.get("open_scan_incomplete"), Some(&1));
        assert_eq!(state.probes.load(Ordering::SeqCst), probes);
        release.send(()).unwrap();
        await_reference_worker(&replacement.reference_gate);
        assert_eq!(
            state.executable_probes.load(Ordering::SeqCst),
            executable_probes
        );
        assert_eq!(state.mapping_probes.load(Ordering::SeqCst), mapping_probes);
    }

    #[test]
    fn mutation_reference_renewal_rechecks_content_after_the_probe() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let (dir, candidate, platform) = late_reference_fixture();
            let state = Arc::clone(&platform.state);
            let database = state.artifact.parent().unwrap().join("operator.db");
            let introduced = database.clone();
            let platform = platform.on_probe(move |probe| {
                if probe > 1 {
                    fs::write(&introduced, b"operator database").unwrap();
                }
            });
            let root_mtime = fs::symlink_metadata(&candidate.path)
                .unwrap()
                .modified()
                .unwrap();
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: true,
                    require_identity: true,
                    mode,
                    quarantine_roots: vec![dir.path().to_path_buf()],
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(platform));
            let report = executor.execute(&executor.plan(vec![candidate.clone()]), None);
            assert_eq!(
                report.skipped_by_reason.get("sacred_stowaway"),
                Some(&1),
                "{report:?}"
            );
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(fs::read(database).unwrap(), b"operator database");
            assert_late_reference_retained(&candidate, &state, root_mtime);
            assert!(!QuarantineStore::under(dir.path()).root().exists());
        }
    }

    #[test]
    fn mutation_reference_renewal_only_probes_enabled_mutations() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for (check_open_files, dry_run) in [(false, false), (true, false), (true, true)] {
                let (dir, candidate, platform) = late_reference_fixture();
                let state = Arc::clone(&platform.state);
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        check_open_files,
                        dry_run,
                        require_identity: true,
                        mode,
                        quarantine_roots: vec![dir.path().to_path_buf()],
                        ..offline_config()
                    },
                    None,
                )
                .with_platform(Arc::new(platform));
                let report = executor.execute(&executor.plan(vec![candidate.clone()]), None);
                assert_eq!(report.items_failed, 0, "{report:?}");
                assert_eq!(report.items_skipped, 0, "{report:?}");
                if dry_run {
                    assert_eq!(report.items_would_delete, 1);
                    assert_eq!(report.items_deleted, 0);
                    assert!(candidate.path.is_dir());
                } else {
                    assert_eq!(report.items_deleted, 1, "{report:?}");
                    assert!(!candidate.path.exists());
                }
                let probes = state.probes.load(Ordering::SeqCst);
                if check_open_files && !dry_run {
                    assert!(probes > 1, "admission must be renewed before mutation");
                } else {
                    assert_eq!(
                        probes, 0,
                        "disabled checks and previews must not scan processes"
                    );
                }
            }
        }
    }

    fn late_coverage_plan(root: &Path, late: CandidacyScore, mode: DeletionMode) -> DeletionPlan {
        let [first, later, mut vetoed] = ["first", "later", "vetoed"].map(|name| {
            let target = root.join(name).join("target");
            let artifact = target.join("debug/deps/existing.o");
            fs::create_dir_all(artifact.parent().unwrap()).unwrap();
            fs::write(artifact, b"retain live artifact").unwrap();
            make_identity_candidate(&target, 20, 0.95)
        });
        vetoed.vetoed = true;
        vetoed.veto_reason = Some("fixture hard veto".into());
        DeletionPlan {
            candidates: vec![first, late, later, vetoed],
            total_reclaimable_bytes: 80,
            estimated_items: 4,
            mode,
            refused: Vec::new(),
        }
    }

    fn assert_late_coverage_report(
        report: &DeletionReport,
        plan: &DeletionPlan,
        state: &LateReferenceState,
    ) {
        assert_eq!(report.items_deleted, 1, "{report:?}");
        assert_eq!(report.items_skipped, 3);
        assert_eq!(report.items_failed, 0);
        assert_eq!(
            report.skipped_by_reason.get("open_scan_incomplete"),
            Some(&2)
        );
        assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
        assert!(report.errors.is_empty());
        assert!(!report.circuit_breaker_tripped);
        assert_eq!(report.backoff_candidates.len(), 1);
        assert_eq!(report.backoff_candidates[0].path, plan.candidates[3].path);
        assert_eq!(
            state.incomplete_probes.load(Ordering::SeqCst),
            REFERENCE_LOOKS,
            "the batch must not repeat a native survey after coverage is lost",
        );
        assert!(!plan.candidates[0].path.exists());
        for candidate in &plan.candidates[1..] {
            assert_eq!(
                fs::read(candidate.path.join("debug/deps/existing.o")).unwrap(),
                b"retain live artifact",
            );
        }
        if plan.mode == DeletionMode::Quarantine {
            assert_eq!(report.items_quarantined, 1);
            assert_eq!(report.bytes_quarantined, 20);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(report.quarantine_unavailable, 0);
        } else {
            assert_eq!(report.bytes_freed, 20);
            assert_eq!(report.items_quarantined, 0);
        }
    }

    fn with_coverage_loss_receipt(
        executor: DeletionExecutor,
        state: Arc<LateReferenceState>,
        path: PathBuf,
        cancelled: Arc<AtomicBool>,
    ) -> DeletionExecutor {
        executor.with_unlink_receipt(move |candidate, _, _, outcome| {
            if candidate.path == path {
                match outcome {
                    UnlinkReceiptOutcome::Attempt => state.incomplete.store(true, Ordering::SeqCst),
                    UnlinkReceiptOutcome::Cancelled(SkipReason::OpenScanIncomplete) => {
                        cancelled.store(true, Ordering::SeqCst);
                    }
                    other => panic!("coverage loss must cancel this unlink: {other:?}"),
                }
            }
        })
    }

    #[test]
    fn mutation_reference_renewal_stops_the_batch_after_late_coverage_loss() {
        for (phase, confirmed) in [
            ("authorization", false),
            ("receipt", false),
            ("quarantine", false),
            ("receipt", true),
            ("quarantine", true),
        ] {
            let (dir, candidate, platform) = late_reference_fixture();
            let state = Arc::clone(&platform.state);
            let mode = if phase == "quarantine" {
                DeletionMode::Quarantine
            } else {
                DeletionMode::Unlink
            };
            let plan = late_coverage_plan(dir.path(), candidate.clone(), mode);
            let store = QuarantineStore::under(dir.path());
            let id = crate::scanner::decision_record::stable_decision_id(
                &candidate.path,
                candidate.identity,
                candidate.size_bytes,
            );
            let pending = store.root().join(format!("{id}.pending"));
            let observed_pending = pending.clone();
            let probe_state = Arc::clone(&state);
            let platform = platform.on_probe(move |_| {
                if phase == "quarantine" && observed_pending.is_file() {
                    probe_state.incomplete.store(true, Ordering::SeqCst);
                }
            });
            let mut executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: true,
                    require_identity: true,
                    mode,
                    max_batch_size: usize::MAX,
                    quarantine_roots: vec![dir.path().to_path_buf()],
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(platform));
            let cancelled = Arc::new(AtomicBool::new(false));
            if phase == "receipt" {
                executor = with_coverage_loss_receipt(
                    executor,
                    Arc::clone(&state),
                    candidate.path.clone(),
                    Arc::clone(&cancelled),
                );
            }
            let authorizations = std::cell::Cell::new(0);
            let confirmations = std::cell::Cell::new(0);
            let report = if confirmed {
                executor
                    .execute_confirmed(&plan, None, |_, _| {
                        confirmations.set(confirmations.get() + 1);
                        Ok::<_, ()>(DeletionConfirmation::Accept)
                    })
                    .unwrap()
            } else {
                executor.execute_with_guard(
                    &plan,
                    None,
                    Some(&|current| {
                        if phase == "authorization" && current.path == candidate.path {
                            authorizations.set(authorizations.get() + 1);
                            if authorizations.get() > 1 {
                                state.incomplete.store(true, Ordering::SeqCst);
                            }
                        }
                        Ok(())
                    }),
                )
            };
            assert_late_coverage_report(&report, &plan, &state);
            if confirmed {
                assert_eq!(
                    confirmations.get(),
                    2,
                    "lost coverage must not prompt for later items"
                );
            }
            if phase == "receipt" {
                assert!(cancelled.load(Ordering::SeqCst));
            }
            if phase == "quarantine" {
                assert_eq!(store.records().unwrap().len(), 1);
                assert!(!pending.exists());
            }
        }
    }

    #[test]
    fn execution_keeps_mapped_and_executing_subtrees_without_open_descriptors() {
        use crate::platform::types::{MappedRegion, ProcessInfo};

        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let dir = scratch_dir();
            let image = dir.path().join("image-cache");
            let mapped = dir.path().join("mapped-cache");
            let idle = dir.path().join("idle-cache");
            for root in [&image, &mapped, &idle] {
                fs::create_dir_all(root.join("objects")).unwrap();
                fs::write(root.join("objects/data.bin"), b"bytes").unwrap();
            }
            let platform = crate::platform::pal::MockPlatform::healthy()
                .with_executable(ProcessInfo {
                    pid: 42,
                    parent_pid: None,
                    name: "worker".into(),
                    command_line: vec![],
                    executable: Some(image.join("objects/data.bin")),
                    cwd: None,
                    start_time_unix_ms: None,
                    virtual_memory_bytes: None,
                    resident_memory_bytes: None,
                    cpu_user_micros: None,
                    cpu_system_micros: None,
                })
                .with_mmap_region(MappedRegion {
                    pid: 43,
                    path: mapped.join("objects/data.bin"),
                    start_address: None,
                    end_address: None,
                    protection: None,
                });
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: true,
                    mode,
                    quarantine_roots: vec![dir.path().to_owned()],
                    ..offline_config()
                },
                None,
            )
            .with_platform(Arc::new(platform));
            let plan = executor.plan(
                [&image, &mapped, &idle]
                    .map(|path| make_identity_candidate(path, 5, 0.95))
                    .into(),
            );
            let report = executor.execute(&plan, None);
            assert_eq!(
                report.skipped_by_reason.get("file_open"),
                Some(&2),
                "{report:?}"
            );
            assert_eq!(report.items_deleted, 1, "{report:?}");
            assert!(image.join("objects/data.bin").is_file());
            assert!(mapped.join("objects/data.bin").is_file());
            assert!(!idle.exists());
        }
    }

    #[test]
    #[cfg(unix)]
    fn both_mutation_entries_refresh_reference_scope_after_parent_alias_changes() {
        use crate::platform::types::MappedRegion;

        let dir = scratch_dir();
        let old = dir.path().join("old");
        let current = dir.path().join("current");
        let alias = dir.path().join("alias");
        for root in [&old, &current] {
            fs::create_dir_all(root.join("target")).unwrap();
            fs::write(root.join("target/output"), b"live").unwrap();
        }
        std::os::unix::fs::symlink(&old, &alias).unwrap();
        let spelled = alias.join("target");
        assert_eq!(
            crate::core::paths::resolve_absolute_path(&spelled),
            fs::canonicalize(old.join("target")).unwrap()
        );
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&current, &alias).unwrap();
        let platform =
            crate::platform::pal::MockPlatform::healthy().with_mmap_region(MappedRegion {
                pid: 47,
                path: fs::canonicalize(current.join("target/output")).unwrap(),
                start_address: None,
                end_address: None,
                protection: None,
            });
        let executor = DeletionExecutor::new(DeletionConfig::default(), None)
            .with_platform(Arc::new(platform));
        let candidate = make_identity_candidate(&spelled, 4, 0.95);
        let direct = executor
            .delete_candidate_checked(&candidate, Some(&HashSet::new()))
            .unwrap();
        assert_eq!(direct, CheckedDeletion::Skipped(SkipReason::FileOpen));
        let report = executor.execute(&executor.plan(vec![candidate]), None);
        assert_eq!(report.skipped_by_reason.get("file_open"), Some(&1));
        assert!(current.join("target/output").is_file());
        assert!(old.join("target/output").is_file());
    }

    #[test]
    fn incomplete_executable_coverage_preserves_unreferenced_candidates() {
        let dir = scratch_dir();
        let root = dir.path().join("target");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("artifact"), b"build").unwrap();
        let platform =
            crate::platform::pal::MockPlatform::healthy().with_executables_complete(false);
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                ..offline_config()
            },
            None,
        )
        .with_platform(Arc::new(platform));
        let plan = executor.plan(vec![make_identity_candidate(&root, 5, 0.95)]);
        let report = executor.execute(&plan, None);
        assert_eq!(
            report.skipped_by_reason.get("open_scan_incomplete"),
            Some(&1),
            "{report:?}"
        );
        assert_eq!(report.items_failed, 0);
        assert!(root.join("artifact").is_file());
    }

    #[test]
    fn fake_process_lister_exceeding_deadline_marks_open_scan_incomplete() {
        let dir = scratch_dir();
        let target_dir = dir.path().join("target");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("build.bin"), b"build bytes").unwrap();

        let candidate = make_candidate(&target_dir, 2048, 0.96);
        let mock_platform = Arc::new(
            crate::platform::pal::MockPlatform::healthy()
                .with_name("slow-mock")
                .with_open_files_complete(false),
        );
        let executor = DeletionExecutor::new(
            DeletionConfig {
                check_open_files: true,
                dry_run: false,
                ..Default::default()
            },
            None,
        )
        .with_platform(mock_platform);

        let plan = executor.plan(vec![candidate]);
        let report = executor.execute(&plan, None);

        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(
            report.skipped_by_reason.get("open_scan_incomplete"),
            Some(&1)
        );
        assert!(target_dir.exists());
    }
}
