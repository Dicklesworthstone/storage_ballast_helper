//! Pressure-responsive ballast release: PID-driven incremental deletion strategy
//! with cooldown-based automatic replenishment.
//!
//! Graduated fallback release strategy based on PID urgency (when PID
//! controller itself recommends 0 files):
//! - 0.0..0.3: no release
//! - 0.3..0.6: release 1 file
//! - 0.6..0.9: release 3 files
//! - 0.9..1.0: release ALL ballast (emergency)
//!
//! Replenishment only occurs when pressure stays Green for the configured cooldown
//! period, and is paused if pressure rises during the process.

#![allow(missing_docs)]
#![allow(clippy::cast_precision_loss)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ballast::manager::{BallastManager, ReleaseReport};
use crate::core::errors::Result;
use crate::monitor::pid::{PressureLevel, PressureResponse};

/// Observed release inventory bound to one physical pool directory.
///
/// This is restart state, not configured capacity: only counts supplied by an
/// actual pool enter the observation window. A replaced or redirected pool
/// cannot inherit the previous directory's depletion credit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BallastReleaseHistory {
    identity: PoolIdentity,
    available: usize,
    release_credit: usize,
}

/// In-memory accounting for adopted reserve while the managed directory is
/// absent. This is scoped to one coordinator generation, never persisted or
/// represented as a native directory identity.
#[derive(Debug, Clone)]
pub(crate) struct BallastUnboundReleaseHistory {
    origin: Arc<()>,
    available: usize,
    release_credit: usize,
}

/// Accounting-only evidence: a complete native before snapshot plus confirmed
/// unlinks. Its derived remainder is not an authoritative post-I/O inventory.
#[derive(Clone)]
pub(crate) struct BallastReleaseBudgetReceipt {
    pub(crate) observation: Option<BallastInventoryObservation>,
    pub(crate) origin: Arc<()>,
    pub(crate) available_before: usize,
    pub(crate) released: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PoolIdentity {
    device_id: u64,
    directory_inode: u64,
    directory_created_at: Option<(u64, u32)>,
}

/// A completed native inventory observation, bound to the actual pool directory.
/// Capturing it belongs to a native actuator or its worker, never a state tick.
#[derive(Clone, Copy)]
pub(crate) struct BallastInventoryObservation {
    identity: PoolIdentity,
    available: usize,
}

impl BallastInventoryObservation {
    pub(crate) fn capture(directory: &Path, available: usize) -> Option<Self> {
        Some(Self {
            identity: BallastReleaseHistory::pool_identity(directory)?,
            available,
        })
    }

    pub(crate) const fn device_id(self) -> u64 {
        self.identity.device_id
    }

    pub(crate) fn same_pool(self, other: Self) -> bool {
        self.identity == other.identity
    }
}

impl BallastReleaseHistory {
    fn pool_identity(directory: &Path) -> Option<PoolIdentity> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::symlink_metadata(directory).ok()?;
            (metadata.is_dir() && !metadata.file_type().is_symlink()).then(|| PoolIdentity {
                device_id: metadata.dev(),
                directory_inode: metadata.ino(),
                directory_created_at: metadata
                    .created()
                    .ok()
                    .and_then(|created| created.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|created| (created.as_secs(), created.subsec_nanos())),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = directory;
            None
        }
    }

    pub(crate) fn matches_pool(&self, directory: &Path) -> bool {
        Self::pool_identity(directory) == Some(self.identity)
    }
}

// ──────────────────── release controller ────────────────────

/// Minimum duration to wait after a release before measuring observed delta free (5 seconds).
pub const RELEASE_SETTLE_DURATION: Duration = Duration::from_secs(5);

/// A pending ballast release awaiting effectiveness measurement after the settle period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingRelease {
    /// Total bytes released in this measurement window.
    pub bytes_released: u64,
    /// Free bytes observed immediately before the release.
    pub free_before: u64,
    /// Timestamp of the latest release in the measurement window.
    pub released_at: Instant,
}

/// Per-mount state for release/replenishment tracking.
#[derive(Debug)]
struct MountReleaseState {
    /// The physical directory supplying this mount's observations.
    pool_identity: Option<PoolIdentity>,
    /// Adopted reserve accounting is valid only within this coordinator.
    unbound_origin: Option<Arc<()>>,
    /// When we last released ballast (for cooldown calculation).
    last_release_time: Option<Instant>,
    /// When pressure first returned to Green (for replenishment cooldown).
    green_since: Option<Instant>,
    /// Most recent replenishment attempt or successful completion. Failed and
    /// no-op probes must be paced too; a slow success extends the interval.
    last_replenish_time: Option<Instant>,
    /// Count of non-green ticks since green_since was set. Allows brief
    /// pressure spikes (e.g. compilation bursts) without resetting the
    /// entire replenishment cooldown.
    non_green_interruptions: u32,
    /// Files the daemon released on this mount since it was last Green for
    /// a full cooldown; reported so an operator can see what the reserve
    /// is rebuilding, not a cap on replenishment (a reserve short for any
    /// other reason is rebuilt too).
    released_since_green: usize,
    /// Last physical inventory, adjusted for confirmed unlinks when a complete
    /// post-I/O observation is unavailable; never configured capacity.
    last_available_count: Option<usize>,
    /// Net observed inventory depletion, used for the cumulative release
    /// target. Files never provisioned do not count as releases.
    release_credit: usize,
    /// Observed release effectiveness EWMA (eta_m): delta_free / bytes_released.
    /// Prior 1.0, EWMA alpha 0.3, clamp [0.05, 1.0].
    release_efficiency: f64,
    /// Pending release awaiting the >= 5s settle measurement.
    pending_release: Option<PendingRelease>,
}

impl Default for MountReleaseState {
    fn default() -> Self {
        Self {
            pool_identity: None,
            unbound_origin: None,
            last_release_time: None,
            green_since: None,
            last_replenish_time: None,
            non_green_interruptions: 0,
            released_since_green: 0,
            last_available_count: None,
            release_credit: 0,
            release_efficiency: 1.0,
            pending_release: None,
        }
    }
}

impl MountReleaseState {
    /// Reconcile fresh pool inventory before making a release recommendation.
    /// Callbacks maintain the operator-facing count, but must not also spend
    /// this budget: the next inventory sample already includes their effects.
    fn observe_inventory(&mut self, available: usize) -> usize {
        if let Some(previous) = self.last_available_count {
            self.release_credit = self
                .release_credit
                .saturating_add(previous.saturating_sub(available))
                .saturating_sub(available.saturating_sub(previous));
        } else {
            // An operator/emergency release may precede the first pressure
            // recommendation. Only confirmed events in this controller's
            // lifetime are evidence; a short startup pool proves no release.
            self.release_credit = self.released_since_green;
        }
        self.last_available_count = Some(available);
        self.release_credit
    }
}

/// Non-Green ticks tolerated inside a replenish cooldown before it restarts.
///
/// Covers a compilation burst that spikes one mount to Yellow for a tick or
/// two without holding the reserve rebuild back for the whole cooldown again.
pub const TOLERATED_INTERRUPTIONS: u32 = 3;

/// Tracks release/replenishment state across monitoring loop iterations.
pub struct BallastReleaseController {
    states: HashMap<PathBuf, MountReleaseState>,
    /// Cooldown before replenishment begins after returning to green.
    replenish_cooldown: Duration,
    /// Minimum interval between reserve validation/growth attempts.
    replenish_interval: Duration,
    /// An explicit reset starts a new window; a fresh controller may inherit
    /// the manager's last real observation instead of forgetting depletion.
    inherit_manager_history: bool,
}

impl BallastReleaseController {
    /// Create a new controller with the given replenish cooldown (minutes).
    pub fn new(replenish_cooldown_minutes: u64) -> Self {
        Self {
            states: HashMap::new(),
            replenish_cooldown: Duration::from_secs(replenish_cooldown_minutes * 60),
            replenish_interval: Duration::from_mins(5), // 5 min between attempts
            inherit_manager_history: true,
        }
    }

    /// Capture the current observed window for the existing state-file writer.
    pub(crate) fn pool_history(
        &mut self,
        mount_path: &Path,
        directory: &Path,
        available: usize,
    ) -> Option<BallastReleaseHistory> {
        let observation = BallastInventoryObservation::capture(directory, available)?;
        self.observe_pool_inventory(mount_path, observation);
        self.cached_pool_history(mount_path)
    }

    /// Reconcile actual completed inventory without repeating native reads.
    /// Updating the stored baseline makes subsequent observations idempotent;
    /// a different directory cannot inherit the previous pool's depletion.
    pub(crate) fn observe_pool_inventory(
        &mut self,
        mount_path: &Path,
        observation: BallastInventoryObservation,
    ) {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        if state.unbound_origin.is_some()
            || state
                .pool_identity
                .is_some_and(|old| old != observation.identity)
        {
            *state = MountReleaseState::default();
        }
        state.pool_identity = Some(observation.identity);
        state.observe_inventory(observation.available);
    }

    /// Last identity-bound observation, without probing a possibly stalled
    /// directory during state publication. Restore still checks native identity.
    pub(crate) fn cached_pool_history(&self, mount_path: &Path) -> Option<BallastReleaseHistory> {
        let state = self.states.get(mount_path)?;
        Some(BallastReleaseHistory {
            identity: state.pool_identity?,
            available: state.last_available_count?,
            release_credit: state.release_credit,
        })
    }

    /// Reconcile independently verified adopted reserve without inventing a
    /// managed directory identity. The caller first validates the task receipt.
    pub(crate) fn observe_unbound_pool_inventory(
        &mut self,
        mount_path: &Path,
        origin: &Arc<()>,
        available: usize,
    ) {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        if state.pool_identity.is_some()
            || state
                .unbound_origin
                .as_ref()
                .is_none_or(|old| !Arc::ptr_eq(old, origin))
        {
            *state = MountReleaseState::default();
        }
        state.unbound_origin = Some(Arc::clone(origin));
        state.observe_inventory(available);
    }

    /// Preserve actual release debt when native post-inventory is incomplete.
    /// The coordinator must first validate this task's origin and revision.
    /// This updates only release accounting; no actuator inventory is published.
    pub(crate) fn apply_release_budget(
        &mut self,
        mount_path: &Path,
        receipt: &BallastReleaseBudgetReceipt,
    ) {
        if let Some(before) = receipt.observation {
            self.observe_pool_inventory(mount_path, before);
        } else {
            self.observe_unbound_pool_inventory(
                mount_path,
                &receipt.origin,
                receipt.available_before,
            );
        }
        if receipt.released > 0 {
            self.on_released(mount_path, receipt.released);
        }
        let state = self
            .states
            .get_mut(mount_path)
            .expect("release budget state");
        // Advancing the baseline prevents a later real native observation from
        // charging these same confirmed removals to the cumulative target twice.
        state.observe_inventory(receipt.available_before.saturating_sub(receipt.released));
    }

    pub(crate) fn cached_unbound_pool_history(
        &self,
        mount_path: &Path,
    ) -> Option<BallastUnboundReleaseHistory> {
        let state = self.states.get(mount_path)?;
        if state.pool_identity.is_some() {
            return None;
        }
        Some(BallastUnboundReleaseHistory {
            origin: Arc::clone(state.unbound_origin.as_ref()?),
            available: state.last_available_count?,
            release_credit: state.release_credit,
        })
    }

    pub(crate) fn restore_unbound_pool_history(
        &mut self,
        mount_path: &Path,
        origin: &Arc<()>,
        history: &BallastUnboundReleaseHistory,
    ) -> bool {
        if !Arc::ptr_eq(origin, &history.origin)
            || history
                .available
                .checked_add(history.release_credit)
                .is_none()
        {
            return false;
        }
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        if state.last_available_count.is_some() || state.pool_identity.is_some() {
            return false;
        }
        state.unbound_origin = Some(Arc::clone(origin));
        state.last_available_count = Some(history.available);
        state.release_credit = history.release_credit;
        true
    }

    fn state_for_pool(
        &mut self,
        mount_path: &Path,
        directory: &Path,
    ) -> Option<&mut MountReleaseState> {
        let identity = BallastReleaseHistory::pool_identity(directory)?;
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        if state.unbound_origin.is_some() || state.pool_identity.is_some_and(|old| old != identity)
        {
            *state = MountReleaseState::default();
        }
        state.pool_identity = Some(identity);
        Some(state)
    }

    pub(crate) fn bind_pool(&mut self, mount_path: &Path, directory: &Path) {
        let _ = self.state_for_pool(mount_path, directory);
    }

    /// Change the cooldown without discarding the observed reserve window.
    pub(crate) fn set_replenish_cooldown(&mut self, minutes: u64) {
        self.replenish_cooldown = Duration::from_secs(minutes.saturating_mul(60));
    }

    /// Adopt a completed discovery without resetting work already performed
    /// against the same physical reserve during startup. The caller must bind
    /// the snapshot to an unchanged coordinator revision before this handoff.
    /// Discovery supplies the current inventory; matching live state keeps its
    /// release credit, cooldowns and pending effectiveness measurement.
    #[cfg(any(feature = "daemon", test))]
    pub(crate) fn adopt_discovery_history(&mut self, mut discovered: Self) {
        for (mount, observed) in &mut discovered.states {
            if let Some(mut live) = self.states.remove(mount).filter(|live| {
                observed.pool_identity.is_some()
                    && live.pool_identity == observed.pool_identity
                    && live.unbound_origin.is_none()
            }) {
                if let Some(available) = observed.last_available_count {
                    live.observe_inventory(available);
                }
                *observed = live;
            }
        }
        // Unrepresented and replaced pools cannot transplant old credit into
        // the new coordinator. Configuration and explicit-reset policy remain
        // those of the live controller, not a worker's earlier snapshot.
        self.states = discovered.states;
    }

    /// Restore only a still-matching pool before its first new observation.
    pub(crate) fn restore_pool_history(
        &mut self,
        mount_path: &Path,
        directory: &Path,
        history: BallastReleaseHistory,
    ) -> bool {
        if !history.matches_pool(directory)
            || history
                .available
                .checked_add(history.release_credit)
                .is_none()
        {
            return false;
        }
        let Some(state) = self.state_for_pool(mount_path, directory) else {
            return false;
        };
        if state.last_available_count.is_some() {
            return false;
        }
        state.last_available_count = Some(history.available);
        state.release_credit = history.release_credit;
        true
    }

    /// Determine how many ballast files to release based on PID urgency.
    ///
    /// `available` must be the pool's fresh physical inventory. The configured
    /// total is retained for API compatibility, but cannot prove that absent
    /// files were ever provisioned or released. Without matching startup
    /// history, or after an explicit reset, begin a new observed release window
    /// instead of stranding a partial reserve.
    /// Returns 0 if no release is needed (Green/Yellow with low urgency).
    pub fn files_to_release(
        &mut self,
        mount_path: &Path,
        response: &PressureResponse,
        available: usize,
        _configured_total: usize,
    ) -> usize {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        // Record even an empty pool: a later refill must retire old credit.
        // A recommendation with unchanged inventory consumes no budget, so a
        // failed or dry-run release remains retryable on the next request.
        let already_released = state.observe_inventory(available);
        if available == 0 {
            return 0;
        }

        // Emergency release follows actual inventory, including surplus files
        // left after a configuration change. A zero/shrunken configured pool
        // must never strand an otherwise releasable reserve under Critical.
        if response.level == PressureLevel::Critical || response.urgency >= 0.9 {
            return available;
        }

        let urgency_recommendation = if response.urgency >= 0.6 {
            3
        } else {
            usize::from(response.urgency >= 0.3)
        };
        let level_floor = match response.level {
            PressureLevel::Red => 3,
            PressureLevel::Orange => 1,
            _ => 0,
        };
        let target_released = response
            .release_ballast_files
            .max(urgency_recommendation)
            .max(level_floor);

        let eta = state.release_efficiency;
        // Scale the CUMULATIVE target before subtracting physical releases.
        // Four files released at eta=0.25 meet an Orange target of one, but
        // escalating to a target of three still needs eight more files. Scaling
        // only the deficit would mistakenly return zero after those four files.
        let scaled_target = if eta < 1.0 {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let count = ((target_released as f64) / eta).ceil() as usize;
            count
        } else {
            target_released
        };

        scaled_target
            .saturating_sub(already_released)
            .min(available)
    }

    /// Execute a pressure-driven release cycle.
    ///
    /// Returns the release report if any files were released, or None.
    pub fn maybe_release(
        &mut self,
        mount_path: &Path,
        manager: &mut BallastManager,
        response: &PressureResponse,
    ) -> Result<Option<ReleaseReport>> {
        self.bind_pool(mount_path, manager.ballast_dir());
        if self.inherit_manager_history
            && let Some(history) = manager.release_history()
        {
            self.restore_pool_history(mount_path, manager.ballast_dir(), history);
        }
        let to_release = self.files_to_release(
            mount_path,
            response,
            manager.available_count(),
            manager.config().file_count,
        );

        let result = if to_release == 0 {
            None
        } else {
            let report = manager.release(to_release)?;
            if report.files_released > 0 {
                self.on_released(mount_path, report.files_released);
            }
            Some(report)
        };
        let history =
            self.pool_history(mount_path, manager.ballast_dir(), manager.available_count());
        manager.remember_release_history(history);
        Ok(result)
    }

    /// Record a successful release event.
    pub fn on_released(&mut self, mount_path: &Path, count: usize) {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        state.last_release_time = Some(Instant::now());
        // Reset green timer since we just released (we're under pressure).
        state.green_since = None;
        state.non_green_interruptions = 0;
        state.released_since_green = state.released_since_green.saturating_add(count);
    }

    /// Record a ballast release event and queue it for effectiveness measurement.
    pub fn record_release(
        &mut self,
        mount_path: &Path,
        bytes_released: u64,
        free_before: u64,
        now: Instant,
    ) {
        // A failed/empty release must not erase a real measurement in flight.
        if bytes_released == 0 {
            return;
        }

        // The new pre-release reading can settle an older completed window.
        // Otherwise combine overlapping releases instead of forgetting the
        // earlier bytes/baseline; wait five seconds after the LAST release.
        self.update_effectiveness(mount_path, free_before, now);
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        if let Some(pending) = state.pending_release.as_mut() {
            pending.bytes_released = pending.bytes_released.saturating_add(bytes_released);
            pending.released_at = pending.released_at.max(now);
        } else {
            state.pending_release = Some(PendingRelease {
                bytes_released,
                free_before,
                released_at: now,
            });
        }
    }

    /// Update release effectiveness on a tick if at least 5s has elapsed since release.
    /// Uses EWMA with alpha = 0.3, clamped to [0.05, 1.0]. Never blocks or sleeps.
    pub fn update_effectiveness(&mut self, mount_path: &Path, free_now: u64, now: Instant) -> f64 {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        if let Some(pending) = state.pending_release
            && now.duration_since(pending.released_at) >= RELEASE_SETTLE_DURATION
        {
            let observed_delta = free_now.saturating_sub(pending.free_before);
            if pending.bytes_released > 0 {
                // Unrelated cleanup can free more than the ballast batch.
                // Bound the observation BEFORE smoothing so one such event
                // cannot wipe out the mount's low-effectiveness history.
                let observed_eta =
                    ((observed_delta as f64) / (pending.bytes_released as f64)).min(1.0);
                let alpha = 0.3;
                let new_eta =
                    f64::mul_add(1.0 - alpha, state.release_efficiency, alpha * observed_eta);
                state.release_efficiency = new_eta.clamp(0.05, 1.0);
            }
            state.pending_release = None;
        }
        state.release_efficiency
    }

    /// Get current release efficiency for `mount_path` (prior 1.0).
    #[must_use]
    pub fn release_efficiency(&self, mount_path: &Path) -> f64 {
        self.states
            .get(mount_path)
            .map_or(1.0, |s| s.release_efficiency)
    }

    /// A replaced or resized filesystem invalidates free-space comparisons.
    /// Keep the independently identity-bound inventory ledger and cooldowns.
    #[cfg(feature = "daemon")]
    pub(crate) fn reset_effectiveness(&mut self, mount_path: &Path) {
        if let Some(state) = self.states.get_mut(mount_path) {
            state.release_efficiency = 1.0;
            state.pending_release = None;
        }
    }

    /// Retire history only after discovery no longer routes a pool or worker
    /// through this mount. Temporary missing observations keep their ledger.
    #[cfg(feature = "daemon")]
    pub(crate) fn forget_mount(&mut self, mount_path: &Path) {
        self.states.remove(mount_path);
    }

    /// Set release efficiency for `mount_path` (for test setup or persistence restore).
    pub fn set_release_efficiency(&mut self, mount_path: &Path, efficiency: f64) {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        // NaN survives f64::clamp and would turn release counts into zero.
        // Invalid restored telemetry falls back to the unmeasured prior.
        state.release_efficiency = if efficiency.is_finite() {
            efficiency.clamp(0.05, 1.0)
        } else {
            1.0
        };
    }

    /// Feed one tick's pressure level for `mount_path`. Runs every tick from
    /// the daemon, whatever the mount's control state, so a Yellow or
    /// Orange excursion restarts the replenish cooldown even while the mount
    /// is reclaiming and no replenish is being considered. Up to
    /// [`TOLERATED_INTERRUPTIONS`] non-Green ticks inside a cooldown are
    /// forgiven; beyond that the cooldown starts over at the next Green.
    pub fn observe_level(&mut self, mount_path: &Path, current_level: PressureLevel) {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        if current_level == PressureLevel::Green {
            state.green_since.get_or_insert_with(Instant::now);
            return;
        }
        if state.green_since.is_some() {
            state.non_green_interruptions += 1;
            if state.non_green_interruptions > TOLERATED_INTERRUPTIONS {
                state.green_since = None;
                state.non_green_interruptions = 0;
            }
        }
    }

    /// Files released on `mount_path` since it last completed a Green
    /// cooldown (what the reserve is rebuilding).
    #[must_use]
    pub fn released_since_green(&self, mount_path: &Path) -> usize {
        self.states
            .get(mount_path)
            .map_or(0, |state| state.released_since_green)
    }

    /// Check if conditions are met for replenishment and replenish one file.
    ///
    /// Returns true if a file was replenished.
    pub fn maybe_replenish(
        &mut self,
        mount_path: &Path,
        manager: &mut BallastManager,
        current_level: PressureLevel,
        free_pct_check: &dyn Fn() -> f64,
    ) -> Result<bool> {
        self.bind_pool(mount_path, manager.ballast_dir());
        self.observe_level(mount_path, current_level);
        if !self.is_ready_for_replenish(
            mount_path,
            current_level,
            manager.available_count(),
            manager.config().file_count,
        ) {
            return Ok(false);
        }

        // Replenish at most one file per cycle to avoid a burst of disk activity.
        let report = manager.replenish_one(Some(free_pct_check))?;
        if report.files_created > 0 {
            self.on_replenished(mount_path, report.files_created);
            return Ok(true);
        }

        Ok(false)
    }

    /// Admit one reserve validation/growth attempt after the Green cooldown.
    ///
    /// A physical file count cannot prove byte coverage or integrity: legacy
    /// files can be smaller than configured slots, and cached inventory can
    /// conceal external removal or damage. The provisioner must revalidate
    /// coverage and enforce headroom before repairing/growing at most one file.
    /// `current_files` is retained for caller compatibility, not admission.
    /// A zero configured target disables maintenance.
    ///
    /// Returning true consumes the per-mount attempt slot BEFORE I/O. Call
    /// once immediately before provisioning; no-op, refused, and failed probes
    /// are rate-limited too. [`Self::on_replenished`] records a successful
    /// completion, extending the interval if allocation itself took time.
    pub fn is_ready_for_replenish(
        &mut self,
        mount_path: &Path,
        current_level: PressureLevel,
        _current_files: usize,
        target_files: usize,
    ) -> bool {
        self.is_ready_for_replenish_at(mount_path, current_level, target_files, Instant::now())
    }

    fn is_ready_for_replenish_at(
        &mut self,
        mount_path: &Path,
        current_level: PressureLevel,
        target_files: usize,
        now: Instant,
    ) -> bool {
        if current_level != PressureLevel::Green || target_files == 0 {
            return false;
        }
        let state = self.states.entry(mount_path.to_path_buf()).or_default();

        // An observer that never saw Green is not ready. Do not let an
        // out-of-order instant satisfy a zero-duration cooldown either.
        let Some(green_since) = state.green_since else {
            return false;
        };
        if now
            .checked_duration_since(green_since)
            .is_none_or(|elapsed| elapsed < self.replenish_cooldown)
        {
            return false;
        }

        if let Some(last) = state.last_replenish_time
            && now
                .checked_duration_since(last)
                .is_none_or(|elapsed| elapsed < self.replenish_interval)
        {
            return false;
        }

        // Consume the slot even when the caller discovers a full pool, an
        // unknown inventory, a busy lock, or insufficient safe headroom.
        state.last_replenish_time = Some(now);
        true
    }

    /// Record a successful replenishment event.
    pub fn on_replenished(&mut self, mount_path: &Path, count: usize) {
        let state = self.states.entry(mount_path.to_path_buf()).or_default();
        state.last_replenish_time = Some(Instant::now());
        state.released_since_green = state.released_since_green.saturating_sub(count);
    }

    /// Explicitly start a new observation and cooldown window.
    pub fn reset(&mut self) {
        self.states.clear();
        self.inherit_manager_history = false;
    }
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::ballast::manager::BallastManager;
    use crate::core::config::BallastConfig;

    #[cfg(unix)]
    #[test]
    fn unbound_history_is_generation_scoped_and_never_becomes_physical_identity() {
        let directory = tempfile::tempdir().unwrap();
        let mount = directory.path();
        let origin = Arc::new(());
        let replacement = Arc::new(());
        let mut controller = BallastReleaseController::new(0);
        controller.observe_unbound_pool_inventory(mount, &origin, 5);
        controller.on_released(mount, 1);
        controller.observe_unbound_pool_inventory(mount, &origin, 4);
        let history = controller.cached_unbound_pool_history(mount).unwrap();
        assert!(controller.cached_pool_history(mount).is_none());

        let mut worker = BallastReleaseController::new(0);
        assert!(!worker.restore_unbound_pool_history(mount, &replacement, &history));
        assert!(worker.restore_unbound_pool_history(mount, &origin, &history));
        assert_eq!(worker.states[mount].release_credit, 1);

        controller.observe_unbound_pool_inventory(mount, &replacement, 4);
        assert_eq!(controller.states[mount].release_credit, 0);
        controller.observe_pool_inventory(
            mount,
            BallastInventoryObservation::capture(directory.path(), 4).unwrap(),
        );
        assert!(controller.cached_unbound_pool_history(mount).is_none());
        assert!(controller.cached_pool_history(mount).is_some());
        assert_eq!(controller.states[mount].release_credit, 0);
    }

    fn test_config() -> BallastConfig {
        BallastConfig {
            file_count: 5,
            file_size_bytes: 4096 + 4096, // tiny files for tests
            replenish_cooldown_minutes: 0,
            auto_provision: true,
            overrides: std::collections::BTreeMap::new(),
        }
    }

    fn test_response(level: PressureLevel, urgency: f64, release: usize) -> PressureResponse {
        PressureResponse {
            level,
            urgency,
            scan_interval: Duration::from_secs(1),
            release_ballast_files: release,
            max_delete_batch: 10,
            fallback_active: false,
            causing_mount: PathBuf::from("/test"),
            free_pct: 5.0,
            predicted_seconds: None,
        }
    }

    #[test]
    fn confirmed_inventory_updates_cached_credit_once_and_rebinds_replaced_pools() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        std::fs::create_dir(&directory).unwrap();
        let mount = Path::new("/test");
        let mut controller = BallastReleaseController::new(0);
        controller.pool_history(mount, &directory, 2).unwrap();
        controller.on_released(mount, 2);
        let empty = BallastInventoryObservation::capture(&directory, 0).unwrap();
        controller.observe_pool_inventory(mount, empty);
        controller.observe_pool_inventory(mount, empty);
        let saved = controller.cached_pool_history(mount).unwrap();
        assert_eq!((saved.available, saved.release_credit), (0, 2));

        let refilled = BallastInventoryObservation::capture(&directory, 1).unwrap();
        controller.observe_pool_inventory(mount, refilled);
        controller.on_replenished(mount, 1);
        controller.observe_pool_inventory(mount, refilled);
        let saved = controller.cached_pool_history(mount).unwrap();
        assert_eq!((saved.available, saved.release_credit), (1, 1));

        std::fs::rename(&directory, fixture.path().join("old-pool")).unwrap();
        std::fs::create_dir(&directory).unwrap();
        controller.observe_pool_inventory(
            mount,
            BallastInventoryObservation::capture(&directory, 1).unwrap(),
        );
        let replacement = controller.cached_pool_history(mount).unwrap();
        assert_ne!(replacement.identity, saved.identity);
        assert_eq!((replacement.available, replacement.release_credit), (1, 0));
    }

    #[test]
    fn discovery_handoff_preserves_live_release_budget_cooldown_and_effectiveness() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let mount = Path::new("/test");
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        manager.provision(None).unwrap();
        let orange = test_response(PressureLevel::Orange, 0.3, 1);
        let mut live = BallastReleaseController::new(0);
        let startup = live.pool_history(mount, &directory, 5).unwrap();
        live.maybe_release(mount, &mut manager, &orange).unwrap();
        assert_eq!(manager.available_count(), 4);
        live.set_release_efficiency(mount, 0.5);
        let now = Instant::now();
        live.record_release(mount, 8192, 100_000, now);
        live.observe_level(mount, PressureLevel::Green);
        assert!(live.is_ready_for_replenish(mount, PressureLevel::Green, 4, 5));
        let before = &live.states[mount];
        let timers = (
            before.last_release_time,
            before.green_since,
            before.last_replenish_time,
        );
        let released_since_green = before.released_since_green;

        // A separate operator also releases a file before discovery finishes.
        // The new inventory must reconcile that change exactly once while the
        // live controller retains its own completed and pending observations.
        assert_eq!(manager.release(1).unwrap().files_released, 1);
        let mut discovered = BallastReleaseController::new(99);
        assert!(discovered.restore_pool_history(mount, &directory, startup));
        discovered.pool_history(mount, &directory, manager.available_count());
        discovered.set_release_efficiency(mount, 0.25);
        live.adopt_discovery_history(discovered);
        let after = &live.states[mount];
        assert_eq!(
            (after.last_available_count, after.release_credit),
            (Some(3), 2)
        );
        assert_eq!(
            (
                after.last_release_time,
                after.green_since,
                after.last_replenish_time
            ),
            timers
        );
        assert_eq!(after.released_since_green, released_since_green);
        assert_eq!(after.release_efficiency, 0.5);
        let pending = after.pending_release.unwrap();
        assert_eq!(
            (
                pending.bytes_released,
                pending.free_before,
                pending.released_at
            ),
            (8192, 100_000, now)
        );
        assert_eq!(live.replenish_cooldown, Duration::ZERO);
        assert!(!live.is_ready_for_replenish(mount, PressureLevel::Green, 3, 5));
        assert!(
            live.maybe_release(mount, &mut manager, &orange)
                .unwrap()
                .is_none()
        );
        assert_eq!(manager.available_count(), 3);
    }

    #[test]
    fn discovery_handoff_replaces_old_or_unbound_credit_with_verified_pool_history() {
        for unbound in [false, true] {
            let fixture = tempfile::tempdir().unwrap();
            let directory = fixture.path().join("pool");
            let mount = Path::new("/test");
            let mut live = BallastReleaseController::new(0);
            if unbound {
                let origin = Arc::new(());
                live.observe_unbound_pool_inventory(mount, &origin, 5);
                live.on_released(mount, 3);
                live.observe_unbound_pool_inventory(mount, &origin, 2);
            } else {
                std::fs::create_dir(&directory).unwrap();
                live.pool_history(mount, &directory, 5).unwrap();
                live.on_released(mount, 3);
                live.pool_history(mount, &directory, 2).unwrap();
                std::fs::rename(&directory, fixture.path().join("retired-pool")).unwrap();
            }
            live.set_release_efficiency(mount, 0.05);
            let mut manager =
                BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
            manager.provision(None).unwrap();
            let mut discovered = BallastReleaseController::new(0);
            let expected = discovered.pool_history(mount, &directory, 5).unwrap();
            live.adopt_discovery_history(discovered);
            assert_eq!(live.cached_pool_history(mount), Some(expected));
            assert!(live.cached_unbound_pool_history(mount).is_none());
            assert_eq!(live.release_efficiency(mount), 1.0);
            let orange = test_response(PressureLevel::Orange, 0.3, 1);
            assert_eq!(
                live.maybe_release(mount, &mut manager, &orange)
                    .unwrap()
                    .unwrap()
                    .files_released,
                1
            );
            assert_eq!(manager.available_count(), 4);
        }
    }

    #[test]
    fn discovery_handoff_does_not_let_an_early_pressure_tick_mask_restart_history() {
        let fixture = tempfile::tempdir().unwrap();
        let mount = Path::new("/test");
        let directory = fixture.path();
        let mut saved = BallastReleaseController::new(0);
        saved.pool_history(mount, directory, 5).unwrap();
        saved.pool_history(mount, directory, 2).unwrap();
        let history = saved.cached_pool_history(mount).unwrap();
        let mut live = BallastReleaseController::new(0);
        live.observe_level(mount, PressureLevel::Green);
        assert!(live.states.contains_key(mount));
        assert!(live.cached_pool_history(mount).is_none());
        let mut discovered = BallastReleaseController::new(0);
        assert!(discovered.restore_pool_history(mount, directory, history));
        live.adopt_discovery_history(discovered);
        assert_eq!(live.cached_pool_history(mount), Some(history));
        let red = test_response(PressureLevel::Red, 0.7, 3);
        assert_eq!(live.files_to_release(mount, &red, 2, 5), 0);
    }

    #[test]
    fn release_history_survives_fresh_manager_and_real_state_file() {
        use crate::daemon::self_monitor::{BallastPoolState, DaemonState, SelfMonitor};

        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        manager.provision(None).unwrap();
        let red = test_response(PressureLevel::Red, 0.7, 3);
        let mut original = BallastReleaseController::new(0);
        original
            .maybe_release(&directory, &mut manager, &red)
            .unwrap();
        assert_eq!(manager.available_count(), 2);
        let history = original.pool_history(&directory, &directory, 2).unwrap();
        let state = DaemonState {
            ballast_pools: vec![BallastPoolState {
                mount: directory.display().to_string(),
                ballast_dir: directory.display().to_string(),
                available: manager.available_count(),
                total: manager.config().file_count,
                releasable_bytes: manager.releasable_bytes(),
                release_history: Some(history),
                ..Default::default()
            }],
            ..Default::default()
        };
        let state_path = fixture.path().join("state.json");
        std::fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        drop(original);
        drop(manager);

        let saved = SelfMonitor::read_state(&state_path).unwrap();
        let mut restarted = BallastReleaseController::new(0);
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        assert!(restarted.restore_pool_history(
            &directory,
            &directory,
            saved.ballast_pools[0].release_history.unwrap(),
        ));
        assert!(
            restarted
                .maybe_release(&directory, &mut manager, &red)
                .unwrap()
                .is_none()
        );
        assert_eq!(manager.available_count(), 2);

        // Recreated reserve retires actual depletion credit, not a configured
        // shortfall. A subsequent pressure excursion can use the new files.
        manager.replenish(None).unwrap();
        assert_eq!(manager.available_count(), 5);
        assert_eq!(
            restarted
                .maybe_release(&directory, &mut manager, &red)
                .unwrap()
                .unwrap()
                .files_released,
            3
        );
        assert_eq!(manager.available_count(), 2);
    }

    #[test]
    fn pre_release_checkpoint_reconciles_depletion_before_the_next_state_write() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        manager.provision(None).unwrap();
        let mut original = BallastReleaseController::new(0);
        let history = original
            .pool_history(&directory, &directory, manager.available_count())
            .unwrap();
        assert_eq!(manager.release(3).unwrap().files_released, 3);
        drop(manager);
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        let mut restarted = BallastReleaseController::new(0);
        assert!(restarted.restore_pool_history(&directory, &directory, history));
        let red = test_response(PressureLevel::Red, 0.7, 3);
        assert!(
            restarted
                .maybe_release(&directory, &mut manager, &red)
                .unwrap()
                .is_none()
        );
        assert_eq!(manager.available_count(), 2);
    }

    #[test]
    fn partial_pool_history_does_not_credit_never_provisioned_slots() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let mut partial = test_config();
        partial.file_count = 3;
        let mut manager = BallastManager::new_unfloored(directory.clone(), partial).unwrap();
        manager.provision(None).unwrap();
        manager.update_config(test_config());
        assert_eq!(manager.available_count(), 3);
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        let mut original = BallastReleaseController::new(0);
        assert_eq!(
            original
                .maybe_release(&directory, &mut manager, &orange)
                .unwrap()
                .unwrap()
                .files_released,
            1
        );
        let history = original
            .pool_history(&directory, &directory, manager.available_count())
            .unwrap();
        assert_eq!(history.release_credit, 1);
        drop(manager);

        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        let mut restarted = BallastReleaseController::new(0);
        assert!(restarted.restore_pool_history(&directory, &directory, history));
        assert!(
            restarted
                .maybe_release(&directory, &mut manager, &orange)
                .unwrap()
                .is_none()
        );
        let red = test_response(PressureLevel::Red, 0.7, 3);
        assert_eq!(
            restarted
                .maybe_release(&directory, &mut manager, &red)
                .unwrap()
                .unwrap()
                .files_released,
            2
        );
        assert_eq!(manager.available_count(), 0);
    }

    #[test]
    fn pool_history_accepts_the_retained_directory_but_rejects_its_replacement() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let retained = fixture.path().join("retained-pool");
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        manager.provision(None).unwrap();
        let red = test_response(PressureLevel::Red, 0.7, 3);
        let mut controller = BallastReleaseController::new(0);
        controller
            .maybe_release(&directory, &mut manager, &red)
            .unwrap();
        let history = controller.pool_history(&directory, &directory, 2).unwrap();
        controller.set_release_efficiency(&directory, 0.25);
        assert!(!retained.exists());
        std::fs::rename(&directory, &retained).unwrap();
        assert!(history.matches_pool(&retained));

        let mut replacement =
            BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        replacement.provision(None).unwrap();
        assert!(!history.matches_pool(&directory));
        assert!(!controller.restore_pool_history(&directory, &directory, history));
        let replacement_history = controller.pool_history(&directory, &directory, 5).unwrap();
        assert_eq!(replacement_history.release_credit, 0);
        assert_eq!(controller.release_efficiency(&directory), 1.0);
        // A live controller also changes its window when the directory changes.
        assert_eq!(
            controller
                .maybe_release(&directory, &mut replacement, &red)
                .unwrap()
                .unwrap()
                .files_released,
            3
        );
        assert_eq!(replacement.available_count(), 2);
        assert_eq!(
            crate::ballast::manager::BallastAvailability::observe(&retained, &test_config())
                .available_count,
            2
        );
    }

    #[test]
    fn cooldown_reload_preserves_credit_and_explicit_reset_starts_a_new_window() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        manager.provision(None).unwrap();
        let red = test_response(PressureLevel::Red, 0.7, 3);
        let mut controller = BallastReleaseController::new(0);
        controller
            .maybe_release(&directory, &mut manager, &red)
            .unwrap();
        controller.set_replenish_cooldown(30);
        assert!(
            controller
                .maybe_release(&directory, &mut manager, &red)
                .unwrap()
                .is_none()
        );
        assert_eq!(manager.available_count(), 2);
        controller.reset();
        assert_eq!(
            controller
                .maybe_release(&directory, &mut manager, &red)
                .unwrap()
                .unwrap()
                .files_released,
            2
        );
    }

    #[test]
    fn restored_history_does_not_strand_reserve_under_critical_pressure() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        manager.provision(None).unwrap();
        let mut original = BallastReleaseController::new(0);
        let red = test_response(PressureLevel::Red, 0.7, 3);
        original
            .maybe_release(&directory, &mut manager, &red)
            .unwrap();
        let mut restarted = BallastReleaseController::new(0);
        let critical = test_response(PressureLevel::Critical, 1.0, 5);
        assert_eq!(
            restarted
                .maybe_release(&directory, &mut manager, &critical)
                .unwrap()
                .unwrap()
                .files_released,
            2
        );
        assert_eq!(manager.available_count(), 0);
    }

    #[test]
    fn malformed_or_older_history_cannot_overwrite_a_live_window() {
        let fixture = tempfile::tempdir().unwrap();
        let directory = fixture.path().join("pool");
        let mut manager = BallastManager::new_unfloored(directory.clone(), test_config()).unwrap();
        manager.provision(None).unwrap();
        let mut controller = BallastReleaseController::new(0);
        let old = controller.pool_history(&directory, &directory, 5).unwrap();
        let mut malformed = old;
        malformed.available = usize::MAX;
        malformed.release_credit = 1;
        let mut restarted = BallastReleaseController::new(0);
        assert!(!restarted.restore_pool_history(&directory, &directory, malformed));
        assert!(restarted.restore_pool_history(&directory, &directory, old));
        let red = test_response(PressureLevel::Red, 0.7, 3);
        restarted
            .maybe_release(&directory, &mut manager, &red)
            .unwrap();
        assert_eq!(manager.available_count(), 2);
        assert!(!restarted.restore_pool_history(&directory, &directory, old));
        assert!(
            restarted
                .maybe_release(&directory, &mut manager, &red)
                .unwrap()
                .is_none()
        );
    }

    fn one_hour_ago() -> Instant {
        Instant::now()
            .checked_sub(Duration::from_hours(1))
            .expect("current instant must support one-hour subtraction in tests")
    }

    /// The cooldown is fed by `observe_level` every tick, so an excursion
    /// while the mount is reclaiming (when the daemon never asks about
    /// replenishment) still restarts it; brief spikes are forgiven; a mount
    /// that was never seen Green is not ready; the released-since-Green
    /// count follows releases and replenishments.
    #[test]
    fn interruptions_observed_on_every_tick_restart_the_cooldown() {
        let mount = Path::new("/test");
        let mut ctrl = BallastReleaseController::new(0);
        ctrl.replenish_cooldown = Duration::from_millis(40);
        ctrl.replenish_interval = Duration::ZERO;

        // Never observed: not ready even at Green with files missing.
        assert!(!ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 3, 5));

        // Green long enough: ready, even if a cached count looks full.
        ctrl.observe_level(mount, PressureLevel::Green);
        std::thread::sleep(Duration::from_millis(50));
        assert!(ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 3, 5));
        assert!(ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 5, 5));
        assert!(!ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 5, 0));

        // Three Yellow ticks are forgiven: the cooldown keeps its start.
        for _ in 0..TOLERATED_INTERRUPTIONS {
            ctrl.observe_level(mount, PressureLevel::Yellow);
        }
        ctrl.observe_level(mount, PressureLevel::Green);
        assert!(ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 3, 5));

        // A fourth non-Green tick (an Orange episode the mount reclaims
        // through) restarts it: not ready until a full cooldown of Green.
        ctrl.observe_level(mount, PressureLevel::Orange);
        ctrl.observe_level(mount, PressureLevel::Green);
        assert!(!ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 3, 5));
        std::thread::sleep(Duration::from_millis(50));
        assert!(ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 3, 5));

        // Not Green right now: never ready, whatever the history.
        assert!(!ctrl.is_ready_for_replenish(mount, PressureLevel::Yellow, 3, 5));

        // Releases count towards what the reserve is rebuilding; a release
        // also restarts the cooldown.
        ctrl.on_released(mount, 2);
        assert_eq!(ctrl.released_since_green(mount), 2);
        assert!(!ctrl.is_ready_for_replenish(mount, PressureLevel::Green, 3, 5));
        ctrl.on_replenished(mount, 1);
        assert_eq!(ctrl.released_since_green(mount), 1);
        ctrl.on_replenished(mount, 5);
        assert_eq!(ctrl.released_since_green(mount), 0);
        assert_eq!(ctrl.released_since_green(Path::new("/other")), 0);
    }

    #[test]
    fn no_release_when_green() {
        let mut ctrl = BallastReleaseController::new(30);
        let response = test_response(PressureLevel::Green, 0.0, 0);
        assert_eq!(
            ctrl.files_to_release(Path::new("/test"), &response, 5, 5),
            0
        );
    }

    #[test]
    fn graduated_release_by_urgency() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");

        // Low urgency, PID says 0 -> use urgency fallback.
        let r = test_response(PressureLevel::Orange, 0.4, 0);
        assert_eq!(ctrl.files_to_release(mount, &r, 5, 5), 1);

        let r = test_response(PressureLevel::Red, 0.7, 0);
        assert_eq!(ctrl.files_to_release(mount, &r, 5, 5), 3);

        let r = test_response(PressureLevel::Critical, 0.95, 0);
        assert_eq!(ctrl.files_to_release(mount, &r, 5, 5), 5); // all
    }

    #[test]
    fn respects_pid_recommendation() {
        let mut ctrl = BallastReleaseController::new(30);
        let r = test_response(PressureLevel::Orange, 0.5, 2);
        assert_eq!(ctrl.files_to_release(Path::new("/test"), &r, 5, 5), 2);
    }

    #[test]
    fn release_capped_at_available() {
        let mut ctrl = BallastReleaseController::new(30);
        let r = test_response(PressureLevel::Critical, 1.0, 0);
        assert_eq!(ctrl.files_to_release(Path::new("/test"), &r, 2, 2), 2); // only 2 available
    }

    #[test]
    fn maybe_release_deletes_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        mgr.provision(None).unwrap();
        assert_eq!(mgr.available_count(), 5);

        let mut ctrl = BallastReleaseController::new(0);
        let response = test_response(PressureLevel::Red, 0.7, 3);
        let mount = dir.path();

        let report = ctrl.maybe_release(mount, &mut mgr, &response).unwrap();

        assert!(report.is_some());
        let r = report.unwrap();
        assert_eq!(r.files_released, 3);
        assert_eq!(mgr.available_count(), 2);
    }

    #[test]
    fn replenish_requires_green_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        mgr.provision(None).unwrap();
        let mount = dir.path();

        // Release some files.
        let mut ctrl = BallastReleaseController::new(0); // 0 min cooldown
        let response = test_response(PressureLevel::Critical, 1.0, 5);
        ctrl.maybe_release(mount, &mut mgr, &response).unwrap();
        assert_eq!(mgr.available_count(), 0);

        // Can't replenish while red.
        let replenished = ctrl
            .maybe_replenish(mount, &mut mgr, PressureLevel::Red, &|| 50.0)
            .unwrap();
        assert!(!replenished);

        // Set green_since to the past to satisfy cooldown.
        let state = ctrl.states.entry(mount.to_path_buf()).or_default();
        state.green_since = Some(one_hour_ago());
        state.last_replenish_time = None;

        let replenished = ctrl
            .maybe_replenish(mount, &mut mgr, PressureLevel::Green, &|| 50.0)
            .unwrap();
        assert!(replenished);
        assert!(mgr.available_count() > 0);
    }

    #[test]
    fn replenish_pauses_when_pressure_rises() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        mgr.provision(None).unwrap();
        let mount = dir.path();

        let mut ctrl = BallastReleaseController::new(0);
        let response = test_response(PressureLevel::Critical, 1.0, 5);
        ctrl.maybe_release(mount, &mut mgr, &response).unwrap();

        ctrl.states
            .entry(mount.to_path_buf())
            .or_default()
            .green_since = Some(one_hour_ago());

        // Replenish one file.
        ctrl.maybe_replenish(mount, &mut mgr, PressureLevel::Green, &|| 50.0)
            .unwrap();
        let count_after_first = mgr.available_count();

        // Brief pressure spike is tolerated (up to 3 interruptions).
        ctrl.maybe_replenish(mount, &mut mgr, PressureLevel::Orange, &|| 50.0)
            .unwrap();
        assert!(ctrl.states.get(mount).and_then(|s| s.green_since).is_some());

        // 4+ interruptions reset green_since.
        ctrl.maybe_replenish(mount, &mut mgr, PressureLevel::Orange, &|| 50.0)
            .unwrap();
        ctrl.maybe_replenish(mount, &mut mgr, PressureLevel::Orange, &|| 50.0)
            .unwrap();
        ctrl.maybe_replenish(mount, &mut mgr, PressureLevel::Orange, &|| 50.0)
            .unwrap();
        assert!(ctrl.states.get(mount).and_then(|s| s.green_since).is_none());

        // Even after setting green again, cooldown restarts.
        let replenished = ctrl
            .maybe_replenish(mount, &mut mgr, PressureLevel::Green, &|| 50.0)
            .unwrap();
        assert!(!replenished);
        assert_eq!(mgr.available_count(), count_after_first);
    }

    #[test]
    fn replenish_detects_externally_deleted_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        mgr.provision(None).unwrap();
        let mount = dir.path();

        // Externally delete 3 ballast files.
        let files: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|e| {
                e.path()
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("SBH_BALLAST_FILE_"))
            })
            .take(3)
            .collect();
        assert_eq!(files.len(), 3);
        for f in &files {
            std::fs::remove_file(f.path()).unwrap();
        }

        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        assert_eq!(mgr.available_count(), 2);

        let mut ctrl = BallastReleaseController::new(0);
        let state = ctrl.states.entry(mount.to_path_buf()).or_default();
        state.green_since = Some(one_hour_ago());

        let replenished = ctrl
            .maybe_replenish(mount, &mut mgr, PressureLevel::Green, &|| 50.0)
            .unwrap();
        assert!(replenished);
        assert!(mgr.available_count() > 2);
    }

    #[test]
    fn reset_clears_state() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let state = ctrl.states.entry(mount.to_path_buf()).or_default();
        state.last_release_time = Some(Instant::now());
        state.green_since = Some(Instant::now());

        ctrl.reset();

        assert!(ctrl.states.is_empty());
    }

    #[test]
    fn continuous_pressure_does_not_drain_pool_if_target_reached() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        mgr.provision(None).unwrap();
        assert_eq!(mgr.available_count(), 5);

        let mut ctrl = BallastReleaseController::new(0);
        let mount = dir.path();
        // Orange pressure recommends releasing 1 file (target=1).
        let response = test_response(PressureLevel::Orange, 0.5, 1);

        // Tick 1
        ctrl.maybe_release(mount, &mut mgr, &response).unwrap();
        assert_eq!(mgr.available_count(), 4);

        // Tick 2
        ctrl.maybe_release(mount, &mut mgr, &response).unwrap();
        // BUG FIXED: target is 1, already released 1 -> needed 0.
        assert_eq!(mgr.available_count(), 4);

        // Tick 3
        ctrl.maybe_release(mount, &mut mgr, &response).unwrap();
        assert_eq!(mgr.available_count(), 4);

        // Now escalate to Red (target 3).
        let red_response = test_response(PressureLevel::Red, 0.7, 3);
        ctrl.maybe_release(mount, &mut mgr, &red_response).unwrap();
        // Should release 2 more to reach 3 total.
        assert_eq!(mgr.available_count(), 2);
    }

    #[test]
    fn with_eta_0_25_controller_requests_4x_files_capped() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        ctrl.set_release_efficiency(mount, 0.25);

        // Target 1 file (Orange pressure)
        let r = test_response(PressureLevel::Orange, 0.4, 0);
        // With 10 available, 1 / 0.25 = 4 files requested
        assert_eq!(ctrl.files_to_release(mount, &r, 10, 10), 4);

        // A separate three-file pool has its own inventory history.
        let small = Path::new("/small");
        ctrl.set_release_efficiency(small, 0.25);
        assert_eq!(ctrl.files_to_release(small, &r, 3, 3), 3);
    }

    #[test]
    fn effectiveness_settle_measurement_and_ewma() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let start = Instant::now();

        // 100 MB released when free was 1000 MB
        ctrl.record_release(mount, 100_000_000, 1_000_000_000, start);

        // Tick before 5s settle duration: no change
        let free_at_4s = 1_025_000_000; // only 25 MB freed
        let eta_early =
            ctrl.update_effectiveness(mount, free_at_4s, start + Duration::from_secs(4));
        assert!((eta_early - 1.0).abs() < 1e-6);

        // Tick after 5s settle duration: observed eta = 25 MB / 100 MB = 0.25
        // EWMA: 0.3 * 0.25 + 0.7 * 1.0 = 0.075 + 0.700 = 0.775
        let eta_settled =
            ctrl.update_effectiveness(mount, free_at_4s, start + Duration::from_secs(6));
        assert!((eta_settled - 0.775).abs() < 1e-6);
        assert_eq!(ctrl.release_efficiency(mount), eta_settled);
    }

    #[test]
    fn ineffective_releases_scale_the_cumulative_target_on_escalation() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        ctrl.set_release_efficiency(mount, 0.25);
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        let red = test_response(PressureLevel::Red, 0.7, 3);

        assert_eq!(ctrl.files_to_release(mount, &orange, 20, 20), 4);
        assert_eq!(ctrl.files_to_release(mount, &orange, 16, 20), 0);
        assert_eq!(ctrl.files_to_release(mount, &red, 16, 20), 8);
        assert_eq!(ctrl.files_to_release(mount, &red, 8, 20), 0);
    }

    #[test]
    fn settled_ineffectiveness_reopens_an_unmet_release_target() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        let now = Instant::now();

        assert_eq!(ctrl.files_to_release(mount, &orange, 10, 10), 1);
        ctrl.record_release(mount, 100, 1_000, now);
        assert_eq!(ctrl.files_to_release(mount, &orange, 9, 10), 0);
        // A snapshot-pinned release freed nothing: the EWMA falls to 0.7.
        ctrl.update_effectiveness(mount, 1_000, now + RELEASE_SETTLE_DURATION);
        assert_eq!(ctrl.files_to_release(mount, &orange, 9, 10), 1);
        assert_eq!(ctrl.files_to_release(mount, &orange, 8, 10), 0);
    }

    #[test]
    fn scaled_targets_are_bounded_and_do_not_repeat_at_steady_pressure() {
        let mount = Path::new("/test");
        for eta in [0.05, 0.25, 0.5, 0.75, 1.0] {
            for total in 0..=32 {
                for available in 0..=total {
                    for target in 0..=8 {
                        // Each case is a distinct startup inventory, not an
                        // unexplained loss from the previous case's pool.
                        let mut ctrl = BallastReleaseController::new(30);
                        ctrl.set_release_efficiency(mount, eta);
                        let response = test_response(PressureLevel::Green, 0.0, target);
                        let count = ctrl.files_to_release(mount, &response, available, total);
                        assert!(count <= available);
                        assert_eq!(
                            ctrl.files_to_release(mount, &response, available - count, total),
                            0,
                            "eta={eta}, total={total}, available={available}, target={target}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn emergency_releases_actual_inventory_after_config_shrink() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let critical = test_response(PressureLevel::Critical, 0.0, 0);
        let urgent = test_response(PressureLevel::Red, 0.95, 0);
        for configured in [0, 1, 3, 5, 10] {
            assert_eq!(ctrl.files_to_release(mount, &critical, 5, configured), 5);
            assert_eq!(ctrl.files_to_release(mount, &urgent, 5, configured), 5);
        }
    }

    #[test]
    fn invalid_efficiency_cannot_disable_pressure_release() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let response = test_response(PressureLevel::Orange, 0.4, 1);
        for efficiency in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            ctrl.set_release_efficiency(mount, efficiency);
            assert_eq!(ctrl.release_efficiency(mount), 1.0);
            assert_eq!(ctrl.files_to_release(mount, &response, 10, 10), 1);
        }
        // An invalid urgency alone does not fabricate an emergency at Green.
        let unknown = test_response(PressureLevel::Green, f64::NAN, 0);
        assert_eq!(ctrl.files_to_release(mount, &unknown, 10, 10), 0);
    }

    #[test]
    fn overlapping_releases_preserve_bytes_baseline_and_last_settle_time() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let now = Instant::now();
        ctrl.record_release(mount, 100, 1_000, now);
        ctrl.record_release(mount, 300, 1_025, now + Duration::from_secs(3));
        assert_eq!(
            ctrl.states[mount].pending_release,
            Some(PendingRelease {
                bytes_released: 400,
                free_before: 1_000,
                released_at: now + Duration::from_secs(3),
            })
        );
        assert_eq!(
            ctrl.update_effectiveness(mount, 1_025, now + Duration::from_secs(6)),
            1.0
        );
        // 25 observed bytes out of 400 released: eta = 0.7 + 0.3 * 0.0625.
        let eta = ctrl.update_effectiveness(mount, 1_025, now + Duration::from_secs(8));
        assert!((eta - 0.71875).abs() < 1e-6);
        assert!(ctrl.states[mount].pending_release.is_none());
        assert_eq!(
            ctrl.update_effectiveness(mount, 2_000, now + Duration::from_secs(20)),
            eta
        );
    }

    #[test]
    fn subsequent_release_settles_a_completed_measurement_first() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let now = Instant::now();
        ctrl.record_release(mount, 100, 1_000, now);
        ctrl.record_release(mount, 100, 1_025, now + Duration::from_secs(6));
        assert!((ctrl.release_efficiency(mount) - 0.775).abs() < 1e-6);
        let eta = ctrl.update_effectiveness(mount, 1_050, now + Duration::from_secs(11));
        assert!((eta - 0.6175).abs() < 1e-6);
    }

    #[test]
    fn empty_release_does_not_replace_pending_measurement() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let now = Instant::now();
        ctrl.record_release(mount, 100, 1_000, now);
        ctrl.record_release(mount, 0, 5_000, now + Duration::from_secs(4));
        let eta = ctrl.update_effectiveness(mount, 1_025, now + RELEASE_SETTLE_DURATION);
        assert!((eta - 0.775).abs() < 1e-6);
    }

    #[test]
    fn unrelated_cleanup_does_not_erase_low_efficiency_history() {
        let mut ctrl = BallastReleaseController::new(30);
        let mount = Path::new("/test");
        let now = Instant::now();
        ctrl.set_release_efficiency(mount, 0.25);
        ctrl.record_release(mount, 100, 1_000, now);
        let eta = ctrl.update_effectiveness(mount, 2_000, now + RELEASE_SETTLE_DURATION);
        assert!((eta - 0.475).abs() < 1e-6);
        // Samples for another mount do not contaminate this mount's history.
        assert_eq!(ctrl.release_efficiency(Path::new("/other")), 1.0);
    }

    #[test]
    fn partial_startup_pool_is_released_before_critical_pressure() {
        let mount = Path::new("/partial");
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        let red = test_response(PressureLevel::Red, 0.7, 3);
        for configured in [3, 10, 100, usize::MAX] {
            let mut ctrl = BallastReleaseController::new(30);
            assert_eq!(ctrl.files_to_release(mount, &orange, 3, configured), 1);
            assert_eq!(ctrl.files_to_release(mount, &orange, 2, configured), 0);
            assert_eq!(ctrl.files_to_release(mount, &red, 2, configured), 2);
            assert_eq!(ctrl.files_to_release(mount, &red, 0, configured), 0);
        }
    }

    #[test]
    fn partial_pool_release_failures_remain_retryable_without_spending_credit() {
        let mount = Path::new("/partial");
        let mut ctrl = BallastReleaseController::new(30);
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        for _ in 0..10 {
            // Recommendation only: no file actually disappeared.
            assert_eq!(ctrl.files_to_release(mount, &orange, 2, 20), 1);
        }
        ctrl.on_released(mount, 1);
        assert_eq!(ctrl.files_to_release(mount, &orange, 1, 20), 0);
        assert_eq!(ctrl.states[mount].release_credit, 1);
    }

    #[test]
    fn configured_capacity_changes_neither_fabricate_nor_forget_releases() {
        let mount = Path::new("/partial");
        let mut ctrl = BallastReleaseController::new(30);
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        let red = test_response(PressureLevel::Red, 0.7, 3);
        assert_eq!(ctrl.files_to_release(mount, &orange, 3, 20), 1);
        assert_eq!(ctrl.files_to_release(mount, &orange, 2, 20), 0);
        for configured in [0, 1, 2, 20, usize::MAX] {
            assert_eq!(ctrl.files_to_release(mount, &orange, 2, configured), 0);
            assert_eq!(ctrl.files_to_release(mount, &red, 2, configured), 2);
        }
    }

    #[test]
    fn external_depletion_and_refill_adjust_only_the_observed_mount() {
        let mount = Path::new("/partial");
        let other = Path::new("/other");
        let mut ctrl = BallastReleaseController::new(30);
        let red = test_response(PressureLevel::Red, 0.7, 3);
        assert_eq!(ctrl.files_to_release(mount, &red, 5, 20), 3);
        // An external release removed two files. No callback is necessary.
        assert_eq!(ctrl.files_to_release(mount, &red, 3, 20), 1);
        assert_eq!(ctrl.files_to_release(other, &red, 3, 20), 3);
        // Refilling one file consumes the space that release had provided.
        assert_eq!(ctrl.files_to_release(mount, &red, 4, 20), 2);
        assert_eq!(ctrl.files_to_release(mount, &red, 2, 20), 0);
        // Growing past the original inventory never creates negative credit.
        assert_eq!(ctrl.files_to_release(mount, &red, 8, 20), 3);
        assert_eq!(ctrl.states[mount].release_credit, 0);
    }

    #[test]
    fn release_and_replenish_callbacks_are_not_double_counted() {
        let mount = Path::new("/partial");
        let mut ctrl = BallastReleaseController::new(30);
        let red = test_response(PressureLevel::Red, 0.7, 3);
        assert_eq!(ctrl.files_to_release(mount, &red, 5, 20), 3);
        ctrl.on_released(mount, 2);
        assert_eq!(ctrl.files_to_release(mount, &red, 3, 20), 1);
        ctrl.on_replenished(mount, 1);
        assert_eq!(ctrl.files_to_release(mount, &red, 4, 20), 2);
        assert_eq!(ctrl.states[mount].release_credit, 1);
        assert_eq!(ctrl.released_since_green(mount), 1);
    }

    #[test]
    fn confirmed_release_before_first_sample_is_not_lost() {
        let mount = Path::new("/partial");
        let mut ctrl = BallastReleaseController::new(30);
        let red = test_response(PressureLevel::Red, 0.7, 3);
        ctrl.on_released(mount, 2);
        assert_eq!(ctrl.files_to_release(mount, &red, 3, 20), 1);
        ctrl.on_released(mount, 1);
        assert_eq!(ctrl.files_to_release(mount, &red, 2, 20), 0);
        assert_eq!(ctrl.states[mount].release_credit, 3);
    }

    #[test]
    fn empty_inventory_then_refill_does_not_strand_the_new_reserve() {
        let mount = Path::new("/partial");
        let mut ctrl = BallastReleaseController::new(30);
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        assert_eq!(ctrl.files_to_release(mount, &orange, 0, 20), 0);
        assert_eq!(ctrl.files_to_release(mount, &orange, 2, 20), 1);
        assert_eq!(ctrl.files_to_release(mount, &orange, 1, 20), 0);
        assert_eq!(ctrl.files_to_release(mount, &orange, 0, 20), 0);
        assert_eq!(ctrl.files_to_release(mount, &orange, 2, 20), 1);
    }

    #[test]
    fn real_partial_pool_can_release_escalate_and_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        // Provision only three of the configured five files.
        for _ in 0..3 {
            let report = mgr.replenish_one(None).unwrap();
            assert_eq!(report.files_created, 1);
        }
        assert_eq!(mgr.available_count(), 3);
        assert_eq!(mgr.config().file_count, 5);
        let mut ctrl = BallastReleaseController::new(0);
        ctrl.replenish_interval = Duration::ZERO;
        let orange = test_response(PressureLevel::Orange, 0.4, 1);
        let red = test_response(PressureLevel::Red, 0.7, 3);
        let first = ctrl
            .maybe_release(dir.path(), &mut mgr, &orange)
            .unwrap()
            .unwrap();
        assert_eq!(first.files_released, 1);
        assert!(first.bytes_freed > 0);
        assert_eq!(mgr.available_count(), 2);
        assert!(
            ctrl.maybe_release(dir.path(), &mut mgr, &orange)
                .unwrap()
                .is_none()
        );
        let next = ctrl
            .maybe_release(dir.path(), &mut mgr, &red)
            .unwrap()
            .unwrap();
        assert_eq!(next.files_released, 2);
        assert_eq!(mgr.available_count(), 0);
        assert!(
            ctrl.maybe_release(dir.path(), &mut mgr, &red)
                .unwrap()
                .is_none()
        );
        assert!(
            ctrl.maybe_replenish(dir.path(), &mut mgr, PressureLevel::Green, &|| 50.0)
                .unwrap()
        );
        assert_eq!(mgr.available_count(), 1);
        let rebuilt = ctrl
            .maybe_release(dir.path(), &mut mgr, &red)
            .unwrap()
            .unwrap();
        assert_eq!(rebuilt.files_released, 1);
    }

    #[test]
    fn maintenance_does_not_confuse_physical_count_with_byte_coverage() {
        let mount = Path::new("/mixed-size-reserve");
        for available in [0, 1, 2, 3, 4, usize::MAX] {
            let mut ctrl = BallastReleaseController::new(0);
            ctrl.observe_level(mount, PressureLevel::Green);
            // Four small adopted files may cover fewer than three new slots.
            // Only the provisioner can establish actual verified byte coverage.
            assert!(ctrl.is_ready_for_replenish(mount, PressureLevel::Green, available, 3));
            assert!(!ctrl.is_ready_for_replenish(mount, PressureLevel::Green, available, 3));
        }
    }

    #[test]
    fn unsuccessful_or_noop_attempts_are_paced_without_success_callbacks() {
        let mount = Path::new("/test");
        let mut ctrl = BallastReleaseController::new(0);
        let start = Instant::now();
        ctrl.states
            .entry(mount.to_path_buf())
            .or_default()
            .green_since = Some(start);
        assert!(ctrl.is_ready_for_replenish_at(mount, PressureLevel::Green, 3, start));
        // No on_replenished callback: a full pool, floor refusal, or error.
        for seconds in 0..300 {
            assert!(!ctrl.is_ready_for_replenish_at(
                mount,
                PressureLevel::Green,
                3,
                start + Duration::from_secs(seconds),
            ));
        }
        assert!(ctrl.is_ready_for_replenish_at(
            mount,
            PressureLevel::Green,
            3,
            start + Duration::from_secs(300),
        ));
        assert!(!ctrl.is_ready_for_replenish_at(
            mount,
            PressureLevel::Green,
            3,
            start + Duration::from_secs(301),
        ));
        assert_eq!(ctrl.released_since_green(mount), 0);
    }

    #[test]
    fn validation_keeps_green_cooldown_and_disabled_pool_vetoes() {
        let mount = Path::new("/test");
        let mut ctrl = BallastReleaseController::new(1);
        let start = Instant::now();
        assert!(!ctrl.is_ready_for_replenish_at(mount, PressureLevel::Green, 3, start));
        ctrl.states
            .entry(mount.to_path_buf())
            .or_default()
            .green_since = Some(start);
        assert!(!ctrl.is_ready_for_replenish_at(
            mount,
            PressureLevel::Green,
            3,
            start + Duration::from_secs(59),
        ));
        let ready = start + Duration::from_secs(60);
        for level in [
            PressureLevel::Yellow,
            PressureLevel::Orange,
            PressureLevel::Red,
            PressureLevel::Critical,
        ] {
            assert!(!ctrl.is_ready_for_replenish_at(mount, level, 3, ready));
        }
        assert!(!ctrl.is_ready_for_replenish_at(mount, PressureLevel::Green, 0, ready));
        // Rejections did not consume a maintenance attempt.
        assert!(ctrl.states[mount].last_replenish_time.is_none());
        assert!(ctrl.is_ready_for_replenish_at(mount, PressureLevel::Green, 3, ready));
    }

    #[test]
    fn maintenance_attempt_budgets_are_independent_per_mount() {
        let first = Path::new("/first");
        let second = Path::new("/second");
        let mut ctrl = BallastReleaseController::new(0);
        let now = Instant::now();
        for mount in [first, second] {
            ctrl.states
                .entry(mount.to_path_buf())
                .or_default()
                .green_since = Some(now);
            assert!(ctrl.is_ready_for_replenish_at(mount, PressureLevel::Green, 3, now));
        }
        for mount in [first, second] {
            assert!(!ctrl.is_ready_for_replenish_at(mount, PressureLevel::Green, 3, now));
        }
    }

    #[test]
    fn successful_completion_extends_the_interval_after_a_slow_attempt() {
        let mount = Path::new("/test");
        let mut ctrl = BallastReleaseController::new(0);
        let start = Instant::now();
        ctrl.states
            .entry(mount.to_path_buf())
            .or_default()
            .green_since = Some(start);
        assert!(ctrl.is_ready_for_replenish_at(mount, PressureLevel::Green, 3, start));
        ctrl.on_replenished(mount, 1);
        // Inject the completion time without sleeping for a slow allocation.
        ctrl.states.get_mut(mount).unwrap().last_replenish_time =
            Some(start + Duration::from_secs(120));
        assert!(!ctrl.is_ready_for_replenish_at(
            mount,
            PressureLevel::Green,
            3,
            start + Duration::from_secs(300),
        ));
        assert!(!ctrl.is_ready_for_replenish_at(
            mount,
            PressureLevel::Green,
            3,
            start + Duration::from_secs(419),
        ));
        assert!(ctrl.is_ready_for_replenish_at(
            mount,
            PressureLevel::Green,
            3,
            start + Duration::from_secs(420),
        ));
    }

    #[test]
    fn stale_full_inventory_cannot_disable_reserve_repair() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        assert_eq!(mgr.provision(None).unwrap().files_created, 5);
        let missing = dir.path().join("SBH_BALLAST_FILE_00001.dat");
        std::fs::remove_file(&missing).unwrap();
        // The long-lived daemon's manager has not been reopened or rescanned.
        assert_eq!(mgr.available_count(), 5);
        let mut ctrl = BallastReleaseController::new(0);
        assert!(
            ctrl.maybe_replenish(dir.path(), &mut mgr, PressureLevel::Green, &|| 50.0)
                .unwrap()
        );
        assert_eq!(std::fs::metadata(missing).unwrap().len(), 8192);
        assert_eq!(mgr.available_count(), 5);
    }

    #[test]
    fn damaged_full_inventory_can_be_repaired_without_waiting_for_a_release() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        assert_eq!(mgr.provision(None).unwrap().files_created, 5);
        let damaged = dir.path().join("SBH_BALLAST_FILE_00001.dat");
        std::fs::write(&damaged, b"incomplete reserve").unwrap();
        assert_eq!(mgr.available_count(), 5);
        let mut ctrl = BallastReleaseController::new(0);
        assert!(
            ctrl.maybe_replenish(dir.path(), &mut mgr, PressureLevel::Green, &|| 50.0)
                .unwrap()
        );
        assert_eq!(std::fs::metadata(damaged).unwrap().len(), 8192);
        assert!(mgr.inventory().iter().all(|file| file.integrity_ok));
    }

    #[test]
    fn healthy_full_pool_validation_is_a_paced_noop() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr =
            BallastManager::new_unfloored(dir.path().to_path_buf(), test_config()).unwrap();
        assert_eq!(mgr.provision(None).unwrap().files_created, 5);
        let retained = dir.path().join("SBH_BALLAST_FILE_00001.dat");
        let before = std::fs::read(&retained).unwrap();
        let mut ctrl = BallastReleaseController::new(0);
        assert!(
            !ctrl
                .maybe_replenish(dir.path(), &mut mgr, PressureLevel::Green, &|| 50.0)
                .unwrap()
        );
        assert!(ctrl.states[dir.path()].last_replenish_time.is_some());
        assert!(!ctrl.is_ready_for_replenish(dir.path(), PressureLevel::Green, 5, 5));
        assert_eq!(std::fs::read(retained).unwrap(), before);
        assert_eq!(mgr.available_count(), 5);
    }
}
