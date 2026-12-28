//! Per-mount control state machine and the tick cadence rule.
//!
//! One [`MountController`] per monitored mount decides, from that mount's own
//! pressure reading and what sbh can actually do on it (its [`MountSurface`]),
//! whether the mount is being reclaimed, maintained, only observed, recovering
//! from a write failure, or idle. The daemon combines the controllers' cadence
//! contributions into one tick with [`global_tick`]: a mount sbh cannot act on
//! never tightens the loop. That rule is what ends the v0.5.1 hot loop where a
//! pressured `/` with no root_path drove the Orange poll interval while every
//! tick logged "cannot reclaim, backing off" and starved the mounts that did
//! have work.
//!
//! The controller is pure: it takes a [`MountTickInput`] and returns a
//! [`MountDecision`]. Filesystem probes, ballast release and scan dispatch stay
//! in the daemon, which is what keeps every transition table-testable.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::monitor::burst::ReserveMethod;
use crate::monitor::inode_pressure::InodePressureEvidence;
use crate::monitor::pid::PressureLevel;
use crate::monitor::ram_scratch::SwapReclaimPressure;

mod idle_wake;
use idle_wake::IdleWake;

/// Poll interval while a mount is in [`MountState::Recovery`]: fast enough to
/// notice the volume becoming writable again, slow enough not to hammer it.
pub const RECOVERY_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Cap on the idle rescan backoff (`min_rescan_interval * 2^n`).
pub const IDLE_BACKOFF_CAP: Duration = Duration::from_hours(1);

/// Green ticks a reclaiming mount must see in a row before it returns to
/// maintenance. Keeps a mount that oscillates around a threshold from
/// flapping between cadences.
pub const DEFAULT_RECOVERY_CLEAN_WINDOWS: u32 = 3;

// ──────────────────── surface ────────────────────

/// What sbh can do on a mount. Derived by the daemon each tick from config
/// (root_paths, cross_devices), the ballast coordinator and, once catalog
/// roots exist, the catalog derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MountSurface {
    /// Configured `scanner.root_paths` that live on this mount and are not
    /// known to be unreadable.
    pub configured_roots: usize,
    /// Configured roots on this mount the system does not let sbh read. They
    /// look empty, so they are nothing sbh can act on.
    pub refused_roots: usize,
    /// Configured roots on this mount's disk that another mount of it shows.
    /// That mount sees the same pressure and scans them, so this one does not.
    pub peer_roots: usize,
    /// Catalog-derived roots (known-safe caches) on this mount.
    pub catalog_roots: usize,
    /// The mount has a ballast pool sbh can release.
    pub ballast_pool: bool,
    /// `scanner.cross_devices = true`: pressure here may drive scans of every
    /// configured root, so the mount is actionable even without its own root.
    pub cross_device_fallback: bool,
}

/// Which kind of surface a mount offers, in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceKind {
    /// At least one configured root on the mount's disk.
    Configured,
    /// Only catalog-derived roots: scans are catalog-only.
    Catalog,
    /// No roots here but cross-device reclamation may relieve it.
    CrossDevice,
    /// Only a ballast pool: release is possible, scanning is not.
    BallastOnly,
    /// Nothing sbh can act on.
    None,
}

impl MountSurface {
    /// The most capable kind of surface this mount offers.
    #[must_use]
    pub const fn kind(self) -> SurfaceKind {
        if self.configured_roots > 0 || self.peer_roots > 0 {
            SurfaceKind::Configured
        } else if self.catalog_roots > 0 {
            SurfaceKind::Catalog
        } else if self.cross_device_fallback {
            SurfaceKind::CrossDevice
        } else if self.ballast_pool {
            SurfaceKind::BallastOnly
        } else {
            SurfaceKind::None
        }
    }

    /// Whether the mount can be scanned at all.
    #[must_use]
    pub const fn scannable(self) -> bool {
        self.configured_roots > 0 || self.catalog_roots > 0 || self.cross_device_fallback
    }

    /// Whether the mount can be acted on in any way.
    #[must_use]
    pub const fn actionable(self) -> bool {
        self.scannable() || self.ballast_pool
    }

    /// Why a mount that cannot be acted on is only observed.
    const fn observe_reason(self) -> IdleReason {
        if self.peer_roots > 0 {
            IdleReason::ScannedThroughAnotherMount
        } else if self.refused_roots > 0 {
            IdleReason::RootsUnreadable
        } else {
            IdleReason::NoSurface
        }
    }
}

impl fmt::Display for SurfaceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configured => "configured",
            Self::Catalog => "catalog",
            Self::CrossDevice => "cross_device",
            Self::BallastOnly => "ballast_only",
            Self::None => "none",
        })
    }
}

// ──────────────────── state ────────────────────

/// Control state of one mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountState {
    /// Reported and notified, never scanned, never drives the tick.
    ObserveOnly,
    /// Healthy and actionable: maintenance cadence, ballast replenish,
    /// predictive scans only.
    Maintain,
    /// Under pressure (or predicted to be): scans and ballast release on the
    /// PID cadence.
    Reclaim,
    /// The executor could not write on this mount (EROFS/ENOSPC); wait for a
    /// successful probe, then resume the work needed to restore headroom.
    Recovery,
    /// A full pass found nothing to reclaim and no ballast to release; rescan
    /// on new pressure, wake signals, or after an exponential backoff.
    Idle,
}

impl MountState {
    /// Stable snake_case name used in `state.json`, logs and `sbh status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObserveOnly => "observe_only",
            Self::Maintain => "maintain",
            Self::Reclaim => "reclaim",
            Self::Recovery => "recovery",
            Self::Idle => "idle",
        }
    }
}

impl fmt::Display for MountState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a mount is not being worked on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdleReason {
    /// No root_path, catalog root, ballast pool or cross-device fallback on
    /// this device: sbh has nothing it could act on.
    #[serde(rename = "no_root_path_on_device")]
    NoSurface,
    /// The system lets sbh read none of the configured roots here.
    RootsUnreadable,
    /// The configured roots of this disk are on another mount of it.
    ScannedThroughAnotherMount,
    /// The last full pass produced zero dispatchable candidates and the pool
    /// had nothing left to release.
    NothingToReclaim,
    /// Waiting for the volume to accept writes again.
    WriteFailure,
}

impl IdleReason {
    /// Stable snake_case name used in `state.json`, logs and `sbh status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSurface => "no_root_path_on_device",
            Self::RootsUnreadable => "roots_unreadable",
            Self::ScannedThroughAnotherMount => "scanned_through_another_mount",
            Self::NothingToReclaim => "nothing_to_reclaim",
            Self::WriteFailure => "write_failure",
        }
    }
}

impl fmt::Display for IdleReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ──────────────────── inputs / outputs ────────────────────

/// The resource whose candidate rules a reclaim pass actually examines.
/// Equal pressure levels do not make an empty byte pass evidence about inodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReclaimResource {
    /// Ordinary filesystem capacity and its byte forecast.
    #[default]
    Bytes,
    /// Bounded tmpfs relief for the host's swap shortfall.
    Swap,
    /// Finite filesystem inode capacity, including zero-byte artifacts.
    Inodes,
}

/// Signals that wake an idle mount before its backoff expires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WakeSignals {
    /// Filesystem events touched roots on this mount.
    pub dirty_roots: bool,
    /// Operator asked for a scan (SIGUSR1).
    pub forced_scan: bool,
    /// Config reload changed what sbh may act on.
    pub reload: bool,
}

impl WakeSignals {
    /// Whether any wake signal fired.
    #[must_use]
    pub const fn any(self) -> bool {
        self.dirty_roots || self.forced_scan || self.reload
    }

    /// Every signal raised in either set: a wake held for a mount keeps all
    /// the signals raised since it last reached that mount's controller.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            dirty_roots: self.dirty_roots || other.dirty_roots,
            forced_scan: self.forced_scan || other.forced_scan,
            reload: self.reload || other.reload,
        }
    }
}

/// Everything the controller looks at on one tick.
#[derive(Debug, Clone, Copy)]
pub struct MountTickInput {
    /// The mount's own pressure level from its PID controller.
    pub level: PressureLevel,
    /// The mount's own urgency (0.0–1.0).
    pub urgency: f64,
    /// Free space on the mount, percent.
    pub free_pct: f64,
    /// EWMA time-to-red, when the estimator has one.
    pub seconds_to_red: Option<f64>,
    /// Whether the prediction clears the configured confidence floor.
    pub prediction_confident: bool,
    /// What sbh can act on here this tick.
    pub surface: MountSurface,
    /// The mount's ballast pool still has files to release.
    pub releasable_ballast: bool,
    /// The executor reported a write failure on this mount since last tick.
    pub recovery_needed: bool,
    /// Result of the daemon's probe write while in `Recovery` (`None` when no
    /// probe was attempted this tick).
    pub recovery_probe_ok: Option<bool>,
    /// Signals that wake an idle mount early.
    pub wake: WakeSignals,
    /// The tick's clock, so backoffs are testable.
    pub now: Instant,
}

/// What the daemon should do for this mount on this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountDecision {
    /// State after this tick.
    pub state: MountState,
    /// `(from, to)` when this tick changed the state.
    pub transition: Option<(MountState, MountState)>,
    /// Dispatch a scan for this mount's roots.
    pub scan: bool,
    /// Release ballast on this mount. Reclaim follows the behavior matrix;
    /// Recovery retries emergency reserve release on its bounded cadence.
    pub release_ballast: bool,
    /// Attempt a probe write on the mount (it is recovering).
    pub probe_write: bool,
}

/// Tunables, derived from config by the daemon.
#[derive(Debug, Clone, Copy)]
pub struct MountControllerConfig {
    /// Predictive escalation: enter `Reclaim` when time-to-red is within this.
    /// Zero disables predictive escalation without disabling pressure response.
    pub action_horizon: Duration,
    /// Green ticks in a row before `Reclaim` returns to `Maintain`.
    pub recovery_clean_windows: u32,
    /// First idle backoff; doubles on each empty pass, capped at
    /// [`IDLE_BACKOFF_CAP`].
    pub min_rescan_interval: Duration,
    /// Configured Red threshold, retained for caller compatibility. Recovery
    /// does not wait to reach this floor: successful cleanup must create that
    /// headroom after a probe establishes that the filesystem is writable.
    pub red_min_free_pct: f64,
}

impl Default for MountControllerConfig {
    fn default() -> Self {
        Self {
            action_horizon: Duration::from_mins(30),
            recovery_clean_windows: DEFAULT_RECOVERY_CLEAN_WINDOWS,
            min_rescan_interval: Duration::from_mins(5),
            red_min_free_pct: 6.0,
        }
    }
}

// ──────────────────── controller ────────────────────

/// Control state for one mount. See the module docs for the state machine.
#[derive(Debug, Clone)]
pub struct MountController {
    mount: PathBuf,
    config: MountControllerConfig,
    state: MountState,
    idle_reason: Option<IdleReason>,
    level: PressureLevel,
    urgency: f64,
    surface: MountSurface,
    entered_at: Option<Instant>,
    /// Consecutive Green ticks while reclaiming.
    clean_ticks: u32,
    /// Empty passes in a row; drives the idle backoff exponent.
    empty_passes: u32,
    /// When an idle mount may be rescanned without a wake signal.
    idle_until: Option<Instant>,
    /// Pressure already attempted during the current empty-pass incident.
    idle_wake: IdleWake,
    /// Empty-pass evidence belongs to the resource the scanner examined.
    resource: ReclaimResource,
    /// A delayed pass from an earlier resource episode cannot park this one,
    /// even if the mount has since returned to the same resource and level.
    resource_changed_at: Option<Instant>,
    /// Only a native release attempt consumes the Recovery retry interval.
    last_recovery_release_attempt: Option<Instant>,
    last_transition: Option<(MountState, MountState)>,
}

impl MountController {
    /// A controller for `mount`, starting as observe-only until it is given
    /// a surface.
    #[must_use]
    pub fn new(mount: PathBuf, config: MountControllerConfig) -> Self {
        Self {
            mount,
            config,
            state: MountState::ObserveOnly,
            idle_reason: Some(IdleReason::NoSurface),
            level: PressureLevel::Green,
            urgency: 0.0,
            surface: MountSurface::default(),
            entered_at: None,
            clean_ticks: 0,
            empty_passes: 0,
            idle_until: None,
            idle_wake: IdleWake::default(),
            resource: ReclaimResource::Bytes,
            resource_changed_at: None,
            last_recovery_release_attempt: None,
            last_transition: None,
        }
    }

    /// The mount point this controller owns.
    #[must_use]
    pub fn mount(&self) -> &Path {
        &self.mount
    }

    /// Current control state.
    #[must_use]
    pub const fn state(&self) -> MountState {
        self.state
    }

    /// Why the mount is not being worked on, when it is not.
    #[must_use]
    pub const fn idle_reason(&self) -> Option<IdleReason> {
        self.idle_reason
    }

    /// Pressure level seen on the last tick.
    #[must_use]
    pub const fn level(&self) -> PressureLevel {
        self.level
    }

    /// Urgency seen on the last tick.
    #[must_use]
    pub const fn urgency(&self) -> f64 {
        self.urgency
    }

    /// Surface seen on the last tick.
    #[must_use]
    pub const fn surface(&self) -> MountSurface {
        self.surface
    }

    /// Consecutive empty passes; drives the idle backoff exponent.
    #[must_use]
    pub const fn empty_passes(&self) -> u32 {
        self.empty_passes
    }

    /// Time at which an idle mount rescans on its own, if it is idle.
    #[must_use]
    pub const fn idle_until(&self) -> Option<Instant> {
        self.idle_until
    }

    /// Replace the tunables (config reload).
    pub fn set_config(&mut self, config: MountControllerConfig) {
        self.config = config;
    }

    /// Advance one ordinary byte-pressure tick. Multi-resource callers use
    /// [`Self::observe_resource`] to preserve the scan objective.
    pub fn observe(&mut self, input: MountTickInput) -> MountDecision {
        self.observe_resource(input, ReclaimResource::Bytes)
    }

    /// Advance using the resource admitted to this tick's scanner request.
    /// A newly actionable objective gets its own empty-pass evidence without
    /// changing any surface, pressure, recovery or mutation permission.
    #[allow(clippy::too_many_lines)]
    pub fn observe_resource(
        &mut self,
        input: MountTickInput,
        resource: ReclaimResource,
    ) -> MountDecision {
        let resource_changed = self.resource != resource;
        if resource_changed {
            self.resource = resource;
            self.resource_changed_at = Some(input.now);
            self.empty_passes = 0;
            self.idle_wake.reset();
        }
        self.level = input.level;
        self.urgency = input.urgency;
        self.surface = input.surface;
        let before = self.state;

        let pressured = input.level >= PressureLevel::Yellow;
        let predicted = !self.config.action_horizon.is_zero()
            && input.prediction_confident
            && input.seconds_to_red.is_some_and(|seconds| {
                seconds.is_finite()
                    && seconds >= 0.0
                    && seconds <= self.config.action_horizon.as_secs_f64()
            });
        let wants_reclaim = pressured || predicted;
        let pressure_wake =
            self.idle_wake
                .observe(input.level, predicted, self.config.recovery_clean_windows);

        // A new executor failure dominates even a successful probe reported
        // on this tick: their relative order is unknown. Require a later
        // successful probe before resuming work on this mount.
        if input.recovery_needed && self.state != MountState::Recovery {
            self.enter(
                MountState::Recovery,
                Some(IdleReason::WriteFailure),
                input.now,
            );
        }

        match self.state {
            MountState::ObserveOnly => {
                if input.surface.actionable() {
                    let next = if wants_reclaim {
                        MountState::Reclaim
                    } else {
                        MountState::Maintain
                    };
                    self.enter(next, None, input.now);
                } else {
                    self.idle_reason = Some(input.surface.observe_reason());
                }
            }
            MountState::Maintain => {
                if !input.surface.actionable() {
                    self.enter(
                        MountState::ObserveOnly,
                        Some(input.surface.observe_reason()),
                        input.now,
                    );
                } else if wants_reclaim {
                    self.enter(MountState::Reclaim, None, input.now);
                }
            }
            MountState::Reclaim => {
                if !input.surface.actionable() {
                    self.enter(
                        MountState::ObserveOnly,
                        Some(input.surface.observe_reason()),
                        input.now,
                    );
                } else if wants_reclaim {
                    self.clean_ticks = 0;
                } else {
                    self.clean_ticks = self.clean_ticks.saturating_add(1);
                    if self.clean_ticks >= self.config.recovery_clean_windows {
                        self.enter(MountState::Maintain, None, input.now);
                    }
                }
            }
            MountState::Recovery => {
                // Writability and healthy capacity are different conditions.
                // Waiting for free_pct >= red_min deadlocks recovery: scanning
                // is paused here, yet cleanup is what must restore headroom.
                // The write probe is necessary, but invalid capacity evidence
                // or another executor failure must never authorize a retry.
                if !input.recovery_needed
                    && input.recovery_probe_ok == Some(true)
                    && input.free_pct.is_finite()
                    && (0.0..=100.0).contains(&input.free_pct)
                {
                    let next = if !input.surface.actionable() {
                        MountState::ObserveOnly
                    } else if wants_reclaim {
                        MountState::Reclaim
                    } else {
                        MountState::Maintain
                    };
                    let reason =
                        (next == MountState::ObserveOnly).then_some(input.surface.observe_reason());
                    self.enter(next, reason, input.now);
                }
            }
            MountState::Idle => {
                let backoff_expired = self.idle_until.is_none_or(|until| input.now >= until);
                if !input.surface.actionable() {
                    self.enter(
                        MountState::ObserveOnly,
                        Some(input.surface.observe_reason()),
                        input.now,
                    );
                } else if input.wake.any()
                    || resource_changed
                    || backoff_expired
                    || input.releasable_ballast
                    || (pressure_wake && input.surface.scannable())
                {
                    if input.wake.forced_scan || input.wake.reload {
                        self.empty_passes = 0;
                        self.idle_wake.reset();
                    }
                    // Consume a pressure wake only when there is a surface
                    // on which it can run. Empty passes retain their count;
                    // unchanged pressure must still back off after this retry.
                    self.idle_wake.cover();
                    let next = if wants_reclaim {
                        MountState::Reclaim
                    } else {
                        MountState::Maintain
                    };
                    self.enter(next, None, input.now);
                }
            }
        }

        let transition = (self.state != before).then_some((before, self.state));
        self.last_transition = transition.or(self.last_transition);

        let scan = self.state == MountState::Reclaim && input.surface.scannable();
        // An inode-pressure scan deliberately has no ordinary ballast surface,
        // but ENOSPC recovery still needs sacrificial reserve to restore writes.
        let release_ballast = input.releasable_ballast
            && ((self.state == MountState::Reclaim && input.surface.ballast_pool)
                || self.recovery_release_due(input.now));
        MountDecision {
            state: self.state,
            transition,
            scan,
            release_ballast,
            probe_write: self.state == MountState::Recovery,
        }
    }

    /// Whether this recovery episode can attempt another emergency release.
    /// The daemon also checks other recovery controllers sharing the same pool.
    #[must_use]
    pub fn recovery_release_due(&self, now: Instant) -> bool {
        self.state == MountState::Recovery
            && self
                .last_recovery_release_attempt
                .is_none_or(|last| now.saturating_duration_since(last) >= RECOVERY_POLL_INTERVAL)
    }

    /// Pace failed or partial emergency releases while recovery holds scans.
    /// Call only after a real native attempt is admitted: missing inventory,
    /// disabled mutation or a refused scheduling opportunity spends no retry.
    pub fn note_recovery_release_attempt(&mut self, now: Instant) {
        if self.state == MountState::Recovery {
            self.last_recovery_release_attempt = Some(now);
        }
    }

    /// Record a full scan outcome together with the pressure it examined.
    ///
    /// An empty result from before an escalation cannot prove that the new
    /// pressure has nothing reclaimable. Keep that retry live; positive
    /// results still reset the streak, and same-level empty passes still pace.
    ///
    /// A `background` pass (a Green maintenance walk or an event-scoped pass)
    /// ran on the scanner's own schedule, not for whatever put this mount in
    /// Reclaim. A confident prediction escalates at Green, so the level alone
    /// cannot tell a late maintenance result from the prediction's own pass:
    /// an empty background result leaves a Reclaim mount live (bd-lihi). It
    /// still parks a Maintain mount, as before.
    pub fn note_pass_at_level(
        &mut self,
        pass_level: PressureLevel,
        background: bool,
        dispatchable_candidates: usize,
        releasable_ballast: bool,
        now: Instant,
    ) -> Option<(MountState, MountState)> {
        if dispatchable_candidates == 0
            && (pass_level < self.level || (background && self.state == MountState::Reclaim))
        {
            return None;
        }
        self.note_pass(dispatchable_candidates, releasable_ballast, now)
    }

    /// Apply asynchronous scan evidence only to the resource episode it saw.
    /// Unknown or stale empty observations prove nothing; positive discoveries
    /// keep their existing ability to reset the empty-pass streak.
    #[allow(clippy::too_many_arguments)]
    pub fn note_pass_for_resource(
        &mut self,
        resource: Option<ReclaimResource>,
        started_at: Instant,
        pass_level: PressureLevel,
        background: bool,
        dispatchable_candidates: usize,
        releasable_ballast: bool,
        now: Instant,
    ) -> Option<(MountState, MountState)> {
        if dispatchable_candidates == 0
            && (resource != Some(self.resource)
                || self
                    .resource_changed_at
                    .is_some_and(|changed_at| started_at < changed_at))
        {
            return None;
        }
        self.note_pass_at_level(
            pass_level,
            background,
            dispatchable_candidates,
            releasable_ballast,
            now,
        )
    }

    /// Record the outcome of a full scan pass over this mount's roots.
    ///
    /// A pass with nothing dispatchable and no ballast left to release parks
    /// the mount in `Idle` with an exponential rescan backoff; anything found
    /// resets the backoff. Returns the transition, if any.
    /// Asynchronous callers should use [`Self::note_pass_for_resource`] so a
    /// delayed result cannot consume a newer pressure or resource wake.
    pub fn note_pass(
        &mut self,
        dispatchable_candidates: usize,
        releasable_ballast: bool,
        now: Instant,
    ) -> Option<(MountState, MountState)> {
        if dispatchable_candidates > 0 {
            self.empty_passes = 0;
            self.idle_wake.reset();
            return None;
        }
        if releasable_ballast || !matches!(self.state, MountState::Reclaim | MountState::Maintain) {
            return None;
        }
        // A pass over folders sbh cannot read finds nothing, whatever is in
        // them (bd-2ehh).
        if self.surface.refused_roots > 0 && !self.surface.scannable() {
            return None;
        }
        self.empty_passes = self.empty_passes.saturating_add(1);
        self.idle_wake.cover();
        let before = self.state;
        self.enter(MountState::Idle, Some(IdleReason::NothingToReclaim), now);
        self.idle_until = Some(now + self.idle_backoff());
        Some((before, self.state))
    }

    /// `min_rescan_interval * 2^(empty_passes - 1)`, capped.
    #[must_use]
    pub fn idle_backoff(&self) -> Duration {
        let exponent = self.empty_passes.saturating_sub(1).min(16);
        let scaled = self
            .config
            .min_rescan_interval
            .saturating_mul(1u32 << exponent);
        scaled.min(IDLE_BACKOFF_CAP)
    }

    /// This mount's contribution to the daemon tick.
    ///
    /// `pid_interval` is the interval the mount's own PID controller asked
    /// for. Mounts sbh is not working on contribute nothing, so they can never
    /// tighten the loop.
    #[must_use]
    pub fn cadence(&self, base_poll: Duration, pid_interval: Duration) -> Option<Duration> {
        match self.state {
            MountState::ObserveOnly | MountState::Idle => None,
            MountState::Maintain => Some(base_poll),
            MountState::Reclaim => Some(pid_interval.min(base_poll)),
            MountState::Recovery => Some(RECOVERY_POLL_INTERVAL),
        }
    }

    fn enter(&mut self, next: MountState, reason: Option<IdleReason>, now: Instant) {
        if self.state == next {
            return;
        }
        self.state = next;
        self.idle_reason = reason;
        self.entered_at = Some(now);
        self.last_recovery_release_attempt = None;
        if next != MountState::Reclaim {
            self.clean_ticks = 0;
        }
        if next != MountState::Idle {
            self.idle_until = None;
        }
    }
}

/// Combine per-mount cadence contributions into one tick: the tightest
/// interval among mounts sbh is working on, or the base poll when none is.
#[must_use]
pub fn global_tick<I>(contributions: I, base_poll: Duration) -> Duration
where
    I: IntoIterator<Item = Option<Duration>>,
{
    contributions
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(base_poll)
        .min(base_poll)
}

/// How sbh could reclaim space on a mount, for `state.json`, `sbh status`,
/// `sbh check` and `sbh doctor`: the surface kind read as a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReclaimCapability {
    /// Configured roots on the mount can be scanned and cleaned.
    Configured,
    /// Only catalog roots (known-safe caches) can be cleaned.
    Catalog,
    /// No root here; `scanner.cross_devices` lets other roots' cleanup help.
    CrossDevice,
    /// Only a ballast pool: release is possible, nothing can be cleaned.
    BallastOnly,
    /// Nothing at all: pressure here can only be observed.
    #[default]
    None,
}

impl ReclaimCapability {
    /// The capability a surface kind amounts to.
    #[must_use]
    pub const fn from_surface(kind: SurfaceKind) -> Self {
        match kind {
            SurfaceKind::Configured => Self::Configured,
            SurfaceKind::Catalog => Self::Catalog,
            SurfaceKind::CrossDevice => Self::CrossDevice,
            SurfaceKind::BallastOnly => Self::BallastOnly,
            SurfaceKind::None => Self::None,
        }
    }

    /// The `state.json` spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::Catalog => "catalog",
            Self::CrossDevice => "cross_device",
            Self::BallastOnly => "ballast_only",
            Self::None => "none",
        }
    }
}

/// The ballast reserve on a mount as the daemon sees it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ReserveState {
    /// Bytes releasable right now.
    pub present_bytes: u64,
    /// Bytes the configuration asks for on this mount.
    pub target_bytes: u64,
    /// Minutes the present reserve would buy at the mount's current fill
    /// rate; absent when the mount is not filling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horizon_minutes: Option<f64>,
    /// The reserve is short of its target because the headroom floor refused
    /// further files (not because files were released).
    pub floor_limited: bool,
    /// Estimated bytes held in the mount's quarantine (Layer 7), from its
    /// last complete inventory. `None` means unobserved or incomplete;
    /// `Some(0)` is a verified empty inventory, not a missing observation.
    #[serde(default)]
    pub quarantined_bytes: Option<u64>,
    /// What the observed write bursts say the reserve should be
    /// (bd-rc-master-ajg1.2.18); absent until the mount has been observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<ReserveBurst>,
    /// Observed release effectiveness EWMA (eta_m): delta_free / bytes_released (bd-rc-master-ajg1.9.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_efficiency: Option<f64>,
}

/// The reserve target derived from the mount's write bursts: the 0.99
/// quantile of used-bytes growth per reaction window, floored at two
/// ballast files.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReserveBurst {
    /// Bytes the reserve should hold.
    pub recommended_bytes: u64,
    /// The 0.99 burst quantile before the floor.
    pub q99_bytes: u64,
    /// Reaction windows observed so far.
    pub windows: u64,
    /// Length of the reaction window the samples were taken over.
    pub reaction_window_secs: f64,
    /// `floor`, `tail` (Pareto extrapolation) or `quantile`.
    pub method: ReserveMethod,
    /// Minutes the present reserve buys at the 0.99 burst rate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horizon_minutes: Option<f64>,
}

impl Default for ReserveBurst {
    fn default() -> Self {
        Self {
            recommended_bytes: 0,
            q99_bytes: 0,
            windows: 0,
            reaction_window_secs: 0.0,
            method: ReserveMethod::Floor,
            horizon_minutes: None,
        }
    }
}

/// Whether pressure on a mount finds sbh unable to do anything about it:
/// no reclaim surface, or a ballast pool that is the only surface and is
/// empty. `Green` is never unprotected.
#[must_use]
pub fn unprotected_pressure(record: &MountStateRecord) -> bool {
    if record.level == "green" {
        return false;
    }
    match record.reclaim_capability {
        ReclaimCapability::None => true,
        ReclaimCapability::BallastOnly => record
            .reserve_state
            .is_none_or(|reserve| reserve.present_bytes == 0),
        _ => false,
    }
}

/// Snapshot of a controller for `state.json` and `sbh status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MountStateRecord {
    /// Mount point.
    pub mount: String,
    /// Control state.
    pub state: MountState,
    /// Why the mount is not being worked on, when it is not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_reason: Option<IdleReason>,
    /// What sbh can act on here.
    pub surface: SurfaceKind,
    /// Pressure level, lowercase.
    pub level: String,
    /// Urgency (0.0–1.0).
    pub urgency: f64,
    /// Host swap evidence when backing pressure raised this RAM-backed
    /// mount's level. The filesystem's real free percentage is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_pressure: Option<SwapReclaimPressure>,
    /// Independent finite inode evidence. Null means unavailable or disabled;
    /// the byte free-space percentage remains unchanged.
    #[serde(default)]
    pub inode_pressure: Option<InodePressureEvidence>,
    /// Seconds until an idle mount rescans on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rescan_in_secs: Option<u64>,
    /// How sbh could reclaim here (the surface kind as a capability).
    #[serde(default)]
    pub reclaim_capability: ReclaimCapability,
    /// The ballast reserve on this mount, when the daemon knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_state: Option<ReserveState>,
}

impl MountController {
    /// Snapshot for `state.json` and `sbh status`. The reserve is filled in
    /// by the daemon, which owns the ballast pools.
    #[must_use]
    pub fn record(&self, now: Instant) -> MountStateRecord {
        MountStateRecord {
            mount: self.mount.to_string_lossy().into_owned(),
            state: self.state,
            idle_reason: self.idle_reason,
            surface: self.surface.kind(),
            level: format!("{:?}", self.level).to_lowercase(),
            urgency: self.urgency,
            backing_pressure: None,
            inode_pressure: None,
            rescan_in_secs: self
                .idle_until
                .map(|until| until.saturating_duration_since(now).as_secs()),
            reclaim_capability: ReclaimCapability::from_surface(self.surface.kind()),
            reserve_state: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured() -> MountSurface {
        MountSurface {
            configured_roots: 1,
            ..MountSurface::default()
        }
    }

    fn input(level: PressureLevel, surface: MountSurface, now: Instant) -> MountTickInput {
        MountTickInput {
            level,
            urgency: match level {
                PressureLevel::Green => 0.0,
                PressureLevel::Yellow => 0.3,
                PressureLevel::Orange => 0.6,
                PressureLevel::Red => 0.85,
                PressureLevel::Critical => 1.0,
            },
            free_pct: match level {
                PressureLevel::Green => 40.0,
                PressureLevel::Yellow => 17.0,
                PressureLevel::Orange => 12.0,
                PressureLevel::Red => 5.0,
                PressureLevel::Critical => 1.0,
            },
            seconds_to_red: None,
            prediction_confident: false,
            surface,
            releasable_ballast: false,
            recovery_needed: false,
            recovery_probe_ok: None,
            wake: WakeSignals::default(),
            now,
        }
    }

    fn fresh() -> MountController {
        MountController::new(PathBuf::from("/data"), MountControllerConfig::default())
    }

    #[test]
    fn changing_the_reclaim_resource_wakes_identical_pressure_once() {
        for (previous, next) in [
            (ReclaimResource::Bytes, ReclaimResource::Inodes),
            (ReclaimResource::Swap, ReclaimResource::Inodes),
            (ReclaimResource::Inodes, ReclaimResource::Bytes),
            (ReclaimResource::Inodes, ReclaimResource::Swap),
        ] {
            let now = Instant::now();
            let mut controller = fresh();
            let mut tick = input(PressureLevel::Critical, configured(), now);
            assert!(controller.observe_resource(tick, previous).scan);
            controller.note_pass_for_resource(
                Some(previous),
                now,
                tick.level,
                false,
                0,
                false,
                now,
            );
            assert_eq!(controller.state(), MountState::Idle);
            tick.now += Duration::from_secs(1);
            assert!(!controller.observe_resource(tick, previous).scan);

            tick.now += Duration::from_secs(1);
            let changed = controller.observe_resource(tick, next);
            assert_eq!(changed.state, MountState::Reclaim);
            assert!(changed.scan, "{previous:?} -> {next:?}");
            assert_eq!(controller.empty_passes(), 0);
            controller.note_pass_for_resource(
                Some(next),
                tick.now,
                tick.level,
                false,
                0,
                false,
                tick.now,
            );
            tick.now += Duration::from_secs(1);
            assert!(!controller.observe_resource(tick, next).scan);
            assert_eq!(controller.state(), MountState::Idle);
            assert_eq!(controller.empty_passes(), 1);
        }
    }

    #[test]
    fn old_resource_results_cannot_park_a_new_episode_at_the_same_level() {
        let now = Instant::now();
        let mut controller = fresh();
        let mut tick = input(PressureLevel::Critical, configured(), now);
        controller.observe_resource(tick, ReclaimResource::Bytes);
        tick.now += Duration::from_secs(1);
        controller.observe_resource(tick, ReclaimResource::Inodes);
        tick.now += Duration::from_secs(1);
        controller.observe_resource(tick, ReclaimResource::Bytes);

        for (resource, started_at) in [
            (Some(ReclaimResource::Inodes), tick.now),
            (Some(ReclaimResource::Bytes), now),
            (None, tick.now),
        ] {
            assert_eq!(
                controller.note_pass_for_resource(
                    resource, started_at, tick.level, false, 0, false, tick.now,
                ),
                None,
            );
            assert_eq!(controller.state(), MountState::Reclaim);
            assert_eq!(controller.empty_passes(), 0);
        }
        assert_eq!(
            controller.note_pass_for_resource(
                Some(ReclaimResource::Bytes),
                tick.now,
                tick.level,
                false,
                0,
                false,
                tick.now,
            ),
            Some((MountState::Reclaim, MountState::Idle)),
        );
    }

    #[test]
    fn resource_changes_preserve_missing_surfaces_and_recovery_holds() {
        let now = Instant::now();
        let mut controller = fresh();
        let mut tick = input(PressureLevel::Critical, MountSurface::default(), now);
        assert!(
            !controller
                .observe_resource(tick, ReclaimResource::Inodes)
                .scan
        );
        assert_eq!(controller.state(), MountState::ObserveOnly);
        tick.surface = configured();
        tick.recovery_needed = true;
        controller.observe_resource(tick, ReclaimResource::Inodes);
        assert_eq!(controller.state(), MountState::Recovery);
        tick.now += Duration::from_secs(1);
        tick.recovery_needed = false;
        assert!(
            !controller
                .observe_resource(tick, ReclaimResource::Bytes)
                .scan
        );
        assert_eq!(controller.state(), MountState::Recovery);
        tick.recovery_probe_ok = Some(true);
        assert!(
            controller
                .observe_resource(tick, ReclaimResource::Bytes)
                .scan
        );
    }

    #[test]
    fn surface_kind_follows_priority_order() {
        let cases = [
            (MountSurface::default(), SurfaceKind::None),
            (
                MountSurface {
                    ballast_pool: true,
                    ..MountSurface::default()
                },
                SurfaceKind::BallastOnly,
            ),
            (
                MountSurface {
                    cross_device_fallback: true,
                    ballast_pool: true,
                    ..MountSurface::default()
                },
                SurfaceKind::CrossDevice,
            ),
            (
                MountSurface {
                    catalog_roots: 2,
                    cross_device_fallback: true,
                    ..MountSurface::default()
                },
                SurfaceKind::Catalog,
            ),
            (
                MountSurface {
                    configured_roots: 1,
                    catalog_roots: 2,
                    ..MountSurface::default()
                },
                SurfaceKind::Configured,
            ),
            (
                MountSurface {
                    peer_roots: 1,
                    ballast_pool: true,
                    ..MountSurface::default()
                },
                SurfaceKind::Configured,
            ),
        ];
        for (surface, kind) in cases {
            assert_eq!(surface.kind(), kind, "{surface:?}");
        }
        assert!(!MountSurface::default().actionable());
        assert!(
            MountSurface {
                ballast_pool: true,
                ..MountSurface::default()
            }
            .actionable()
        );
        assert!(
            !MountSurface {
                ballast_pool: true,
                ..MountSurface::default()
            }
            .scannable()
        );
    }

    /// Folders the system hides from sbh look empty. They must not end in
    /// "nothing to reclaim" (bd-2ehh).
    #[test]
    fn a_mount_whose_roots_sbh_cannot_read_says_so() {
        let now = Instant::now();
        let refused = MountSurface {
            refused_roots: 1,
            ..MountSurface::default()
        };
        let mut controller = fresh();
        controller.observe(input(PressureLevel::Critical, configured(), now));
        assert_eq!(controller.state(), MountState::Reclaim);
        let decision = controller.observe(input(PressureLevel::Critical, refused, now));
        assert!(!decision.scan);
        assert_eq!(controller.state(), MountState::ObserveOnly);
        assert_eq!(controller.idle_reason(), Some(IdleReason::RootsUnreadable));
        let record = serde_json::to_value(controller.record(now)).unwrap();
        assert_eq!(record["idle_reason"], "roots_unreadable");
        assert_eq!(record["reclaim_capability"], "none");

        // A pass that was still running over them proves nothing, also where
        // a reserve keeps the mount working.
        let with_reserve = MountSurface {
            ballast_pool: true,
            ..refused
        };
        controller.observe(input(PressureLevel::Critical, with_reserve, now));
        assert_eq!(controller.state(), MountState::Reclaim);
        assert_eq!(controller.note_pass(0, false, now), None);
        assert_eq!(controller.state(), MountState::Reclaim);

        // Next to a readable root an empty pass is an answer again.
        let partly = MountSurface {
            configured_roots: 1,
            ..refused
        };
        assert!(
            controller
                .observe(input(PressureLevel::Critical, partly, now))
                .scan
        );
        controller.note_pass(0, false, now);
        assert_eq!(controller.idle_reason(), Some(IdleReason::NothingToReclaim));
    }

    /// Roots that another mount of the disk shows are scanned there: this
    /// mount is never scanned for them, and its reason follows the roots.
    #[test]
    fn roots_on_another_mount_of_the_disk_leave_this_one_observed() {
        let now = Instant::now();
        let elsewhere = MountSurface {
            peer_roots: 1,
            ..MountSurface::default()
        };
        let mut controller = fresh();
        for (surface, state, reason) in [
            (
                elsewhere,
                MountState::ObserveOnly,
                Some(IdleReason::ScannedThroughAnotherMount),
            ),
            (
                MountSurface::default(),
                MountState::ObserveOnly,
                Some(IdleReason::NoSurface),
            ),
            (configured(), MountState::Reclaim, None),
            (
                elsewhere,
                MountState::ObserveOnly,
                Some(IdleReason::ScannedThroughAnotherMount),
            ),
        ] {
            controller.observe(input(PressureLevel::Critical, surface, now));
            assert_eq!(
                (controller.state(), controller.idle_reason()),
                (state, reason),
                "{surface:?}"
            );
        }
        assert!(!elsewhere.scannable() && !elsewhere.actionable());
        let record = controller.record(now);
        assert_eq!(record.reclaim_capability, ReclaimCapability::Configured);
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["idle_reason"], "scanned_through_another_mount");
        assert_eq!(
            serde_json::from_value::<MountStateRecord>(json).unwrap(),
            record
        );
    }

    #[test]
    fn zero_action_horizon_disables_prediction_but_keeps_pressure_response() {
        let now = Instant::now();
        let tick = MountTickInput {
            seconds_to_red: Some(0.0),
            prediction_confident: true,
            ..input(PressureLevel::Green, configured(), now)
        };
        let mut disabled = MountController::new(
            PathBuf::from("/data"),
            MountControllerConfig {
                action_horizon: Duration::ZERO,
                ..MountControllerConfig::default()
            },
        );
        let decision = disabled.observe(tick);
        assert_eq!(decision.state, MountState::Maintain);
        assert!(!decision.scan);

        // A zero lower bound still warrants action with prediction enabled.
        let decision = fresh().observe(tick);
        assert_eq!(decision.state, MountState::Reclaim);
        assert!(decision.scan);

        // Disabling forecasting must not disable reactive reclamation.
        let decision = disabled.observe(input(PressureLevel::Orange, configured(), now));
        assert_eq!(decision.state, MountState::Reclaim);
        assert!(decision.scan);
    }

    struct Case {
        name: &'static str,
        setup: fn(&mut MountController, Instant),
        input: fn(Instant) -> MountTickInput,
        expect: MountState,
        reason: Option<IdleReason>,
    }

    /// Every transition in the design table, driven from a fresh controller.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn transitions_follow_the_design_table() {
        let now = Instant::now();
        let cases = [
            Case {
                name: "no surface stays observe-only",
                setup: |_, _| {},
                input: |now| input(PressureLevel::Orange, MountSurface::default(), now),
                expect: MountState::ObserveOnly,
                reason: Some(IdleReason::NoSurface),
            },
            Case {
                name: "green with a root becomes maintain",
                setup: |_, _| {},
                input: |now| input(PressureLevel::Green, configured(), now),
                expect: MountState::Maintain,
                reason: None,
            },
            Case {
                name: "yellow with a root becomes reclaim",
                setup: |_, _| {},
                input: |now| input(PressureLevel::Yellow, configured(), now),
                expect: MountState::Reclaim,
                reason: None,
            },
            Case {
                name: "maintain escalates on a confident short horizon",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Green, configured(), now));
                },
                input: |now| MountTickInput {
                    seconds_to_red: Some(10.0 * 60.0),
                    prediction_confident: true,
                    ..input(PressureLevel::Green, configured(), now)
                },
                expect: MountState::Reclaim,
                reason: None,
            },
            Case {
                name: "maintain ignores an unconfident short horizon",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Green, configured(), now));
                },
                input: |now| MountTickInput {
                    seconds_to_red: Some(10.0 * 60.0),
                    prediction_confident: false,
                    ..input(PressureLevel::Green, configured(), now)
                },
                expect: MountState::Maintain,
                reason: None,
            },
            Case {
                name: "reclaim loses its surface -> observe-only",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Orange, configured(), now));
                },
                input: |now| input(PressureLevel::Orange, MountSurface::default(), now),
                expect: MountState::ObserveOnly,
                reason: Some(IdleReason::NoSurface),
            },
            Case {
                name: "write failure -> recovery from any state",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Orange, configured(), now));
                },
                input: |now| MountTickInput {
                    recovery_needed: true,
                    ..input(PressureLevel::Orange, configured(), now)
                },
                expect: MountState::Recovery,
                reason: Some(IdleReason::WriteFailure),
            },
            Case {
                name: "recovery waits for a successful probe",
                setup: |c, now| {
                    c.observe(MountTickInput {
                        recovery_needed: true,
                        ..input(PressureLevel::Orange, configured(), now)
                    });
                },
                input: |now| MountTickInput {
                    recovery_probe_ok: Some(false),
                    ..input(PressureLevel::Orange, configured(), now)
                },
                expect: MountState::Recovery,
                reason: Some(IdleReason::WriteFailure),
            },
            Case {
                name: "recovery resumes below red once the probe works",
                setup: |c, now| {
                    c.observe(MountTickInput {
                        recovery_needed: true,
                        ..input(PressureLevel::Red, configured(), now)
                    });
                },
                input: |now| MountTickInput {
                    recovery_probe_ok: Some(true),
                    ..input(PressureLevel::Red, configured(), now)
                },
                expect: MountState::Reclaim,
                reason: None,
            },
            Case {
                name: "recovery -> reclaim once the probe writes above red",
                setup: |c, now| {
                    c.observe(MountTickInput {
                        recovery_needed: true,
                        ..input(PressureLevel::Orange, configured(), now)
                    });
                },
                input: |now| MountTickInput {
                    recovery_probe_ok: Some(true),
                    ..input(PressureLevel::Orange, configured(), now)
                },
                expect: MountState::Reclaim,
                reason: None,
            },
            Case {
                name: "idle wakes on dirty roots",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Green, configured(), now));
                    c.note_pass(0, false, now);
                },
                input: |now| MountTickInput {
                    wake: WakeSignals {
                        dirty_roots: true,
                        ..WakeSignals::default()
                    },
                    ..input(PressureLevel::Green, configured(), now)
                },
                expect: MountState::Maintain,
                reason: None,
            },
            Case {
                name: "idle wakes into reclaim when pressured",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Green, configured(), now));
                    c.note_pass(0, false, now);
                },
                input: |now| MountTickInput {
                    wake: WakeSignals {
                        forced_scan: true,
                        ..WakeSignals::default()
                    },
                    ..input(PressureLevel::Orange, configured(), now)
                },
                expect: MountState::Reclaim,
                reason: None,
            },
            Case {
                name: "idle stays idle inside its backoff without a wake",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Green, configured(), now));
                    c.note_pass(0, false, now);
                },
                input: |now| {
                    input(
                        PressureLevel::Green,
                        configured(),
                        now + Duration::from_secs(1),
                    )
                },
                expect: MountState::Idle,
                reason: Some(IdleReason::NothingToReclaim),
            },
            Case {
                name: "idle rescans after the backoff expires",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Green, configured(), now));
                    c.note_pass(0, false, now);
                },
                input: |now| {
                    input(
                        PressureLevel::Green,
                        configured(),
                        now + Duration::from_mins(6),
                    )
                },
                expect: MountState::Maintain,
                reason: None,
            },
            Case {
                name: "idle wakes when ballast becomes releasable",
                setup: |c, now| {
                    c.observe(input(PressureLevel::Orange, configured(), now));
                    c.note_pass(0, false, now);
                },
                input: |now| MountTickInput {
                    releasable_ballast: true,
                    ..input(PressureLevel::Orange, configured(), now)
                },
                expect: MountState::Reclaim,
                reason: None,
            },
        ];

        for case in cases {
            let mut controller = fresh();
            (case.setup)(&mut controller, now);
            let decision = controller.observe((case.input)(now));
            assert_eq!(decision.state, case.expect, "{}", case.name);
            assert_eq!(controller.idle_reason(), case.reason, "{}", case.name);
        }
    }

    #[test]
    fn reclaim_returns_to_maintain_after_the_clean_window() {
        let now = Instant::now();
        let mut controller = fresh();
        controller.observe(input(PressureLevel::Orange, configured(), now));
        assert_eq!(controller.state(), MountState::Reclaim);

        for tick in 1..DEFAULT_RECOVERY_CLEAN_WINDOWS {
            let decision = controller.observe(input(PressureLevel::Green, configured(), now));
            assert_eq!(decision.state, MountState::Reclaim, "tick {tick}");
        }
        // One pressured tick resets the clean window.
        controller.observe(input(PressureLevel::Yellow, configured(), now));
        for _ in 1..DEFAULT_RECOVERY_CLEAN_WINDOWS {
            controller.observe(input(PressureLevel::Green, configured(), now));
        }
        assert_eq!(controller.state(), MountState::Reclaim);
        let decision = controller.observe(input(PressureLevel::Green, configured(), now));
        assert_eq!(decision.state, MountState::Maintain);
        assert_eq!(
            decision.transition,
            Some((MountState::Reclaim, MountState::Maintain))
        );
    }

    #[test]
    fn decisions_preserve_scan_and_ballast_surface_requirements() {
        let now = Instant::now();
        let mut controller = fresh();
        let surface = MountSurface {
            configured_roots: 1,
            ballast_pool: true,
            ..MountSurface::default()
        };

        let maintain = controller.observe(MountTickInput {
            releasable_ballast: true,
            ..input(PressureLevel::Green, surface, now)
        });
        assert!(!maintain.scan && !maintain.release_ballast && !maintain.probe_write);

        let reclaim = controller.observe(MountTickInput {
            releasable_ballast: true,
            ..input(PressureLevel::Orange, surface, now)
        });
        assert!(reclaim.scan && reclaim.release_ballast);

        let drained = controller.observe(input(PressureLevel::Orange, surface, now));
        assert!(drained.scan && !drained.release_ballast);

        // Ballast-only surface: release, never scan.
        let mut pool_only = fresh();
        let decision = pool_only.observe(MountTickInput {
            releasable_ballast: true,
            ..input(
                PressureLevel::Red,
                MountSurface {
                    ballast_pool: true,
                    ..MountSurface::default()
                },
                now,
            )
        });
        assert_eq!(decision.state, MountState::Reclaim);
        assert!(!decision.scan && decision.release_ballast);

        let recovering = controller.observe(MountTickInput {
            recovery_needed: true,
            ..input(PressureLevel::Orange, surface, now)
        });
        assert!(recovering.probe_write && !recovering.scan && !recovering.release_ballast);
    }

    #[test]
    fn recovery_releases_new_reserve_without_waiting_for_a_second_failure() {
        let now = Instant::now();
        let mut controller = fresh();
        let surface = MountSurface {
            ballast_pool: true,
            ..configured()
        };
        let mut tick = MountTickInput {
            recovery_needed: true,
            ..input(PressureLevel::Critical, surface, now)
        };
        let decision = controller.observe(tick);
        assert_eq!(decision.state, MountState::Recovery);
        assert!(!decision.release_ballast);

        // A newly observed external reserve is useful while the probe still
        // cannot write. No earlier inventory means no retry was spent.
        tick.now += Duration::from_millis(100);
        tick.recovery_needed = false;
        tick.recovery_probe_ok = Some(false);
        tick.releasable_ballast = true;
        let decision = controller.observe(tick);
        assert_eq!(decision.state, MountState::Recovery);
        assert!(decision.release_ballast && decision.probe_write && !decision.scan);
        assert!(decision.transition.is_none());

        // Offering release is not attempting it. A policy hold can leave the
        // opportunity live for the very next tick without spending a deadline.
        tick.now += Duration::from_millis(100);
        assert!(controller.observe(tick).release_ballast);
        controller.note_recovery_release_attempt(tick.now);
        assert!(!controller.observe(tick).release_ballast);
    }

    #[test]
    fn recovery_release_retries_are_paced_and_reset_for_a_new_incident() {
        let now = Instant::now();
        let mut controller = fresh();
        let surface = MountSurface {
            ballast_pool: true,
            ..configured()
        };
        let mut tick = MountTickInput {
            recovery_needed: true,
            releasable_ballast: true,
            ..input(PressureLevel::Critical, surface, now)
        };
        assert!(controller.observe(tick).release_ballast);
        controller.note_recovery_release_attempt(now);
        tick.recovery_needed = false;
        tick.recovery_probe_ok = Some(false);

        // A Critical peer can drive 100 ms global ticks. The failed release
        // must not reacquire the pool lock on every one of those ticks.
        for elapsed in [
            Duration::from_millis(100),
            Duration::from_secs(1),
            RECOVERY_POLL_INTERVAL
                .checked_sub(Duration::from_nanos(1))
                .unwrap(),
        ] {
            tick.now = now + elapsed;
            let decision = controller.observe(tick);
            assert_eq!(decision.state, MountState::Recovery);
            assert!(!decision.release_ballast && !decision.scan);
        }
        tick.now = now + RECOVERY_POLL_INTERVAL;
        assert!(controller.observe(tick).release_ballast);
        controller.note_recovery_release_attempt(tick.now);
        assert!(!controller.observe(tick).release_ballast);

        // A successful probe ends the incident. A new failure gets its own
        // immediate reserve attempt, independent of the previous retry time.
        tick.recovery_probe_ok = Some(true);
        tick.now += Duration::from_millis(100);
        assert_eq!(controller.observe(tick).state, MountState::Reclaim);
        tick.recovery_needed = true;
        let decision = controller.observe(tick);
        assert_eq!(decision.state, MountState::Recovery);
        assert!(decision.release_ballast && !decision.scan);
    }

    #[test]
    fn empty_passes_back_off_exponentially_and_cap() {
        let now = Instant::now();
        let mut controller = fresh();
        let config = MountControllerConfig::default();
        let mut expected = config.min_rescan_interval;
        for pass in 1..=5u32 {
            controller.observe(input(PressureLevel::Green, configured(), now));
            let transition = controller.note_pass(0, false, now);
            assert_eq!(
                transition,
                Some((MountState::Maintain, MountState::Idle)),
                "pass {pass}"
            );
            assert_eq!(controller.empty_passes(), pass);
            assert_eq!(controller.idle_backoff(), expected, "pass {pass}");
            expected = (expected * 2).min(IDLE_BACKOFF_CAP);
            // Wake it so the next pass can be recorded.
            controller.observe(MountTickInput {
                wake: WakeSignals {
                    dirty_roots: true,
                    ..WakeSignals::default()
                },
                ..input(PressureLevel::Green, configured(), now)
            });
        }
        for _ in 0..20 {
            controller.note_pass(0, false, now);
            controller.observe(MountTickInput {
                wake: WakeSignals {
                    dirty_roots: true,
                    ..WakeSignals::default()
                },
                ..input(PressureLevel::Green, configured(), now)
            });
        }
        assert_eq!(controller.idle_backoff(), IDLE_BACKOFF_CAP);

        // A productive pass resets the backoff; an empty pass with ballast
        // left to release does not park the mount.
        assert_eq!(controller.note_pass(3, false, now), None);
        assert_eq!(controller.empty_passes(), 0);
        assert_eq!(controller.note_pass(0, true, now), None);
        assert_eq!(controller.state(), MountState::Maintain);
    }

    /// Invariant 10: the tick follows the tightest mount sbh is working on;
    /// mounts it cannot act on never tighten it.
    #[test]
    fn cadence_rule_ignores_observe_only_and_idle_mounts() {
        let now = Instant::now();
        let base = Duration::from_secs(60);
        let pid = Duration::from_secs(15);

        // Mount A: Orange, no root, no pool -> observe-only.
        let mut a = MountController::new(PathBuf::from("/"), MountControllerConfig::default());
        a.observe(input(PressureLevel::Orange, MountSurface::default(), now));
        // Mount B: Green with a root -> maintain.
        let mut b = MountController::new(PathBuf::from("/data"), MountControllerConfig::default());
        b.observe(input(PressureLevel::Green, configured(), now));

        assert_eq!(a.cadence(base, pid), None);
        assert_eq!(b.cadence(base, pid), Some(base));
        assert_eq!(
            global_tick([a.cadence(base, pid), b.cadence(base, pid)], base),
            base
        );

        // B under pressure: the PID interval wins.
        b.observe(input(PressureLevel::Orange, configured(), now));
        assert_eq!(
            global_tick([a.cadence(base, pid), b.cadence(base, pid)], base),
            pid
        );

        // Only observe-only mounts: base poll, never faster.
        assert_eq!(global_tick([a.cadence(base, pid)], base), base);
        assert_eq!(global_tick(std::iter::empty(), base), base);

        // Idle B contributes nothing even under pressure; recovery polls at 30s.
        b.note_pass(0, false, now);
        assert_eq!(b.cadence(base, pid), None);
        b.observe(MountTickInput {
            recovery_needed: true,
            ..input(PressureLevel::Orange, configured(), now)
        });
        assert_eq!(b.cadence(base, pid), Some(RECOVERY_POLL_INTERVAL));
        // A PID interval slower than base never loosens the loop either.
        let mut c = MountController::new(PathBuf::from("/x"), MountControllerConfig::default());
        c.observe(input(PressureLevel::Yellow, configured(), now));
        assert_eq!(c.cadence(base, Duration::from_secs(600)), Some(base));
    }

    #[test]
    fn record_serializes_state_and_reason_for_status() {
        let now = Instant::now();
        let mut controller =
            MountController::new(PathBuf::from("/"), MountControllerConfig::default());
        controller.observe(input(PressureLevel::Orange, MountSurface::default(), now));
        let record = controller.record(now);
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["mount"], "/");
        assert_eq!(json["state"], "observe_only");
        assert_eq!(json["idle_reason"], "no_root_path_on_device");
        assert_eq!(json["surface"], "none");
        assert_eq!(json["level"], "orange");
        assert!(json.get("rescan_in_secs").is_none());

        let mut idle = fresh();
        idle.observe(input(PressureLevel::Green, configured(), now));
        idle.note_pass(0, false, now);
        let record = idle.record(now);
        assert_eq!(record.state, MountState::Idle);
        assert_eq!(record.idle_reason, Some(IdleReason::NothingToReclaim));
        assert_eq!(record.rescan_in_secs, Some(5 * 60));
        let back: MountStateRecord =
            serde_json::from_value(serde_json::to_value(&record).unwrap()).unwrap();
        assert_eq!(back, record);
    }

    /// Capability follows the surface kind; a pressured mount is
    /// unprotected only with no capability, or a ballast-only surface whose
    /// reserve is empty; Green is never unprotected; records written before
    /// the field existed read back as `none`.
    #[test]
    fn reclaim_capability_and_unprotected_pressure() {
        let cases = [
            (
                MountSurface {
                    configured_roots: 1,
                    ..MountSurface::default()
                },
                ReclaimCapability::Configured,
            ),
            (
                MountSurface {
                    catalog_roots: 2,
                    ..MountSurface::default()
                },
                ReclaimCapability::Catalog,
            ),
            (
                MountSurface {
                    cross_device_fallback: true,
                    ..MountSurface::default()
                },
                ReclaimCapability::CrossDevice,
            ),
            (
                MountSurface {
                    ballast_pool: true,
                    ..MountSurface::default()
                },
                ReclaimCapability::BallastOnly,
            ),
            (MountSurface::default(), ReclaimCapability::None),
        ];
        for (surface, want) in cases {
            assert_eq!(ReclaimCapability::from_surface(surface.kind()), want);
            assert_eq!(
                serde_json::to_value(want).unwrap(),
                serde_json::Value::String(want.as_str().to_string())
            );
        }

        let record =
            |level: &str, capability: ReclaimCapability, reserve: Option<u64>| MountStateRecord {
                mount: "/".to_string(),
                state: MountState::ObserveOnly,
                idle_reason: None,
                surface: SurfaceKind::None,
                level: level.to_string(),
                urgency: 0.5,
                backing_pressure: None,
                inode_pressure: None,
                rescan_in_secs: None,
                reclaim_capability: capability,
                reserve_state: reserve.map(|present_bytes| ReserveState {
                    present_bytes,
                    target_bytes: 1 << 30,
                    horizon_minutes: None,
                    floor_limited: false,
                    quarantined_bytes: Some(0),
                    burst: None,
                    release_efficiency: None,
                }),
            };
        assert!(unprotected_pressure(&record(
            "orange",
            ReclaimCapability::None,
            None
        )));
        assert!(!unprotected_pressure(&record(
            "green",
            ReclaimCapability::None,
            None
        )));
        assert!(!unprotected_pressure(&record(
            "orange",
            ReclaimCapability::Configured,
            None
        )));
        assert!(unprotected_pressure(&record(
            "red",
            ReclaimCapability::BallastOnly,
            Some(0)
        )));
        assert!(!unprotected_pressure(&record(
            "red",
            ReclaimCapability::BallastOnly,
            Some(4096)
        )));

        let old: MountStateRecord = serde_json::from_str(
            r#"{"mount":"/","state":"observe_only","surface":"none","level":"orange","urgency":0.9}"#,
        )
        .unwrap();
        assert_eq!(old.reclaim_capability, ReclaimCapability::None);
        assert!(old.reserve_state.is_none());
    }

    #[test]
    fn writable_low_space_mount_resumes_cleanup_and_ballast_release() {
        let now = Instant::now();
        let surface = MountSurface {
            ballast_pool: true,
            ..configured()
        };
        for free_pct in [0.0, 0.01, 1.0, 5.99] {
            let mut controller = fresh();
            let mut tick = MountTickInput {
                free_pct,
                recovery_needed: true,
                releasable_ballast: true,
                ..input(PressureLevel::Critical, surface, now)
            };
            assert_eq!(controller.observe(tick).state, MountState::Recovery);
            tick.recovery_needed = false;
            tick.recovery_probe_ok = Some(true);
            tick.now += RECOVERY_POLL_INTERVAL;
            let decision = controller.observe(tick);
            assert_eq!(decision.state, MountState::Reclaim, "free_pct={free_pct}");
            assert!(decision.scan && decision.release_ballast && !decision.probe_write);
            assert_eq!(controller.idle_reason(), None);
            assert_eq!(
                decision.transition,
                Some((MountState::Recovery, MountState::Reclaim))
            );
        }
    }

    #[test]
    fn new_failure_dominates_a_simultaneous_successful_probe() {
        let now = Instant::now();
        for state in [
            MountState::ObserveOnly,
            MountState::Maintain,
            MountState::Reclaim,
            MountState::Idle,
            MountState::Recovery,
        ] {
            let mut controller = fresh();
            controller.state = state;
            let mut tick = MountTickInput {
                recovery_needed: true,
                recovery_probe_ok: Some(true),
                ..input(PressureLevel::Orange, configured(), now)
            };
            let decision = controller.observe(tick);
            assert_eq!(decision.state, MountState::Recovery, "from {state:?}");
            assert!(!decision.scan && !decision.release_ballast && decision.probe_write);
            tick.recovery_needed = false;
            tick.recovery_probe_ok = None;
            tick.now += RECOVERY_POLL_INTERVAL;
            assert_eq!(controller.observe(tick).state, MountState::Recovery);
            tick.recovery_probe_ok = Some(true);
            tick.now += RECOVERY_POLL_INTERVAL;
            assert_eq!(controller.observe(tick).state, MountState::Reclaim);
        }
    }

    #[test]
    fn recovery_requires_a_successful_probe_and_valid_capacity() {
        let now = Instant::now();
        for free_pct in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 100.1] {
            let mut controller = fresh();
            controller.observe(MountTickInput {
                recovery_needed: true,
                ..input(PressureLevel::Critical, configured(), now)
            });
            let decision = controller.observe(MountTickInput {
                free_pct,
                recovery_probe_ok: Some(true),
                ..input(PressureLevel::Critical, configured(), now)
            });
            assert_eq!(decision.state, MountState::Recovery);
            assert!(!decision.scan && !decision.release_ballast);
        }
        for probe in [None, Some(false)] {
            let mut controller = fresh();
            controller.observe(MountTickInput {
                recovery_needed: true,
                ..input(PressureLevel::Critical, configured(), now)
            });
            let decision = controller.observe(MountTickInput {
                recovery_probe_ok: probe,
                wake: WakeSignals {
                    dirty_roots: true,
                    forced_scan: true,
                    reload: true,
                },
                ..input(PressureLevel::Green, configured(), now)
            });
            assert_eq!(decision.state, MountState::Recovery);
            assert!(!decision.scan && !decision.release_ballast);
        }
    }

    #[test]
    fn repeated_enospc_cycles_can_recover_without_manual_headroom() {
        let now = Instant::now();
        let mut controller = fresh();
        let mut tick = input(PressureLevel::Critical, configured(), now);
        for _ in 0..4 {
            tick.recovery_needed = true;
            tick.recovery_probe_ok = None;
            assert_eq!(controller.observe(tick).state, MountState::Recovery);
            tick.recovery_needed = false;
            for probe in [None, Some(false), Some(false)] {
                tick.recovery_probe_ok = probe;
                tick.now += RECOVERY_POLL_INTERVAL;
                assert_eq!(controller.observe(tick).state, MountState::Recovery);
            }
            tick.recovery_probe_ok = Some(true);
            tick.now += RECOVERY_POLL_INTERVAL;
            assert!(controller.observe(tick).scan);
            assert!(tick.free_pct < controller.config.red_min_free_pct);
        }
        controller.note_pass(1, false, tick.now);
        tick.level = PressureLevel::Green;
        tick.free_pct = 40.0;
        tick.recovery_probe_ok = None;
        for _ in 0..DEFAULT_RECOVERY_CLEAN_WINDOWS {
            controller.observe(tick);
        }
        assert_eq!(controller.state(), MountState::Maintain);
    }

    #[test]
    fn recovery_preserves_the_capabilities_of_each_surface() {
        let now = Instant::now();
        for surface in [
            configured(),
            MountSurface {
                catalog_roots: 1,
                ..MountSurface::default()
            },
            MountSurface {
                cross_device_fallback: true,
                ..MountSurface::default()
            },
            MountSurface {
                ballast_pool: true,
                ..MountSurface::default()
            },
            MountSurface::default(),
        ] {
            let mut controller = fresh();
            controller.observe(MountTickInput {
                recovery_needed: true,
                ..input(PressureLevel::Critical, surface, now)
            });
            let decision = controller.observe(MountTickInput {
                recovery_probe_ok: Some(true),
                releasable_ballast: true,
                ..input(
                    PressureLevel::Critical,
                    surface,
                    now + RECOVERY_POLL_INTERVAL,
                )
            });
            assert_eq!(decision.scan, surface.scannable());
            assert_eq!(decision.release_ballast, surface.ballast_pool);
            assert_eq!(
                decision.state,
                if surface.actionable() {
                    MountState::Reclaim
                } else {
                    MountState::ObserveOnly
                }
            );
        }
    }

    #[test]
    fn recovered_healthy_mount_maintains_unless_prediction_requires_action() {
        let now = Instant::now();
        for predicted in [false, true] {
            let mut controller = fresh();
            controller.observe(MountTickInput {
                recovery_needed: true,
                ..input(PressureLevel::Critical, configured(), now)
            });
            let decision = controller.observe(MountTickInput {
                recovery_probe_ok: Some(true),
                prediction_confident: predicted,
                seconds_to_red: Some(60.0),
                ..input(
                    PressureLevel::Green,
                    configured(),
                    now + RECOVERY_POLL_INTERVAL,
                )
            });
            assert_eq!(decision.scan, predicted);
            assert_eq!(
                decision.state,
                if predicted {
                    MountState::Reclaim
                } else {
                    MountState::Maintain
                }
            );
        }
    }

    #[test]
    fn failed_mount_does_not_block_an_independent_recovered_mount() {
        let now = Instant::now();
        let mut readonly = fresh();
        let mut writable =
            MountController::new(PathBuf::from("/other"), MountControllerConfig::default());
        let failed = MountTickInput {
            recovery_needed: true,
            ..input(PressureLevel::Critical, configured(), now)
        };
        readonly.observe(failed);
        writable.observe(failed);
        assert!(
            !readonly
                .observe(MountTickInput {
                    recovery_needed: false,
                    recovery_probe_ok: Some(false),
                    ..failed
                })
                .scan
        );
        assert!(
            writable
                .observe(MountTickInput {
                    recovery_needed: false,
                    recovery_probe_ok: Some(true),
                    ..failed
                })
                .scan
        );
        assert_eq!(readonly.state(), MountState::Recovery);
        assert_eq!(writable.state(), MountState::Reclaim);
        assert_eq!(
            global_tick(
                [
                    readonly.cadence(Duration::from_secs(5), Duration::from_secs(1)),
                    writable.cadence(Duration::from_secs(5), Duration::from_secs(1)),
                ],
                Duration::from_secs(5),
            ),
            Duration::from_secs(1)
        );
    }
}
