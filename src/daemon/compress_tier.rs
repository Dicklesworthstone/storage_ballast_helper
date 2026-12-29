//! Opt-in daemon tier: lossless zstd compression of cold files on btrfs
//! (bd-rxq5).
//!
//! With `[compress] enabled`, the monitor authorizes compression on every tick.
//! A pass starts when a configured root sits on btrfs whose mount is at
//! or above `start_level`, no pass is running, and `interval_minutes` have
//! passed since the last start. Root probes and passes have separate bounded
//! worker slots, so filesystem admission, discovery and rewrite I/O do not run
//! on the monitor. A root awaiting fresh evidence cannot hold cleanup. It finds files under
//! due roots, resuming where the previous pass stopped, and runs the same
//! checked executor as `sbh compress --discover --apply`. Every file outcome
//! reaches the activity log, and a summary line names the bytes saved. Nothing
//! is ever deleted, and a root on another filesystem is never touched.
//! A running pass keeps its monitored mounts' live pressure authority: recovery
//! below the configured start level or a missing observation cancels old work.
//!
//! On ts2 (2026-10-14..16, `/` at 93-97% and sbh at Red or Critical) the same
//! method, run by hand, freed several hundred GB from idle scratch while the
//! deletion scanner freed megabytes per hour.

use std::collections::{HashMap, HashSet};
use std::io;
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::core::config::{CompressConfig, Config, PressureConfig};
use crate::daemon::cpu_budget::SEPARATE_CPU;
use crate::daemon::policy::PolicyEngine;
use crate::daemon::recovery_probe::RecoveryHolds;
use crate::logger::compression::CompressionActivity;
use crate::logger::dual::{ActivityEvent, ActivityLoggerHandle};
use crate::monitor::pid::{PressureLevel, classify_level};
use crate::platform::pal::{FsStats, Platform};
use crate::scanner::compression::{
    self, CompressionControl, CompressionJournalAdmission, CompressionMode, CompressionObservation,
    CompressionPolicy, CompressionReport, ConcurrencyAcknowledgement, discovery,
};
use crate::scanner::walker::{FsEntryKind, FsIdentity, identity_for_path};
use crate::tuning::writeback::human_bytes;

/// A configured root as the monitor sees it this tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootStatus {
    /// The configured directory.
    pub root: PathBuf,
    /// Whether the filesystem holding it is btrfs.
    pub btrfs: bool,
    /// Pressure of the mount holding it. Uses its controller when present,
    /// or native probe evidence for a compression-only volume. A configured
    /// or previously monitored mount with no current observation is unknown.
    pub level: Option<PressureLevel>,
    /// Mount whose pressure governs this root, when it could be resolved.
    pub mount_point: Option<PathBuf>,
    /// Device identity used to hold only cleanup on this filesystem.
    pub device_id: Option<u64>,
}

/// Freshness is measured from probe completion, using monotonic time. A probe
/// which itself exceeds this window supplies unknown evidence instead.
pub const ROOT_PROBE_MAX_AGE: Duration = Duration::from_secs(60);
/// Matches the validated configuration limit and bounds queued snapshots.
const ROOT_PROBE_LIMIT: usize = 32;

#[derive(Debug)]
struct RootEvidence {
    root: PathBuf,
    stats: Option<FsStats>,
    device_id: Option<u64>,
    /// Directory observed on both sides of the pressure/topology probe.
    /// Discovery must still name this object before it can admit a rewrite.
    identity: Option<FsIdentity>,
    /// The configured monitor covers this mount, even if its first sample
    /// failed. Only the background probe resolves paths and mount topology.
    requires_monitor: bool,
    completed_at: Instant,
}

impl RootEvidence {
    fn fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.completed_at) < ROOT_PROBE_MAX_AGE
    }

    /// Controller levels are live monitor evidence, never a value captured by
    /// the worker before a potentially slow filesystem query.
    fn status(
        &self,
        mount_levels: &HashMap<PathBuf, PressureLevel>,
        pressure: &PressureConfig,
        monitored_mounts: &HashSet<PathBuf>,
    ) -> RootStatus {
        RootStatus {
            root: self.root.clone(),
            btrfs: self
                .stats
                .as_ref()
                .is_some_and(|stats| stats.fs_type == "btrfs"),
            level: self
                .stats
                .as_ref()
                .filter(|stats| !stats.is_readonly && stats.total_bytes > 0)
                .and_then(|stats| {
                    if self.requires_monitor || monitored_mounts.contains(&stats.mount_point) {
                        // A failed monitor reading is not an independently
                        // configured volume. Never replace lost live authority
                        // with the worker's older native pressure snapshot.
                        mount_levels.get(&stats.mount_point).copied()
                    } else {
                        let [green, yellow, orange, red] =
                            pressure.free_pct_thresholds_for(stats.total_bytes);
                        Some(classify_level(stats.free_pct(), green, yellow, orange, red))
                    }
                }),
            mount_point: self.stats.as_ref().map(|stats| stats.mount_point.clone()),
            device_id: self.device_id,
        }
    }
}

/// There is at most one native probe worker, even if a syscall never returns.
/// Cancellation invalidates its output; it does not pretend to kill native I/O.
#[derive(Debug)]
struct RootProbe {
    receive: mpsc::Receiver<RootEvidence>,
    journal_receive: mpsc::Receiver<JournalEvidence>,
    cancelled: Arc<AtomicBool>,
    worker: std::thread::JoinHandle<()>,
}

/// A journal can live on a different device from its state parent and every
/// input root. Both directories are mutation dependencies, even when the
/// journal has not been created yet.
#[derive(Debug, Clone, PartialEq, Eq)]
struct JournalAdmission {
    directory: PathBuf,
    parent_identity: FsIdentity,
    directory_identity: Option<FsIdentity>,
}

impl JournalAdmission {
    fn read(directory: &Path, cancelled: &AtomicBool) -> Option<Self> {
        let started = Instant::now();
        if !directory.is_absolute()
            || directory
                .components()
                .any(|part| matches!(part, Component::ParentDir))
            || cancelled.load(Ordering::Acquire)
        {
            return None;
        }
        let parent = directory.parent()?;
        let parent_identity = directory_identity(parent).ok()?;
        let observed = optional_directory_identity(directory).ok()?;
        if cancelled.load(Ordering::Acquire)
            || directory_identity(parent).ok() != Some(parent_identity)
            || optional_directory_identity(directory).ok() != Some(observed)
            || started.elapsed() >= ROOT_PROBE_MAX_AGE
            || cancelled.load(Ordering::Acquire)
        {
            return None;
        }
        Some(Self {
            directory: directory.to_path_buf(),
            parent_identity,
            directory_identity: observed,
        })
    }

    fn surfaces(&self) -> [(PathBuf, Option<u64>); 2] {
        [
            (
                self.directory
                    .parent()
                    .expect("verified journal parent")
                    .to_path_buf(),
                Some(self.parent_identity.device_id),
            ),
            (
                self.directory.clone(),
                Some(
                    self.directory_identity
                        .unwrap_or(self.parent_identity)
                        .device_id,
                ),
            ),
        ]
    }

    fn unchanged(&self, stop: &AtomicBool) -> bool {
        Self::read(&self.directory, stop).as_ref() == Some(self)
    }

    /// The first successful apply can create the previously absent directory.
    /// Capture that identity before another root runs; a new mount or a changed
    /// parent is not the directory this pass was allowed to create.
    fn observe_creation(&mut self, stop: &AtomicBool) -> bool {
        let Some(current) = Self::read(&self.directory, stop) else {
            return false;
        };
        if current.parent_identity != self.parent_identity
            || current
                .directory_identity
                .is_none_or(|identity| identity.device_id != self.parent_identity.device_id)
        {
            return false;
        }
        *self = current;
        true
    }
}

fn directory_identity(path: &Path) -> io::Result<FsIdentity> {
    let identity = identity_for_path(path, false)?;
    if identity.kind != FsEntryKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a directory",
        ));
    }
    Ok(identity)
}

fn optional_directory_identity(path: &Path) -> io::Result<Option<FsIdentity>> {
    match directory_identity(path) {
        Ok(identity) => Ok(Some(identity)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[derive(Debug)]
struct JournalEvidence {
    directory: PathBuf,
    admission: Option<JournalAdmission>,
    completed_at: Instant,
}

impl JournalEvidence {
    fn fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.completed_at) < ROOT_PROBE_MAX_AGE
    }
}

struct PassAdmissions {
    roots: HashMap<PathBuf, FsIdentity>,
    journal: JournalAdmission,
}

/// A pass captures its configuration. Revoke it when consent, work limits,
/// pressure policy, monitor coverage or protected paths change; unrelated
/// UI/notification settings do not change its authority to rewrite a file.
#[derive(Debug, PartialEq)]
struct CompressionScope {
    compress: CompressConfig,
    pressure: PressureConfig,
    monitored_roots: Vec<PathBuf>,
    protected_paths: Vec<String>,
    control_paths: [PathBuf; 6],
}

impl From<&Config> for CompressionScope {
    fn from(config: &Config) -> Self {
        Self {
            compress: config.compress.clone(),
            pressure: config.pressure.clone(),
            monitored_roots: config.scanner.root_paths.clone(),
            protected_paths: config.scanner.protected_paths.clone(),
            // Keep these aligned with compression::linux::check_control_paths.
            // The database sidecars and journal directory derive from them.
            control_paths: [
                config.paths.config_file.clone(),
                config.paths.state_file.clone(),
                config.paths.sqlite_db.clone(),
                config.paths.jsonl_log.clone(),
                config.update.metadata_cache_file.clone(),
                config.notifications.file.path.clone(),
            ],
        }
    }
}

/// A bounded first chance for lossless reclaim, shared with the executor.
/// Only the first pass in a Yellow/Orange pressure episode can delay cleanup.
/// Completion or failure releases its holds; cancellation waits for worker exit.
/// Red/Critical pressure and the deadline bypass a hold even during native I/O.
#[derive(Debug, Default)]
pub(super) struct CompressionFirst {
    state: parking_lot::Mutex<FirstState>,
}

#[derive(Debug, Default)]
struct FirstState {
    holds: HashMap<u64, MountHold>,
    attempted: HashSet<PathBuf>,
}

#[derive(Debug)]
struct MountHold {
    mounts: HashSet<PathBuf>,
    until: Instant,
}

impl CompressionFirst {
    pub(super) fn update_levels(&self, levels: &HashMap<PathBuf, PressureLevel>) {
        let eligible = |mount: &PathBuf| {
            matches!(
                levels.get(mount),
                Some(PressureLevel::Yellow | PressureLevel::Orange)
            )
        };
        let mut state = self.state.lock();
        state.holds.retain(|_, hold| {
            // Keep every known alias while this device is held. A Green alias
            // may turn Red before the originally pressured alias does.
            !hold.mounts.iter().any(|mount| {
                matches!(
                    levels.get(mount),
                    Some(PressureLevel::Red | PressureLevel::Critical)
                )
            }) && hold.mounts.iter().any(eligible)
        });
        state.attempted.retain(eligible);
    }

    /// Publish before spawning the pass or dispatching non-emergency cleanup.
    pub(super) fn begin(
        &self,
        roots: &[RootStatus],
        known_roots: &[RootStatus],
        now: Instant,
        allowance: Duration,
    ) -> usize {
        let Some(until) = now.checked_add(allowance) else {
            return 0;
        };
        let emergency_devices: HashSet<_> = roots
            .iter()
            .chain(known_roots)
            .filter(|root| root.level.is_some_and(|level| level >= PressureLevel::Red))
            .filter_map(|root| root.device_id)
            .collect();
        let mut state = self.state.lock();
        state
            .holds
            .retain(|device, _| !emergency_devices.contains(device));
        // Several roots may share a mount. Mark the episode after considering
        // all its devices (btrfs subvolumes can have distinct st_dev values).
        let mut attempted = HashSet::new();
        for root in roots {
            let (Some(mount), Some(device)) = (&root.mount_point, root.device_id) else {
                continue;
            };
            if root.btrfs
                && matches!(
                    root.level,
                    Some(PressureLevel::Yellow | PressureLevel::Orange)
                )
                && !state.attempted.contains(mount)
                && !emergency_devices.contains(&device)
            {
                let hold = state.holds.entry(device).or_insert_with(|| MountHold {
                    mounts: HashSet::new(),
                    until,
                });
                hold.mounts.insert(mount.clone());
                hold.mounts.extend(
                    roots
                        .iter()
                        .chain(known_roots)
                        .filter(|alias| alias.device_id == Some(device))
                        .filter_map(|alias| alias.mount_point.clone()),
                );
                attempted.insert(mount.clone());
            }
        }
        let mounts = attempted.len();
        state.attempted.extend(attempted);
        mounts
    }

    fn finish(&self) {
        self.state.lock().holds.clear();
    }

    /// Check at the mutation boundary as well as before a scan: a queued
    /// candidate may have been scored before the compression pass started.
    pub(super) fn defers_device(&self, device: u64, level: PressureLevel, now: Instant) -> bool {
        level < PressureLevel::Red
            && self
                .state
                .lock()
                .holds
                .get(&device)
                .is_some_and(|hold| now < hold.until)
    }

    pub(super) fn defers_mount(
        &self,
        mount: &std::path::Path,
        level: PressureLevel,
        now: Instant,
    ) -> bool {
        level < PressureLevel::Red
            && self
                .state
                .lock()
                .holds
                .values()
                .any(|hold| hold.mounts.contains(mount) && now < hold.until)
    }
}

/// The roots a pass should cover now; empty when no pass is due. Pure: it
/// reads no clock and touches no file.
#[must_use]
pub fn due_roots(
    config: &CompressConfig,
    roots: &[RootStatus],
    running: bool,
    last_start: Option<Instant>,
    now: Instant,
) -> Vec<PathBuf> {
    let Some(start) = due_start_level(config, running, last_start, now) else {
        return Vec::new();
    };
    roots
        .iter()
        .filter(|status| status.btrfs && status.level.is_some_and(|level| level >= start))
        .map(|status| status.root.clone())
        .collect()
}

/// Decide whether mount evidence is needed, before issuing filesystem queries.
/// A busy or cooling tier must not repeatedly stat roots on the monitor thread.
fn due_start_level(
    config: &CompressConfig,
    running: bool,
    last_start: Option<Instant>,
    now: Instant,
) -> Option<PressureLevel> {
    let start = config.start_pressure_level()?;
    let interval = Duration::from_secs(config.interval_minutes.saturating_mul(60));
    if !config.enabled
        || running
        || last_start.is_some_and(|last| now.saturating_duration_since(last) < interval)
    {
        return None;
    }
    Some(start)
}

/// Scheduling state of the tier: at most one pass and one root probe in flight.
#[derive(Debug, Default)]
pub struct CompressTier {
    running: Arc<AtomicBool>,
    /// Retain a pass that starts and finishes between native observations.
    forecast_intervention_started: bool,
    /// Cover a native sample collected just before the worker finishes.
    forecast_intervention_was_running: bool,
    /// Raised by policy transitions or [`CompressTier::stop_running_pass`];
    /// the pass checks it before each file and each raw range of a started one.
    stop: Arc<AtomicBool>,
    last_start: Option<Instant>,
    /// Independent root continuations and the next pass's starting order.
    /// Replacing this state on scope changes isolates late worker publication.
    resume_after: Arc<Mutex<PassProgress>>,
    first: Arc<CompressionFirst>,
    /// Native failures revoke this pass across every alias of its admitted
    /// devices, including volumes configured only for compression.
    recovery_holds: Arc<RecoveryHolds>,
    probe: Option<RootProbe>,
    probe_roots: Vec<PathBuf>,
    evidence: HashMap<PathBuf, RootEvidence>,
    journal: Option<JournalEvidence>,
    /// An old worker's token stays cancelled even if roots are removed and
    /// re-added, or the same configuration is re-enabled before it returns.
    probes_invalidated: AtomicBool,
    next_probe_root: usize,
    /// Mounts observed by this configuration's pressure monitor, including
    /// before a blocked root probe returns. Their missing samples cannot be
    /// mistaken for compression-only volumes that use native probe pressure.
    monitored_mounts: HashSet<PathBuf>,
    /// The mounts admitted to the running pass. Keep their bindings after
    /// root evidence expires so later monitor ticks can still revoke work.
    admitted_mounts: HashSet<PathBuf>,
    scope: Option<CompressionScope>,
}

impl CompressTier {
    /// A pass started, remains active, or finished since its last observation.
    /// Admission probes alone do not interrupt a filesystem forecast.
    pub(super) fn take_forecast_intervention(&mut self) -> bool {
        let started = std::mem::take(&mut self.forecast_intervention_started);
        let running = self.running.load(Ordering::Acquire);
        let was_running = std::mem::replace(&mut self.forecast_intervention_was_running, running);
        started || running || was_running
    }

    pub(super) fn with_first(first: Arc<CompressionFirst>) -> Self {
        Self {
            first,
            ..Self::default()
        }
    }

    pub(super) fn with_recovery_holds(mut self, recovery_holds: Arc<RecoveryHolds>) -> Self {
        self.recovery_holds = recovery_holds;
        self
    }

    /// Revoke captured authority before a reload performs any native I/O.
    /// This does not wait for workers, refresh probes or clear an old stop
    /// token when the previous settings are restored.
    pub fn update_config(&mut self, config: &Config) {
        let scope = CompressionScope::from(config);
        if self
            .scope
            .as_ref()
            .is_some_and(|previous| previous.monitored_roots != scope.monitored_roots)
        {
            // A root deliberately removed from scanner coverage can become
            // compression-only. Changing coverage still cancels the old pass
            // below; fresh probe evidence must establish coverage under the
            // new configuration before it can admit any replacement.
            self.monitored_mounts.clear();
        }
        if self
            .scope
            .as_ref()
            .is_some_and(|previous| previous != &scope)
        {
            self.stop_running_pass();
            // Late publication belongs to the old scope. Newly admitted work
            // must not inherit the old worker's discovery continuation.
            self.resume_after = Arc::new(Mutex::new(PassProgress::default()));
        }
        self.scope = Some(scope);
        if !config.compress.enabled || config.scanner.dry_run || config.policy.kill_switch {
            self.stop_running_pass();
        }
    }

    /// Drain completed observations without waiting on a worker or touching
    /// the filesystem. Even cancelled workers keep their slot until they exit.
    fn poll_probes(&mut self, roots: &[PathBuf], now: Instant) {
        // A tick can wait behind other work after capturing its timestamp.
        // Its old clock must not extend a native observation's authority.
        let now = now.max(Instant::now());
        let changed = self.probe_roots != roots;
        if self.probes_invalidated.swap(false, Ordering::AcqRel) || changed {
            if let Some(probe) = &self.probe {
                probe.cancelled.store(true, Ordering::Release);
            }
            self.evidence.clear();
            self.journal = None;
            self.next_probe_root = 0;
            self.probe_roots = roots.to_vec();
            if changed && self.running.load(Ordering::Acquire) {
                // Removing a root also revokes an already running pass's old
                // scope. Its normal chunk-boundary cancellation still applies.
                self.stop.store(true, Ordering::Release);
            }
        }
        if let Some(probe) = &self.probe {
            let accept = !probe.cancelled.load(Ordering::Acquire);
            for observation in probe.journal_receive.try_iter() {
                if accept && observation.fresh(now) {
                    self.journal = Some(observation);
                }
            }
            for observation in probe.receive.try_iter() {
                if accept && observation.fresh(now) && roots.contains(&observation.root) {
                    self.evidence.insert(observation.root.clone(), observation);
                }
            }
            // Joining an already-finished thread cannot wait on native I/O.
            // Keep a blocked slot: repeatedly replacing it would leak workers.
            if probe.worker.is_finished()
                && let Some(probe) = self.probe.take()
            {
                if probe.worker.join().is_err() {
                    eprintln!("[SBH-COMPRESS] root probe worker failed");
                }
                for observation in probe.journal_receive.try_iter() {
                    if accept && observation.fresh(now) {
                        self.journal = Some(observation);
                    }
                }
                // A final observation can arrive between try_iter reporting
                // empty and is_finished. Joining seals that publication race.
                for observation in probe.receive.try_iter() {
                    if accept && observation.fresh(now) && roots.contains(&observation.root) {
                        self.evidence.insert(observation.root.clone(), observation);
                    }
                }
            }
        }
        self.evidence
            .retain(|_, observation| observation.fresh(now));
        if self
            .journal
            .as_ref()
            .is_some_and(|observation| !observation.fresh(now))
        {
            self.journal = None;
        }
    }

    fn start_probe(
        &mut self,
        roots: &[PathBuf],
        monitored_roots: &[PathBuf],
        state_file: &Path,
        platform: &Arc<dyn Platform>,
    ) {
        if self.probe.is_some() || roots.is_empty() {
            return;
        }
        let mut ordered = roots.to_vec();
        let offset = self.next_probe_root % ordered.len();
        ordered.rotate_left(offset);
        ordered.truncate(ROOT_PROBE_LIMIT);
        let (send, receive) = mpsc::sync_channel(ROOT_PROBE_LIMIT);
        let (journal_send, journal_receive) = mpsc::sync_channel(1);
        let journal_directory = state_file.with_file_name("compression-journal");
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&cancelled);
        let platform = Arc::clone(platform);
        let monitored_roots = monitored_roots.to_vec();
        match std::thread::Builder::new()
            .name("sbh-compress-roots".into())
            .spawn(move || {
                // One shared dependency snapshot always precedes input roots;
                // it cannot starve behind the bounded or blocked root prefix.
                let admission = JournalAdmission::read(&journal_directory, &stop);
                let journal = JournalEvidence {
                    directory: journal_directory,
                    admission,
                    completed_at: Instant::now(),
                };
                if stop.load(Ordering::Acquire) || journal_send.try_send(journal).is_err() {
                    return;
                }
                for root in ordered {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let observation = probe_root(root, &monitored_roots, platform.as_ref(), &stop);
                    if stop.load(Ordering::Acquire) || send.try_send(observation).is_err() {
                        break;
                    }
                }
            }) {
            Ok(worker) => {
                self.probe = Some(RootProbe {
                    receive,
                    journal_receive,
                    cancelled,
                    worker,
                });
            }
            Err(error) => eprintln!("[SBH-COMPRESS] root probe thread failed to start: {error}"),
        }
    }

    fn renew_monitored_pressure(
        &mut self,
        config: &CompressConfig,
        mount_levels: &HashMap<PathBuf, PressureLevel>,
    ) -> bool {
        self.monitored_mounts.extend(mount_levels.keys().cloned());
        let start = config.start_pressure_level();
        if self.running.load(Ordering::Acquire)
            && self.admitted_mounts.iter().any(|mount| {
                self.monitored_mounts.contains(mount)
                    && mount_levels
                        .get(mount)
                        .is_none_or(|level| start.is_none_or(|start| *level < start))
            })
        {
            // A different mount remaining Critical cannot retain this pass's
            // authority on a recovered or unobserved filesystem. Do not probe
            // or replace its occupied slot while native I/O remains blocked.
            self.stop_running_pass();
            return false;
        }
        true
    }

    /// If a later probe blocks, the ready prefix can still start. On the
    /// next cycle give roots beyond that prefix first access to the worker.
    fn rotate_probe_start(&mut self, configured: &[PathBuf], started: &[PathBuf]) {
        if let Some(index) = configured.iter().rposition(|root| started.contains(root)) {
            self.next_probe_root = (index + 1) % configured.len();
        }
    }

    /// Authorize scheduling and cancellation registration in one policy lock.
    /// This tick never performs native I/O: a blocked worker cannot delay a
    /// demotion, which cancels its next mutation without another monitor tick.
    // The guard deliberately spans `tick`: releasing it after registration
    // would let a demotion land between registration and scheduling.
    #[allow(clippy::significant_drop_tightening)]
    pub(super) fn tick_with_policy(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        mount_levels: &HashMap<PathBuf, PressureLevel>,
        logger: &ActivityLoggerHandle,
        policy: &parking_lot::Mutex<PolicyEngine>,
    ) {
        let mut policy = policy.lock();
        if !policy.register_compression_stop(&self.stop) {
            self.stop_running_pass();
            return;
        }
        self.tick(now, config, platform, mount_levels, logger);
    }

    /// Start a pass on its own thread when one is due. Production callers
    /// enter through tick_with_policy so resetting stop is policy-atomic.
    #[allow(clippy::too_many_lines)]
    fn tick(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        mount_levels: &HashMap<PathBuf, PressureLevel>,
        logger: &ActivityLoggerHandle,
    ) {
        self.update_config(config);
        if self.stop.load(Ordering::Acquire) && !self.admitted_mounts.is_empty() {
            // A native failure can cancel the worker without a monitor tick.
            // Retire that pass's observations once, including when the worker
            // has already exited. A later pass needs a fresh root probe.
            self.stop_running_pass();
            self.admitted_mounts.clear();
        }
        self.first.update_levels(mount_levels);
        self.poll_probes(&config.compress.roots, now);
        if !self.renew_monitored_pressure(&config.compress, mount_levels)
            || config.scanner.dry_run
            || config.policy.kill_switch
        {
            return;
        }
        let running = self.running.load(Ordering::Acquire);
        if due_start_level(&config.compress, running, self.last_start, now).is_none() {
            return;
        }
        let journal_directory = config
            .paths
            .state_file
            .with_file_name("compression-journal");
        let Some(journal) = self
            .journal
            .as_ref()
            .filter(|evidence| evidence.directory == journal_directory)
        else {
            self.start_probe(
                &config.compress.roots,
                &config.scanner.root_paths,
                &config.paths.state_file,
                platform,
            );
            return;
        };
        let Some(journal) = journal.admission.clone() else {
            // Unreadable, absent-parent and changed-directory observations
            // cannot supply authority to create or sync an audit journal.
            return;
        };
        if journal
            .surfaces()
            .iter()
            .any(|(path, device)| self.recovery_holds.blocks(path, *device))
        {
            return;
        }
        let statuses: Vec<_> = config
            .compress
            .roots
            .iter()
            .filter_map(|root| self.evidence.get(root))
            .map(|observation| {
                observation.status(mount_levels, &config.pressure, &self.monitored_mounts)
            })
            .collect();
        let mut roots = due_roots(&config.compress, &statuses, running, self.last_start, now);
        roots.retain(|root| {
            let device = self
                .evidence
                .get(root)
                .and_then(|evidence| evidence.device_id);
            !self.recovery_holds.blocks(root, device)
        });
        if roots.is_empty() {
            if config
                .compress
                .roots
                .iter()
                .any(|root| !self.evidence.contains_key(root))
            {
                self.start_probe(
                    &config.compress.roots,
                    &config.scanner.root_paths,
                    &config.paths.state_file,
                    platform,
                );
            }
            return;
        }
        let admissions: HashMap<_, _> = roots
            .iter()
            .filter_map(|root| {
                self.evidence
                    .get(root)
                    .and_then(|evidence| evidence.identity)
                    .map(|identity| (root.clone(), identity))
            })
            .collect();
        let mut recovery_surfaces: Vec<_> = roots
            .iter()
            .map(|root| {
                (
                    root.clone(),
                    admissions.get(root).map(|identity| identity.device_id),
                )
            })
            .collect();
        recovery_surfaces.extend(journal.surfaces());
        let admissions = PassAdmissions {
            roots: admissions,
            journal,
        };
        // The previous worker has exited and production holds the policy
        // lock. Reset once before atomically checking/registering recovery;
        // never clear a refusal that arrives after this registration.
        self.stop.store(false, Ordering::Release);
        if !self
            .recovery_holds
            .register_stop(&recovery_surfaces, &self.stop)
        {
            return;
        }
        self.rotate_probe_start(&config.compress.roots, &roots);
        self.last_start = Some(now);
        self.admitted_mounts = statuses
            .iter()
            .filter(|status| roots.contains(&status.root))
            .filter_map(|status| status.mount_point.clone())
            .collect();
        self.forecast_intervention_started = true;
        self.running.store(true, Ordering::Release);
        // Only controllers can maintain a cleanup hold across ticks. A root
        // configured solely for compression may start a pass, but must not
        // delay cleanup through an unmonitored alias of a device or create a
        // new deletion-scanning scope.
        let cleanup_roots: Vec<_> = statuses
            .iter()
            .filter(|status| {
                roots.contains(&status.root)
                    && status
                        .mount_point
                        .as_ref()
                        .is_some_and(|mount| mount_levels.contains_key(mount))
            })
            .cloned()
            .collect();
        // Discovery has a 60-second cooperative budget; apply has the operator's
        // bounded policy deadline. The hold itself uses monotonic wall time, so
        // a stuck syscall cannot postpone deletion indefinitely.
        let allowance = Duration::from_secs(60)
            .saturating_add(Duration::from_secs(config.compress.policy.timeout_secs));
        let held_mounts = self.first.begin(&cleanup_roots, &statuses, now, allowance);
        let guard = RunningGuard {
            running: Arc::clone(&self.running),
            first: Arc::clone(&self.first),
        };
        if held_mounts > 0 {
            let message = format!(
                "lossless reclaim first on {held_mounts} mount(s): permanent cleanup waits \
                 until this pass finishes or {} seconds elapse; Red/Critical never wait",
                allowance.as_secs(),
            );
            eprintln!("[SBH-COMPRESS] {message}");
            logger.send(ActivityEvent::Info { message });
        }
        let stop = Arc::clone(&self.stop);
        let recovery_holds = Arc::clone(&self.recovery_holds);
        let resume_after = Arc::clone(&self.resume_after);
        let config = config.clone();
        let platform = Arc::clone(platform);
        let logger = logger.clone();
        let spawned = std::thread::Builder::new()
            .name("sbh-compress".to_string())
            .spawn(move || {
                let _guard = guard;
                // Scans must not wait for the CPU time of this pass.
                let _cpu = SEPARATE_CPU.enter();
                let control = CompressionControl {
                    stop: Some(&stop),
                    journal_admission: None,
                    recovery_observer: Some(Arc::new(move |incident| {
                        recovery_holds.note_failure(
                            &incident.path,
                            incident.device_id,
                            incident.failed_at,
                        );
                    })),
                };
                let message = run_pass(
                    &roots,
                    &admissions,
                    &config,
                    platform.as_ref(),
                    &resume_after,
                    &control,
                    &logger,
                );
                eprintln!("[SBH-COMPRESS] {message}");
                logger.send(ActivityEvent::Info { message });
            });
        if let Err(error) = spawned {
            // The closure, and with it the guard, was dropped: running is clear.
            eprintln!("[SBH-COMPRESS] pass thread failed to start: {error}");
        }
    }

    /// Tell a running pass to stop: the daemon's policy no longer allows
    /// changes (observe or fallback-safe mode, the kill switch, dry-run, the
    /// tier was switched off, or shutdown). It stops before its next file, or before
    /// the next raw range of the file it is rewriting, whose raw remainder a
    /// later pass picks up. Also invalidates pending admission evidence, without
    /// waiting for a blocked root probe or starting a replacement worker.
    pub fn stop_running_pass(&self) {
        self.probes_invalidated.store(true, Ordering::Release);
        if let Some(probe) = &self.probe {
            probe.cancelled.store(true, Ordering::Release);
        }
        if self.running.load(Ordering::Acquire) {
            if !self.stop.swap(true, Ordering::AcqRel) {
                eprintln!("[SBH-COMPRESS] stopping the running pass");
            }
        } else {
            self.first.finish();
        }
    }
}

/// Clears `running` when the pass ends, however it ends.
struct RunningGuard {
    running: Arc<AtomicBool>,
    first: Arc<CompressionFirst>,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.first.finish();
        self.running.store(false, Ordering::Release);
    }
}

/// The only root admission path which performs filesystem I/O. It runs on
/// the probe worker, never on the monitor or in cancellation/drop handling.
fn probe_root(
    root: PathBuf,
    monitored_roots: &[PathBuf],
    platform: &dyn Platform,
    cancelled: &AtomicBool,
) -> RootEvidence {
    let started = Instant::now();
    let before = identity_for_path(&root, false)
        .ok()
        .filter(|identity| identity.kind == FsEntryKind::Directory);
    let mut stats = platform.fs_stats(&root).ok();
    let requires_monitor = stats.as_ref().is_some_and(|stats| {
        monitor_covers_root(&root, stats, monitored_roots, platform, cancelled)
    });
    let mut identity =
        before.filter(|before| identity_for_path(&root, false).ok() == Some(*before));
    let mut device_id = stats
        .as_ref()
        .filter(|stats| stats.fs_type == "btrfs")
        .and(identity)
        .map(|identity| identity.device_id);
    let completed_at = Instant::now();
    if completed_at.saturating_duration_since(started) >= ROOT_PROBE_MAX_AGE {
        // A fresh completion timestamp cannot refresh an old filesystem
        // reading when a later identity lookup was stuck for a long time.
        stats = None;
        device_id = None;
        identity = None;
    }
    RootEvidence {
        root,
        stats,
        device_id,
        identity,
        requires_monitor,
        completed_at,
    }
}

/// A failed first controller sample must not turn an explicitly monitored
/// volume into an independent compression volume. Resolve coverage on the
/// existing probe worker, including aliases and configured paths which are
/// temporarily missing. A nested mount can still be genuinely independent.
fn monitor_covers_root(
    root: &Path,
    stats: &FsStats,
    monitored_roots: &[PathBuf],
    platform: &dyn Platform,
    cancelled: &AtomicBool,
) -> bool {
    // check_pressure always samples "/", even when it is not a scanner root.
    if stats.mount_point == Path::new("/") || monitored_roots.iter().any(|path| path == root) {
        return true;
    }
    let mut topology = None;
    for configured in monitored_roots {
        if cancelled.load(Ordering::Acquire) {
            return true;
        }
        let Ok(resolved) = resolve_monitored_root(configured) else {
            // An unreadable or dangling alias is unknown coverage, not proof
            // that it cannot point at the compressed filesystem.
            return true;
        };
        if !resolved.starts_with(&stats.mount_point) {
            continue;
        }
        let Ok(mounts) = topology.get_or_insert_with(|| platform.mount_points()) else {
            return true;
        };
        let mount = mounts
            .iter()
            .filter(|mount| resolved.starts_with(&mount.path))
            .max_by_key(|mount| mount.path.components().count());
        if mount.is_none_or(|mount| mount.path == stats.mount_point) {
            return true;
        }
    }
    false
}

/// Resolve aliases through the nearest existing ancestor. Missing ordinary
/// components preserve intended coverage; unresolved traversal and dangling
/// symlinks cannot establish that a configured root is on another volume.
fn resolve_monitored_root(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    for ancestor in absolute.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let tail = absolute.strip_prefix(ancestor).map_err(io::Error::other)?;
                if tail
                    .components()
                    .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "unresolved parent traversal in monitored root",
                    ));
                }
                return Ok(std::fs::canonicalize(ancestor)?.join(tail));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "monitored root has no existing ancestor",
    ))
}

type RootCursor = Arc<Mutex<Option<PathBuf>>>;

#[derive(Debug, Default)]
struct PassProgress {
    cursors: HashMap<PathBuf, RootCursor>,
    previous_first: Option<PathBuf>,
}

impl PassProgress {
    /// Canonical roots are sorted before rotation. Even if one root consumes
    /// the whole pass, the following root gets first access next time. Roots
    /// temporarily absent from the due set keep their individual continuation.
    fn order(&mut self, mut roots: Vec<PathBuf>) -> Vec<(PathBuf, RootCursor)> {
        if roots.is_empty() {
            return Vec::new();
        }
        let offset = self
            .previous_first
            .as_ref()
            .and_then(|previous| roots.iter().position(|root| root > previous))
            .unwrap_or(0);
        roots.rotate_left(offset);
        self.previous_first = roots.first().cloned();
        roots
            .into_iter()
            .map(|root| {
                let cursor = Arc::clone(self.cursors.entry(root.clone()).or_default());
                (root, cursor)
            })
            .collect()
    }
}

struct DiscoveryBudget {
    files: usize,
    bytes: u64,
    entries: usize,
    directories: usize,
    deadline: Instant,
}

impl DiscoveryBudget {
    fn new(config: &Config) -> Self {
        Self {
            files: config.compress.policy.max_files,
            bytes: config.compress.policy.max_bytes,
            entries: 1_000_000,
            directories: 8192,
            deadline: Instant::now() + Duration::from_secs(60),
        }
    }

    fn limits(&self, after: Option<PathBuf>) -> Option<discovery::DiscoveryLimits> {
        let timeout_secs = remaining_seconds(self.deadline);
        if self.files == 0
            || self.bytes == 0
            || self.entries == 0
            || self.directories == 0
            || timeout_secs == 0
        {
            return None;
        }
        Some(discovery::DiscoveryLimits {
            max_entries: self.entries,
            max_directories: self.directories,
            timeout_secs,
            after,
            ..discovery::DiscoveryLimits::default()
        })
    }

    fn account(&mut self, report: &discovery::DiscoveryReport) {
        self.files = self.files.saturating_sub(report.selected_files);
        self.bytes = self.bytes.saturating_sub(report.selected_bytes);
        self.entries = self.entries.saturating_sub(report.entries_examined);
        self.directories = self.directories.saturating_sub(report.directories_opened);
    }
}

/// Whole seconds rounded down never extend a shared deadline at a root boundary.
fn remaining_seconds(deadline: Instant) -> u64 {
    deadline.saturating_duration_since(Instant::now()).as_secs()
}

/// Start the shared execution clock with the first root. Rounding that
/// root's new one-second allowance down would otherwise prevent all work.
fn execution_seconds(deadline: &mut Option<Instant>, allowance: u64, now: Instant) -> u64 {
    let Some(until) = *deadline else {
        *deadline = Some(now + Duration::from_secs(allowance));
        return allowance;
    };
    until.saturating_duration_since(now).as_secs()
}

struct PendingSelection {
    selection: discovery::Selection,
    cursor: RootCursor,
    next: Option<PathBuf>,
}

/// A due root can disappear or become inaccessible after its pressure probe.
/// Keep that root's continuation while allowing the other roots to progress.
/// Each root still passes the ordinary strict resolver; this does not weaken
/// explicit CLI discovery or allow a failed path's parent or symlink target.
fn discover_roots(
    roots: &[PathBuf],
    admissions: &HashMap<PathBuf, FsIdentity>,
    config: &Config,
    platform: &dyn Platform,
    progress: &Mutex<PassProgress>,
    stop: &AtomicBool,
    budget: &mut DiscoveryBudget,
) -> (Vec<PendingSelection>, Vec<String>) {
    let mut canonical = Vec::new();
    let mut canonical_admissions = HashMap::new();
    let mut messages = Vec::new();
    for root in roots {
        if stop.load(Ordering::Acquire) || Instant::now() >= budget.deadline {
            messages.push(
                "remaining roots deferred: pass stopped or discovery deadline exhausted".into(),
            );
            break;
        }
        let Some(identity) = admissions.get(root) else {
            messages.push(format!(
                "compression root has no stable pressure-admission identity: {}",
                root.display(),
            ));
            continue;
        };
        match discovery::canonical_roots(std::slice::from_ref(root)) {
            Ok(resolved) => {
                for path in resolved {
                    // Refuse before spending discovery's work allowance on a
                    // replacement. The pinned selection is checked again
                    // below so a swap during discovery cannot evade this gate.
                    if identity_for_path(&path, false).ok() != Some(*identity) {
                        messages.push(format!(
                            "compression root changed after pressure admission: {}",
                            root.display(),
                        ));
                        continue;
                    }
                    canonical_admissions.insert(path.clone(), *identity);
                    canonical.push(path);
                }
            }
            Err(error) => messages.push(format!(
                "compression root resolution failed for {}: {error}",
                root.display(),
            )),
        }
    }
    canonical.sort();
    let mut minimal: Vec<PathBuf> = Vec::new();
    for root in canonical {
        if !minimal.iter().any(|parent| root.starts_with(parent)) {
            minimal.push(root);
        }
    }
    let ordered = if let Ok(mut progress) = progress.lock() {
        progress.order(minimal)
    } else {
        messages.push("pass refused: continuation state is poisoned".into());
        return (Vec::new(), messages);
    };
    let (pending, outcomes) = discover_pass(
        ordered,
        &canonical_admissions,
        config,
        platform,
        stop,
        budget,
    );
    messages.extend(outcomes);
    (pending, messages)
}

/// Discover all roots with one allowance. A small root does not consume a whole
/// scheduling interval, while larger roots cannot multiply the pass's budgets.
fn discover_pass(
    roots: Vec<(PathBuf, RootCursor)>,
    admissions: &HashMap<PathBuf, FsIdentity>,
    config: &Config,
    platform: &dyn Platform,
    stop: &AtomicBool,
    budget: &mut DiscoveryBudget,
) -> (Vec<PendingSelection>, Vec<String>) {
    let mut pending = Vec::new();
    let mut messages = Vec::new();
    for (root, cursor) in roots {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Some(identity) = admissions.get(&root) else {
            messages.push(format!(
                "compression root has no stable pressure-admission identity: {}",
                root.display(),
            ));
            continue;
        };
        let after = if let Ok(after) = cursor.lock() {
            after.clone()
        } else {
            messages.push(format!("continuation unavailable for {}", root.display()));
            continue;
        };
        let Some(limits) = budget.limits(after) else {
            break;
        };
        let mut policy = config.compress.policy.clone();
        policy.max_files = budget.files;
        let selection = match discovery::discover_with_budget(
            std::slice::from_ref(&root),
            &policy,
            &limits,
            config,
            platform,
            budget.bytes,
        ) {
            Ok(selection) => selection,
            Err(error) => {
                messages.push(format!(
                    "discovery under {} failed: {error}",
                    root.display()
                ));
                continue;
            }
        };
        let report = selection.report();
        budget.account(report);
        if let Err(error) = selection.validate_root_identity(&root, *identity) {
            messages.push(format!(
                "compression root admission expired for {}: {error}",
                root.display(),
            ));
            continue;
        }
        let next = match report
            .resume_after_hex
            .as_deref()
            .map(discovery::continuation_path)
            .transpose()
        {
            Ok(next) => next,
            Err(error) => {
                messages.push(format!(
                    "discovery returned an invalid continuation: {error}"
                ));
                continue;
            }
        };
        if report.selected_files == 0 {
            // Re-reading cursor ancestors can exhaust the remaining budget
            // before reaching the old frontier. Only a completed walk resets
            // it; an incomplete empty page may advance, never rewind.
            if let Ok(mut resume) = cursor.lock()
                && (selection.traversal_exhausted()
                    || next
                        .as_ref()
                        .is_some_and(|next| resume.as_ref().is_none_or(|before| next > before)))
            {
                *resume = next;
            }
            messages.push(format!(
                "nothing eligible under {} ({} entries examined{})",
                root.display(),
                report.entries_examined,
                if report.complete { "" } else { ", partial" },
            ));
        } else {
            pending.push(PendingSelection {
                selection,
                cursor,
                next,
            });
        }
    }
    (pending, messages)
}

/// One pass: discover, then apply to exactly what discovery selected, sharing
/// the configured work limits and execution deadline across every root.
fn run_pass(
    roots: &[PathBuf],
    admissions: &PassAdmissions,
    config: &Config,
    platform: &dyn Platform,
    resume_after: &Mutex<PassProgress>,
    control: &CompressionControl<'_>,
    logger: &ActivityLoggerHandle,
) -> String {
    let Some(stop) = control.stop else {
        return "compression pass refused: no live cancellation token".into();
    };
    let mut budget = DiscoveryBudget::new(config);
    let (pending, mut messages) = discover_roots(
        roots,
        &admissions.roots,
        config,
        platform,
        resume_after,
        stop,
        &mut budget,
    );
    let mode = CompressionMode {
        apply: true,
        allow_zstd_feature: config.compress.allow_zstd_feature,
        acknowledgement: ConcurrencyAcknowledgement::Unattended,
    };
    let mut observer = |observation: CompressionObservation<'_>| {
        record_outcome(observation, logger);
    };
    let mut journal = admissions.journal.clone();
    messages.extend(execute_pending(
        pending,
        &config.compress.policy,
        stop,
        |selection, policy| {
            // Discovery may have blocked while the state directory or journal
            // was rebound. Refuse the old pass before any candidate reaches
            // native execution; a later pass needs new dependency evidence.
            if !journal.unchanged(stop) {
                stop.store(true, Ordering::Release);
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "compression journal admission changed or was cancelled",
                ));
            }
            let result = compression::run_discovered_controlled(
                selection,
                policy,
                mode,
                config,
                platform,
                CompressionControl {
                    stop: Some(stop),
                    journal_admission: Some(CompressionJournalAdmission {
                        parent: journal.parent_identity,
                        directory: journal.directory_identity,
                    }),
                    recovery_observer: control.recovery_observer.clone(),
                },
                &mut observer,
            );
            if journal.directory_identity.is_none()
                && result
                    .as_ref()
                    .is_ok_and(|report| report.journal_path.is_some())
                && !journal.observe_creation(stop)
            {
                stop.store(true, Ordering::Release);
            }
            result
        },
    ));
    if messages.is_empty() {
        "no compression work started within the shared pass budget".into()
    } else {
        messages.join("; ")
    }
}

/// Execute discovered roots in order with the same pass clock and cancellation
/// boundary. The native executor's stop applies to this whole pass, including
/// roots which discovery selected before that stop occurred.
fn execute_pending(
    pending: Vec<PendingSelection>,
    pass_policy: &CompressionPolicy,
    stop: &AtomicBool,
    mut execute: impl FnMut(&discovery::Selection, &CompressionPolicy) -> io::Result<CompressionReport>,
) -> Vec<String> {
    let mut messages = Vec::new();
    let mut deadline = None;
    let root_count = pending.len();
    for (index, pending) in pending.into_iter().enumerate() {
        let PendingSelection {
            selection,
            cursor,
            next,
        } = pending;
        let remaining_roots = root_count - index - 1;
        let mut policy = pass_policy.clone();
        policy.timeout_secs = execution_seconds(&mut deadline, policy.timeout_secs, Instant::now());
        if stop.load(Ordering::Acquire) || policy.timeout_secs == 0 {
            messages.push(
                "remaining roots deferred: pass stopped or execution deadline exhausted".into(),
            );
            break;
        }
        match execute_and_resume(&selection.paths(), next, &cursor, || {
            execute(&selection, &policy)
        }) {
            ControlFlow::Continue(summary) => messages.push(summary),
            ControlFlow::Break(summary) => {
                messages.push(summary);
                if remaining_roots != 0 {
                    messages.push(format!(
                        "{remaining_roots} remaining compression root(s) deferred after executor stop",
                    ));
                }
                break;
            }
        }
    }
    messages
}

/// Commit a skip hint only after the checked executor returns. Discovery can
/// run far ahead of rewriting; its last selected path is not an execution
/// receipt. Timeouts and safety stops must leave the unvisited tail available.
/// The closure is the ordinary executor, with unchanged admission and auditing.
fn execute_and_resume(
    selected: &[PathBuf],
    discovery_next: Option<PathBuf>,
    resume_after: &Mutex<Option<PathBuf>>,
    execute: impl FnOnce() -> io::Result<CompressionReport>,
) -> ControlFlow<String, String> {
    let before = match resume_after.lock() {
        Ok(resume) => resume.clone(),
        Err(_) => {
            return ControlFlow::Break(
                "pass refused before any rewrite: continuation state is poisoned".into(),
            );
        }
    };
    // Do not hold the cursor mutex during native I/O or activity callbacks.
    let report = match execute() {
        Ok(report) => report,
        Err(error) => {
            return ControlFlow::Break(format!("pass refused before any rewrite: {error}"));
        }
    };
    let summary = summarize(&report);
    if !report.supported || report.dry_run {
        return ControlFlow::Break(summary);
    }
    let visited = report.files.len();
    if visited.checked_add(report.unvisited_files) != Some(selected.len())
        || report
            .files
            .iter()
            .zip(selected)
            .any(|(file, path)| &file.path != path)
    {
        // A canonical path changing after selection, or a future executor
        // changing its ordering, must not move the cursor outside the observed
        // prefix. Retrying is safer than guessing from lossy display strings.
        return ControlFlow::Break(format!(
            "{summary}; continuation retained: execution was not a selected prefix"
        ));
    }
    // A failed footer or priority restore can stop after the last selected
    // file, so unvisited_files alone is insufficient. Ordinary checked skips
    // and nonmutating file failures have no stop reason and may continue.
    // The pass clock and work allowance are shared across roots; exhaustion
    // cannot grant another root a fresh budget.
    let halted = report.stop_reason.is_some()
        || report.unvisited_files != 0
        || report.files.iter().any(|file| {
            file.mutation_attempted && (file.outcome != "compressed" || !file.content_verified)
        });
    let next = if report.unvisited_files == 0 {
        discovery_next
    } else if visited == 0 {
        before
    } else {
        // A visit includes a checked skip/failure, not just a successful
        // compression. Retrying a permanently refused first file every pass
        // would starve the rest; its outcome remains in the pass report.
        Some(selected[visited - 1].clone())
    };
    match resume_after.lock() {
        Ok(mut resume) => {
            *resume = next;
            if halted {
                ControlFlow::Break(summary)
            } else {
                ControlFlow::Continue(summary)
            }
        }
        Err(_) => ControlFlow::Break(format!(
            "{summary}; continuation unavailable: next pass must rediscover"
        )),
    }
}

/// An outcome with a journal entry becomes a ledger row; anything else is
/// already in the pass summary.
fn record_outcome(observation: CompressionObservation<'_>, logger: &ActivityLoggerHandle) {
    let Some(journal) = observation.journal_path else {
        return;
    };
    if let Ok(activity) = CompressionActivity::new(
        observation.file,
        journal,
        observation.journal_outcome_recorded,
    ) {
        logger.send(ActivityEvent::CompressionRecorded(Box::new(activity)));
    }
}

/// Outcome counts, referenced bytes saved, and one file that was not
/// compressed with the reason, since a file refused before its journal entry
/// is recorded nowhere else. Saved bytes are not yet free space: btrfs
/// releases an old extent once nothing references it.
fn summarize(report: &CompressionReport) -> String {
    let count = |outcome: &str| {
        report
            .files
            .iter()
            .filter(|file| file.outcome == outcome)
            .count()
    };
    let saved: u64 = report
        .files
        .iter()
        .filter_map(|file| file.reclaim.as_ref())
        .map(|reclaim| reclaim.referenced_bytes_saved)
        .sum();
    let example = ["partial", "failed", "skipped"]
        .iter()
        .find_map(|outcome| report.files.iter().find(|file| file.outcome == *outcome))
        .map(|file| {
            format!(
                "; first {}: {}: {}",
                file.outcome,
                file.path.display(),
                file.detail
            )
        })
        .unwrap_or_default();
    format!(
        "pass: {} compressed, {} partial, {} skipped, {} failed, {} unvisited; {} referenced \
         bytes saved{example}{}",
        count("compressed"),
        count("partial"),
        count("skipped"),
        count("failed"),
        report.unvisited_files,
        human_bytes(saved),
        report
            .stop_reason
            .as_deref()
            .map(|reason| format!("; stopped: {reason}"))
            .unwrap_or_default()
    )
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[test]
    fn root_rotation_preserves_independent_progress_when_the_due_set_changes() {
        let roots = vec![
            PathBuf::from("/a"),
            PathBuf::from("/b"),
            PathBuf::from("/c"),
        ];
        let mut progress = PassProgress::default();
        let first = progress.order(roots.clone());
        assert_eq!(first[0].0, roots[0]);
        *first[0].1.lock().unwrap() = Some(roots[0].join("deep/already-visited"));
        let second = progress.order(roots.clone());
        assert_eq!(second[0].0, roots[1]);
        let third = progress.order(roots.clone());
        assert_eq!(third[0].0, roots[2]);
        assert_eq!(progress.order(roots.clone())[0].0, roots[0]);

        let only_b = progress.order(vec![roots[1].clone()]);
        *only_b[0].1.lock().unwrap() = Some(roots[1].join("other-progress"));
        let only_a = progress.order(vec![roots[0].clone()]);
        assert!(Arc::ptr_eq(&first[0].1, &only_a[0].1));
        assert_eq!(
            *only_a[0].1.lock().unwrap(),
            Some(roots[0].join("deep/already-visited"))
        );
        assert_eq!(
            *progress.cursors[&roots[1]].lock().unwrap(),
            Some(roots[1].join("other-progress"))
        );
    }

    #[test]
    fn one_second_execution_budget_starts_once_and_is_shared_by_later_roots() {
        let start = Instant::now();
        let mut deadline = None;
        assert_eq!(execution_seconds(&mut deadline, 1, start), 1);
        assert_eq!(deadline, Some(start + Duration::from_secs(1)));
        assert_eq!(
            execution_seconds(&mut deadline, 3600, start + Duration::from_millis(500)),
            0,
        );
        assert_eq!(deadline, Some(start + Duration::from_secs(1)));
        assert_eq!(
            execution_seconds(&mut deadline, 3600, start + Duration::from_secs(2)),
            0,
        );
        assert_eq!(deadline, Some(start + Duration::from_secs(1)));
    }

    #[test]
    fn subsecond_time_left_does_not_start_a_new_root_with_a_rounded_up_deadline() {
        let now = Instant::now();
        assert_eq!(remaining_seconds(now), 0);
        assert_eq!(remaining_seconds(now + Duration::from_millis(999)), 0);
        let mut budget = DiscoveryBudget::new(&Config::default());
        budget.deadline = now;
        assert!(budget.limits(None).is_none());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    mod multi_root_discovery {
        use super::*;
        use crate::platform::pal::MockPlatform;
        use crate::scanner::compression::CompressionPolicy;
        use std::fs;

        fn admissions(roots: &[PathBuf]) -> HashMap<PathBuf, FsIdentity> {
            roots
                .iter()
                .filter_map(|root| {
                    identity_for_path(root, false)
                        .ok()
                        .map(|identity| (root.clone(), identity))
                })
                .collect()
        }

        fn fixture(sizes: &[usize]) -> (tempfile::TempDir, Vec<PathBuf>, Config) {
            let directory = crate::tempdir_outside_git();
            let base = directory.path().canonicalize().unwrap();
            let roots = sizes
                .iter()
                .enumerate()
                .map(|(index, size)| {
                    let root = base.join(format!("root-{index}"));
                    fs::create_dir(&root).unwrap();
                    let file = root.join("cold.bin");
                    fs::write(&file, vec![b'x'; *size]).unwrap();
                    filetime::set_file_mtime(file, filetime::FileTime::from_unix_time(1, 0))
                        .unwrap();
                    root
                })
                .collect();
            let config = Config {
                compress: CompressConfig {
                    policy: CompressionPolicy {
                        min_size_bytes: 1,
                        min_age_secs: 3600,
                        max_files: 8,
                        max_bytes: 64,
                        ..CompressionPolicy::default()
                    },
                    ..enabled()
                },
                ..Config::default()
            };
            (directory, roots, config)
        }

        #[test]
        fn replaced_admission_roots_cannot_dispatch_or_advance_their_saved_frontier() {
            for after_resolution in [false, true] {
                let (directory, roots, config) = fixture(&[8, 8]);
                let admitted = admissions(&roots);
                let progress = Mutex::new(PassProgress::default());
                let ordered = progress.lock().unwrap().order(roots.clone());
                let cursor = Arc::clone(&ordered[0].1);
                let frontier = roots[0].join("0-before.bin");
                *cursor.lock().unwrap() = Some(frontier.clone());

                fs::rename(&roots[0], directory.path().join("admitted-root-retained")).unwrap();
                fs::create_dir(&roots[0]).unwrap();
                let replacement = roots[0].join("cold.bin");
                fs::write(&replacement, b"replacement").unwrap();
                filetime::set_file_mtime(&replacement, filetime::FileTime::from_unix_time(1, 0))
                    .unwrap();
                let mut budget = DiscoveryBudget::new(&config);
                // Exercise both races: replacement before canonical root
                // resolution, and after that early gate but before discovery
                // pins its own descriptor. Neither may inherit admission.
                let (pending, messages) = if after_resolution {
                    discover_pass(
                        ordered,
                        &admitted,
                        &config,
                        &MockPlatform::healthy(),
                        &AtomicBool::new(false),
                        &mut budget,
                    )
                } else {
                    discover_roots(
                        &roots,
                        &admitted,
                        &config,
                        &MockPlatform::healthy(),
                        &progress,
                        &AtomicBool::new(false),
                        &mut budget,
                    )
                };
                assert!(
                    messages.iter().any(|message| message.contains("admission")),
                    "{messages:?}",
                );
                let mut dispatched = Vec::new();
                execute_pending(
                    pending,
                    &config.compress.policy,
                    &AtomicBool::new(false),
                    |selection, _| {
                        let paths = selection.paths();
                        dispatched.extend(paths.iter().cloned());
                        Ok(execution_report(&paths, &["skipped"]))
                    },
                );
                assert_eq!(
                    dispatched,
                    [roots[1].join("cold.bin")],
                    "unchanged roots still make progress; replacements never reach execution",
                );
                assert_eq!(*cursor.lock().unwrap(), Some(frontier));
                assert_eq!(fs::read(&replacement).unwrap(), b"replacement");
            }
        }

        #[test]
        fn missing_admission_identity_cannot_be_recreated_from_the_current_path() {
            let (_directory, roots, config) = fixture(&[8]);
            let progress = Mutex::new(PassProgress::default());
            let (pending, messages) = discover_roots(
                &roots,
                &HashMap::new(),
                &config,
                &MockPlatform::healthy(),
                &progress,
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            assert!(pending.is_empty());
            assert!(messages[0].contains("no stable pressure-admission identity"));
            assert!(progress.lock().unwrap().cursors.is_empty());
        }

        #[test]
        fn an_exhausted_unreadable_tail_wraps_without_forgetting_restored_earlier_work() {
            use std::os::unix::fs::PermissionsExt as _;

            if nix::unistd::geteuid().is_root() {
                return;
            }
            let (_directory, roots, config) = fixture(&[8]);
            let root = &roots[0];
            let earlier = root.join("a-restored.bin");
            fs::write(&earlier, b"restored").unwrap();
            filetime::set_file_mtime(&earlier, filetime::FileTime::from_unix_time(1, 0)).unwrap();
            let unreadable = root.join("z-unreadable");
            fs::create_dir(&unreadable).unwrap();
            let held = unreadable.join("held.bin");
            fs::write(&held, b"held").unwrap();
            filetime::set_file_mtime(&held, filetime::FileTime::from_unix_time(1, 0)).unwrap();
            let permissions = fs::metadata(&unreadable).unwrap().permissions();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

            let mut progress = PassProgress::default();
            let ordered = progress.order(roots.clone());
            let cursor = Arc::clone(&ordered[0].1);
            // Previous work reached cold.bin; an earlier refusal has since
            // become readable. This pass's only remaining task is unreadable.
            *cursor.lock().unwrap() = Some(root.join("cold.bin"));
            let (pending, messages) = discover_pass(
                ordered,
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            fs::set_permissions(&unreadable, permissions).unwrap();
            assert!(pending.is_empty());
            assert!(messages.iter().any(|message| message.contains("partial")));
            assert!(
                cursor.lock().unwrap().is_none(),
                "exhausting the traversal must wrap despite an observation failure",
            );

            let (next, _) = discover_pass(
                progress.order(roots.clone()),
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            assert_eq!(next.len(), 1);
            assert_eq!(
                next[0].selection.paths(),
                [earlier, root.join("cold.bin"), held],
            );
        }

        #[test]
        fn an_executor_safety_stop_never_starts_the_next_discovered_root() {
            for (outcome, mutation_attempted, reason) in [
                ("partial", true, Some("postflight verification incomplete")),
                ("partial", true, Some("physical data allocation grew")),
                ("failed", false, Some("durable intent write failed")),
                ("compressed", true, Some("durable journal footer failed")),
                ("compressed", true, Some("I/O priority restore failed")),
                ("partial", true, None),
            ] {
                let (_directory, roots, config) = fixture(&[8, 8]);
                let mut progress = PassProgress::default();
                let ordered = progress.order(roots.clone());
                let later_before = roots[1].join("0-before.bin");
                *ordered[1].1.lock().unwrap() = Some(later_before.clone());
                let (pending, _) = discover_pass(
                    ordered,
                    &admissions(&roots),
                    &config,
                    &MockPlatform::healthy(),
                    &AtomicBool::new(false),
                    &mut DiscoveryBudget::new(&config),
                );
                assert_eq!(pending.len(), 2);
                let mut visited = Vec::new();
                let messages = execute_pending(
                    pending,
                    &config.compress.policy,
                    &AtomicBool::new(false),
                    |selection, _policy| {
                        let selected = selection.paths();
                        visited.extend(selected.iter().cloned());
                        let mut report = execution_report(&selected, &[outcome]);
                        report.files[0].mutation_attempted = mutation_attempted;
                        report.files[0].content_verified = outcome == "compressed";
                        report.stop_reason = reason.map(str::to_owned);
                        report.exit_code = if mutation_attempted { 4 } else { 2 };
                        // Even a stop after the last selected file must not
                        // grant permission to rewrite the following root.
                        assert_eq!(report.unvisited_files, 0);
                        Ok(report)
                    },
                );
                assert_eq!(visited, [roots[0].join("cold.bin")], "{reason:?}");
                if let Some(reason) = reason {
                    assert!(messages.iter().any(|message| message.contains(reason)));
                }
                assert!(messages.iter().any(|message| message.contains("deferred")));
                assert_eq!(
                    *progress.cursors[&roots[1]].lock().unwrap(),
                    Some(later_before),
                    "an unexecuted root must retain its continuation: {reason:?}",
                );
            }
        }

        #[test]
        fn an_interrupted_root_keeps_its_unvisited_tail_and_later_roots_pending() {
            let (_directory, roots, config) = fixture(&[8, 8]);
            let tail = roots[0].join("z-next.bin");
            fs::write(&tail, b"still pending").unwrap();
            filetime::set_file_mtime(&tail, filetime::FileTime::from_unix_time(1, 0)).unwrap();
            let mut progress = PassProgress::default();
            let (pending, _) = discover_pass(
                progress.order(roots.clone()),
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            assert_eq!(pending.len(), 2);
            let mut visits = 0;
            execute_pending(
                pending,
                &config.compress.policy,
                &AtomicBool::new(false),
                |selection, _policy| {
                    visits += 1;
                    let selected = selection.paths();
                    assert_eq!(selected, [roots[0].join("cold.bin"), tail.clone()]);
                    Ok(execution_report(&selected, &["skipped"]))
                },
            );
            assert_eq!(visits, 1);
            assert_eq!(
                *progress.cursors[&roots[0]].lock().unwrap(),
                Some(roots[0].join("cold.bin")),
            );
            assert_eq!(*progress.cursors[&roots[1]].lock().unwrap(), None);
        }

        #[test]
        fn checked_nonmutating_refusals_do_not_starve_healthy_later_roots() {
            let (_directory, roots, config) = fixture(&[8, 8, 8]);
            let mut progress = PassProgress::default();
            let ordered = progress.order(roots.clone());
            for (root, cursor) in &ordered {
                *cursor.lock().unwrap() = Some(root.join("0-before.bin"));
            }
            let (pending, _) = discover_pass(
                ordered,
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            let mut visited = Vec::new();
            let mut outcomes = ["failed", "skipped", "compressed"].into_iter();
            execute_pending(
                pending,
                &config.compress.policy,
                &AtomicBool::new(false),
                |selection, _policy| {
                    let selected = selection.paths();
                    visited.extend(selected.iter().cloned());
                    let outcome = outcomes.next().unwrap();
                    let mut report = execution_report(&selected, &[outcome]);
                    report.exit_code = if outcome == "failed" { 2 } else { 0 };
                    report.files[0].mutation_attempted = outcome == "compressed";
                    report.files[0].content_verified = outcome == "compressed";
                    assert!(report.stop_reason.is_none());
                    Ok(report)
                },
            );
            let expected: Vec<_> = roots.iter().map(|root| root.join("cold.bin")).collect();
            assert_eq!(visited, expected);
            for cursor in progress.cursors.values() {
                assert_eq!(*cursor.lock().unwrap(), None);
            }
        }

        #[test]
        fn missing_or_inconsistent_execution_evidence_stops_before_later_roots() {
            for failure in ["admission", "wrong_prefix", "missing_stop_reason"] {
                let (_directory, roots, config) = fixture(&[8, 8]);
                let mut progress = PassProgress::default();
                let ordered = progress.order(roots.clone());
                for (root, cursor) in &ordered {
                    *cursor.lock().unwrap() = Some(root.join("0-before.bin"));
                }
                let (pending, _) = discover_pass(
                    ordered,
                    &admissions(&roots),
                    &config,
                    &MockPlatform::healthy(),
                    &AtomicBool::new(false),
                    &mut DiscoveryBudget::new(&config),
                );
                assert_eq!(pending.len(), 2);
                let mut visits = 0;
                execute_pending(
                    pending,
                    &config.compress.policy,
                    &AtomicBool::new(false),
                    |selection, _policy| {
                        visits += 1;
                        let selected = selection.paths();
                        if failure == "admission" {
                            return Err(io::Error::other("I/O priority admission failed"));
                        }
                        let mut report = execution_report(&selected, &["skipped"]);
                        if failure == "wrong_prefix" {
                            report.files[0].path = roots[1].join("foreign.bin");
                        } else {
                            report.files.clear();
                            report.unvisited_files = selected.len();
                            report.stop_reason = None;
                        }
                        Ok(report)
                    },
                );
                assert_eq!(visits, 1, "{failure}");
                for (root, cursor) in &progress.cursors {
                    assert_eq!(
                        *cursor.lock().unwrap(),
                        Some(root.join("0-before.bin")),
                        "{failure}",
                    );
                }
            }
        }

        #[test]
        fn canonical_aliases_and_overlapping_subroots_share_one_continuation() {
            let (_directory, roots, _config) = fixture(&[8, 8]);
            let child = roots[0].join("child");
            fs::create_dir(&child).unwrap();
            let configured = vec![
                roots[1].clone(),
                roots[0].join("."),
                child,
                roots[0].clone(),
            ];
            assert_eq!(discovery::canonical_roots(&configured).unwrap(), roots);
        }

        #[test]
        fn unavailable_or_invalid_roots_do_not_block_healthy_roots_or_expand_scope() {
            let (directory, roots, config) = fixture(&[8, 8, 8]);
            let missing = directory.path().join("missing-mount");
            let alias = directory.path().join("foreign-link");
            std::os::unix::fs::symlink(&roots[2], &alias).unwrap();
            let not_directory = directory.path().join("not-a-directory");
            fs::write(&not_directory, b"not a compression root").unwrap();
            let child = roots[0].join("child");
            fs::create_dir(&child).unwrap();
            let configured = vec![
                missing.clone(),
                roots[0].clone(),
                alias.clone(),
                not_directory.clone(),
                child,
                roots[1].clone(),
                roots[0].join("."),
            ];
            let progress = Mutex::new(PassProgress::default());
            let (pending, messages) = discover_roots(
                &configured,
                &admissions(&configured),
                &config,
                &MockPlatform::healthy(),
                &progress,
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            let selected: Vec<_> = pending
                .iter()
                .flat_map(|work| work.selection.paths())
                .collect();
            assert_eq!(
                selected,
                vec![roots[0].join("cold.bin"), roots[1].join("cold.bin")]
            );
            assert_eq!(progress.lock().unwrap().cursors.len(), 2);
            assert_eq!(messages.len(), 3);
            for failed in [missing, alias, not_directory] {
                assert!(
                    messages
                        .iter()
                        .any(|message| message.contains(&failed.display().to_string())),
                    "missing diagnostic for {}: {messages:?}",
                    failed.display(),
                );
            }
            // The explicitly requested CLI operation still refuses invalid
            // roots instead of silently doing only part of the request.
            assert!(
                discovery::discover(
                    &configured,
                    &config.compress.policy,
                    &discovery::DiscoveryLimits::default(),
                    &config,
                    &MockPlatform::healthy(),
                )
                .is_err()
            );
        }

        #[test]
        fn a_returning_root_resumes_its_saved_frontier_after_other_roots_progress() {
            let (directory, roots, config) = fixture(&[8, 8]);
            let tail = roots[1].join("z-next.bin");
            fs::write(&tail, b"still pending").unwrap();
            filetime::set_file_mtime(&tail, filetime::FileTime::from_unix_time(1, 0)).unwrap();
            let progress = Mutex::new(PassProgress::default());
            let ordered = progress.lock().unwrap().order(roots.clone());
            let cursor = Arc::clone(&ordered[1].1);
            let before = roots[1].join("cold.bin");
            *cursor.lock().unwrap() = Some(before.clone());
            let offline = directory.path().join("temporarily-unmounted");
            fs::rename(&roots[1], &offline).unwrap();

            let (pending, messages) = discover_roots(
                &roots,
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &progress,
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].selection.paths(), [roots[0].join("cold.bin")]);
            assert_eq!(messages.len(), 1);
            assert_eq!(*cursor.lock().unwrap(), Some(before));

            fs::rename(&offline, &roots[1]).unwrap();
            let (recovered, messages) = discover_roots(
                &roots,
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &progress,
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            assert!(messages.is_empty());
            assert_eq!(recovered[0].selection.paths(), [tail]);
            assert!(Arc::ptr_eq(&recovered[0].cursor, &cursor));
            assert_eq!(recovered.len(), 2);
        }

        #[test]
        fn root_resolution_obeys_cancellation_and_the_shared_discovery_deadline() {
            let (_directory, roots, config) = fixture(&[8]);
            let now = Instant::now();
            for (cancelled, deadline) in [(true, now + Duration::from_secs(60)), (false, now)] {
                let progress = Mutex::new(PassProgress::default());
                let mut budget = DiscoveryBudget::new(&config);
                budget.deadline = deadline;
                let (pending, messages) = discover_roots(
                    &roots,
                    &admissions(&roots),
                    &config,
                    &MockPlatform::healthy(),
                    &progress,
                    &AtomicBool::new(cancelled),
                    &mut budget,
                );
                assert!(pending.is_empty());
                assert!(messages.iter().any(|message| message.contains("deferred")));
                assert!(progress.lock().unwrap().cursors.is_empty());
                assert_eq!(budget.files, config.compress.policy.max_files);
                assert_eq!(budget.bytes, config.compress.policy.max_bytes);
            }
        }

        #[test]
        fn file_byte_entry_and_directory_allowances_are_shared_between_roots() {
            let (_directory, roots, config) = fixture(&[8, 8, 8]);
            for resource in ["files", "bytes", "entries", "directories"] {
                let mut progress = PassProgress::default();
                let mut budget = DiscoveryBudget::new(&config);
                match resource {
                    "files" => budget.files = 2,
                    "bytes" => budget.bytes = 16,
                    "entries" => budget.entries = 2,
                    "directories" => budget.directories = 2,
                    _ => unreachable!(),
                }
                let (pending, _) = discover_pass(
                    progress.order(roots.clone()),
                    &admissions(&roots),
                    &config,
                    &MockPlatform::healthy(),
                    &AtomicBool::new(false),
                    &mut budget,
                );
                let selected: Vec<_> = pending
                    .iter()
                    .flat_map(|work| work.selection.paths())
                    .collect();
                assert_eq!(
                    selected,
                    vec![roots[0].join("cold.bin"), roots[1].join("cold.bin")],
                    "{resource}"
                );
                assert_eq!(*progress.cursors[&roots[2]].lock().unwrap(), None);
            }
        }

        #[test]
        fn a_file_above_remaining_bytes_stays_pending_for_a_fresh_pass() {
            // Small byte counts exercise the same 24 + 20 > 32 boundary as
            // large files without allocating tens of MiB in a unit test.
            let (_directory, roots, mut config) = fixture(&[24, 20, 1]);
            config.compress.policy.max_bytes = 32;
            let mut progress = PassProgress::default();
            let (first, _) = discover_pass(
                progress.order(roots.clone()),
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            let selected: Vec<_> = first
                .iter()
                .flat_map(|work| work.selection.paths())
                .collect();
            assert_eq!(
                selected,
                vec![roots[0].join("cold.bin"), roots[2].join("cold.bin")]
            );
            assert_eq!(
                *progress.cursors[&roots[1]].lock().unwrap(),
                Some(roots[1].clone()),
                "the file must remain beyond the completed traversal prefix"
            );

            let (second, _) = discover_pass(
                progress.order(roots.clone()),
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            assert_eq!(second[0].selection.paths(), [roots[1].join("cold.bin")]);
            assert!(
                !second[0]
                    .selection
                    .report()
                    .skipped
                    .contains_key("exceeds_full_byte_budget")
            );
        }

        #[test]
        fn an_empty_partial_page_does_not_rewind_a_previous_root_cursor() {
            let (_directory, roots, config) = fixture(&[8]);
            let nested = roots[0].join("z-directory");
            fs::create_dir(&nested).unwrap();
            fs::write(nested.join("z-next.bin"), b"still pending").unwrap();
            let before = nested.join("a-previous.bin");
            for entries in [1, 2] {
                let mut progress = PassProgress::default();
                let ordered = progress.order(roots.clone());
                *ordered[0].1.lock().unwrap() = Some(before.clone());
                let mut budget = DiscoveryBudget::new(&config);
                budget.entries = entries;
                let (pending, messages) = discover_pass(
                    ordered,
                    &admissions(&roots),
                    &config,
                    &MockPlatform::healthy(),
                    &AtomicBool::new(false),
                    &mut budget,
                );
                assert!(pending.is_empty());
                assert!(messages.iter().any(|message| message.contains("partial")));
                assert_eq!(
                    *progress.cursors[&roots[0]].lock().unwrap(),
                    Some(before.clone()),
                    "entry allowance {entries} must not discard old progress"
                );
            }
        }

        #[test]
        fn a_finished_walk_with_depth_exclusions_still_wraps_the_cursor() {
            let (_directory, roots, config) = fixture(&[8]);
            let nested = (0..34).fold(roots[0].clone(), |path, _| path.join("z"));
            fs::create_dir_all(nested).unwrap();
            let mut progress = PassProgress::default();
            let ordered = progress.order(roots.clone());
            *ordered[0].1.lock().unwrap() = Some(roots[0].join("cold.bin"));
            let (pending, messages) = discover_pass(
                ordered,
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(false),
                &mut DiscoveryBudget::new(&config),
            );
            assert!(pending.is_empty());
            assert!(messages.iter().any(|message| message.contains("partial")));
            assert_eq!(*progress.cursors[&roots[0]].lock().unwrap(), None);
        }

        #[test]
        fn cancellation_retains_every_undispatched_root_cursor() {
            let (_directory, roots, config) = fixture(&[8, 8]);
            let mut progress = PassProgress::default();
            let ordered = progress.order(roots.clone());
            let before = roots[0].join("previous");
            *ordered[0].1.lock().unwrap() = Some(before.clone());
            let (pending, _) = discover_pass(
                ordered,
                &admissions(&roots),
                &config,
                &MockPlatform::healthy(),
                &AtomicBool::new(true),
                &mut DiscoveryBudget::new(&config),
            );
            assert!(pending.is_empty());
            assert_eq!(*progress.cursors[&roots[0]].lock().unwrap(), Some(before));
            assert_eq!(*progress.cursors[&roots[1]].lock().unwrap(), None);
        }
    }

    fn root_statuses(
        roots: &[PathBuf],
        platform: &dyn Platform,
        mount_levels: &HashMap<PathBuf, PressureLevel>,
        pressure: &PressureConfig,
    ) -> Vec<RootStatus> {
        let monitored_mounts = mount_levels.keys().cloned().collect();
        roots
            .iter()
            .map(|root| {
                probe_root(root.clone(), &[], platform, &AtomicBool::new(false)).status(
                    mount_levels,
                    pressure,
                    &monitored_mounts,
                )
            })
            .collect()
    }

    #[derive(Default)]
    struct ProbeGate {
        allowed: parking_lot::Mutex<HashSet<PathBuf>>,
        all: AtomicBool,
        changed: parking_lot::Condvar,
    }

    impl ProbeGate {
        fn release(&self, path: &std::path::Path) {
            self.allowed.lock().insert(path.to_path_buf());
            self.changed.notify_all();
        }

        fn release_all(&self) {
            let _guard = self.allowed.lock();
            self.all.store(true, Ordering::Release);
            self.changed.notify_all();
        }

        fn wait(&self, path: &std::path::Path) {
            let mut allowed = self.allowed.lock();
            while !self.all.load(Ordering::Acquire) && !allowed.contains(path) {
                self.changed.wait(&mut allowed);
            }
        }
    }

    struct ControlledPlatform {
        inner: crate::platform::pal::MockPlatform,
        requests: mpsc::Sender<PathBuf>,
        gate: Arc<ProbeGate>,
        discovery_gate: Option<PathBuf>,
    }

    impl Platform for ControlledPlatform {
        fn fs_stats(&self, path: &std::path::Path) -> crate::core::errors::Result<FsStats> {
            let _ = self.requests.send(path.to_path_buf());
            self.gate.wait(path);
            self.inner.fs_stats(path)
        }

        fn mount_points(
            &self,
        ) -> crate::core::errors::Result<Vec<crate::platform::pal::MountPoint>> {
            self.inner.mount_points()
        }

        fn is_ram_backed(&self, path: &std::path::Path) -> crate::core::errors::Result<bool> {
            self.inner.is_ram_backed(path)
        }

        fn default_paths(&self) -> crate::platform::pal::PlatformPaths {
            self.inner.default_paths()
        }

        fn memory_info(&self) -> crate::core::errors::Result<crate::platform::pal::MemoryInfo> {
            self.inner.memory_info()
        }

        fn service_manager(&self) -> Box<dyn crate::platform::pal::ServiceManager> {
            self.inner.service_manager()
        }

        fn sacred_paths(&self) -> Vec<crate::platform::types::SacredPath> {
            if let Some(gate) = &self.discovery_gate {
                // A panic here ends the pass before the test hears from it.
                assert!(
                    SEPARATE_CPU.covers_this_thread() || cfg!(not(target_os = "linux")),
                    "the pass is charged to the scan budget"
                );
                let _ = self.requests.send(gate.clone());
                self.gate.wait(gate);
            }
            self.inner.sacred_paths()
        }
    }

    struct ProbeFixture {
        platform: Arc<dyn Platform>,
        requests: mpsc::Receiver<PathBuf>,
        gate: Arc<ProbeGate>,
    }

    impl ProbeFixture {
        fn new(stats: Vec<FsStats>) -> Self {
            let (send, requests) = mpsc::channel();
            let gate = Arc::new(ProbeGate::default());
            let platform = Arc::new(ControlledPlatform {
                inner: mounted_platform(stats),
                requests: send,
                gate: Arc::clone(&gate),
                discovery_gate: None,
            });
            Self {
                platform,
                requests,
                gate,
            }
        }

        fn requested(&self, root: &std::path::Path) {
            assert_eq!(
                self.requests.recv_timeout(Duration::from_secs(5)).unwrap(),
                root
            );
        }

        /// A separate caller and a bounded receive prove the monitor returned
        /// while native probe I/O remains blocked, without a timing benchmark.
        fn monitor(
            &self,
            mut tier: CompressTier,
            work: impl FnOnce(&mut CompressTier) + Send + 'static,
        ) -> CompressTier {
            let (send, receive) = mpsc::sync_channel(1);
            let caller = std::thread::spawn(move || {
                work(&mut tier);
                let _ = send.send(tier);
            });
            let result = receive.recv_timeout(Duration::from_secs(5));
            if result.is_err() {
                // A regression must fail the test rather than leave a native
                // worker or the test caller blocked after its assertion.
                self.gate.release_all();
            }
            caller.join().unwrap();
            result.expect("monitor tick/stop waited for a blocked root probe")
        }
    }

    impl Drop for ProbeFixture {
        fn drop(&mut self) {
            self.gate.release_all();
        }
    }

    struct ProbeLogger {
        handle: ActivityLoggerHandle,
        join: Option<std::thread::JoinHandle<()>>,
        _directory: tempfile::TempDir,
    }

    impl ProbeLogger {
        fn new() -> Self {
            use crate::logger::dual::{DualLoggerConfig, spawn_logger};
            use crate::logger::jsonl::JsonlConfig;

            let directory = tempfile::tempdir().unwrap();
            let (handle, join) = spawn_logger(DualLoggerConfig {
                sqlite_path: None,
                jsonl_config: JsonlConfig {
                    path: directory.path().join("activity.jsonl"),
                    fallback_path: None,
                    max_size_bytes: 1024 * 1024,
                    max_rotated_files: 1,
                    fsync_interval_secs: 60,
                },
                channel_capacity: 32,
                run_id: None,
            })
            .unwrap();
            Self {
                handle,
                join: Some(join),
                _directory: directory,
            }
        }
    }

    impl Drop for ProbeLogger {
        fn drop(&mut self) {
            self.handle.shutdown();
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    fn probe_config(roots: &[&str]) -> Config {
        let mut config = Config {
            compress: CompressConfig {
                roots: roots.iter().map(PathBuf::from).collect(),
                ..enabled()
            },
            ..Config::default()
        };
        // Mock root probes still need a real, initialized audit parent. Tests
        // that execute candidates use their own private state directory.
        config.paths.state_file = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join("sbh-probe-state.json");
        config
    }

    fn drain_finished_probe(tier: &mut CompressTier, roots: &[PathBuf]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while tier.probe.is_some() {
            tier.poll_probes(roots, Instant::now());
            assert!(Instant::now() < deadline, "released probe did not finish");
            std::thread::yield_now();
        }
    }

    #[test]
    fn root_replacement_during_pressure_probe_cannot_publish_an_admission_identity() {
        let directory = crate::tempdir_outside_git();
        let base = directory.path().canonicalize().unwrap();
        let root = base.join("scratch");
        std::fs::create_dir(&root).unwrap();
        let fixture = ProbeFixture::new(vec![volume(base.to_str().unwrap(), "btrfs", 1000, 1)]);
        let platform = Arc::clone(&fixture.platform);
        let requested = root.clone();
        let worker = std::thread::spawn(move || {
            probe_root(requested, &[], platform.as_ref(), &AtomicBool::new(false))
        });
        fixture.requested(&root);
        std::fs::rename(&root, base.join("old-root-retained")).unwrap();
        std::fs::create_dir(&root).unwrap();
        fixture.gate.release_all();
        let expired = worker.join().unwrap();
        assert!(expired.identity.is_none());
        assert!(expired.device_id.is_none());

        let fresh = probe_root(
            root.clone(),
            &[],
            fixture.platform.as_ref(),
            &AtomicBool::new(false),
        );
        assert_eq!(
            fresh.identity,
            Some(identity_for_path(&root, false).unwrap())
        );
        assert_eq!(
            fresh.device_id,
            fresh.identity.map(|identity| identity.device_id),
            "a new unchanged-root observation can admit a later pass",
        );
    }

    /// The monitor owns revocation while this harness retains a real blocked
    /// native probe. Recovered pressure cannot revive its completed snapshot,
    /// but a newly obtained snapshot can still start a later pass.
    pub(in crate::daemon) fn assert_monitor_withdraws_probe(
        withdraw: &mut impl FnMut(&mut CompressTier),
    ) {
        let root = PathBuf::from("/sbh-test-pressure-withdrawal/scratch");
        let fixture = ProbeFixture::new(vec![volume(
            "/sbh-test-pressure-withdrawal",
            "btrfs",
            1000,
            1,
        )]);
        let logger = ProbeLogger::new();
        let config = probe_config(&["/sbh-test-pressure-withdrawal/scratch"]);
        let mut tier = CompressTier::default();
        let tick = |tier: &mut CompressTier| {
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
        };
        tick(&mut tier);
        fixture.requested(&root);
        let original_worker = tier.probe.as_ref().unwrap().worker.thread().id();
        withdraw(&mut tier);
        tick(&mut tier);
        assert_eq!(
            tier.probe.as_ref().unwrap().worker.thread().id(),
            original_worker,
            "a cancelled native worker retains its slot until it returns"
        );
        assert!(fixture.requests.try_recv().is_err());
        fixture.gate.release_all();
        drain_finished_probe(&mut tier, &config.compress.roots);
        assert!(
            tier.evidence.is_empty(),
            "old admission evidence stays revoked"
        );
        assert!(tier.last_start.is_none());

        tick(&mut tier);
        fixture.requested(&root);
        drain_finished_probe(&mut tier, &config.compress.roots);
        tick(&mut tier);
        assert!(
            tier.last_start.is_some(),
            "fresh evidence can start a new pass"
        );
        tier.stop_running_pass();
        wait_for_pass(&tier);
    }

    fn wait_for_pass(tier: &CompressTier) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while tier.running.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "released compression pass did not exit"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn policy_changes_revoke_a_paused_real_pass_without_another_monitor_tick() {
        use crate::daemon::policy::{ActiveMode, FallbackReason};

        for change in [
            "demote_canary",
            "demote_observe",
            "fallback",
            "kill_switch",
            "unrelated_config",
        ] {
            let cancelled = change != "unrelated_config";
            let directory = crate::tempdir_outside_git();
            let root = directory.path().canonicalize().unwrap().join("cold-files");
            std::fs::create_dir(&root).unwrap();
            let file = root.join("cold.bin");
            std::fs::write(&file, b"unchanged cold payload").unwrap();
            filetime::set_file_mtime(&file, filetime::FileTime::from_unix_time(1, 0)).unwrap();
            let discovery_gate = root.join("discovery-observation");
            let (send, requests) = mpsc::channel();
            let gate = Arc::new(ProbeGate::default());
            let fixture = ProbeFixture {
                platform: Arc::new(ControlledPlatform {
                    inner: mounted_platform(vec![
                        volume(root.to_str().unwrap(), "btrfs", 1000, 1),
                        // The positive control reaches per-file admission,
                        // which refuses native mutation on every test host.
                        volume(file.to_str().unwrap(), "ext4", 1000, 1),
                    ]),
                    requests: send,
                    gate: Arc::clone(&gate),
                    discovery_gate: Some(discovery_gate.clone()),
                }),
                requests,
                gate,
            };
            let logger = ProbeLogger::new();
            let mut config = probe_config(&[root.to_str().unwrap()]);
            config.compress.policy.min_size_bytes = 1;
            config.compress.policy.max_bytes = 64;
            config.paths.state_file = directory.path().join("state.json");
            config.policy.initial_mode = ActiveMode::Enforce;
            let policy = parking_lot::Mutex::new(PolicyEngine::new(config.policy.clone()));
            let levels = HashMap::from([(root.clone(), PressureLevel::Orange)]);
            let mut tier = CompressTier::default();
            let tick = |tier: &mut CompressTier| {
                tier.tick_with_policy(
                    Instant::now(),
                    &config,
                    &fixture.platform,
                    &levels,
                    &logger.handle,
                    &policy,
                );
            };

            fixture.gate.release(&root);
            tick(&mut tier);
            fixture.requested(&root);
            drain_finished_probe(&mut tier, &config.compress.roots);
            tick(&mut tier);
            fixture.requested(&discovery_gate);
            assert!(tier.running.load(Ordering::Acquire));
            assert!(!tier.stop.load(Ordering::Acquire));

            {
                let mut engine = policy.lock();
                match change {
                    "demote_canary" => assert!(engine.demote()),
                    "demote_observe" => {
                        assert!(engine.demote());
                        assert!(engine.demote());
                    }
                    "fallback" => engine.enter_fallback(FallbackReason::GuardrailDrift),
                    "kill_switch" => {
                        let mut updated = engine.config().clone();
                        updated.kill_switch = true;
                        engine.update_config(updated.clone());
                        assert!(tier.stop.load(Ordering::Acquire));
                        updated.kill_switch = false;
                        engine.update_config(updated);
                    }
                    "unrelated_config" => {
                        let mut updated = engine.config().clone();
                        updated.observe_min_interval_secs += 1;
                        engine.update_config(updated);
                    }
                    _ => unreachable!(),
                }
                assert_eq!(tier.stop.load(Ordering::Acquire), cancelled, "{change}");
                // Restore the original mode before the monitor sees anything:
                // live mode polling alone cannot detect this revoked pass.
                while engine.mode() != ActiveMode::Enforce {
                    assert!(engine.promote(), "{change}");
                }
                drop(engine);
            }
            assert_eq!(tier.stop.load(Ordering::Acquire), cancelled, "{change}");
            tick(&mut tier);
            assert_eq!(tier.stop.load(Ordering::Acquire), cancelled, "{change}");
            assert!(tier.running.load(Ordering::Acquire));
            assert!(
                fixture.requests.try_recv().is_err(),
                "{change}: a cancelled worker must retain its occupied slot"
            );

            fixture.gate.release_all();
            wait_for_pass(&tier);
            if cancelled {
                assert!(
                    fixture.requests.try_recv().is_err(),
                    "{change}: the cancelled pass must not reach file execution"
                );
            } else {
                fixture.requested(&file);
                assert!(fixture.requests.try_recv().is_err());
            }
            assert_eq!(std::fs::read(&file).unwrap(), b"unchanged cold payload");
            assert!(!directory.path().join("compression-journal").exists());
        }
    }

    /// Pause the real pass during discovery and let the monitor revoke it.
    /// An unchanged cold file must never reach the execution PAL after that
    /// revocation. A fresh pass subsequently reaches harmless non-btrfs file
    /// admission; this does not claim coverage of native compression ioctls.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(in crate::daemon) fn assert_monitor_withdraws_pass(
        withdraw: &mut impl FnMut(&mut CompressTier),
    ) {
        assert_paused_pass_control(true, true, &mut |tier, _, _, _, _| withdraw(tier));
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[allow(clippy::too_many_lines)]
    fn assert_paused_pass_control(
        monitored: bool,
        cancelled: bool,
        control: &mut impl FnMut(
            &mut CompressTier,
            &Config,
            &ProbeFixture,
            &ProbeLogger,
            &std::path::Path,
        ),
    ) {
        let directory = crate::tempdir_outside_git();
        let root = directory.path().canonicalize().unwrap().join("cold-files");
        std::fs::create_dir(&root).unwrap();
        let file = root.join("cold.bin");
        std::fs::write(&file, b"unchanged cold payload").unwrap();
        filetime::set_file_mtime(&file, filetime::FileTime::from_unix_time(1, 0)).unwrap();
        let discovery_gate = root.join("discovery-observation");
        let (send, requests) = mpsc::channel();
        let gate = Arc::new(ProbeGate::default());
        let platform = Arc::new(ControlledPlatform {
            inner: mounted_platform(vec![
                volume(root.to_str().unwrap(), "btrfs", 1000, 1),
                // Root admission selects the tier; the per-file PAL refuses
                // native mutation in the positive control on every host.
                volume(file.to_str().unwrap(), "ext4", 1000, 1),
            ]),
            requests: send,
            gate: Arc::clone(&gate),
            discovery_gate: Some(discovery_gate.clone()),
        });
        let fixture = ProbeFixture {
            platform,
            requests,
            gate,
        };
        let logger = ProbeLogger::new();
        let mut config = probe_config(&[root.to_str().unwrap()]);
        config.compress.policy.min_size_bytes = 1;
        config.compress.policy.max_bytes = 64;
        config.paths.state_file = directory.path().join("state.json");
        config.policy.initial_mode = crate::daemon::policy::ActiveMode::Enforce;
        let policy = parking_lot::Mutex::new(PolicyEngine::new(config.policy.clone()));
        let levels = if monitored {
            HashMap::from([(root.clone(), PressureLevel::Orange)])
        } else {
            HashMap::from([(PathBuf::from("/other-mount"), PressureLevel::Critical)])
        };
        let mut tier =
            CompressTier::default().with_recovery_holds(Arc::new(RecoveryHolds::default()));
        let tick = |tier: &mut CompressTier| {
            tier.tick_with_policy(
                Instant::now(),
                &config,
                &fixture.platform,
                &levels,
                &logger.handle,
                &policy,
            );
        };
        fixture.gate.release(&root);
        tick(&mut tier);
        fixture.requested(&root);
        assert!(
            !tier.take_forecast_intervention(),
            "root probe is read-only"
        );
        drain_finished_probe(&mut tier, &config.compress.roots);
        tick(&mut tier);
        fixture.requested(&discovery_gate);
        assert!(tier.running.load(Ordering::Acquire));
        assert!(tier.take_forecast_intervention(), "new pass is retained");
        assert!(
            tier.take_forecast_intervention(),
            "active pass stays uncertain"
        );
        control(&mut tier, &config, &fixture, &logger, &root);
        assert_eq!(tier.stop.load(Ordering::Acquire), cancelled);
        // Restored pressure must not clear cancellation while a worker is
        // still inside its old native discovery operation.
        tick(&mut tier);
        assert_eq!(tier.stop.load(Ordering::Acquire), cancelled);
        assert!(tier.running.load(Ordering::Acquire));
        assert!(
            fixture.requests.try_recv().is_err(),
            "no replacement worker starts"
        );
        fixture.gate.release_all();
        wait_for_pass(&tier);
        assert!(
            tier.take_forecast_intervention(),
            "completion covers one observation"
        );
        assert!(!tier.take_forecast_intervention());
        if cancelled {
            assert!(
                fixture.requests.try_recv().is_err(),
                "the cancelled pass must not reach file execution"
            );
        } else {
            fixture.requested(&file);
            assert!(fixture.requests.try_recv().is_err());
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"unchanged cold payload");
        assert!(!directory.path().join("compression-journal").exists());

        if !cancelled {
            return;
        }

        // Advance only the schedule, without making cached probe timestamps
        // appear fresh. The next pass must obtain new native root evidence.
        tier.last_start = Some(
            Instant::now()
                .checked_sub(Duration::from_secs(config.compress.interval_minutes * 60))
                .unwrap(),
        );
        tick(&mut tier);
        fixture.requested(&root);
        drain_finished_probe(&mut tier, &config.compress.roots);
        tick(&mut tier);
        fixture.requested(&discovery_gate);
        fixture.requested(&file);
        wait_for_pass(&tier);
        assert_eq!(std::fs::read(&file).unwrap(), b"unchanged cold payload");
        assert!(!directory.path().join("compression-journal").exists());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn recovery_failures_revoke_paused_compression_without_another_monitor_tick() {
        for monitored in [true, false] {
            for failure in [
                "device_alias",
                "unresolved_parent",
                "unresolved_child",
                "peer",
            ] {
                let cancelled = failure != "peer";
                assert_paused_pass_control(
                    monitored,
                    cancelled,
                    &mut |tier, _, fixture, _, root| {
                        let device = identity_for_path(root, false).unwrap().device_id;
                        let (path, observed_device) = match failure {
                            "device_alias" => (root.with_file_name("other-alias"), Some(device)),
                            "unresolved_parent" => (root.parent().unwrap().to_path_buf(), None),
                            "unresolved_child" => (root.join("failed-rewrite"), None),
                            "peer" => (
                                root.with_file_name("unrelated-volume"),
                                Some(device.checked_add(1).unwrap()),
                            ),
                            _ => unreachable!(),
                        };
                        let holds = Arc::clone(&tier.recovery_holds);
                        let failed_at = Instant::now();
                        assert!(holds.note_failure(&path, observed_device, failed_at));
                        assert_eq!(
                            tier.stop.load(Ordering::Acquire),
                            cancelled,
                            "{failure}: native refusal must revoke the registered pass immediately",
                        );
                        assert!(tier.running.load(Ordering::Acquire));
                        assert!(fixture.requests.try_recv().is_err());

                        // Recovery can complete before the next monitor tick.
                        // It authorizes a later pass, never the blocked worker.
                        if observed_device.is_none() {
                            assert!(holds.resolve_path(&path, failed_at, device));
                        }
                        let recovered_device = observed_device.unwrap_or(device);
                        assert!(holds.release(holds.generation(recovered_device)));
                        assert_eq!(tier.stop.load(Ordering::Acquire), cancelled);
                    },
                );
            }
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn recovery_admission_holds_device_aliases_but_keeps_unaffected_roots_eligible() {
        use crate::daemon::policy::ActiveMode;

        for known_device in [true, false] {
            let directory = crate::tempdir_outside_git();
            let base = directory.path().canonicalize().unwrap();
            let held = base.join("held-files");
            let peer = base.join("peer-files");
            let mut stats = Vec::new();
            for root in [&held, &peer] {
                std::fs::create_dir(root).unwrap();
                let file = root.join("cold.bin");
                std::fs::write(&file, b"unchanged cold payload").unwrap();
                filetime::set_file_mtime(&file, filetime::FileTime::from_unix_time(1, 0)).unwrap();
                stats.push(volume(root.to_str().unwrap(), "btrfs", 1000, 1));
                stats.push(volume(file.to_str().unwrap(), "ext4", 1000, 1));
            }
            let device = identity_for_path(&held, false).unwrap().device_id;
            assert_eq!(identity_for_path(&peer, false).unwrap().device_id, device);
            let discovery_gate = peer.join("discovery-observation");
            let (send, requests) = mpsc::channel();
            let gate = Arc::new(ProbeGate::default());
            let fixture = ProbeFixture {
                platform: Arc::new(ControlledPlatform {
                    inner: mounted_platform(stats),
                    requests: send,
                    gate: Arc::clone(&gate),
                    discovery_gate: Some(discovery_gate.clone()),
                }),
                requests,
                gate,
            };
            let logger = ProbeLogger::new();
            let mut config = probe_config(&[held.to_str().unwrap(), peer.to_str().unwrap()]);
            config.compress.policy.min_size_bytes = 1;
            config.compress.policy.max_bytes = 64;
            let state_directory = base.join("state");
            std::fs::create_dir(&state_directory).unwrap();
            config.paths.state_file = state_directory.join("state.json");
            config.policy.initial_mode = ActiveMode::Enforce;
            let policy = parking_lot::Mutex::new(PolicyEngine::new(config.policy.clone()));
            let levels = HashMap::from([
                (held.clone(), PressureLevel::Orange),
                (peer.clone(), PressureLevel::Orange),
            ]);
            let recovery = Arc::new(RecoveryHolds::default());
            assert!(recovery.note_failure(&held, known_device.then_some(device), Instant::now(),));
            let mut tier = CompressTier::default().with_recovery_holds(Arc::clone(&recovery));
            let tick = |tier: &mut CompressTier| {
                tier.tick_with_policy(
                    Instant::now(),
                    &config,
                    &fixture.platform,
                    &levels,
                    &logger.handle,
                    &policy,
                );
            };
            fixture.gate.release(&held);
            fixture.gate.release(&peer);
            tick(&mut tier);
            fixture.requested(&held);
            fixture.requested(&peer);
            drain_finished_probe(&mut tier, &config.compress.roots);
            tick(&mut tier);
            if known_device {
                assert!(
                    tier.last_start.is_none(),
                    "all aliases share the device hold"
                );
                assert!(!tier.running.load(Ordering::Acquire));
                assert!(fixture.requests.try_recv().is_err());
                continue;
            }

            fixture.requested(&discovery_gate);
            assert!(tier.running.load(Ordering::Acquire));
            assert_eq!(tier.admitted_mounts, HashSet::from([peer.clone()]));
            assert!(!tier.stop.load(Ordering::Acquire));
            // The previously unresolved root's native identity connects its
            // failure to the running peer without waiting for another tick.
            assert!(recovery.note_failure(&held, Some(device), Instant::now()));
            assert!(tier.stop.load(Ordering::Acquire));
            fixture.gate.release_all();
            wait_for_pass(&tier);
            assert!(fixture.requests.try_recv().is_err());
            for root in [&held, &peer] {
                assert_eq!(
                    std::fs::read(root.join("cold.bin")).unwrap(),
                    b"unchanged cold payload"
                );
            }
            assert!(!state_directory.join("compression-journal").exists());
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn journal_pass_fixture(
        directory: &Path,
        state_directory: &Path,
    ) -> (Config, ProbeFixture, PathBuf, PathBuf) {
        let root = directory.join("cold-files");
        std::fs::create_dir(&root).unwrap();
        let file = root.join("cold.bin");
        std::fs::write(&file, b"unchanged cold payload").unwrap();
        filetime::set_file_mtime(&file, filetime::FileTime::from_unix_time(1, 0)).unwrap();
        let discovery_gate = root.join("discovery-observation");
        let (send, requests) = mpsc::channel();
        let gate = Arc::new(ProbeGate::default());
        let fixture = ProbeFixture {
            platform: Arc::new(ControlledPlatform {
                inner: mounted_platform(vec![
                    volume(root.to_str().unwrap(), "btrfs", 1000, 1),
                    volume(file.to_str().unwrap(), "ext4", 1000, 1),
                ]),
                requests: send,
                gate: Arc::clone(&gate),
                discovery_gate: Some(discovery_gate.clone()),
            }),
            requests,
            gate,
        };
        let mut config = probe_config(&[root.to_str().unwrap()]);
        config.compress.policy.min_size_bytes = 1;
        config.compress.policy.max_bytes = 64;
        config.paths.state_file = state_directory.join("state.json");
        config.policy.initial_mode = crate::daemon::policy::ActiveMode::Enforce;
        (config, fixture, root, discovery_gate)
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn journal_device_holds_refuse_and_revoke_passes_on_a_different_input_device() {
        let directory = crate::tempdir_outside_git();
        let base = directory.path().canonicalize().unwrap();
        let Ok(state) = tempfile::tempdir_in("/dev/shm") else {
            eprintln!("cross-device journal test needs a writable /dev/shm");
            return;
        };
        let device = directory_identity(state.path()).unwrap().device_id;
        if device == directory_identity(&base).unwrap().device_id {
            eprintln!("cross-device journal test needs separate native devices");
            return;
        }
        let (config, fixture, root, discovery_gate) = journal_pass_fixture(&base, state.path());
        let logger = ProbeLogger::new();
        let policy = parking_lot::Mutex::new(PolicyEngine::new(config.policy.clone()));
        let levels = HashMap::from([(root.clone(), PressureLevel::Orange)]);
        let holds = Arc::new(RecoveryHolds::default());
        let mut tier = CompressTier::default().with_recovery_holds(Arc::clone(&holds));
        let tick = |tier: &mut CompressTier| {
            tier.tick_with_policy(
                Instant::now(),
                &config,
                &fixture.platform,
                &levels,
                &logger.handle,
                &policy,
            );
        };
        let alias = Path::new("/another-alias-of-the-journal-device");
        assert!(holds.note_failure(alias, Some(device), Instant::now()));
        fixture.gate.release(&root);
        tick(&mut tier);
        fixture.requested(&root);
        drain_finished_probe(&mut tier, &config.compress.roots);
        tick(&mut tier);
        assert!(tier.last_start.is_none());
        assert!(!tier.running.load(Ordering::Acquire));
        assert!(fixture.requests.try_recv().is_err());

        let unresolved = state.path().join("compression-journal/failed-run.jsonl");
        let failed_at = Instant::now();
        assert!(holds.note_failure(&unresolved, None, failed_at));
        assert!(holds.release(holds.generation(device)));
        tick(&mut tier);
        assert!(
            tier.last_start.is_none(),
            "an unresolved journal failure still holds admission"
        );
        assert!(!tier.running.load(Ordering::Acquire));
        assert!(fixture.requests.try_recv().is_err());
        assert!(holds.resolve_path(&unresolved, failed_at, device));
        assert!(holds.release(holds.generation(device)));
        tick(&mut tier);
        fixture.requested(&discovery_gate);
        assert!(tier.running.load(Ordering::Acquire));
        assert!(!tier.stop.load(Ordering::Acquire));
        assert!(holds.note_failure(alias, Some(device), Instant::now()));
        assert!(tier.stop.load(Ordering::Acquire));
        assert!(holds.release(holds.generation(device)));
        tick(&mut tier);
        assert!(tier.stop.load(Ordering::Acquire));
        assert!(tier.running.load(Ordering::Acquire));
        assert!(fixture.requests.try_recv().is_err());
        fixture.gate.release_all();
        wait_for_pass(&tier);
        assert!(
            fixture.requests.try_recv().is_err(),
            "cancelled pass reached file execution"
        );
        assert_eq!(
            std::fs::read(root.join("cold.bin")).unwrap(),
            b"unchanged cold payload"
        );
        assert!(!state.path().join("compression-journal").exists());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn journal_namespace_changes_during_discovery_require_a_new_pass() {
        for replacement in ["parent", "journal", "symlink"] {
            let directory = crate::tempdir_outside_git();
            let base = directory.path().canonicalize().unwrap();
            let state = base.join("state");
            std::fs::create_dir(&state).unwrap();
            let journal = state.join("compression-journal");
            std::fs::create_dir(&journal).unwrap();
            let (config, fixture, root, discovery_gate) = journal_pass_fixture(&base, &state);
            let logger = ProbeLogger::new();
            let policy = parking_lot::Mutex::new(PolicyEngine::new(config.policy.clone()));
            let levels = HashMap::from([(root.clone(), PressureLevel::Orange)]);
            let mut tier = CompressTier::default();
            let tick = |tier: &mut CompressTier| {
                tier.tick_with_policy(
                    Instant::now(),
                    &config,
                    &fixture.platform,
                    &levels,
                    &logger.handle,
                    &policy,
                );
            };
            fixture.gate.release(&root);
            tick(&mut tier);
            fixture.requested(&root);
            drain_finished_probe(&mut tier, &config.compress.roots);
            tick(&mut tier);
            fixture.requested(&discovery_gate);
            assert!(tier.running.load(Ordering::Acquire));
            if replacement == "parent" {
                std::fs::rename(&state, base.join("retained-state")).unwrap();
                std::fs::create_dir(&state).unwrap();
                std::fs::create_dir(&journal).unwrap();
            } else {
                let retained = state.join("retained-journal");
                std::fs::rename(&journal, &retained).unwrap();
                if replacement == "symlink" {
                    std::os::unix::fs::symlink(retained, &journal).unwrap();
                } else {
                    std::fs::create_dir(&journal).unwrap();
                }
            }
            fixture.gate.release_all();
            wait_for_pass(&tier);
            assert!(tier.stop.load(Ordering::Acquire), "{replacement}");
            assert!(
                fixture.requests.try_recv().is_err(),
                "{replacement}: stale pass reached file execution"
            );
            assert_eq!(
                std::fs::read(root.join("cold.bin")).unwrap(),
                b"unchanged cold payload"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn journal_admission_distinguishes_absence_from_unavailable_or_redirected_directories() {
        let directory = crate::tempdir_outside_git();
        let base = directory.path().canonicalize().unwrap();
        let stop = AtomicBool::new(false);
        let journal = base.join("compression-journal");
        let absent = JournalAdmission::read(&journal, &stop).unwrap();
        assert!(absent.directory_identity.is_none());
        assert_eq!(
            absent.surfaces()[1].1,
            Some(directory_identity(&base).unwrap().device_id)
        );
        assert!(
            JournalAdmission::read(&base.join("missing-parent/compression-journal"), &stop)
                .is_none()
        );
        std::os::unix::fs::symlink(base.join("missing-target"), &journal).unwrap();
        assert!(JournalAdmission::read(&journal, &stop).is_none());
        assert!(!absent.unchanged(&stop));

        // A real mounted directory must retain its own native device instead
        // of borrowing its parent's identity. This only reads host topology.
        // macOS has no /dev/shm; there the read correctly reports absence.
        if Path::new("/dev/shm").is_dir()
            && let Some(mounted) = JournalAdmission::read(Path::new("/dev/shm"), &stop)
        {
            assert_eq!(
                mounted.surfaces()[1].1,
                Some(directory_identity(Path::new("/dev/shm")).unwrap().device_id)
            );
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn monitored_recovery_or_missing_pressure_revokes_a_paused_real_pass() {
        for current in [None, Some(PressureLevel::Green)] {
            assert_paused_pass_control(true, true, &mut |tier, config, fixture, logger, mount| {
                let mut levels =
                    HashMap::from([(PathBuf::from("/other-mount"), PressureLevel::Critical)]);
                if let Some(level) = current {
                    levels.insert(mount.to_path_buf(), level);
                }
                tier.tick(
                    Instant::now(),
                    config,
                    &fixture.platform,
                    &levels,
                    &logger.handle,
                );
                assert!(
                    fixture.requests.try_recv().is_err(),
                    "revocation must not issue another native probe"
                );
            });
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn eligible_monitored_pressure_and_compression_only_roots_keep_real_work_running() {
        for current in [
            PressureLevel::Yellow,
            PressureLevel::Orange,
            PressureLevel::Critical,
        ] {
            assert_paused_pass_control(true, false, &mut |tier, config, fixture, logger, mount| {
                tier.tick(
                    Instant::now(),
                    config,
                    &fixture.platform,
                    &HashMap::from([(mount.to_path_buf(), current)]),
                    &logger.handle,
                );
            });
        }
        assert_paused_pass_control(false, false, &mut |tier, config, fixture, logger, _| {
            tier.tick(
                Instant::now(),
                config,
                &fixture.platform,
                &HashMap::from([(PathBuf::from("/other-mount"), PressureLevel::Green)]),
                &logger.handle,
            );
        });
    }

    #[test]
    fn blocked_root_io_never_blocks_ticks_stop_or_grows_a_worker_backlog() {
        let root = PathBuf::from("/sbh-test-blocked-root/scratch");
        let fixture = ProbeFixture::new(vec![volume("/sbh-test-blocked-root", "btrfs", 1000, 120)]);
        let logger = ProbeLogger::new();
        let config = probe_config(&["/sbh-test-blocked-root/scratch"]);
        let initial = config.clone();
        let platform = Arc::clone(&fixture.platform);
        let handle = logger.handle.clone();
        let tier = fixture.monitor(CompressTier::default(), move |tier| {
            tier.tick(
                Instant::now(),
                &initial,
                &platform,
                &HashMap::new(),
                &handle,
            );
        });
        fixture.requested(&root);
        let platform = Arc::clone(&fixture.platform);
        let handle = logger.handle.clone();
        let repeated = config.clone();
        let mut tier = fixture.monitor(tier, move |tier| {
            for _ in 0..32 {
                tier.tick(
                    Instant::now(),
                    &repeated,
                    &platform,
                    &HashMap::new(),
                    &handle,
                );
            }
            tier.stop_running_pass();
            for _ in 0..32 {
                tier.tick(
                    Instant::now(),
                    &repeated,
                    &platform,
                    &HashMap::new(),
                    &handle,
                );
            }
        });
        assert!(
            fixture.requests.try_recv().is_err(),
            "only one native query is outstanding"
        );
        assert!(tier.last_start.is_none());
        assert!(!tier.running.load(Ordering::Acquire));
        assert!(
            tier.first.state.lock().holds.is_empty(),
            "unknown roots cannot hold cleanup"
        );
        assert!(
            tier.probe
                .as_ref()
                .unwrap()
                .cancelled
                .load(Ordering::Acquire)
        );
        fixture.gate.release_all();
        drain_finished_probe(&mut tier, &config.compress.roots);
        assert!(tier.evidence.is_empty(), "cancelled results remain invalid");
    }

    #[test]
    fn scope_reload_cancels_old_work_and_discards_its_late_continuation() {
        type ScopeChange = (&'static str, fn(&mut Config));
        let cases: [ScopeChange; 13] = [
            ("roots", |config| {
                config.compress.roots = vec![PathBuf::from("/sbh-test-new-scope/scratch")];
            }),
            ("disabled", |config| config.compress.enabled = false),
            ("feature consent", |config| {
                config.compress.allow_zstd_feature = false;
            }),
            ("work policy", |config| {
                config.compress.policy.min_age_secs *= 2;
            }),
            ("pressure policy", |config| {
                config.pressure.green_min_free_pct += 1.0;
            }),
            ("monitored roots", |config| {
                config.scanner.root_paths = vec![PathBuf::from("/sbh-test-new-monitor/scratch")];
            }),
            ("protected paths", |config| {
                config
                    .scanner
                    .protected_paths
                    .push("/newly-protected/**".into());
            }),
            ("configuration path", |config| {
                config.paths.config_file = PathBuf::from("/new/config.toml");
            }),
            ("state and journal path", |config| {
                config.paths.state_file = PathBuf::from("/new/state.json");
            }),
            ("database and sidecar paths", |config| {
                config.paths.sqlite_db = PathBuf::from("/new/activity.sqlite3");
            }),
            ("activity log path", |config| {
                config.paths.jsonl_log = PathBuf::from("/new/activity.jsonl");
            }),
            ("update cache path", |config| {
                config.update.metadata_cache_file = PathBuf::from("/new/update.json");
            }),
            ("notification log path", |config| {
                config.notifications.file.path = PathBuf::from("/new/notifications.jsonl");
            }),
        ];
        let logger = ProbeLogger::new();
        for (label, change) in cases {
            let root = PathBuf::from("/sbh-test-scope/scratch");
            let fixture = ProbeFixture::new(vec![volume("/sbh-test-scope", "btrfs", 1000, 120)]);
            let config = probe_config(&["/sbh-test-scope/scratch"]);
            let mut tier = CompressTier::default();
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            fixture.requested(&root);
            // Model an admitted worker's lifetime using the production guard.
            // A later root's native probe remains blocked during the reload.
            tier.running.store(true, Ordering::Release);
            let guard = RunningGuard {
                running: Arc::clone(&tier.running),
                first: Arc::clone(&tier.first),
            };
            let old_cursor = Arc::clone(&tier.resume_after);
            old_cursor.lock().unwrap().cursors.insert(
                root.clone(),
                Arc::new(Mutex::new(Some(root.join("already-visited")))),
            );
            let mut reloaded = config.clone();
            change(&mut reloaded);
            // Reload revokes before its next monitor tick or ballast I/O.
            // The already-blocked native probe must not delay that change.
            tier = fixture.monitor(tier, move |tier| tier.update_config(&reloaded));
            assert!(tier.stop.load(Ordering::Acquire), "{label}");
            assert!(tier.running.load(Ordering::Acquire), "{label}");
            assert!(!Arc::ptr_eq(&old_cursor, &tier.resume_after), "{label}");
            // Restoring the old settings cannot revive work already revoked,
            // replace a blocked native worker, or start another rewrite pass.
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            assert!(tier.stop.load(Ordering::Acquire), "{label}");
            assert!(tier.last_start.is_none(), "{label}");
            assert!(fixture.requests.try_recv().is_err(), "{label}");
            old_cursor.lock().unwrap().cursors.insert(
                root.clone(),
                Arc::new(Mutex::new(Some(root.join("late-old-policy-progress")))),
            );
            drop(guard);
            assert!(
                tier.resume_after.lock().unwrap().cursors.is_empty(),
                "{label}"
            );
            fixture.gate.release_all();
            drain_finished_probe(&mut tier, &config.compress.roots);
            assert!(tier.evidence.is_empty(), "{label}");
        }
    }

    #[test]
    fn unrelated_reload_keeps_active_work_probe_evidence_and_continuation() {
        let root = PathBuf::from("/sbh-test-unrelated-reload/scratch");
        let fixture = ProbeFixture::new(vec![volume(
            "/sbh-test-unrelated-reload",
            "btrfs",
            1000,
            120,
        )]);
        let logger = ProbeLogger::new();
        let mut config = probe_config(&["/sbh-test-unrelated-reload/scratch"]);
        let mut tier = CompressTier::default();
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &HashMap::new(),
            &logger.handle,
        );
        fixture.requested(&root);
        tier.running.store(true, Ordering::Release);
        let guard = RunningGuard {
            running: Arc::clone(&tier.running),
            first: Arc::clone(&tier.first),
        };
        let cursor = Arc::clone(&tier.resume_after);
        cursor.lock().unwrap().cursors.insert(
            root.clone(),
            Arc::new(Mutex::new(Some(root.join("progress")))),
        );
        config.notifications.enabled = !config.notifications.enabled;
        config.notifications.min_notify_interval_secs += 30;
        config.dashboard.kill_switch = !config.dashboard.kill_switch;
        tier = fixture.monitor(tier, move |tier| tier.update_config(&config));
        assert!(!tier.stop.load(Ordering::Acquire));
        assert!(tier.running.load(Ordering::Acquire));
        assert!(Arc::ptr_eq(&cursor, &tier.resume_after));
        assert_eq!(
            *tier.resume_after.lock().unwrap().cursors[&root]
                .lock()
                .unwrap(),
            Some(root.join("progress"))
        );
        fixture.gate.release_all();
        drain_finished_probe(&mut tier, std::slice::from_ref(&root));
        assert!(tier.evidence.contains_key(&root));
        drop(guard);
        tier.stop_running_pass();
    }

    #[test]
    fn dry_run_and_kill_switch_reload_revoke_workers_before_another_tick() {
        type StopChange = (&'static str, fn(&mut Config));
        let changes: [StopChange; 2] = [
            ("dry-run", |config| config.scanner.dry_run = true),
            ("kill switch", |config| config.policy.kill_switch = true),
        ];
        let logger = ProbeLogger::new();
        for (label, change) in changes {
            let root = PathBuf::from("/sbh-test-stop-reload/scratch");
            let fixture =
                ProbeFixture::new(vec![volume("/sbh-test-stop-reload", "btrfs", 1000, 120)]);
            let config = probe_config(&["/sbh-test-stop-reload/scratch"]);
            let mut tier = CompressTier::default();
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            fixture.requested(&root);
            tier.running.store(true, Ordering::Release);
            let guard = RunningGuard {
                running: Arc::clone(&tier.running),
                first: Arc::clone(&tier.first),
            };
            let old_stop = Arc::clone(&tier.stop);
            let mut reloaded = config.clone();
            change(&mut reloaded);
            tier = fixture.monitor(tier, move |tier| tier.update_config(&reloaded));
            assert!(old_stop.load(Ordering::Acquire), "{label}");
            assert!(tier.running.load(Ordering::Acquire), "{label}");
            assert!(
                tier.probe
                    .as_ref()
                    .unwrap()
                    .cancelled
                    .load(Ordering::Acquire),
                "{label}",
            );
            // Returning to allowed settings does not revive the occupied
            // worker or replace the blocked native probe with another one.
            tier.update_config(&config);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            assert!(old_stop.load(Ordering::Acquire), "{label}");
            assert!(tier.running.load(Ordering::Acquire), "{label}");
            assert!(tier.last_start.is_none(), "{label}");
            assert!(fixture.requests.try_recv().is_err(), "{label}");
            fixture.gate.release_all();
            drain_finished_probe(&mut tier, &config.compress.roots);
            assert!(tier.evidence.is_empty(), "{label}");
            drop(guard);
        }
    }

    #[test]
    fn removed_readded_and_reenabled_roots_cannot_accept_an_old_workers_result() {
        for change_roots in [true, false] {
            let root = PathBuf::from("/sbh-test-old-generation/scratch");
            let fixture =
                ProbeFixture::new(vec![volume("/sbh-test-old-generation", "btrfs", 1000, 120)]);
            let logger = ProbeLogger::new();
            let mut config = probe_config(&["/sbh-test-old-generation/scratch"]);
            let mut tier = CompressTier::default();
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            fixture.requested(&root);
            if change_roots {
                config.compress.roots = vec![PathBuf::from("/sbh-test-other-generation/scratch")];
            } else {
                config.compress.enabled = false;
            }
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            config.compress.roots = vec![root.clone()];
            config.compress.enabled = true;
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            assert!(
                fixture.requests.try_recv().is_err(),
                "a blocked slot is not replaced"
            );
            fixture.gate.release_all();
            drain_finished_probe(&mut tier, &config.compress.roots);
            assert!(
                tier.evidence.is_empty(),
                "the old generation was permanently revoked"
            );
            assert!(tier.last_start.is_none());

            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            fixture.requested(&root);
            drain_finished_probe(&mut tier, &config.compress.roots);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            assert!(
                tier.last_start.is_some(),
                "a fresh valid root eventually starts a pass"
            );
            tier.stop_running_pass();
        }
    }

    #[test]
    fn delayed_probe_uses_live_controller_levels_at_admission() {
        let root = PathBuf::from("/sbh-test-live-controller/scratch");
        let mount = PathBuf::from("/sbh-test-live-controller");
        let fixture =
            ProbeFixture::new(vec![volume("/sbh-test-live-controller", "btrfs", 1000, 1)]);
        let logger = ProbeLogger::new();
        let config = probe_config(&["/sbh-test-live-controller/scratch"]);
        let mut tier = CompressTier::default();
        let critical = HashMap::from([(mount.clone(), PressureLevel::Critical)]);
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &critical,
            &logger.handle,
        );
        fixture.requested(&root);
        fixture.gate.release_all();
        drain_finished_probe(&mut tier, &config.compress.roots);
        let green = HashMap::from([(mount.clone(), PressureLevel::Green)]);
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &green,
            &logger.handle,
        );
        assert!(
            tier.last_start.is_none(),
            "the earlier Critical sample is not admission authority"
        );
        assert!(
            fixture.requests.try_recv().is_err(),
            "fresh observations need no repeated I/O"
        );
        let yellow = HashMap::from([(mount, PressureLevel::Yellow)]);
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &yellow,
            &logger.handle,
        );
        assert!(tier.last_start.is_some());
        tier.stop_running_pass();
    }

    #[test]
    fn a_delayed_probe_cannot_replace_missing_monitor_pressure_with_its_snapshot() {
        let root = PathBuf::from("/sbh-test-missing-controller/scratch");
        let mount = PathBuf::from("/sbh-test-missing-controller");
        let fixture = ProbeFixture::new(vec![volume(
            "/sbh-test-missing-controller",
            "btrfs",
            1000,
            1,
        )]);
        let logger = ProbeLogger::new();
        let config = probe_config(&["/sbh-test-missing-controller/scratch"]);
        let mut tier = CompressTier::default();
        let critical = HashMap::from([(mount, PressureLevel::Critical)]);
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &critical,
            &logger.handle,
        );
        fixture.requested(&root);
        fixture.gate.release_all();
        drain_finished_probe(&mut tier, &config.compress.roots);
        let unrelated = HashMap::from([(PathBuf::from("/other-mount"), PressureLevel::Critical)]);
        for _ in 0..2 {
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &unrelated,
                &logger.handle,
            );
            assert!(
                tier.last_start.is_none(),
                "a missing monitor observation cannot reuse a native Critical snapshot"
            );
            assert!(fixture.requests.try_recv().is_err());
        }

        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &critical,
            &logger.handle,
        );
        assert!(
            tier.last_start.is_some(),
            "fresh monitor authority permits a newly admitted pass"
        );
        tier.stop_running_pass();
        wait_for_pass(&tier);
    }

    #[test]
    fn a_failed_first_configured_monitor_sample_cannot_admit_native_pressure() {
        let mount = PathBuf::from("/sbh-test-first-controller");
        let root = mount.join("scratch");
        let fixture =
            ProbeFixture::new(vec![volume("/sbh-test-first-controller", "btrfs", 1000, 1)]);
        let logger = ProbeLogger::new();
        let mut config = probe_config(&["/sbh-test-first-controller/scratch"]);
        // The monitor cannot read this configured sibling, even though the
        // compression root's independent native query succeeds.
        config.scanner.root_paths = vec![mount.join("work"), PathBuf::from("/other-mount")];
        let unrelated = HashMap::from([(PathBuf::from("/other-mount"), PressureLevel::Critical)]);
        let monitor_config = config.clone();
        let monitor_platform = Arc::clone(&fixture.platform);
        let monitor_levels = unrelated.clone();
        let monitor_logger = logger.handle.clone();
        let mut tier = fixture.monitor(CompressTier::default(), move |tier| {
            tier.tick(
                Instant::now(),
                &monitor_config,
                &monitor_platform,
                &monitor_levels,
                &monitor_logger,
            );
        });
        fixture.requested(&root);
        fixture.gate.release_all();
        drain_finished_probe(&mut tier, &config.compress.roots);
        for _ in 0..2 {
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &unrelated,
                &logger.handle,
            );
            assert!(tier.last_start.is_none(), "first missing sample is unknown");
            assert!(fixture.requests.try_recv().is_err());
        }
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &HashMap::from([(mount, PressureLevel::Critical)]),
            &logger.handle,
        );
        assert!(
            tier.last_start.is_some(),
            "live pressure restores admission"
        );
        tier.stop_running_pass();
        wait_for_pass(&tier);
    }

    #[test]
    fn unrelated_scanner_edits_cannot_turn_missing_pressure_into_compression_only() {
        for add_unrelated_root in [false, true] {
            let mount = PathBuf::from("/sbh-test-retained-controller");
            let root = mount.join("scratch");
            let monitored = mount.join("work");
            let unrelated_root = PathBuf::from("/unrelated-scanner-root");
            let fixture = ProbeFixture::new(vec![volume(
                "/sbh-test-retained-controller",
                "btrfs",
                1000,
                1,
            )]);
            let logger = ProbeLogger::new();
            let mut config = probe_config(&["/sbh-test-retained-controller/scratch"]);
            config.scanner.root_paths = vec![monitored.clone()];
            if !add_unrelated_root {
                config.scanner.root_paths.push(unrelated_root.clone());
            }
            let mut tier = CompressTier::default();
            let green = HashMap::from([(mount, PressureLevel::Green)]);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &green,
                &logger.handle,
            );
            fixture.requested(&root);
            fixture.gate.release_all();
            drain_finished_probe(&mut tier, &config.compress.roots);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &green,
                &logger.handle,
            );
            assert!(tier.last_start.is_none());

            if add_unrelated_root {
                config.scanner.root_paths.push(unrelated_root);
            } else {
                config.scanner.root_paths.retain(|path| path == &monitored);
            }
            let unrelated =
                HashMap::from([(PathBuf::from("/other-mount"), PressureLevel::Critical)]);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &unrelated,
                &logger.handle,
            );
            fixture.requested(&root);
            drain_finished_probe(&mut tier, &config.compress.roots);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &unrelated,
                &logger.handle,
            );
            assert!(
                tier.last_start.is_none(),
                "the retained root still requires its own current controller"
            );
            assert!(fixture.requests.try_recv().is_err());

            // Deliberately removing this volume from scanner coverage really
            // does make it compression-only, after a new background probe.
            config.scanner.root_paths.retain(|path| path != &monitored);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &unrelated,
                &logger.handle,
            );
            fixture.requested(&root);
            drain_finished_probe(&mut tier, &config.compress.roots);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &unrelated,
                &logger.handle,
            );
            assert!(tier.last_start.is_some(), "independent volume can proceed");
            tier.stop_running_pass();
            wait_for_pass(&tier);
        }
    }

    #[cfg(unix)]
    #[test]
    fn configured_coverage_resolves_aliases_missing_paths_and_nested_mounts() {
        let directory = tempfile::tempdir().unwrap();
        let mount = std::fs::canonicalize(directory.path())
            .unwrap()
            .join("volume");
        let nested = mount.join("nested");
        let work = mount.join("work");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let alias = directory.path().join("alias");
        std::os::unix::fs::symlink(&work, &alias).unwrap();
        let platform = mounted_platform(vec![
            volume(mount.to_str().unwrap(), "btrfs", 1000, 1),
            volume(nested.to_str().unwrap(), "ext4", 1000, 1),
        ]);
        let root = mount.join("scratch");
        let stop = AtomicBool::new(false);
        for (configured, expected) in [
            (alias.join("missing/deep"), None),
            (nested.join("missing/deep"), Some(PressureLevel::Critical)),
        ] {
            let evidence = probe_root(root.clone(), &[configured], &platform, &stop);
            let status =
                evidence.status(&HashMap::new(), &PressureConfig::default(), &HashSet::new());
            assert_eq!(status.level, expected);
            assert_eq!(
                due_roots(&enabled(), &[status], false, None, Instant::now()).is_empty(),
                expected.is_none(),
                "aliases require their own controller; a separate nested mount does not"
            );
        }
    }

    #[test]
    fn expired_and_disabled_completed_snapshots_need_new_admission_evidence() {
        for (disable, delayed_tick) in [(false, false), (false, true), (true, false)] {
            let root = PathBuf::from("/sbh-test-expiring-root/scratch");
            let fixture =
                ProbeFixture::new(vec![volume("/sbh-test-expiring-root", "btrfs", 1000, 500)]);
            let logger = ProbeLogger::new();
            let config = probe_config(&["/sbh-test-expiring-root/scratch"]);
            let mut tier = CompressTier::default();
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::new(),
                &logger.handle,
            );
            fixture.requested(&root);
            fixture.gate.release_all();
            drain_finished_probe(&mut tier, &config.compress.roots);
            let completed = if delayed_tick {
                let expired = Instant::now().checked_sub(ROOT_PROBE_MAX_AGE).unwrap();
                tier.evidence.get_mut(&root).unwrap().completed_at = expired;
                expired
            } else {
                tier.evidence[&root].completed_at
            };
            let now = if disable {
                tier.stop_running_pass();
                Instant::now()
            } else if delayed_tick {
                // The observation was fresh at tick start but has expired
                // by consumption. Scheduling must use the latter instant.
                completed + Duration::from_secs(1)
            } else {
                completed + ROOT_PROBE_MAX_AGE
            };
            let levels = HashMap::from([(
                PathBuf::from("/sbh-test-expiring-root"),
                PressureLevel::Critical,
            )]);
            tier.tick(now, &config, &fixture.platform, &levels, &logger.handle);
            assert!(
                tier.last_start.is_none(),
                "old snapshots cannot authorize a pass"
            );
            fixture.requested(&root);
            tier.stop_running_pass();
            drain_finished_probe(&mut tier, &config.compress.roots);
        }
    }

    #[test]
    fn a_ready_root_runs_while_a_later_root_is_blocked_and_rotates_the_next_probe() {
        let first = PathBuf::from("/sbh-test-probe-first/scratch");
        let second = PathBuf::from("/sbh-test-probe-second/scratch");
        let fixture = ProbeFixture::new(vec![
            volume("/sbh-test-probe-first", "btrfs", 1000, 120),
            volume("/sbh-test-probe-second", "btrfs", 1000, 120),
        ]);
        let logger = ProbeLogger::new();
        let config = probe_config(&[
            "/sbh-test-probe-first/scratch",
            "/sbh-test-probe-second/scratch",
        ]);
        let mut tier = CompressTier::default();
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &HashMap::new(),
            &logger.handle,
        );
        fixture.requested(&first);
        fixture.gate.release(&first);
        fixture.requested(&second);
        tier.tick(
            Instant::now(),
            &config,
            &fixture.platform,
            &HashMap::new(),
            &logger.handle,
        );
        let started = tier
            .last_start
            .expect("the ready root starts despite a later blocked probe");
        assert!(tier.probe.is_some());
        assert_eq!(tier.next_probe_root, 1);
        fixture.gate.release_all();
        drain_finished_probe(&mut tier, &config.compress.roots);
        let deadline = Instant::now() + Duration::from_secs(5);
        while tier.running.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "empty pass did not finish");
            std::thread::yield_now();
        }
        assert!(
            tier.take_forecast_intervention(),
            "a completed pass still interrupts the next observation",
        );
        assert!(!tier.take_forecast_intervention());
        let due = started + Duration::from_mins(config.compress.interval_minutes);
        tier.tick(
            due,
            &config,
            &fixture.platform,
            &HashMap::new(),
            &logger.handle,
        );
        fixture.requested(&second);
        fixture.requested(&first);
        tier.stop_running_pass();
        drain_finished_probe(&mut tier, &config.compress.roots);
    }

    #[test]
    fn first_chance_is_per_device_bounded_and_does_not_repeat_within_an_episode() {
        let first = CompressionFirst::default();
        let now = Instant::now();
        let root = status("/data", true, Some(PressureLevel::Orange));
        first.begin(
            std::slice::from_ref(&root),
            &[],
            now,
            Duration::from_secs(30),
        );
        assert!(first.defers_device(1, PressureLevel::Orange, now));
        assert!(first.defers_mount(std::path::Path::new("/data"), PressureLevel::Yellow, now));
        assert!(!first.defers_device(2, PressureLevel::Orange, now));
        assert!(!first.defers_mount(std::path::Path::new("/other"), PressureLevel::Orange, now));
        assert!(!first.defers_device(1, PressureLevel::Red, now));
        assert!(!first.defers_device(1, PressureLevel::Critical, now));
        assert!(!first.defers_device(1, PressureLevel::Orange, now + Duration::from_secs(30)));

        // The pass can still be in an uninterruptible syscall, or another
        // pass can become due. Neither extends this pressure episode's hold.
        first.begin(
            std::slice::from_ref(&root),
            &[],
            now + Duration::from_secs(31),
            Duration::from_secs(30),
        );
        assert!(!first.defers_device(1, PressureLevel::Orange, now + Duration::from_secs(31)));
        first.finish();
        first.begin(
            std::slice::from_ref(&root),
            &[],
            now + Duration::from_secs(60),
            Duration::from_secs(30),
        );
        assert!(!first.defers_device(1, PressureLevel::Orange, now + Duration::from_secs(60)));

        first.update_levels(&HashMap::from([(
            PathBuf::from("/data"),
            PressureLevel::Green,
        )]));
        first.begin(
            &[root],
            &[],
            now + Duration::from_secs(90),
            Duration::from_secs(30),
        );
        assert!(first.defers_device(1, PressureLevel::Orange, now + Duration::from_secs(90)));
    }

    #[test]
    fn live_emergency_or_completion_releases_even_an_older_queued_batch() {
        let first = Arc::new(CompressionFirst::default());
        let now = Instant::now();
        let root = status("/data", true, Some(PressureLevel::Yellow));
        first.begin(
            std::slice::from_ref(&root),
            &[],
            now,
            Duration::from_secs(30),
        );
        first.update_levels(&HashMap::from([(
            PathBuf::from("/data"),
            PressureLevel::Red,
        )]));
        assert!(!first.defers_device(1, PressureLevel::Yellow, now));

        first.begin(&[root], &[], now, Duration::from_secs(30));
        let running = Arc::new(AtomicBool::new(true));
        let guard = RunningGuard {
            running: Arc::clone(&running),
            first: Arc::clone(&first),
        };
        assert!(first.defers_device(1, PressureLevel::Yellow, now));
        drop(guard);
        assert!(!running.load(Ordering::Acquire));
        assert!(!first.defers_device(1, PressureLevel::Yellow, now));
    }

    #[test]
    fn aliases_and_btrfs_subvolume_devices_share_the_mounts_first_chance() {
        let first = CompressionFirst::default();
        let now = Instant::now();
        let a = status("/data", true, Some(PressureLevel::Orange));
        let alias = status("/alias", true, Some(PressureLevel::Orange));
        let subvolume = RootStatus {
            root: PathBuf::from("/data/subvolume"),
            device_id: Some(2),
            ..a.clone()
        };
        first.begin(&[a, alias, subvolume], &[], now, Duration::from_secs(30));
        for mount in ["/data", "/alias"] {
            assert!(first.defers_mount(std::path::Path::new(mount), PressureLevel::Orange, now));
        }
        for device in [1, 2] {
            assert!(first.defers_device(device, PressureLevel::Orange, now));
        }
        first.update_levels(&HashMap::from([
            (PathBuf::from("/data"), PressureLevel::Green),
            (PathBuf::from("/alias"), PressureLevel::Orange),
        ]));
        assert!(first.defers_mount(std::path::Path::new("/alias"), PressureLevel::Orange, now));
        // The alias shares device 1, so its cleanup shares the same hold.
        assert!(first.defers_mount(std::path::Path::new("/data"), PressureLevel::Green, now));
        assert!(!first.defers_device(2, PressureLevel::Orange, now));
    }

    #[test]
    fn unsupported_unresolved_and_emergency_roots_never_hold_cleanup() {
        let first = CompressionFirst::default();
        let now = Instant::now();
        for mut root in [
            status("/ext4", false, Some(PressureLevel::Orange)),
            status("/green", true, Some(PressureLevel::Green)),
            status("/red", true, Some(PressureLevel::Red)),
            status("/critical", true, Some(PressureLevel::Critical)),
            status("/unknown", true, None),
        ] {
            first.begin(
                std::slice::from_ref(&root),
                &[],
                now,
                Duration::from_secs(30),
            );
            assert!(!first.defers_device(1, PressureLevel::Yellow, now));
            root.level = Some(PressureLevel::Orange);
            root.device_id = None;
            first.begin(&[root], &[], now, Duration::from_secs(30));
            assert!(!first.defers_device(1, PressureLevel::Orange, now));
        }
    }

    #[test]
    fn emergency_aliases_prevent_new_holds_and_release_older_queued_work() {
        let now = Instant::now();
        for emergency in [PressureLevel::Red, PressureLevel::Critical] {
            let first = CompressionFirst::default();
            let root = status("/data", true, Some(PressureLevel::Orange));
            let alias = status("/alias", true, Some(emergency));
            let independent = RootStatus {
                device_id: Some(2),
                ..status("/other", true, Some(PressureLevel::Orange))
            };
            first.begin(&[root, independent], &[alias], now, Duration::from_secs(30));
            assert!(!first.defers_device(1, PressureLevel::Orange, now));
            assert!(first.defers_device(2, PressureLevel::Orange, now));
        }

        let first = CompressionFirst::default();
        let root = status("/data", true, Some(PressureLevel::Orange));
        let alias = status("/alias", true, Some(PressureLevel::Green));
        let subvolume = RootStatus {
            root: PathBuf::from("/data/subvolume"),
            device_id: Some(2),
            ..root.clone()
        };
        first.begin(&[root, subvolume], &[alias], now, Duration::from_secs(30));
        assert!(first.defers_device(1, PressureLevel::Orange, now));
        first.update_levels(&HashMap::from([
            (PathBuf::from("/data"), PressureLevel::Orange),
            (PathBuf::from("/alias"), PressureLevel::Green),
        ]));
        first.update_levels(&HashMap::from([
            (PathBuf::from("/data"), PressureLevel::Orange),
            (PathBuf::from("/alias"), PressureLevel::Red),
        ]));
        assert!(!first.defers_device(1, PressureLevel::Orange, now));
        assert!(first.defers_device(2, PressureLevel::Orange, now));
        first.update_levels(&HashMap::from([(
            PathBuf::from("/data"),
            PressureLevel::Critical,
        )]));
        assert!(!first.defers_device(2, PressureLevel::Orange, now));
    }

    #[test]
    fn cancellation_holds_cleanup_until_worker_exit_or_the_original_deadline() {
        let first = Arc::new(CompressionFirst::default());
        let now = Instant::now();
        first.begin(
            &[status("/data", true, Some(PressureLevel::Orange))],
            &[],
            now,
            Duration::from_secs(30),
        );
        let tier = CompressTier::with_first(Arc::clone(&first));
        tier.running.store(true, Ordering::Release);
        let guard = RunningGuard {
            running: Arc::clone(&tier.running),
            first: Arc::clone(&first),
        };
        tier.stop_running_pass();
        assert!(tier.stop.load(Ordering::Acquire));
        assert!(first.defers_device(1, PressureLevel::Orange, now));
        assert!(!first.defers_device(1, PressureLevel::Orange, now + Duration::from_secs(30)));
        drop(guard);
        assert!(!first.defers_device(1, PressureLevel::Orange, now));
        assert!(!tier.running.load(Ordering::Acquire));
    }

    fn paths() -> Vec<PathBuf> {
        ["/cache/a.bin", "/cache/b.bin", "/cache/c.bin"]
            .into_iter()
            .map(PathBuf::from)
            .collect()
    }

    fn execution_report(selected: &[PathBuf], outcomes: &[&str]) -> CompressionReport {
        use crate::scanner::compression::{CompressionFileReport, CompressionPolicy};

        assert!(outcomes.len() <= selected.len());
        CompressionReport {
            schema: "sbh.compression.v1",
            dry_run: false,
            supported: true,
            policy: CompressionPolicy::default(),
            journal_path: None,
            files: selected
                .iter()
                .zip(outcomes)
                .map(|(path, outcome)| CompressionFileReport {
                    path: path.clone(),
                    operation_id: None,
                    outcome: (*outcome).to_owned(),
                    detail: "injected executor visit; no native mutation".into(),
                    logical_bytes: 1024,
                    physical_data_bytes_before: None,
                    physical_data_bytes_after: None,
                    processed_bytes: 0,
                    mutation_attempted: false,
                    sha256_before: None,
                    sha256_after: None,
                    content_verified: false,
                    reclaim: None,
                    accounting_error: None,
                })
                .collect(),
            unvisited_files: selected.len() - outcomes.len(),
            stop_reason: (outcomes.len() < selected.len()).then(|| "injected stop".into()),
            elapsed_ms: 0,
            exit_code: if outcomes.len() < selected.len() {
                4
            } else {
                0
            },
        }
    }

    #[test]
    fn partial_execution_commits_only_the_visited_prefix_after_the_executor_returns() {
        let selected = paths();
        let previous = Some(PathBuf::from("/cache/0.bin"));
        let cursor = Mutex::new(previous.clone());
        let message = execute_and_resume(&selected, Some(selected[2].clone()), &cursor, || {
            assert_eq!(
                *cursor.lock().unwrap(),
                previous,
                "no early cursor publication"
            );
            Ok(execution_report(&selected, &["compressed"]))
        })
        .break_value()
        .expect("incomplete execution stops the pass");
        assert_eq!(*cursor.lock().unwrap(), Some(selected[0].clone()));
        assert!(message.contains("2 unvisited"), "{message}");
    }

    #[test]
    fn complete_discovery_does_not_wrap_while_selected_files_are_unvisited() {
        let selected = paths();
        let cursor = Mutex::new(None);
        let result = execute_and_resume(&selected, None, &cursor, || {
            Ok(execution_report(&selected, &["skipped", "failed"]))
        });
        assert!(result.is_break());
        assert_eq!(*cursor.lock().unwrap(), Some(selected[1].clone()));
    }

    #[test]
    fn the_summary_names_one_file_that_was_not_compressed_and_the_reason() {
        let selected = paths();
        for (outcomes, named) in [
            (["compressed", "skipped", "failed"], Some(("failed", 2))),
            (["failed", "failed", "partial"], Some(("partial", 2))),
            (["skipped", "compressed", "skipped"], Some(("skipped", 0))),
            (["compressed", "compressed", "compressed"], None),
        ] {
            let mut report = execution_report(&selected, &outcomes);
            for (index, file) in report.files.iter_mut().enumerate() {
                file.detail = format!("reason {index}");
            }
            let message = summarize(&report);
            match named {
                Some((outcome, index)) => {
                    let path = selected[index].display();
                    let wanted = format!("; first {outcome}: {path}: reason {index}");
                    assert!(message.contains(&wanted), "{message}");
                }
                None => assert!(!message.contains("first"), "{message}"),
            }
        }
    }

    #[test]
    fn fully_visited_selection_uses_discoverys_frontier_or_wraps_on_completion() {
        let selected = paths();
        // Discovery can finish excluded entries beyond the last selected file.
        for next in [Some(PathBuf::from("/cache/z-excluded")), None] {
            let cursor = Mutex::new(Some(PathBuf::from("/cache/0.bin")));
            let result = execute_and_resume(&selected, next.clone(), &cursor, || {
                Ok(execution_report(
                    &selected,
                    &["skipped", "failed", "compressed"],
                ))
            });
            assert!(result.is_continue());
            assert_eq!(*cursor.lock().unwrap(), next);
        }
    }

    #[test]
    fn failed_or_zero_visit_pass_retains_the_incoming_cursor() {
        let selected = paths();
        for previous in [None, Some(PathBuf::from("/cache/0.bin"))] {
            let cursor = Mutex::new(previous.clone());
            let message = execute_and_resume(&selected, Some(selected[2].clone()), &cursor, || {
                Err(io::Error::other("I/O priority admission failed"))
            })
            .break_value()
            .expect("a refused executor stops the pass");
            assert!(message.contains("I/O priority admission failed"));
            assert_eq!(*cursor.lock().unwrap(), previous);
            let result = execute_and_resume(&selected, None, &cursor, || {
                Ok(execution_report(&selected, &[]))
            });
            assert!(result.is_break());
            assert_eq!(*cursor.lock().unwrap(), previous);
        }
    }

    #[test]
    fn preview_and_unsupported_reports_never_consume_daemon_work() {
        let selected = paths();
        let previous = Some(PathBuf::from("/cache/0.bin"));
        for (supported, dry_run) in [(false, false), (true, true)] {
            let cursor = Mutex::new(previous.clone());
            let result = execute_and_resume(&selected, None, &cursor, || {
                let mut report = execution_report(&selected, &["eligible", "eligible", "eligible"]);
                report.supported = supported;
                report.dry_run = dry_run;
                Ok(report)
            });
            assert!(result.is_break());
            assert_eq!(*cursor.lock().unwrap(), previous);
        }
    }

    #[test]
    fn malformed_or_nonprefix_execution_reports_cannot_advance_continuation() {
        let selected = paths();
        let previous = Some(PathBuf::from("/cache/0.bin"));
        for case in 0..5 {
            let cursor = Mutex::new(previous.clone());
            let message = execute_and_resume(&selected, Some(selected[2].clone()), &cursor, || {
                let mut report = execution_report(&selected, &["skipped", "failed"]);
                match case {
                    0 => report.unvisited_files = usize::MAX,
                    1 => report.unvisited_files = 0,
                    2 => report.files.swap(0, 1),
                    3 => report.files[1].path = selected[0].clone(),
                    _ => report.files[0].path = PathBuf::from("/other/replaced.bin"),
                }
                Ok(report)
            })
            .break_value()
            .expect("inconsistent execution evidence stops the pass");
            assert!(
                message.contains("continuation retained"),
                "case {case}: {message}"
            );
            assert_eq!(*cursor.lock().unwrap(), previous);
        }
    }

    #[test]
    fn consecutive_partial_passes_reach_every_unvisited_file_before_wrapping() {
        let selected = paths();
        let cursor = Mutex::new(None);
        let mut visited = Vec::new();
        for expected in &selected {
            let after = cursor.lock().unwrap().clone();
            let remaining: Vec<_> = selected
                .iter()
                .filter(|path| after.as_ref().is_none_or(|after| *path > after))
                .cloned()
                .collect();
            assert_eq!(remaining.first(), Some(expected));
            let result = execute_and_resume(&remaining, None, &cursor, || {
                visited.push(remaining[0].clone());
                Ok(execution_report(&remaining, &["skipped"]))
            });
            assert_eq!(result.is_break(), remaining.len() > 1);
        }
        assert_eq!(visited, selected);
        assert_eq!(*cursor.lock().unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn native_byte_paths_are_not_reconstructed_from_display_reports() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let selected = vec![
            PathBuf::from(OsString::from_vec(b"/cache/a-\xff.bin".to_vec())),
            PathBuf::from("/cache/b.bin"),
        ];
        let cursor = Mutex::new(None);
        let result = execute_and_resume(&selected, None, &cursor, || {
            Ok(execution_report(&selected, &["skipped"]))
        });
        assert!(result.is_break());
        assert_eq!(*cursor.lock().unwrap(), Some(selected[0].clone()));
        let cursor = Mutex::new(None);
        let message = execute_and_resume(&selected, None, &cursor, || {
            let mut report = execution_report(&selected, &["skipped"]);
            report.files[0].path = PathBuf::from(selected[0].to_string_lossy().into_owned());
            Ok(report)
        })
        .break_value()
        .expect("lossy execution paths cannot authorize more work");
        assert!(message.contains("continuation retained"));
        assert_eq!(*cursor.lock().unwrap(), None);
    }

    #[test]
    fn running_cooling_and_invalid_schedules_do_not_issue_root_io() {
        use crate::core::errors::Result;
        use crate::logger::dual::{DualLoggerConfig, spawn_logger};
        use crate::logger::jsonl::JsonlConfig;
        use crate::platform::pal::{
            FsStats, MemoryInfo, MountPoint, PlatformPaths, ServiceManager,
        };
        use std::path::Path;

        struct NoQueries;
        impl Platform for NoQueries {
            fn fs_stats(&self, _: &Path) -> Result<FsStats> {
                panic!("root I/O before due time")
            }
            fn mount_points(&self) -> Result<Vec<MountPoint>> {
                panic!("unexpected mount query")
            }
            fn is_ram_backed(&self, _: &Path) -> Result<bool> {
                panic!("unexpected RAM query")
            }
            fn default_paths(&self) -> PlatformPaths {
                PlatformPaths::default()
            }
            fn memory_info(&self) -> Result<MemoryInfo> {
                panic!("unexpected memory query")
            }
            fn service_manager(&self) -> Box<dyn ServiceManager> {
                panic!("unexpected service query")
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (logger, join) = spawn_logger(DualLoggerConfig {
            sqlite_path: None,
            jsonl_config: JsonlConfig {
                path: dir.path().join("activity.jsonl"),
                fallback_path: None,
                max_size_bytes: 1024 * 1024,
                max_rotated_files: 1,
                fsync_interval_secs: 60,
            },
            channel_capacity: 8,
            run_id: None,
        })
        .unwrap();
        let platform: Arc<dyn Platform> = Arc::new(NoQueries);
        let now = Instant::now();
        for (running, last_start, start_level) in [
            (true, None, "yellow"),
            (false, Some(now), "yellow"),
            (false, None, "invalid"),
        ] {
            let config = Config {
                compress: CompressConfig {
                    start_level: start_level.into(),
                    ..enabled()
                },
                ..Config::default()
            };
            let mut tier = CompressTier {
                running: Arc::new(AtomicBool::new(running)),
                last_start,
                ..CompressTier::default()
            };
            tier.tick(now, &config, &platform, &HashMap::new(), &logger);
            assert_eq!(tier.last_start, last_start);
            assert_eq!(tier.running.load(Ordering::Acquire), running);
            assert!(tier.resume_after.lock().unwrap().cursors.is_empty());
        }
        logger.shutdown();
        join.join().unwrap();
    }

    fn enabled() -> CompressConfig {
        CompressConfig {
            enabled: true,
            roots: vec![PathBuf::from("/data/tmp"), PathBuf::from("/srv/ext4")],
            allow_zstd_feature: true,
            ..CompressConfig::default()
        }
    }

    fn volume(
        mount: &str,
        fs_type: &str,
        total_gib: u64,
        available_gib: u64,
    ) -> crate::platform::pal::FsStats {
        crate::platform::pal::FsStats {
            total_bytes: total_gib << 30,
            free_bytes: available_gib << 30,
            available_bytes: available_gib << 30,
            fs_type: fs_type.into(),
            mount_point: PathBuf::from(mount),
            is_readonly: false,
        }
    }

    fn mounted_platform(
        stats: Vec<crate::platform::pal::FsStats>,
    ) -> crate::platform::pal::MockPlatform {
        use crate::platform::pal::{MockPlatform, MountPoint, PlatformPaths};

        let mounts = stats
            .iter()
            .map(|stats| MountPoint {
                path: stats.mount_point.clone(),
                device: stats.mount_point.display().to_string(),
                fs_type: stats.fs_type.clone(),
                is_ram_backed: false,
            })
            .collect();
        MockPlatform::new(
            mounts,
            stats
                .into_iter()
                .map(|stats| (stats.mount_point.clone(), stats))
                .collect(),
            MockPlatform::healthy().memory_info().unwrap(),
            PlatformPaths::default(),
        )
    }

    #[test]
    fn compression_only_volumes_use_their_own_pressure_without_scanner_controllers() {
        let platform = mounted_platform(vec![
            volume("/archive", "btrfs", 1000, 120),
            volume("/healthy", "btrfs", 1000, 500),
            volume("/unsupported", "ext4", 1000, 0),
        ]);
        let config = CompressConfig {
            roots: [
                "/archive/first",
                "/archive/second",
                "/healthy/scratch",
                "/unsupported/scratch",
                "/missing/scratch",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect(),
            ..enabled()
        };
        // A healthy scanned root must not hide the independently configured
        // archive's pressure, and a critical root must not make healthy
        // compression volumes eligible either.
        for scanned_level in [PressureLevel::Green, PressureLevel::Critical] {
            let levels = HashMap::from([(PathBuf::from("/"), scanned_level)]);
            let statuses = root_statuses(
                &config.roots,
                &platform,
                &levels,
                &PressureConfig::default(),
            );
            assert_eq!(statuses[0].level, Some(PressureLevel::Orange));
            assert_eq!(statuses[2].level, Some(PressureLevel::Green));
            assert!(!statuses[3].btrfs);
            assert_eq!(statuses[4].level, None);
            assert_eq!(
                due_roots(&config, &statuses, false, None, Instant::now()),
                vec![
                    PathBuf::from("/archive/first"),
                    PathBuf::from("/archive/second")
                ]
            );
        }
    }

    #[test]
    fn monitored_volumes_keep_the_controller_level_instead_of_raw_reclassification() {
        let roots = vec![PathBuf::from("/archive/scratch")];
        for (available_gib, level) in [(500, PressureLevel::Red), (1, PressureLevel::Green)] {
            let platform = mounted_platform(vec![volume("/archive", "btrfs", 1000, available_gib)]);
            let statuses = root_statuses(
                &roots,
                &platform,
                &HashMap::from([(PathBuf::from("/archive"), level)]),
                &PressureConfig::default(),
            );
            assert_eq!(statuses[0].level, Some(level));
            assert_eq!(
                due_roots(&enabled(), &statuses, false, None, Instant::now()).is_empty(),
                level == PressureLevel::Green,
                "preserve controller hysteresis and prediction"
            );
        }
    }

    #[test]
    fn compression_only_pressure_honors_configured_percentages_and_absolute_floors() {
        let roots = vec![PathBuf::from("/archive/scratch")];
        let platform = mounted_platform(vec![volume("/archive", "btrfs", 2000, 160)]);
        let levels = HashMap::new();
        let statuses = root_statuses(&roots, &platform, &levels, &PressureConfig::default());
        assert_eq!(statuses[0].level, Some(PressureLevel::Red));

        let floors = PressureConfig {
            green_min_free_bytes: 100 << 30,
            yellow_min_free_bytes: 80 << 30,
            orange_min_free_bytes: 60 << 30,
            red_min_free_bytes: 40 << 30,
            ..PressureConfig::default()
        };
        let statuses = root_statuses(&roots, &platform, &levels, &floors);
        assert_eq!(statuses[0].level, Some(PressureLevel::Green));
        assert!(due_roots(&enabled(), &statuses, false, None, Instant::now()).is_empty());

        let percentages = PressureConfig {
            green_min_free_pct: 10.0,
            yellow_min_free_pct: 7.0,
            orange_min_free_pct: 4.0,
            red_min_free_pct: 1.0,
            ..PressureConfig::default()
        };
        let statuses = root_statuses(&roots, &platform, &levels, &percentages);
        assert_eq!(statuses[0].level, Some(PressureLevel::Yellow));
        assert_eq!(
            due_roots(&enabled(), &statuses, false, None, Instant::now()),
            roots
        );
    }

    #[test]
    fn readonly_unknown_capacity_and_failed_samples_never_admit_compression() {
        let mut readonly = volume("/readonly", "btrfs", 1000, 0);
        readonly.is_readonly = true;
        let platform = mounted_platform(vec![readonly, volume("/unknown", "btrfs", 0, 0)]);
        let config = CompressConfig {
            roots: ["/readonly/scratch", "/unknown/scratch", "/missing/scratch"]
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            start_level: "green".into(),
            ..enabled()
        };
        let levels = HashMap::from([
            (PathBuf::from("/readonly"), PressureLevel::Critical),
            (PathBuf::from("/unknown"), PressureLevel::Critical),
        ]);
        let statuses = root_statuses(
            &config.roots,
            &platform,
            &levels,
            &PressureConfig::default(),
        );
        assert!(statuses.iter().all(|status| status.level.is_none()));
        assert!(due_roots(&config, &statuses, false, None, Instant::now()).is_empty());
    }

    fn status(root: &str, btrfs: bool, level: Option<PressureLevel>) -> RootStatus {
        RootStatus {
            root: PathBuf::from(root),
            btrfs,
            level,
            mount_point: Some(PathBuf::from(root)),
            device_id: Some(1),
        }
    }

    #[test]
    fn a_pass_is_due_only_for_btrfs_roots_at_or_above_the_start_level() {
        let now = Instant::now();
        let roots = [
            status("/data/tmp", true, Some(PressureLevel::Yellow)),
            status("/srv/ext4", false, Some(PressureLevel::Critical)),
            status("/data/cold", true, Some(PressureLevel::Green)),
            status("/data/unmonitored", true, None),
        ];
        assert_eq!(
            due_roots(&enabled(), &roots, false, None, now),
            vec![PathBuf::from("/data/tmp")],
            "only the btrfs root whose mount is at yellow or above"
        );
        let orange = CompressConfig {
            start_level: "orange".to_string(),
            ..enabled()
        };
        assert!(due_roots(&orange, &roots, false, None, now).is_empty());
    }

    #[test]
    fn no_pass_when_disabled_running_or_inside_the_interval() {
        let now = Instant::now();
        let roots = [status("/data/tmp", true, Some(PressureLevel::Red))];
        let off = CompressConfig {
            enabled: false,
            ..enabled()
        };
        assert!(due_roots(&off, &roots, false, None, now).is_empty());
        assert!(due_roots(&enabled(), &roots, true, None, now).is_empty());

        let interval = Duration::from_mins(30);
        let earlier = now
            .checked_sub(interval.checked_sub(Duration::from_secs(1)).unwrap())
            .unwrap();
        assert!(due_roots(&enabled(), &roots, false, Some(earlier), now).is_empty());
        let long_ago = now.checked_sub(interval).unwrap();
        assert_eq!(
            due_roots(&enabled(), &roots, false, Some(long_ago), now),
            vec![PathBuf::from("/data/tmp")]
        );
    }

    #[test]
    fn an_unknown_start_level_never_starts_a_pass() {
        let config = CompressConfig {
            start_level: "amber".to_string(),
            ..enabled()
        };
        let roots = [status("/data/tmp", true, Some(PressureLevel::Critical))];
        assert!(due_roots(&config, &roots, false, None, Instant::now()).is_empty());
    }

    #[test]
    fn a_stop_reaches_only_a_running_pass() {
        let tier = CompressTier::default();
        tier.stop_running_pass();
        assert!(
            !tier.stop.load(Ordering::Acquire),
            "nothing running, nothing to stop"
        );
        tier.running.store(true, Ordering::Release);
        tier.stop_running_pass();
        assert!(tier.stop.load(Ordering::Acquire));
        // Repeated ticks outside the policy keep it raised (and log once).
        tier.stop_running_pass();
        assert!(tier.stop.load(Ordering::Acquire));
    }

    #[test]
    fn a_disabled_tier_does_no_work_and_starts_no_thread() {
        use crate::logger::dual::{DualLoggerConfig, spawn_logger};
        use crate::logger::jsonl::JsonlConfig;
        use crate::platform::pal::MockPlatform;

        let dir = tempfile::tempdir().unwrap();
        let (logger, join) = spawn_logger(DualLoggerConfig {
            sqlite_path: None,
            jsonl_config: JsonlConfig {
                path: dir.path().join("activity.jsonl"),
                fallback_path: None,
                max_size_bytes: 1024 * 1024,
                max_rotated_files: 1,
                fsync_interval_secs: 60,
            },
            channel_capacity: 8,
            run_id: None,
        })
        .unwrap();
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::healthy());
        let mut tier = CompressTier::default();
        tier.tick(
            Instant::now(),
            &Config::default(),
            &platform,
            &HashMap::from([(PathBuf::from("/"), PressureLevel::Critical)]),
            &logger,
        );
        assert!(tier.last_start.is_none());
        assert!(!tier.running.load(Ordering::Acquire));
        logger.shutdown();
        join.join().unwrap();
    }
}
