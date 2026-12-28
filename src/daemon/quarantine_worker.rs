//! Quarantine I/O belongs to one retained worker, never the pressure monitor.
//!
//! A running sweep gets a finite first chance on its own mount. Pending work
//! cannot hold another mount's emergency cleanup, and an expired/cancelled
//! worker cannot regain authority after its native I/O eventually returns.

use super::{
    ActiveMode, ActivityEvent, ActivityLoggerHandle, Arc, AtomicBool, AtomicU64, CandidacyScore,
    Config, Duration, HashMap, HashSet, Instant, LostWorkers, MonitoringDaemon, MountTickResponse,
    Mutex, Ordering, Path, PathBuf, Platform, PolicyEngine, PressureLevel,
    QUARANTINE_FIRST_CHANCE_SECS, QUARANTINE_PRESSURE_RETRY_SECS, QUARANTINE_SWEEP_INTERVAL,
    QuarantineRecord, QuarantineStore, QuarantineSweepMode, RecoveryIncident, RwLock,
    ScannerConfig, SharedExecutorConfig, SharedRegret, SkipReason, SystemTime, VecDeque, bounded,
    scanner_mutation_scope_matches, thread,
};

use crate::scanner::quarantine::{
    DEFAULT_DRAIN_WORK, DrainOutcome, DrainSelection, PolicyHold, QuarantineRecoveryFailure,
    sweep_maintenance_stores,
};

#[derive(Clone)]
struct SweepLease {
    generation: Arc<AtomicU64>,
    admitted_generation: u64,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}

impl SweepLease {
    fn current_at(&self, now: Instant) -> bool {
        if now >= self.deadline
            || self.generation.load(Ordering::Acquire) != self.admitted_generation
        {
            // Cancellation is irreversible even if a caller later observes
            // an earlier instant. Releasing a hold cannot revive its worker.
            self.cancelled.store(true, Ordering::Release);
        }
        !self.cancelled.load(Ordering::Acquire)
    }

    fn current(&self) -> bool {
        self.current_at(Instant::now())
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[derive(Clone)]
struct FirstChance {
    mounts: Vec<PathBuf>,
    lease: SweepLease,
}

/// A hold is installed only after the worker successfully starts. No queued
/// task holds cleanup, and expiry revokes the worker before releasing cleanup.
#[derive(Default)]
pub(super) struct QuarantineFirst {
    active: RwLock<Option<FirstChance>>,
}

impl QuarantineFirst {
    #[cfg(test)]
    pub(super) fn holds_mount(&self, mount: &Path) -> bool {
        self.active.read().as_ref().is_some_and(|hold| {
            hold.mounts.iter().any(|held| held == mount) && hold.lease.current()
        })
    }

    pub(super) fn authorize(
        &self,
        candidate: &CandidacyScore,
        platform: &dyn Platform,
    ) -> std::result::Result<(), SkipReason> {
        let Some(hold) = self.active.read().clone() else {
            return Ok(());
        };
        if !hold.lease.current() {
            return Ok(());
        }
        let stats = platform
            .fs_stats(&candidate.path)
            .map_err(|_| SkipReason::PolicyChanged)?;
        // The probe itself may block. An expired first chance is irrevocably
        // cancelled, so it cannot stop this separate, freshly admitted work.
        if hold.lease.current() && hold.mounts.contains(&stats.mount_point) {
            Err(SkipReason::PolicyChanged)
        } else {
            Ok(())
        }
    }

    /// Waits out the first chance that holds the candidate's mount when it is
    /// admitted, never past that hold's own lease (at most
    /// `QUARANTINE_FIRST_CHANCE_SECS`). The candidate then meets the pressure
    /// the lossless sweep left behind instead of being refused with its whole
    /// batch (bd-0zty). A later hold is still refused by [`Self::authorize`].
    pub(super) fn wait_out(
        &self,
        candidate: &CandidacyScore,
        platform: &dyn Platform,
        stop: &AtomicBool,
    ) -> std::result::Result<(), SkipReason> {
        let Some(hold) = self.active.read().clone() else {
            return Ok(());
        };
        if !hold.lease.current() {
            return Ok(());
        }
        let stats = platform
            .fs_stats(&candidate.path)
            .map_err(|_| SkipReason::PolicyChanged)?;
        if !hold.mounts.contains(&stats.mount_point) {
            return Ok(());
        }
        while hold.lease.current() && self.is_active(&hold.lease) {
            if stop.load(Ordering::Acquire) {
                return Err(SkipReason::ShuttingDown);
            }
            let left = hold
                .lease
                .deadline
                .saturating_duration_since(Instant::now());
            thread::sleep(left.min(Duration::from_millis(25)));
        }
        Ok(())
    }

    fn is_active(&self, lease: &SweepLease) -> bool {
        self.active
            .read()
            .as_ref()
            .is_some_and(|hold| Arc::ptr_eq(&hold.lease.cancelled, &lease.cancelled))
    }

    /// Holds `mounts` for a fresh lease that lapses at `deadline`, or once the
    /// returned flag is set. Whoever waits the hold out shares that flag.
    #[cfg(test)]
    pub(super) fn hold_until(&self, mounts: Vec<PathBuf>, deadline: Instant) -> Arc<AtomicBool> {
        let cancelled = Arc::new(AtomicBool::new(false));
        self.install(
            mounts,
            SweepLease {
                generation: Arc::new(AtomicU64::new(0)),
                admitted_generation: 0,
                cancelled: Arc::clone(&cancelled),
                deadline,
            },
        );
        cancelled
    }

    fn install(&self, mounts: Vec<PathBuf>, lease: SweepLease) {
        *self.active.write() = Some(FirstChance { mounts, lease });
    }

    fn finish(&self, lease: &SweepLease) {
        let mut active = self.active.write();
        if active
            .as_ref()
            .is_some_and(|hold| Arc::ptr_eq(&hold.lease.cancelled, &lease.cancelled))
        {
            *active = None;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SweepKey {
    MaintenanceDevice(u64),
    Mount(PathBuf),
}

impl SweepKey {
    fn of(tick: &MountTickResponse) -> Self {
        if ordinary_maintenance(tick)
            && let Some(device) = tick.device_id
        {
            Self::MaintenanceDevice(device)
        } else {
            Self::Mount(tick.response.causing_mount.clone())
        }
    }
}

fn ordinary_maintenance(tick: &MountTickResponse) -> bool {
    tick.response.level < PressureLevel::Orange
        && tick.ram_reclaim.is_none()
        && tick.inode_reclaim.is_none()
}

#[derive(Clone)]
struct SweepTask {
    tick: MountTickResponse,
    /// Only ordinary maintenance shares volume accounting. Pressure and
    /// resource requests retain one exact mount and their own allowances.
    maintenance_peers: Vec<MountTickResponse>,
    roots: Vec<PathBuf>,
    cap_pct: u8,
    /// An unresolved or separately pressured peer cannot supply a complete
    /// per-device inventory. Verified expiry remains independently usable.
    cap_complete: bool,
    allow_mutation: bool,
    observed_at: Instant,
    first_root: usize,
    policy_transitions: u64,
}

impl SweepTask {
    fn key(&self) -> SweepKey {
        SweepKey::of(&self.tick)
    }

    fn ticks(&self) -> impl Iterator<Item = &MountTickResponse> {
        std::iter::once(&self.tick).chain(self.maintenance_peers.iter())
    }

    fn mount(&self) -> &Path {
        &self.tick.response.causing_mount
    }

    fn pressured(&self) -> bool {
        self.tick.response.level >= PressureLevel::Orange
    }

    fn resource_scoped(&self) -> bool {
        self.tick.ram_reclaim.is_some() || self.tick.inode_reclaim.is_some()
    }

    fn same_admission(&self, current: &Self) -> bool {
        self.key() == current.key()
            && self.roots.len() == current.roots.len()
            && self.roots.iter().all(|root| current.roots.contains(root))
            && self.cap_pct == current.cap_pct
            && self.cap_complete == current.cap_complete
            && self.maintenance_peers.len() == current.maintenance_peers.len()
            && self.ticks().all(|admitted| {
                current.ticks().any(|renewed| {
                    admitted.response.causing_mount == renewed.response.causing_mount
                        && admitted.device_id == renewed.device_id
                        && admitted.ram_reclaim.is_some() == renewed.ram_reclaim.is_some()
                        && admitted.inode_reclaim.is_some() == renewed.inode_reclaim.is_some()
                        && if ordinary_maintenance(admitted) {
                            ordinary_maintenance(renewed)
                                && admitted.response.level == renewed.response.level
                        } else {
                            admitted.response.level < PressureLevel::Orange
                                || renewed.response.level >= PressureLevel::Orange
                        }
                })
            })
    }
}

#[derive(Default)]
struct SweepResult {
    held_bytes: Option<u64>,
    peer_held_bytes: Vec<(PathBuf, Option<u64>)>,
    attempted: bool,
    next_root_advance: usize,
    finished_at: Option<Instant>,
    authorized_at_finish: bool,
    recovery_incidents: Vec<RecoveryIncident>,
}

struct RunningSweep {
    task: SweepTask,
    lease: SweepLease,
    worker: thread::JoinHandle<SweepResult>,
}

/// One completed inventory sample. Successful purge receipts and resource
/// allowance charges are already recorded by the worker before publication.
pub(super) struct QuarantineSweepCompletion {
    pub(super) mount: PathBuf,
    pub(super) held_bytes: Option<u64>,
    pub(super) peer_held_bytes: Vec<(PathBuf, Option<u64>)>,
    pub(super) attempted: bool,
    /// Native failure facts survive cancellation and late receipt delivery.
    pub(super) recovery_incidents: Vec<RecoveryIncident>,
}

/// One running worker, one maintenance task per known device, and separate
/// pressure/resource tasks per mount. Pending work retains fair turns.
/// A cancelled native operation retains its handle until it really exits, or
/// the folder it hangs in is left out (`give_up_cancelled`).
#[derive(Default)]
pub(super) struct QuarantineSweeper {
    generation: Arc<AtomicU64>,
    running: Option<RunningSweep>,
    pending: VecDeque<SweepTask>,
    last_finished: HashMap<SweepKey, Instant>,
    next_root: HashMap<SweepKey, usize>,
    completed_relief: HashMap<PathBuf, (MountTickResponse, SweepLease, Instant, u64)>,
}

impl QuarantineSweeper {
    /// Retained running and completed passes may have changed free space.
    /// Inventory-only tasks supply no evidence of an intervention.
    pub(super) fn forecast_intervention(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|running| running.task.allow_mutation)
    }

    pub(super) fn busy(&self) -> bool {
        self.running.is_some()
    }

    #[cfg(test)]
    pub(super) fn finished(&self) -> bool {
        self.running
            .as_ref()
            .is_some_and(|running| running.worker.is_finished())
    }

    pub(super) fn cancel(&mut self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Some(running) = &self.running {
            running.lease.cancel();
        }
        self.pending.clear();
        self.completed_relief.clear();
        self.last_finished.clear();
        self.next_root.clear();
    }

    /// Free the slot of a cancelled sweep that still runs: it hangs in a folder
    /// that has been left out since. A failure it meets later still revokes
    /// authority, as the worker publishes that itself.
    pub(super) fn give_up_cancelled(&mut self, first: &QuarantineFirst, lost: &mut LostWorkers) {
        let Some(running) = self.running.take_if(|running| {
            running.lease.cancelled.load(Ordering::Acquire) && !running.worker.is_finished()
        }) else {
            return;
        };
        first.finish(&running.lease);
        if let Err(worker) = lost.give_up("quarantine", running.worker) {
            self.running = Some(RunningSweep { worker, ..running });
        }
    }

    pub(super) fn poll(
        &mut self,
        first: &QuarantineFirst,
        now: Instant,
    ) -> Option<QuarantineSweepCompletion> {
        if !self
            .running
            .as_ref()
            .is_some_and(|running| running.worker.is_finished())
        {
            if let Some(running) = &self.running {
                running.lease.current_at(now);
            }
            return None;
        }
        // Joining a finished handle cannot wait on native I/O.
        let running = self.running.take()?;
        first.finish(&running.lease);
        let mount = running.task.mount().to_path_buf();
        let key = running.task.key();
        let result = running.worker.join().unwrap_or_default();
        let same_generation =
            running.lease.generation.load(Ordering::Acquire) == running.lease.admitted_generation;
        if same_generation {
            self.last_finished.insert(key.clone(), now);
            self.next_root.insert(
                key,
                running
                    .task
                    .first_root
                    .saturating_add(result.next_root_advance.max(1)),
            );
        }
        if !result.recovery_incidents.is_empty() {
            self.completed_relief.remove(&mount);
        }
        let current = same_generation
            && result.authorized_at_finish
            && !running.lease.cancelled.load(Ordering::Acquire)
            && result.recovery_incidents.is_empty();
        // Every admitted peer gets a result, including failed or cancelled
        // workers whose default result contains no inventory partitions.
        let peer_held_bytes = running
            .task
            .maintenance_peers
            .iter()
            .map(|tick| {
                let mount = tick.response.causing_mount.clone();
                let held = current
                    .then(|| {
                        result
                            .peer_held_bytes
                            .iter()
                            .find(|(peer, _)| peer == &mount)
                            .and_then(|(_, held)| *held)
                    })
                    .flatten();
                (mount, held)
            })
            .collect();
        if current
            && running.task.resource_scoped()
            && !running.lease.cancelled.load(Ordering::Acquire)
            && let Some(finished_at) = result.finished_at
        {
            self.completed_relief.insert(
                mount.clone(),
                (
                    running.task.tick,
                    running.lease,
                    finished_at,
                    running.task.policy_transitions,
                ),
            );
        }
        Some(QuarantineSweepCompletion {
            mount,
            held_bytes: current.then_some(result.held_bytes).flatten(),
            peer_held_bytes,
            attempted: result.attempted,
            recovery_incidents: result.recovery_incidents,
        })
    }

    /// The successor of a completed resource sweep shares its spent allowance.
    /// Recovery, changed resource type, reload or expiry instead requires the
    /// monitor's newly observed pass; no old permission is resurrected.
    pub(super) fn apply_completed_relief(
        &mut self,
        tick: &mut MountTickResponse,
        policy_transitions: u64,
    ) {
        let Some((completed, lease, finished_at, admitted_policy)) =
            self.completed_relief.remove(&tick.response.causing_mount)
        else {
            return;
        };
        if lease.cancelled.load(Ordering::Acquire)
            || lease.generation.load(Ordering::Acquire) != lease.admitted_generation
            || policy_transitions != admitted_policy
            || finished_at.elapsed() >= QUARANTINE_SWEEP_INTERVAL
        {
            return;
        }
        if let (Some(current), Some(previous)) = (&mut tick.ram_reclaim, &completed.ram_reclaim) {
            current.share_remaining_allowance(previous);
        } else if let (Some(current), Some(previous)) =
            (&mut tick.inode_reclaim, &completed.inode_reclaim)
        {
            current.share_remaining_allowance(previous);
        }
    }

    /// Resource scans wait only for their own admitted first chance. Pending
    /// jobs and an expired native operation cannot hold another pass.
    pub(super) fn resource_scan_waits(&self, mount: &Path) -> bool {
        self.running.as_ref().is_some_and(|running| {
            running.task.mount() == mount
                && running.task.allow_mutation
                && running.task.resource_scoped()
                && running.lease.current()
        })
    }

    pub(super) fn observe(
        &mut self,
        responses: &[MountTickResponse],
        root_mounts: &[(PathBuf, Option<PathBuf>)],
        recovering_mounts: &HashSet<PathBuf>,
        config: &Config,
        policy: (ActiveMode, u64),
        now: Instant,
    ) {
        let (mode, policy_transitions) = policy;
        let tasks = self.tasks_for_observation(
            responses,
            root_mounts,
            recovering_mounts,
            config,
            policy,
            now,
        );
        if let Some(running) = &self.running {
            running.lease.current_at(now);
            let current = tasks.iter().find(|task| task.key() == running.task.key());
            if current.is_none_or(|task| !running.task.same_admission(task))
                || running.task.policy_transitions != policy_transitions
                || (running.task.allow_mutation
                    && (config.scanner.dry_run
                        || mode != ActiveMode::Enforce
                        || current.is_some_and(|task| !task.allow_mutation)))
            {
                running.lease.cancel();
            }
        }
        let current_keys: HashSet<_> = tasks.iter().map(SweepTask::key).collect();
        let current_mounts: HashSet<_> = responses
            .iter()
            .map(|tick| tick.response.causing_mount.clone())
            .collect();
        self.pending
            .retain(|task| current_keys.contains(&task.key()));
        self.last_finished
            .retain(|key, _| current_keys.contains(key));
        self.next_root.retain(|key, _| current_keys.contains(key));
        self.completed_relief
            .retain(|mount, (_, lease, finished_at, admitted_policy)| {
                current_mounts.contains(mount)
                    && !lease.cancelled.load(Ordering::Acquire)
                    && lease.generation.load(Ordering::Acquire) == lease.admitted_generation
                    && *admitted_policy == policy_transitions
                    && now.saturating_duration_since(*finished_at) < QUARANTINE_SWEEP_INTERVAL
            });

        for task in tasks {
            let key = task.key();
            let interval = if task.pressured() {
                Duration::from_secs(QUARANTINE_PRESSURE_RETRY_SECS)
            } else {
                QUARANTINE_SWEEP_INTERVAL
            };
            if task.roots.is_empty()
                || self
                    .running
                    .as_ref()
                    .is_some_and(|running| running.task.key() == key)
                || self
                    .last_finished
                    .get(&key)
                    .is_some_and(|last| now.saturating_duration_since(*last) < interval)
            {
                self.pending.retain(|pending| pending.key() != key);
                continue;
            }
            if let Some(pending) = self.pending.iter_mut().find(|pending| pending.key() == key) {
                // Fresh observation, same queue position: a busy mount cannot
                // continually reinsert itself ahead of its waiting peers.
                *pending = task;
            } else {
                self.pending.push_back(task);
            }
        }
    }

    fn tasks_for_observation(
        &self,
        responses: &[MountTickResponse],
        root_mounts: &[(PathBuf, Option<PathBuf>)],
        recovering_mounts: &HashSet<PathBuf>,
        config: &Config,
        policy: (ActiveMode, u64),
        now: Instant,
    ) -> Vec<SweepTask> {
        let (mode, policy_transitions) = policy;
        let observed_mounts: HashSet<_> = responses
            .iter()
            .map(|tick| &tick.response.causing_mount)
            .collect();
        let observations_complete = responses.iter().all(|tick| tick.device_id.is_some())
            && root_mounts.iter().all(|(_, mount)| {
                // A moved whole root has no current root sample. Its mount
                // fallback store can still be proved by the retained worker.
                mount
                    .as_ref()
                    .is_none_or(|mount| observed_mounts.contains(mount))
            });
        let mut ordered: Vec<_> = responses.iter().collect();
        ordered.sort_by(|left, right| {
            right
                .response
                .level
                .cmp(&left.response.level)
                .then_with(|| {
                    left.response
                        .causing_mount
                        .cmp(&right.response.causing_mount)
                })
        });
        let mut admitted_keys = HashSet::new();
        let mut tasks = Vec::new();
        for tick in ordered {
            let key = SweepKey::of(tick);
            if !admitted_keys.insert(key.clone()) {
                continue;
            }
            let mut members: Vec<_> = responses
                .iter()
                .filter(|member| SweepKey::of(member) == key)
                .cloned()
                .collect();
            // A member's pressure tier may move between Green and Yellow.
            // Keep the representative stable while each member retains its
            // own behavior cell at the worker's mutation boundary.
            members.sort_by(|left, right| {
                left.response
                    .causing_mount
                    .cmp(&right.response.causing_mount)
            });
            let representative = members.remove(0);
            let member_mounts: HashSet<_> = std::iter::once(&representative)
                .chain(members.iter())
                .map(|member| &member.response.causing_mount)
                .collect();
            let ordinary = ordinary_maintenance(&representative);
            let mut roots: Vec<_> = root_mounts
                .iter()
                .filter(|(_, mount)| {
                    mount.as_ref().is_none_or(|mount| {
                        member_mounts.contains(mount) || !observed_mounts.contains(mount)
                    })
                        // Alias ancestry cannot be proved by pathname on the
                        // monitor. The retained worker narrows these hints by
                        // fresh native owner and current original-path scope.
                        || (representative.ram_reclaim.is_none()
                            && representative.inode_reclaim.is_none()
                            && config.scanner.cross_devices)
                })
                .map(|(root, _)| root.clone())
                .collect();
            roots.sort();
            roots.dedup();
            let cap_complete = observations_complete
                && matches!(key, SweepKey::MaintenanceDevice(device) if responses.iter().all(
                    |member| member.device_id != Some(device) || ordinary_maintenance(member)
                ));
            let allow_mutation = !config.scanner.dry_run
                && mode == ActiveMode::Enforce
                && member_mounts
                    .iter()
                    .all(|mount| !recovering_mounts.contains(*mount))
                && (ordinary || representative.response.level >= PressureLevel::Orange);
            tasks.push(SweepTask {
                tick: representative,
                maintenance_peers: members,
                roots,
                cap_pct: config.scanner.quarantine_max_bytes_pct,
                cap_complete,
                allow_mutation,
                observed_at: now,
                first_root: self.next_root.get(&key).copied().unwrap_or(0),
                policy_transitions,
            });
        }
        tasks
    }

    pub(super) fn start(
        &mut self,
        mut context: QuarantineSweepContext,
        now: Instant,
        emergency_only: bool,
    ) {
        if self.busy() || context.shutdown.load(Ordering::Acquire) {
            return;
        }
        let Some(index) = self
            .pending
            .iter()
            .position(|task| !emergency_only || task.tick.response.level >= PressureLevel::Red)
        else {
            return;
        };
        let Some(task) = self.pending.remove(index) else {
            return;
        };
        let deadline = task.observed_at + Duration::from_secs(QUARANTINE_FIRST_CHANCE_SECS);
        if now >= deadline {
            return;
        }
        context.admitted_policy_transitions = task.policy_transitions;
        let lease = SweepLease {
            generation: Arc::clone(&self.generation),
            admitted_generation: self.generation.load(Ordering::Acquire),
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline,
        };
        let first = Arc::clone(&context.executor.quarantine_first);
        let worker_task = task.clone();
        let worker_lease = lease.clone();
        let (begin_tx, begin_rx) = bounded(1);
        match thread::Builder::new()
            .name("sbh-quarantine".to_string())
            .spawn(move || {
                if begin_rx.recv().is_err() {
                    return SweepResult::default();
                }
                context.run(&worker_task, Some(&worker_lease))
            }) {
            Ok(worker) => {
                if task.allow_mutation {
                    first.install(
                        task.ticks()
                            .map(|tick| tick.response.causing_mount.clone())
                            .collect(),
                        lease.clone(),
                    );
                }
                let _ = begin_tx.send(());
                self.running = Some(RunningSweep {
                    task,
                    lease,
                    worker,
                });
            }
            Err(error) => {
                lease.cancel();
                self.last_finished.insert(task.key(), now);
                eprintln!("[SBH-QUARANTINE] worker could not start: {error}");
            }
        }
    }
}

impl Drop for QuarantineSweeper {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Owned references used at native mutation boundaries. No monitor lock is
/// held while probing filesystems, traversing payloads, syncing or logging.
pub(super) struct QuarantineSweepContext {
    platform: Arc<dyn Platform>,
    executor: Arc<SharedExecutorConfig>,
    scanner: Arc<RwLock<ScannerConfig>>,
    admitted_scanner: ScannerConfig,
    policy: Arc<Mutex<PolicyEngine>>,
    admitted_policy_transitions: u64,
    regret: Arc<SharedRegret>,
    logger: ActivityLoggerHandle,
    shutdown: Arc<AtomicBool>,
    /// The notes `sbh clean` leaves about its stores lie beside this file.
    state_file: PathBuf,
}

/// Native observations are captured on the retained worker. A shared byte
/// allowance never turns one mount label's policy into another label's grant.
struct SweepMountBinding {
    directory: crate::monitor::fs_stats::ObservedDirectory,
    owner: crate::platform::pal::MountPoint,
    lookup: PathBuf,
    capacity: u64,
}

impl SweepMountBinding {
    fn capture(tick: &MountTickResponse, platform: &dyn Platform) -> Option<Self> {
        use crate::monitor::fs_stats::ObservedDirectory;

        let mount = &tick.response.causing_mount;
        let directory = ObservedDirectory::collect(mount)?;
        if tick
            .device_id
            .is_some_and(|device| device != directory.identity.device_id)
            || (cfg!(target_os = "linux") && directory.kernel_mount_id.is_none())
        {
            return None;
        }
        let owner = platform.mount_identity(mount).ok()?;
        if owner.path != *mount {
            return None;
        }
        let lookup = platform.observe_mount_lookup_path(mount).ok()?;
        let mut binding = Self {
            directory,
            owner,
            lookup,
            capacity: 0,
        };
        binding.capacity = binding.current(platform)?.total_bytes;
        Some(binding)
    }

    fn current(&self, platform: &dyn Platform) -> Option<crate::platform::pal::FsStats> {
        use crate::monitor::fs_stats::ObservedDirectory;

        let bound = || {
            ObservedDirectory::collect(&self.owner.path).as_ref() == Some(&self.directory)
                && platform.mount_identity(&self.owner.path).ok().as_ref() == Some(&self.owner)
                && platform
                    .observe_mount_lookup_path(&self.owner.path)
                    .ok()
                    .as_ref()
                    == Some(&self.lookup)
        };
        if !bound() {
            return None;
        }
        let stats = platform.fs_stats(&self.owner.path).ok()?;
        (stats.mount_point == self.owner.path
            && stats.fs_type == self.owner.fs_type
            && stats.total_bytes > 0
            && stats.free_bytes <= stats.total_bytes
            && stats.available_bytes <= stats.free_bytes
            && bound())
        .then_some(stats)
    }

    fn contains_store(&self, store: &QuarantineStore, platform: &dyn Platform) -> bool {
        use crate::monitor::fs_stats::ObservedDirectory;

        let Some(directory) = ObservedDirectory::collect(store.root()) else {
            return false;
        };
        directory.identity.device_id == self.directory.identity.device_id
            && directory.kernel_mount_id == self.directory.kernel_mount_id
            && platform.mount_identity(store.root()).ok().as_ref() == Some(&self.owner)
    }
}

struct SweepStores {
    stores: Vec<QuarantineStore>,
    owners: HashMap<PathBuf, PathBuf>,
    mounts: HashMap<PathBuf, SweepMountBinding>,
    scope: Option<crate::scanner::quarantine::QuarantineScope>,
    issues: Vec<crate::scanner::quarantine::QuarantineInventoryIssue>,
    cap_bytes: Option<u64>,
}

impl SweepStores {
    fn binding(&self, store: &QuarantineStore) -> Option<&SweepMountBinding> {
        self.mounts.get(self.owners.get(store.root())?)
    }

    fn capacity_current(&self, platform: &dyn Platform) -> bool {
        self.mounts.values().all(|binding| {
            binding
                .current(platform)
                .is_some_and(|stats| !stats.is_readonly && stats.total_bytes == binding.capacity)
        })
    }

    fn current(&self, platform: &dyn Platform) -> bool {
        self.mounts
            .values()
            .all(|binding| binding.current(platform).is_some())
    }
}

/// The exception follows the tier that admitted this directory, never a
/// generic cache or a path guessed from a legacy manifest. Both the original
/// and its current resolution must remain strictly below that physical root.
fn target_only_exclusion_permitted(
    record: &QuarantineRecord,
    scanner: &ScannerConfig,
    spellings: &[PathBuf; 2],
) -> bool {
    use crate::daemon::target_tier;
    use crate::scanner::patterns::ArtifactCategory;

    let Some(root) = record
        .decision
        .as_ref()
        .and_then(|value| value.get("target_only_root"))
        .and_then(serde_json::Value::as_str)
        .map(Path::new)
    else {
        return false;
    };
    if !matches!(
        record.definite_category(),
        Some(ArtifactCategory::RustTarget | ArtifactCategory::CacheDir)
    ) || !record
        .identity_anchor
        .is_some_and(|anchor| anchor.is_directory)
        || !root.is_absolute()
        || root.parent().is_none()
        || !spellings
            .iter()
            .all(|path| path != root && path.starts_with(root))
        || !root.is_dir()
        || !std::fs::canonicalize(root).is_ok_and(|current| current == root)
    {
        return false;
    }
    let configured = scanner.target_only_roots.iter().any(|path| path == root)
        || target_tier::expand_roots(&scanner.target_only_roots)
            .iter()
            .any(|path| std::fs::canonicalize(path).is_ok_and(|current| current == root));
    configured
        && !crate::scanner::protection::path_overlaps_exclusion(
            &spellings[0],
            &target_tier::exclusions_under(root, &scanner.excluded_paths),
        )
}

/// Explain a legacy retry marker before the first upgraded sweep.
///
/// A clear path still requires live dispatch, device identity and category
/// checks before removal.
#[must_use]
pub fn quarantine_path_hold(
    record: &QuarantineRecord,
    scanner: &ScannerConfig,
) -> Option<PolicyHold> {
    authorize_original_path(record, scanner, true).err()
}

/// The original namespace remains the operator's protection boundary after a
/// recoverable move. Check it independently of the store's own protect marker.
fn authorize_original_path(
    record: &QuarantineRecord,
    scanner: &ScannerConfig,
    allow_target_only: bool,
) -> std::result::Result<(), PolicyHold> {
    use crate::scanner::protection;

    let spellings = protection::exclusion_path_spellings(&record.original_path)
        .map_err(|_| PolicyHold::UnverifiedPath)?;
    if protection::path_overlaps_current_protection(&spellings[0], &scanner.protected_paths)
        .map_err(|_| PolicyHold::UnverifiedPath)?
    {
        return Err(PolicyHold::Protected);
    }
    for path in &spellings {
        for ancestor in path.ancestors() {
            match std::fs::symlink_metadata(ancestor.join(protection::MARKER_FILENAME)) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                // A rebuilt file at the original leaf has no marker of its
                // own. Still check every parent and all configured patterns.
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotADirectory
                        && ancestor == path.as_path() => {}
                Ok(_) => return Err(PolicyHold::Marker),
                Err(_) => return Err(PolicyHold::UnverifiedPath),
            }
        }
    }
    if protection::path_overlaps_exclusion(&spellings[0], &scanner.excluded_paths)
        && !(allow_target_only && target_only_exclusion_permitted(record, scanner, &spellings))
    {
        return Err(PolicyHold::Excluded);
    }
    Ok(())
}

impl QuarantineSweepContext {
    pub(super) fn new(daemon: &MonitoringDaemon) -> Self {
        Self {
            platform: Arc::clone(&daemon.platform),
            executor: Arc::clone(&daemon.shared_executor_config),
            scanner: Arc::clone(&daemon.shared_scanner_config),
            admitted_scanner: daemon.shared_scanner_config.read().clone(),
            policy: Arc::clone(&daemon.policy_engine),
            admitted_policy_transitions: daemon.policy_engine.lock().transitions_total(),
            regret: Arc::clone(&daemon.regret),
            logger: daemon.logger_handle.clone(),
            shutdown: daemon.signal_handler.shutdown_token(),
            state_file: daemon.config.paths.state_file.clone(),
        }
    }

    fn current(&self, lease: Option<&SweepLease>) -> bool {
        !self.shutdown.load(Ordering::Acquire)
            && lease.is_none_or(SweepLease::current)
            && self.policy.lock().transitions_total() == self.admitted_policy_transitions
            && scanner_mutation_scope_matches(&self.admitted_scanner, &self.scanner.read(), true)
    }

    fn publish_recovery_failure(&self, failure: &QuarantineRecoveryFailure) -> RecoveryIncident {
        let incident = RecoveryIncident {
            path: failure.path.clone(),
            device_id: failure.device_id,
            failed_at: failure.failed_at,
        };
        // A failure revokes authority even after this sweep was cancelled.
        // Do not wait for bookkeeping, logging or the monitor's next poll.
        self.executor.recovery_holds.note_failure(
            &incident.path,
            incident.device_id,
            incident.failed_at,
        );
        incident
    }

    /// A past move into quarantine does not override a later protection,
    /// exclusion or category suspension. Renew these for every cleanup mode.
    fn record_policy(&self, record: &QuarantineRecord, allow_target_only: bool) -> DrainSelection {
        let scanner = self.scanner.read().clone();
        let result = authorize_original_path(record, &scanner, allow_target_only);
        if !scanner_mutation_scope_matches(&scanner, &self.scanner.read(), allow_target_only) {
            return DrainSelection::Defer;
        }
        if let Err(hold) = result {
            return DrainSelection::Hold(hold);
        }
        if let Some(category) = record.category()
            && self
                .regret
                .calibrator
                .lock()
                .suspended(&format!("{category:?}"), Instant::now())
        {
            return DrainSelection::Hold(PolicyHold::CategorySuspended);
        }
        DrainSelection::Admit
    }

    fn authorize_record_policy(
        &self,
        record: &QuarantineRecord,
        allow_target_only: bool,
    ) -> std::result::Result<(), SkipReason> {
        match self.record_policy(record, allow_target_only) {
            DrainSelection::Admit => Ok(()),
            DrainSelection::Defer => Err(SkipReason::PolicyChanged),
            DrainSelection::Hold(PolicyHold::CategorySuspended) => {
                Err(SkipReason::CategorySuspended)
            }
            DrainSelection::Hold(_) => Err(SkipReason::SacredStowaway),
        }
    }

    pub(super) fn authorize_resource_record(
        &self,
        tick: &MountTickResponse,
        record: &QuarantineRecord,
    ) -> std::result::Result<(), SkipReason> {
        if tick.ram_reclaim.is_none() && tick.inode_reclaim.is_none() {
            return self.authorize_record_policy(record, true);
        }
        let scanner = self.scanner.read().clone();
        match (&tick.ram_reclaim, &tick.inode_reclaim) {
            (Some(relief), None) => {
                if !relief.accepts_quarantined(record, false) {
                    return Err(SkipReason::PolicyChanged);
                }
                relief.authorize_quarantine_scope(record, &scanner)?;
            }
            (None, Some(relief)) => {
                if !relief.accepts_quarantined(record, false) {
                    return Err(SkipReason::PolicyChanged);
                }
                relief.authorize_quarantine_scope(record, &scanner)?;
            }
            (None, None) => return Ok(()),
            (Some(_), Some(_)) => return Err(SkipReason::PolicyChanged),
        }
        if !scanner_mutation_scope_matches(&scanner, &self.scanner.read(), false) {
            return Err(SkipReason::PolicyChanged);
        }
        self.authorize_record_policy(record, false)
    }

    fn authorize_mutation(&self, approved_mode: ActiveMode) -> std::result::Result<(), SkipReason> {
        if self.shutdown.load(Ordering::Acquire) || self.scanner.read().dry_run {
            return Err(SkipReason::PolicyChanged);
        }
        let current_mode = self.policy.lock().mode();
        if approved_mode != ActiveMode::Enforce || current_mode != ActiveMode::Enforce {
            return Err(SkipReason::PolicyChanged);
        }
        self.executor
            .authorize_mutation(approved_mode, current_mode)
    }

    pub(super) fn authorize_maintenance(
        &self,
        mount: &Path,
        mutation_path: &Path,
        level: PressureLevel,
        approved_mode: ActiveMode,
    ) -> std::result::Result<(), SkipReason> {
        self.executor.authorize_dispatch(false, false)?;
        if self
            .executor
            .compression_first
            .defers_mount(mount, level, Instant::now())
        {
            return Err(SkipReason::CompressionFirst);
        }
        self.authorize_mutation(approved_mode)?;
        // A still-unidentified incident holds overlapping paths, not every
        // store under the mount. Device holds are resolved from this store.
        self.executor.authorize_recovery_path(mutation_path, None)?;
        // TTL/cap selects held entries but cannot override this filesystem's
        // live None/IdentifyOnly cell. Certainty applies to fresh candidates,
        // so do not rescore historical quarantine manifests here.
        self.executor.dispatch_certainty_for(level, false, false)?;
        Ok(())
    }

    pub(super) fn authorize_pressure(
        &self,
        tick: &MountTickResponse,
        store: &QuarantineStore,
        record: &QuarantineRecord,
        approved_mode: ActiveMode,
    ) -> std::result::Result<(), SkipReason> {
        let mount = &tick.response.causing_mount;
        let level = tick.response.level;
        self.authorize_mutation(approved_mode)?;
        // Scope renewal resolves aliases and directory identities. Never keep
        // the shared configuration locked across those native operations: a
        // blocked volume must not prevent the monitor from publishing reload.
        let scanner = self.scanner.read().clone();
        match (&tick.ram_reclaim, &tick.inode_reclaim) {
            (Some(relief), None) => {
                relief.authorize_scope(store.root(), &scanner)?;
                relief.authorize_mount(self.platform.as_ref())?;
            }
            (None, Some(relief)) => {
                relief.authorize_policy(&self.executor.inode_pressure.read())?;
                relief.authorize_scope(store.root(), &scanner)?;
                relief.authorize_mount(self.platform.as_ref())?;
            }
            (None, None) => self.executor.authorize_disk_reclaim_path(
                store.root(),
                Some(mount),
                level,
                self.platform.as_ref(),
            )?,
            (Some(_), Some(_)) => return Err(SkipReason::PolicyChanged),
        }
        if tick.ram_reclaim.is_some() || tick.inode_reclaim.is_some() {
            let stats = self
                .platform
                .fs_stats(store.root())
                .map_err(|_| SkipReason::PolicyChanged)?;
            if stats.mount_point != *mount
                || stats.is_readonly
                || stats.total_bytes == 0
                || stats.free_bytes > stats.total_bytes
                || stats.available_bytes > stats.free_bytes
            {
                return Err(SkipReason::PolicyChanged);
            }
        }
        self.authorize_resource_record(tick, record)?;
        self.executor
            .authorize_dispatch(tick.ram_reclaim.is_some(), tick.inode_reclaim.is_some())?;
        self.authorize_mutation(approved_mode)?;
        if tick.inode_reclaim.is_none()
            && self
                .executor
                .compression_first
                .defers_mount(mount, level, Instant::now())
        {
            return Err(SkipReason::CompressionFirst);
        }
        self.executor.authorize_recovery_path(store.root(), None)?;
        // Native probes may block while the behavior table changes. Renew the
        // selected filesystem's permission, retaining separate RAM/inode scope.
        self.executor.dispatch_certainty_for(
            level,
            tick.ram_reclaim.is_some(),
            tick.inode_reclaim.is_some(),
        )?;
        Ok(())
    }

    fn prepare_stores(&self, task: &SweepTask, lease: Option<&SweepLease>) -> SweepStores {
        use crate::scanner::quarantine::{self, QuarantineInventoryIssue, QuarantineScope};

        let mut prepared = SweepStores {
            stores: Vec::new(),
            owners: HashMap::new(),
            mounts: HashMap::new(),
            scope: (!task.resource_scoped()).then(|| {
                QuarantineScope::capture(&task.roots, self.admitted_scanner.cross_devices)
                    .with_registered(quarantine::registered(&self.state_file))
            }),
            issues: Vec::new(),
            cap_bytes: None,
        };
        for tick in task.ticks() {
            let mount = &tick.response.causing_mount;
            if !self.current(lease) {
                break;
            }
            match SweepMountBinding::capture(tick, self.platform.as_ref()) {
                Some(binding) => {
                    prepared.mounts.insert(mount.clone(), binding);
                }
                None => prepared.issues.push(QuarantineInventoryIssue {
                    path: mount.clone(),
                    error: "quarantine mount identity or capacity could not be verified".into(),
                }),
            }
        }
        let mut candidates = Vec::new();
        if let Some(scope) = &prepared.scope {
            for tick in task.ticks() {
                if !self.current(lease) {
                    break;
                }
                let Some(binding) = prepared.mounts.get(&tick.response.causing_mount) else {
                    continue;
                };
                let discovery = scope.stores_for_mount(
                    &binding.owner.path,
                    Some(binding.directory.identity.device_id),
                );
                candidates.extend(discovery.stores);
                prepared.issues.extend(discovery.issues);
            }
        } else {
            // RAM/inode requests retain their exact admitted root set and
            // resource allowance; ordinary fallback discovery cannot widen it.
            candidates.extend(task.roots.iter().map(|root| QuarantineStore::under(root)));
        }
        for store in candidates {
            if !self.current(lease) || prepared.owners.contains_key(store.root()) {
                continue;
            }
            match std::fs::symlink_metadata(store.root()) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    prepared.issues.push(QuarantineInventoryIssue {
                        path: store.root().to_path_buf(),
                        error: error.to_string(),
                    });
                    continue;
                }
                Ok(_) => {}
            }
            let owner = prepared.mounts.values().find(|binding| {
                binding.contains_store(&store, self.platform.as_ref())
                    && binding.current(self.platform.as_ref()).is_some()
            });
            if let Some(binding) = owner {
                prepared
                    .owners
                    .insert(store.root().to_path_buf(), binding.owner.path.clone());
                prepared.stores.push(store);
            } else if !prepared
                .scope
                .as_ref()
                .is_some_and(|scope| scope.only_registered(&store))
            {
                // `sbh clean` may have worked on a mount that is not watched.
                // This mount's own totals are complete without that store.
                prepared.issues.push(QuarantineInventoryIssue {
                    path: store.root().to_path_buf(),
                    error: "quarantine store no longer belongs to an admitted mount".into(),
                });
            }
        }
        if task.cap_complete
            && prepared.issues.is_empty()
            && prepared.mounts.len() == task.ticks().count()
            && let Some(first) = prepared.mounts.values().next()
            && prepared.mounts.values().all(|binding| {
                binding.capacity == first.capacity
                    && binding.directory.identity.device_id == first.directory.identity.device_id
            })
            && prepared.capacity_current(self.platform.as_ref())
        {
            prepared.cap_bytes =
                Some((first.capacity / 100).saturating_mul(u64::from(task.cap_pct)));
        }
        if !prepared.stores.is_empty() {
            let offset = task.first_root % prepared.stores.len();
            prepared.stores.rotate_left(offset);
        }
        prepared
    }

    fn authorize_store_scope(
        &self,
        prepared: &SweepStores,
        store: &QuarantineStore,
        record: &QuarantineRecord,
    ) -> std::result::Result<(), SkipReason> {
        let binding = prepared.binding(store).ok_or(SkipReason::PolicyChanged)?;
        if record.device_id != binding.directory.identity.device_id
            || !binding.contains_store(store, self.platform.as_ref())
            || binding
                .current(self.platform.as_ref())
                .is_none_or(|stats| stats.is_readonly)
        {
            return Err(SkipReason::PolicyChanged);
        }
        if let Some(scope) = &prepared.scope {
            let scanner = self.scanner.read().clone();
            scope.authorize_record(store, record, &scanner.root_paths, scanner.cross_devices)?;
            if !scanner_mutation_scope_matches(&scanner, &self.scanner.read(), true) {
                return Err(SkipReason::PolicyChanged);
            }
        }
        Ok(())
    }

    fn record_drain(
        &self,
        tick: &MountTickResponse,
        root: &Path,
        why: &str,
        mut drained: DrainOutcome,
    ) {
        for completion in drained.completed.drain(..) {
            if let Some(relief) = &tick.ram_reclaim {
                relief.record_unlinked_bytes(completion.record.size_bytes);
            }
            if let Some(relief) = &tick.inode_reclaim {
                relief.record_unlinked();
            }
            self.regret.note_quarantine_purged(&completion);
            self.logger
                .send(ActivityEvent::QuarantinePurged(Box::new(completion)));
        }
        if drained.entries > 0 {
            let message = format!(
                "quarantine under {} drained {} entr{} ({} bytes) for {why} at {:?}",
                root.display(),
                drained.entries,
                if drained.entries == 1 { "y" } else { "ies" },
                drained.bytes,
                tick.response.level,
            );
            eprintln!("[SBH-QUARANTINE] {message}");
            self.logger.send(ActivityEvent::Info { message });
        }
        for failure in drained.new_failures() {
            let message = format!(
                "quarantine entry {} under {} will not unlink: {} ({})",
                failure.decision_id,
                root.display(),
                failure.error,
                failure.path.display(),
            );
            eprintln!("[SBH-QUARANTINE] {message}");
            self.logger.send(ActivityEvent::Error {
                code: failure.code.clone(),
                message,
            });
        }
    }

    #[allow(clippy::too_many_lines)]
    fn run_maintenance(
        &self,
        task: &SweepTask,
        prepared: &SweepStores,
        lease: Option<&SweepLease>,
        now_unix: u64,
        allow_mutation: bool,
    ) -> SweepResult {
        let approved_mode = self.policy.lock().mode();
        let mut recovery_incidents = Vec::new();
        let swept = sweep_maintenance_stores(
            &prepared.stores,
            now_unix,
            prepared.cap_bytes,
            task.tick.device_id,
            if allow_mutation {
                DEFAULT_DRAIN_WORK
            } else {
                0
            },
            &|| self.current(lease),
            &mut |store, record| {
                let Some(owner) = prepared.owners.get(store.root()) else {
                    return DrainSelection::Defer;
                };
                let Some(tick) = task
                    .ticks()
                    .find(|tick| &tick.response.causing_mount == owner)
                else {
                    return DrainSelection::Defer;
                };
                if !allow_mutation
                    || !self.current(lease)
                    || self.authorize_store_scope(prepared, store, record).is_err()
                {
                    return DrainSelection::Defer;
                }
                let selection = self.record_policy(record, true);
                if self
                    .authorize_maintenance(owner, store.root(), tick.response.level, approved_mode)
                    .is_ok()
                    && self.current(lease)
                {
                    selection
                } else {
                    DrainSelection::Defer
                }
            },
            &mut |store, record| {
                let Some(owner) = prepared.owners.get(store.root()) else {
                    return false;
                };
                let Some(tick) = task
                    .ticks()
                    .find(|tick| &tick.response.causing_mount == owner)
                else {
                    return false;
                };
                self.current(lease)
                    && self.authorize_store_scope(prepared, store, record).is_ok()
                    && self.authorize_record_policy(record, true).is_ok()
                    // Expiry has independent authority. Still-recoverable
                    // entries require the complete, unchanged volume capacity
                    // that justified their admission to this shared cap.
                    && (record.expires_at <= now_unix
                        || (prepared.cap_bytes.is_some()
                            && prepared.capacity_current(self.platform.as_ref())))
                    && self
                        .authorize_maintenance(
                            owner,
                            store.root(),
                            tick.response.level,
                            approved_mode,
                        )
                        .is_ok()
                    && self.current(lease)
            },
            &mut |failure| {
                recovery_incidents.push(self.publish_recovery_failure(failure));
            },
        );
        let mut complete = prepared.issues.is_empty()
            && swept.held_bytes.is_some()
            && self.current(lease)
            && prepared.current(self.platform.as_ref());
        let mut totals: HashMap<_, Option<u64>> = task
            .ticks()
            .map(|tick| (tick.response.causing_mount.clone(), Some(0)))
            .collect();
        for store in swept.stores {
            let Some(owner) = prepared.owners.get(&store.root) else {
                complete = false;
                continue;
            };
            if let Some(total) = totals.get_mut(owner) {
                *total = total
                    .zip(store.held_bytes)
                    .map(|(sum, bytes)| sum.saturating_add(bytes));
                complete &= total.is_some();
            }
            if let Some(tick) = task
                .ticks()
                .find(|tick| &tick.response.causing_mount == owner)
            {
                self.record_drain(tick, &store.root, store.reason, store.drained);
            }
        }
        if let Some(issue) = prepared.issues.first().or_else(|| swept.issues.first()) {
            let message = format!(
                "quarantine inventory on {} is incomplete ({} issue(s)); first issue at {}: {}; total held bytes are unknown and size-cap purges are deferred",
                task.mount().display(),
                prepared.issues.len() + swept.issues.len(),
                issue.path.display(),
                issue.error,
            );
            eprintln!("[SBH-QUARANTINE] {message}");
            self.logger.send(ActivityEvent::Info { message });
        }
        SweepResult {
            held_bytes: complete
                .then(|| totals.get(task.mount()).copied().flatten())
                .flatten(),
            peer_held_bytes: task
                .maintenance_peers
                .iter()
                .map(|tick| {
                    let mount = tick.response.causing_mount.clone();
                    let held = complete
                        .then(|| totals.get(&mount).copied().flatten())
                        .flatten();
                    (mount, held)
                })
                .collect(),
            attempted: allow_mutation && !prepared.stores.is_empty(),
            // Reading every store does not mean the shared work budget reached
            // every store's expired payloads. Rotate one root so a large first
            // store cannot starve its peers on every maintenance pass.
            next_root_advance: 1,
            finished_at: Some(Instant::now()),
            authorized_at_finish: self.current(lease) && prepared.current(self.platform.as_ref()),
            recovery_incidents,
        }
    }

    #[allow(clippy::too_many_lines)]
    fn run(&self, task: &SweepTask, lease: Option<&SweepLease>) -> SweepResult {
        let mut result = SweepResult::default();
        if !self.current(lease) {
            return result;
        }
        let now_unix = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let prepared = self.prepare_stores(task, lease);
        let approved_mode = self.policy.lock().mode();
        let allow_mutation = task.allow_mutation
            && approved_mode == ActiveMode::Enforce
            && !self.scanner.read().dry_run
            && (!task.pressured()
                || task.tick.inode_reclaim.is_some()
                || !self.executor.compression_first.defers_mount(
                    task.mount(),
                    task.tick.response.level,
                    Instant::now(),
                ));
        if !task.pressured() || !allow_mutation {
            // The configured cap belongs to this monitored filesystem, not
            // independently to each root. The same aggregate inventory also
            // keeps observation-only totals honest and deduplicates aliases.
            return self.run_maintenance(task, &prepared, lease, now_unix, allow_mutation);
        }
        let mut held = prepared.issues.is_empty().then_some(0_u64);
        for store in &prepared.stores {
            if !self.current(lease) {
                held = None;
                break;
            }
            result.next_root_advance += 1;
            let root = store.root();
            let approved_mode = self.policy.lock().mode();
            if !task.allow_mutation
                || approved_mode != ActiveMode::Enforce
                || self.scanner.read().dry_run
                || (task.tick.inode_reclaim.is_none()
                    && self.executor.compression_first.defers_mount(
                        task.mount(),
                        task.tick.response.level,
                        Instant::now(),
                    ))
            {
                match store.inventory() {
                    Ok(inventory) if inventory.is_complete() => {
                        let bytes = inventory
                            .records
                            .iter()
                            .fold(0u64, |sum, record| sum.saturating_add(record.size_bytes));
                        held = held.map(|sum| sum.saturating_add(bytes));
                    }
                    Ok(_) => held = None,
                    Err(error) => {
                        held = None;
                        if let Some(failure) =
                            QuarantineRecoveryFailure::from_error(&error, None, Instant::now())
                        {
                            result
                                .recovery_incidents
                                .push(self.publish_recovery_failure(&failure));
                            break;
                        }
                    }
                }
                continue;
            }
            result.attempted = true;
            let mut active_record = None;
            let mut admitted_artifacts = 0usize;
            let mut admitted_bytes = 0u64;
            let mut bytes_before_active = 0u64;
            let select = |record: &QuarantineRecord| {
                if !self.current(lease) {
                    return DrainSelection::Defer;
                }
                if task.resource_scoped() {
                    // RAM and inode refusal is specific to that resource.
                    // It cannot create a general operator hold.
                    return (self.authorize_resource_record(&task.tick, record).is_ok()
                        && self.current(lease))
                    .into();
                }
                if self
                    .authorize_store_scope(&prepared, store, record)
                    .is_err()
                {
                    return DrainSelection::Defer;
                }
                let selection = self.record_policy(record, true);
                if matches!(selection, DrainSelection::Hold(_))
                    && self
                        .authorize_maintenance(
                            task.mount(),
                            root,
                            task.tick.response.level,
                            approved_mode,
                        )
                        .is_err()
                {
                    return DrainSelection::Defer;
                }
                if self.current(lease) {
                    selection
                } else {
                    DrainSelection::Defer
                }
            };
            let gate = |record: &QuarantineRecord| {
                if !self.current(lease) {
                    return false;
                }
                if active_record.as_ref() != Some(&record.decision_id) {
                    active_record = Some(record.decision_id.clone());
                    admitted_artifacts = admitted_artifacts.saturating_add(1);
                    bytes_before_active = admitted_bytes;
                    admitted_bytes = admitted_bytes.saturating_add(record.size_bytes);
                }
                if task
                    .tick
                    .inode_reclaim
                    .as_ref()
                    .is_some_and(|relief| admitted_artifacts > relief.remaining_artifacts())
                    || task
                        .tick
                        .ram_reclaim
                        .as_ref()
                        .is_some_and(|relief| bytes_before_active >= relief.remaining_bytes())
                {
                    return false;
                }
                self.authorize_store_scope(&prepared, store, record).is_ok()
                    && self
                        .authorize_pressure(&task.tick, store, record, approved_mode)
                        .is_ok()
                    && self.current(lease)
            };
            let mut recovery_incident = None;
            match store.sweep_with_filters_gates_and_recovery(
                now_unix,
                QuarantineSweepMode::Pressure,
                select,
                gate,
                |_| false,
                |_| false,
                |failure| {
                    recovery_incident = Some(self.publish_recovery_failure(failure));
                },
            ) {
                Ok(swept) => {
                    held = held.map(|sum| sum.saturating_add(swept.held_bytes));
                    self.record_drain(&task.tick, root, swept.reason, swept.drained);
                }
                Err(error) => {
                    held = None;
                    eprintln!(
                        "[SBH-QUARANTINE] sweep under {} failed: {error}",
                        root.display()
                    );
                }
            }
            if let Some(incident) = recovery_incident {
                // Every task belongs to one mount. Its first native refusal
                // ends the sweep, bounding retained recovery delivery to one
                // incident and preventing same-mount sibling roots from retrying.
                result.recovery_incidents.push(incident);
                held = None;
                break;
            }
        }
        if self.current(lease) {
            // Pressure selection deliberately retains its record-specific
            // recovery authority. Its best-effort record projection cannot
            // prove the remaining total when damaged metadata exists, so
            // publish a fresh complete, alias-deduplicated inventory instead.
            let inventory = self.run_maintenance(task, &prepared, lease, now_unix, false);
            held = held.and(inventory.held_bytes);
            result
                .recovery_incidents
                .extend(inventory.recovery_incidents);
        }
        result.held_bytes = held;
        result.finished_at = Some(Instant::now());
        result.authorized_at_finish =
            self.current(lease) && prepared.current(self.platform.as_ref());
        result
    }

    /// Existing gate regression tests exercise the same worker body without
    /// scheduling; production always calls it on the retained worker thread.
    #[cfg(test)]
    pub(super) fn run_inline(
        &self,
        tick: &MountTickResponse,
        roots: Vec<PathBuf>,
        config: &Config,
    ) -> QuarantineSweepCompletion {
        let task = SweepTask {
            tick: tick.clone(),
            maintenance_peers: Vec::new(),
            roots,
            cap_pct: config.scanner.quarantine_max_bytes_pct,
            cap_complete: true,
            allow_mutation: !config.scanner.dry_run
                && self.policy.lock().mode() == ActiveMode::Enforce
                && (!(tick.ram_reclaim.is_some() || tick.inode_reclaim.is_some())
                    || tick.response.level >= PressureLevel::Orange),
            observed_at: Instant::now(),
            first_root: 0,
            policy_transitions: self.admitted_policy_transitions,
        };
        let result = self.run(&task, None);
        QuarantineSweepCompletion {
            mount: task.mount().to_path_buf(),
            held_bytes: result.held_bytes,
            peer_held_bytes: result.peer_held_bytes,
            attempted: result.attempted,
            recovery_incidents: result.recovery_incidents,
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::core::config::PathsConfig;
    use crate::daemon::inode_reclaim::InodeReclaimRequest;
    use crate::daemon::loop_main::DaemonArgs;
    use crate::daemon::policy::{
        BehaviorCellConfig, BehaviorConfig, BehaviorDispatchTable, BehaviorPreset, CleanupAction,
    };
    use crate::daemon::ram_reclaim::RamReclaimRequest;
    use crate::daemon::self_monitor::MountRateState;
    use crate::monitor::pid::PressureResponse;
    use crate::monitor::predictive::PredictiveAction;
    use crate::platform::pal::{
        FsStats, InodeStats, MemoryInfo, MockPlatform, MountPoint, PlatformPaths,
    };
    use crate::platform::types::MemoryPressureLevel;
    use crate::scanner::regret::Outcome;
    use crate::scanner::scoring::ArtifactCertainty;
    use std::fs;

    struct Fixture {
        daemon: MonitoringDaemon,
        directory: tempfile::TempDir,
        root: PathBuf,
    }

    impl Fixture {
        fn new(pressured: bool) -> Self {
            Self::with_available(if pressured { 1 << 30 } else { 90 << 30 })
        }

        fn with_available(available: u64) -> Self {
            let directory = crate::tempdir_outside_git();
            let base = directory.path();
            let root = base.join("scan");
            fs::create_dir(&root).unwrap();
            let mut config = Config::with_paths(PathsConfig {
                config_file: base.join("config.toml"),
                ballast_dir: base.join("ballast"),
                state_file: base.join("state.json"),
                sqlite_db: base.join("activity.sqlite3"),
                jsonl_log: base.join("activity.jsonl"),
            });
            config.scanner.root_paths = vec![root.clone()];
            config.scanner.protected_paths.clear();
            config.scanner.excluded_paths.clear();
            config.scanner.quarantine_max_bytes_pct = 0;
            config.ballast.auto_provision = false;
            config.policy.initial_mode = ActiveMode::Enforce;
            let platform = MockPlatform::new(
                vec![MountPoint {
                    path: base.to_path_buf(),
                    device: "mock".to_string(),
                    fs_type: "mockfs".to_string(),
                    is_ram_backed: false,
                }],
                HashMap::from([(
                    base.to_path_buf(),
                    FsStats {
                        total_bytes: 100 << 30,
                        free_bytes: available,
                        available_bytes: available,
                        fs_type: "mockfs".to_string(),
                        mount_point: base.to_path_buf(),
                        is_readonly: false,
                    },
                )]),
                MemoryInfo {
                    total_bytes: 64 << 30,
                    available_bytes: 32 << 30,
                    swap_total_bytes: 8 << 30,
                    swap_free_bytes: 8 << 30,
                },
                PlatformPaths::default(),
            )
            .with_home(base)
            .with_temp_dirs(Vec::new())
            .with_cache_roots(Vec::new());
            let daemon = MonitoringDaemon::init_with_platform(
                config,
                &DaemonArgs::default(),
                Arc::new(platform),
            )
            .unwrap();
            Self {
                daemon,
                directory,
                root,
            }
        }

        fn hold(&self, id: &str, category: &str, ttl: Duration) -> QuarantineRecord {
            let source = self.root.join(id).join("target");
            fs::create_dir_all(&source).unwrap();
            fs::write(source.join("payload.bin"), b"retained").unwrap();
            QuarantineStore::under(&self.root)
                .quarantine(
                    &source,
                    id,
                    8,
                    ttl,
                    Some(serde_json::json!({"category": category, "certainty": "Definite"})),
                )
                .unwrap()
        }

        fn hold_legacy(&self, id: &str, ttl: Duration) -> QuarantineRecord {
            let source = self.root.join(id);
            fs::write(&source, b"retained").unwrap();
            QuarantineStore::under(&self.root)
                .quarantine(&source, id, 8, ttl, None)
                .unwrap()
        }

        fn tick(&self, level: PressureLevel, mount: &Path) -> MountTickResponse {
            let response = PressureResponse {
                level,
                urgency: 0.7,
                scan_interval: Duration::from_secs(1),
                release_ballast_files: 0,
                max_delete_batch: 10,
                fallback_active: false,
                causing_mount: mount.to_path_buf(),
                free_pct: self.daemon.platform.fs_stats(mount).unwrap().free_pct(),
                predicted_seconds: None,
            };
            MountTickResponse {
                filesystem_response: response.clone(),
                response,
                backing_pressure: None,
                ram_reclaim: None,
                inode_pressure: None,
                inode_reclaim: None,
                seconds_to_red: None,
                prediction_confident: false,
                predictive_action: PredictiveAction::Clear,
                uncalibrated_predictive_action: None,
                imminent_danger: false,
                rate: MountRateState::default(),
                device_id: None,
            }
        }

        fn sweep(&self, pressured: bool) -> QuarantineSweepCompletion {
            self.sweep_at(if pressured {
                PressureLevel::Critical
            } else {
                PressureLevel::Green
            })
        }

        fn sweep_at(&self, level: PressureLevel) -> QuarantineSweepCompletion {
            let tick = self.tick(level, self.directory.path());
            QuarantineSweepContext::new(&self.daemon).run_inline(
                &tick,
                vec![self.root.clone()],
                &self.daemon.config,
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.daemon.quarantine_sweeper.cancel();
            self.daemon.logger_handle.shutdown();
            if let Some(logger) = self.daemon.logger_join.take() {
                let _ = logger.join();
            }
        }
    }

    /// bd-z1a5: `sbh clean` on a folder the daemon does not watch.
    #[test]
    fn what_clean_held_outside_the_watched_folders_goes_and_nothing_else() {
        let hold = |base: &Path, id: &str, ttl: Duration, by_clean: bool| {
            let source = base.join(id).join("target");
            fs::create_dir_all(&source).unwrap();
            fs::write(source.join("payload.bin"), b"retained").unwrap();
            let mut decision = serde_json::json!({
                "category": "RustTarget",
                "certainty": "Definite",
            });
            if by_clean {
                decision["made_by_clean"] = serde_json::json!(true);
            }
            QuarantineStore::under(base)
                .quarantine(&source, id, 8, ttl, Some(decision))
                .unwrap()
        };
        let day = Duration::from_hours(24);
        for pressured in [false, true] {
            let mut fixture = Fixture::new(pressured);
            // The fixture's cap of 0 % would take everything.
            let mut config = fixture.daemon.config.clone();
            config.scanner.quarantine_max_bytes_pct = 5;
            fixture.daemon.apply_config_reload(Ok(config));
            let base = fixture.directory.path().canonicalize().unwrap();
            let state_file = &fixture.daemon.config.paths.state_file;
            let (outside, protected, replaced, unnoted) = (
                base.join("outside"),
                base.join("protected"),
                base.join("replaced"),
                base.join("unnoted"),
            );
            let expired = hold(&outside, "expired", Duration::ZERO, true);
            let fresh = hold(&outside, "fresh", day, true);
            let unmarked = hold(&outside, "unmarked", Duration::ZERO, false);
            let marker = hold(&protected, "marker", Duration::ZERO, true);
            fs::write(protected.join("marker/.sbh-protect"), b"").unwrap();
            let never_noted = hold(&unnoted, "never-noted", Duration::ZERO, true);
            hold(&replaced, "first", Duration::ZERO, true);
            for folder in [&outside, &protected, &replaced] {
                crate::scanner::quarantine::register(state_file, &QuarantineStore::under(folder))
                    .unwrap();
            }
            fs::rename(&replaced, base.join("replaced-old")).unwrap();
            let in_replacement = hold(&replaced, "second", Duration::ZERO, true);
            // The project may be gone by the time its build output expires.
            fs::remove_dir(outside.join("expired")).unwrap();

            let completion = fixture.sweep(pressured);
            assert!(completion.attempted, "pressured: {pressured}");
            assert!(completion.recovery_incidents.is_empty());
            assert!(!expired.quarantine_path.exists(), "pressured: {pressured}");
            // Pressure takes what has not expired yet, like in a watched folder.
            assert_eq!(fresh.quarantine_path.exists(), !pressured);
            for kept in [&unmarked, &marker, &never_noted, &in_replacement] {
                assert_eq!(
                    fs::read(kept.quarantine_path.join("payload.bin")).unwrap(),
                    b"retained",
                    "{} (pressured: {pressured})",
                    kept.decision_id,
                );
            }
        }
    }

    #[test]
    fn maintenance_enforces_one_volume_cap_across_configured_roots() {
        let mut fixture = Fixture::new(false);
        let peer = fixture.directory.path().join("peer");
        fs::create_dir(&peer).unwrap();
        let mut config = fixture.daemon.config.clone();
        config.scanner.root_paths.push(peer.clone());
        config.scanner.quarantine_max_bytes_pct = 5;
        fixture.daemon.apply_config_reload(Ok(config));

        // Each root holds 4% of the mocked 100 GiB volume. Only their combined
        // 8% exceeds its 5% cap; traversal order puts the younger store first.
        let old_source = peer.join("old.o");
        fs::write(&old_source, b"old").unwrap();
        let old = QuarantineStore::under(&peer)
            .quarantine(
                &old_source,
                "a-old",
                4 << 30,
                Duration::from_hours(24),
                None,
            )
            .unwrap();
        let new_source = fixture.root.join("new.o");
        fs::write(&new_source, b"new").unwrap();
        let new = QuarantineStore::under(&fixture.root)
            .quarantine(
                &new_source,
                "z-new",
                4 << 30,
                Duration::from_hours(24),
                None,
            )
            .unwrap();
        let tick = fixture.tick(PressureLevel::Green, fixture.directory.path());
        let completion = QuarantineSweepContext::new(&fixture.daemon).run_inline(
            &tick,
            vec![fixture.root.clone(), peer],
            &fixture.daemon.config,
        );
        assert!(completion.attempted);
        assert_eq!(completion.held_bytes, Some(4 << 30));
        assert!(completion.recovery_incidents.is_empty());
        assert!(!old.quarantine_path.exists());
        assert_eq!(fs::read(&new.quarantine_path).unwrap(), b"new");
    }

    fn volume_platform(mounts: &[(PathBuf, u64)]) -> MockPlatform {
        MockPlatform::new(
            mounts
                .iter()
                .map(|(path, _)| MountPoint {
                    path: path.clone(),
                    device: "shared-device".into(),
                    fs_type: "mockfs".into(),
                    is_ram_backed: false,
                })
                .collect(),
            mounts
                .iter()
                .map(|(path, capacity)| {
                    (
                        path.clone(),
                        FsStats {
                            total_bytes: *capacity,
                            free_bytes: capacity * 9 / 10,
                            available_bytes: capacity * 9 / 10,
                            fs_type: "mockfs".into(),
                            mount_point: path.clone(),
                            is_readonly: false,
                        },
                    )
                })
                .collect(),
            MemoryInfo {
                total_bytes: 64 << 30,
                available_bytes: 32 << 30,
                swap_total_bytes: 8 << 30,
                swap_free_bytes: 8 << 30,
            },
            PlatformPaths::default(),
        )
        .with_temp_dirs(Vec::new())
        .with_cache_roots(Vec::new())
    }

    fn observed_task(
        fixture: &Fixture,
        ticks: &[MountTickResponse],
        roots: &[(PathBuf, Option<PathBuf>)],
    ) -> SweepTask {
        let mut sweeper = QuarantineSweeper::default();
        let policy = {
            let policy = fixture.daemon.policy_engine.lock();
            (policy.mode(), policy.transitions_total())
        };
        sweeper.observe(
            ticks,
            roots,
            &HashSet::new(),
            &fixture.daemon.config,
            policy,
            Instant::now(),
        );
        assert_eq!(sweeper.pending.len(), 1);
        sweeper.pending.pop_front().unwrap()
    }

    fn grouped_fixture() -> (Fixture, SweepTask, QuarantineRecord, QuarantineRecord) {
        let mut fixture = Fixture::new(false);
        let mount = fixture.directory.path().to_path_buf();
        let peer_mount = mount.join("peer-mount");
        let peer_root = peer_mount.join("scan");
        fs::create_dir_all(&peer_root).unwrap();
        fixture.daemon.platform = Arc::new(volume_platform(&[
            (mount.clone(), 100_000),
            (peer_mount.clone(), 100_000),
        ]));
        let mut config = fixture.daemon.config.clone();
        config.scanner.root_paths.push(peer_root.clone());
        config.scanner.quarantine_max_bytes_pct = 5;
        fixture.daemon.apply_config_reload(Ok(config));
        let older_source = peer_root.join("old.o");
        let newer_source = fixture.root.join("new.o");
        fs::write(&older_source, b"old").unwrap();
        fs::write(&newer_source, b"new").unwrap();
        let older = QuarantineStore::under(&peer_root)
            .quarantine(
                &older_source,
                "a-old",
                4_000,
                Duration::from_hours(24),
                None,
            )
            .unwrap();
        let newer = QuarantineStore::under(&fixture.root)
            .quarantine(
                &newer_source,
                "z-new",
                4_000,
                Duration::from_hours(24),
                None,
            )
            .unwrap();
        let mut ticks = vec![
            fixture.tick(PressureLevel::Green, &mount),
            fixture.tick(PressureLevel::Green, &peer_mount),
        ];
        for tick in &mut ticks {
            tick.device_id = Some(older.device_id);
        }
        let task = observed_task(
            &fixture,
            &ticks,
            &[
                (fixture.root.clone(), Some(mount)),
                (peer_root, Some(peer_mount)),
            ],
        );
        (fixture, task, older, newer)
    }

    #[test]
    fn fallback_sweeps_reach_a_missing_whole_root_without_purging_unrelated_records() {
        for mode in ["ttl", "cap", "pressure"] {
            let fixture = Fixture::new(mode == "pressure");
            let base = fixture.directory.path();
            fs::write(fixture.root.join("payload.bin"), b"retained").unwrap();
            let unrelated_source = base.join("unselected.o");
            fs::write(&unrelated_source, b"other").unwrap();
            let store = QuarantineStore::under(base);
            let unrelated = store
                .quarantine(
                    &unrelated_source,
                    "a-unrelated",
                    5,
                    Duration::from_hours(24),
                    None,
                )
                .unwrap();
            let selected = store
                .quarantine(
                    &fixture.root,
                    "b-selected",
                    8,
                    if mode == "ttl" {
                        Duration::ZERO
                    } else {
                        Duration::from_hours(24)
                    },
                    None,
                )
                .unwrap();
            assert!(!fixture.root.exists());
            let mut tick = fixture.tick(
                if mode == "pressure" {
                    PressureLevel::Critical
                } else {
                    PressureLevel::Green
                },
                base,
            );
            tick.device_id = Some(selected.device_id);
            let task = observed_task(&fixture, &[tick], &[(fixture.root.clone(), None)]);
            let result = QuarantineSweepContext::new(&fixture.daemon).run(&task, None);
            assert!(result.attempted && result.authorized_at_finish, "{mode}");
            assert_eq!(result.held_bytes, Some(5), "{mode}");
            assert!(!selected.quarantine_path.exists(), "{mode}");
            assert_eq!(
                fs::read(&unrelated.quarantine_path).unwrap(),
                b"other",
                "{mode}"
            );
        }
    }

    #[test]
    fn grouped_mount_labels_apply_one_cap_and_publish_each_store_once() {
        let (fixture, task, older, newer) = grouped_fixture();
        assert!(task.cap_complete);
        assert_eq!(task.maintenance_peers.len(), 1);
        let result = QuarantineSweepContext::new(&fixture.daemon).run(&task, None);
        assert!(result.authorized_at_finish);
        assert_eq!(result.held_bytes, Some(4_000));
        assert_eq!(
            result.peer_held_bytes,
            vec![(
                task.maintenance_peers[0].response.causing_mount.clone(),
                Some(0),
            )]
        );
        assert!(!older.quarantine_path.exists());
        assert_eq!(fs::read(&newer.quarantine_path).unwrap(), b"new");
    }

    #[test]
    fn grouped_capacity_mismatch_or_resize_retains_unexpired_payloads() {
        for resized in [false, true] {
            let (mut fixture, task, older, newer) = grouped_fixture();
            let mount = task.mount().to_path_buf();
            let peer = task.maintenance_peers[0].response.causing_mount.clone();
            if !resized {
                fixture.daemon.platform = Arc::new(volume_platform(&[
                    (mount.clone(), 100_000),
                    (peer.clone(), 200_000),
                ]));
            }
            let mut context = QuarantineSweepContext::new(&fixture.daemon);
            let prepared = context.prepare_stores(&task, None);
            assert_eq!(prepared.cap_bytes.is_some(), resized);
            if resized {
                context.platform = Arc::new(volume_platform(&[
                    (mount, 200_000),
                    (peer.clone(), 200_000),
                ]));
            }
            let now = SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let result = context.run_maintenance(&task, &prepared, None, now, true);
            assert_eq!(result.held_bytes, Some(4_000));
            assert_eq!(result.peer_held_bytes, vec![(peer, Some(4_000))]);
            assert!(older.quarantine_path.exists());
            assert!(newer.quarantine_path.exists());
        }
    }

    #[test]
    fn grouped_maintenance_keeps_a_peers_policy_without_starving_an_allowed_store() {
        let (mut fixture, mut task, older, newer) = grouped_fixture();
        let mut config = fixture.daemon.config.clone();
        config.behavior = peer_behavior(PressureLevel::Yellow, CleanupAction::IdentifyOnly);
        fixture.daemon.apply_config_reload(Ok(config));
        // Each tick publishes the reloaded table before any sweep runs.
        fixture.daemon.update_behavior_mode(
            MemoryPressureLevel::Normal,
            PressureLevel::Green,
            "startup",
            Duration::ZERO,
        );
        task.maintenance_peers[0].response.level = PressureLevel::Yellow;
        task.maintenance_peers[0].filesystem_response.level = PressureLevel::Yellow;
        let context = QuarantineSweepContext::new(&fixture.daemon);
        task.policy_transitions = context.admitted_policy_transitions;
        let result = context.run(&task, None);
        assert_eq!(result.held_bytes, Some(0));
        assert_eq!(
            result.peer_held_bytes,
            vec![(
                task.maintenance_peers[0].response.causing_mount.clone(),
                Some(4_000),
            )]
        );
        assert_eq!(fs::read(&older.quarantine_path).unwrap(), b"old");
        assert!(!newer.quarantine_path.exists());
    }

    #[test]
    fn pressure_drain_does_not_report_damaged_retention_as_empty() {
        let fixture = Fixture::new(true);
        let damaged = fixture.hold("damaged", "RustTarget", Duration::from_hours(24));
        let healthy = fixture.hold("healthy", "RustTarget", Duration::from_hours(24));
        let store = QuarantineStore::under(&fixture.root);
        fs::write(store.root().join("damaged.json"), b"{broken").unwrap();

        let completion = fixture.sweep(true);
        assert!(completion.attempted);
        assert_eq!(completion.held_bytes, None);
        assert!(completion.recovery_incidents.is_empty());
        assert!(!healthy.quarantine_path.exists());
        assert_eq!(
            fs::read(damaged.quarantine_path.join("payload.bin")).unwrap(),
            b"retained"
        );
        assert!(store.stuck_entries().unwrap().is_empty());
    }

    #[test]
    fn quarantine_native_failures_hold_mutation_before_monitor_delivery_and_retry_after_recovery() {
        use crate::scanner::quarantine::with_purge_sync_error;

        for mode in ["pressure", "ttl", "cap"] {
            for errno in [libc::ENOSPC, libc::EROFS] {
                let pressured = mode == "pressure";
                let fixture = Fixture::new(pressured);
                let first = fixture.hold(
                    "a",
                    "RustTarget",
                    if mode == "ttl" {
                        Duration::ZERO
                    } else {
                        Duration::from_hours(24)
                    },
                );
                let second = fixture.hold("b", "GoCache", Duration::from_hours(24));
                let started = Instant::now();
                let completion = with_purge_sync_error(&first.quarantine_path, errno, || {
                    fixture.sweep(pressured)
                });
                assert!(completion.attempted, "{mode}: {errno}");
                assert_eq!(completion.held_bytes, None);
                assert_eq!(completion.recovery_incidents.len(), 1);
                let incident = &completion.recovery_incidents[0];
                assert_eq!(incident.path, first.quarantine_path);
                assert_eq!(incident.device_id, Some(first.device_id));
                assert!(incident.failed_at >= started && incident.failed_at <= Instant::now());
                let executor = &fixture.daemon.shared_executor_config;
                assert!(
                    executor
                        .authorize_recovery_path(&first.original_path, Some(first.device_id))
                        .is_err(),
                    "mutation must stop before any monitor receipt: {mode}: {errno}"
                );
                assert!(!executor.recovery_holds.blocks(
                    Path::new("/unrelated"),
                    Some(first.device_id.wrapping_add(1)),
                ));
                for record in [&first, &second] {
                    assert_eq!(
                        fs::read(record.quarantine_path.join("payload.bin")).unwrap(),
                        b"retained"
                    );
                }
                let store = QuarantineStore::under(&fixture.root);
                assert!(store.stuck_entries().unwrap().is_empty());

                // The normal successful write-probe generation clears this
                // failure. A fresh sweep can use these artifacts immediately.
                let generation = executor.recovery_holds.generation(first.device_id);
                assert!(executor.recovery_holds.release(generation));
                assert!(
                    executor
                        .authorize_recovery_path(&first.original_path, Some(first.device_id))
                        .is_ok()
                );
                let resumed = fixture.sweep(pressured);
                assert!(resumed.recovery_incidents.is_empty());
                assert_eq!(resumed.held_bytes, Some(0));
                assert!(store.records().unwrap().is_empty());
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cancelled_quarantine_completion_retains_incident_without_rearming_a_cleared_generation() {
        use crate::scanner::quarantine::with_purge_sync_error;

        let mut fixture = Fixture::new(true);
        let record = fixture.hold("held", "RustTarget", Duration::from_hours(24));
        let context = QuarantineSweepContext::new(&fixture.daemon);
        let now = Instant::now();
        let task = SweepTask {
            tick: fixture.tick(PressureLevel::Critical, fixture.directory.path()),
            maintenance_peers: Vec::new(),
            roots: vec![fixture.root.clone()],
            cap_pct: 0,
            cap_complete: true,
            allow_mutation: true,
            observed_at: now,
            first_root: 0,
            policy_transitions: context.admitted_policy_transitions,
        };
        let lease = SweepLease {
            generation: Arc::clone(&fixture.daemon.quarantine_sweeper.generation),
            admitted_generation: fixture
                .daemon
                .quarantine_sweeper
                .generation
                .load(Ordering::Acquire),
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: now + Duration::from_secs(30),
        };
        let worker_task = task.clone();
        let worker_lease = lease.clone();
        let payload = record.quarantine_path.clone();
        let (ready_tx, ready_rx) = bounded(1);
        let (finish_tx, finish_rx) = bounded(1);
        let worker = thread::spawn(move || {
            let result = with_purge_sync_error(&payload, libc::ENOSPC, || {
                context.run(&worker_task, Some(&worker_lease))
            });
            ready_tx.send(result.recovery_incidents[0].clone()).unwrap();
            finish_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            result
        });
        fixture
            .daemon
            .shared_executor_config
            .quarantine_first
            .install(vec![fixture.directory.path().to_path_buf()], lease.clone());
        fixture.daemon.quarantine_sweeper.running = Some(RunningSweep {
            task,
            lease,
            worker,
        });
        let reported = ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(reported.device_id, Some(record.device_id));
        assert!(
            fixture
                .daemon
                .shared_executor_config
                .recovery_holds
                .device_is_held(record.device_id)
        );
        fixture.daemon.quarantine_sweeper.cancel();
        let generation = fixture
            .daemon
            .shared_executor_config
            .recovery_holds
            .generation(record.device_id);
        assert!(
            fixture
                .daemon
                .shared_executor_config
                .recovery_holds
                .release(generation)
        );
        finish_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fixture.daemon.quarantine_sweeper.finished() {
            assert!(
                Instant::now() < deadline,
                "quarantine worker did not finish"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let mut completion = fixture
            .daemon
            .quarantine_sweeper
            .poll(
                &fixture.daemon.shared_executor_config.quarantine_first,
                Instant::now(),
            )
            .unwrap();
        assert_eq!(completion.held_bytes, None);
        assert!(completion.attempted);
        assert_eq!(completion.recovery_incidents, [reported]);
        // The failure timestamp remains the original one through cancellation
        // and delayed delivery. A later successful probe is not undone.
        assert!(
            fixture
                .daemon
                .admit_recovery_incidents(&mut completion.recovery_incidents)
        );
        assert!(completion.recovery_incidents.is_empty());
        assert!(fixture.daemon.pending_recovery_incidents.is_empty());
        assert!(fixture.daemon.pending_recovery.is_empty());
        assert!(
            !fixture
                .daemon
                .shared_executor_config
                .recovery_holds
                .device_is_held(record.device_id)
        );
        assert_eq!(
            fs::read(record.quarantine_path.join("payload.bin")).unwrap(),
            b"retained"
        );
    }

    fn peer_behavior(level: PressureLevel, cleanup: CleanupAction) -> BehaviorConfig {
        let mut config = BehaviorConfig {
            preset: BehaviorPreset::Custom,
            memory_never_reduces_cleanup: false,
            ..BehaviorConfig::default()
        };
        let key = match level {
            PressureLevel::Green => "normal_green",
            PressureLevel::Yellow => "normal_yellow",
            PressureLevel::Orange => "normal_orange",
            _ => panic!("fixture uses only Green, Yellow and Orange peers"),
        };
        let mode = BehaviorDispatchTable::default().mode_for(MemoryPressureLevel::Normal, level);
        config.cells.insert(
            key.into(),
            BehaviorCellConfig {
                scan: mode.scan_aggressiveness,
                cleanup,
                ballast: mode.ballast_action,
                notify: mode.notification_priority,
            },
        );
        config
    }

    fn resource_platform(root: &Path, ram: bool) -> MockPlatform {
        let fs_type = if ram { "tmpfs" } else { "mockfs" };
        MockPlatform::new(
            vec![MountPoint {
                path: root.to_path_buf(),
                device: "mock-resource".into(),
                fs_type: fs_type.into(),
                is_ram_backed: ram,
            }],
            HashMap::from([(
                root.to_path_buf(),
                FsStats {
                    total_bytes: 100_000,
                    free_bytes: 90_000,
                    available_bytes: 90_000,
                    fs_type: fs_type.into(),
                    mount_point: root.to_path_buf(),
                    is_readonly: false,
                },
            )]),
            MemoryInfo {
                total_bytes: 64_000,
                available_bytes: 32_000,
                swap_total_bytes: 8_000,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        )
        .with_inode_stats(HashMap::from([(
            root.to_path_buf(),
            InodeStats {
                total: 10_000,
                free: 100,
                available: 100,
            },
        )]))
    }

    #[test]
    fn quarantine_sweeps_respect_each_mounts_behavior_cell() {
        for mode in ["pressure", "ttl", "cap"] {
            for cleanup in [CleanupAction::None, CleanupAction::IdentifyOnly] {
                let pressured = mode == "pressure";
                let level = if pressured {
                    PressureLevel::Orange
                } else {
                    PressureLevel::Green
                };
                let mut fixture =
                    Fixture::with_available(if pressured { 12 << 30 } else { 90 << 30 });
                let ttl = if mode == "ttl" {
                    Duration::ZERO
                } else {
                    Duration::from_hours(24)
                };
                let record = fixture.hold("held", "RustTarget", ttl);
                let mut config = fixture.daemon.config.clone();
                config.behavior = peer_behavior(level, cleanup);
                fixture.daemon.apply_config_reload(Ok(config));
                fixture.daemon.update_behavior_mode(
                    MemoryPressureLevel::Normal,
                    PressureLevel::Critical,
                    "startup",
                    Duration::ZERO,
                );
                let global_mode = fixture.daemon.behavior_state.mode;
                assert_eq!(
                    global_mode.cleanup_action,
                    CleanupAction::AnyDefiniteCandidate
                );
                assert_eq!(
                    fixture.daemon.shared_executor_config.min_certainty(),
                    ArtifactCertainty::Unclear
                );

                let completion = fixture.sweep_at(level);
                assert!(completion.attempted);
                assert_eq!(completion.held_bytes, Some(8), "{mode}: {cleanup:?}");
                assert_eq!(
                    fs::read(record.quarantine_path.join("payload.bin")).unwrap(),
                    b"retained"
                );
                let store = QuarantineStore::under(&fixture.root);
                assert_eq!(store.record("held").unwrap(), Some(record));
                assert!(store.stuck_entries().unwrap().is_empty());
                let restored = store.restore("held", false).unwrap();
                assert_eq!(
                    fs::read(restored.restored_to.join("payload.bin")).unwrap(),
                    b"retained"
                );

                // An allowed peer still honors TTL/cap and the original quarantine
                // decision, including a legacy manifest without scoring evidence.
                let mut config = fixture.daemon.config.clone();
                config.behavior = BehaviorConfig::default();
                fixture.daemon.apply_config_reload(Ok(config));
                assert_eq!(fixture.daemon.behavior_state.mode, global_mode);
                let legacy = fixture.hold_legacy("legacy", ttl);
                assert_eq!(fixture.sweep_at(level).held_bytes, Some(0));
                assert!(!legacy.quarantine_path.exists());
                assert!(store.record("legacy").unwrap().is_none());
                assert!(store.stuck_entries().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn quarantine_purges_renew_peer_behavior_after_manifest_admission() {
        for mode in ["pressure", "ttl", "cap"] {
            for cleanup in [CleanupAction::None, CleanupAction::IdentifyOnly] {
                let pressured = mode == "pressure";
                let level = if pressured {
                    PressureLevel::Orange
                } else {
                    PressureLevel::Green
                };
                let mut fixture =
                    Fixture::with_available(if pressured { 12 << 30 } else { 90 << 30 });
                let ttl = if mode == "ttl" {
                    Duration::ZERO
                } else {
                    Duration::from_hours(24)
                };
                let record = fixture.hold("late", "RustTarget", ttl);
                let store = QuarantineStore::under(&fixture.root);
                fixture.daemon.update_behavior_mode(
                    MemoryPressureLevel::Normal,
                    PressureLevel::Critical,
                    "startup",
                    Duration::ZERO,
                );
                let global_mode = fixture.daemon.behavior_state.mode;
                let context = QuarantineSweepContext::new(&fixture.daemon);
                let tick = fixture.tick(level, fixture.directory.path());
                let mut calls = 0usize;
                let gate = |record: &QuarantineRecord| {
                    calls += 1;
                    if calls == 2 {
                        // First admission succeeded. Reload the peer cell after
                        // durable purge intent, before the first payload unlink.
                        let mut config = fixture.daemon.config.clone();
                        config.behavior = peer_behavior(level, cleanup);
                        fixture.daemon.apply_config_reload(Ok(config));
                        assert_eq!(fixture.daemon.behavior_state.mode, global_mode);
                        assert_eq!(
                            fixture.daemon.shared_executor_config.min_certainty(),
                            ArtifactCertainty::Unclear
                        );
                    }
                    if pressured {
                        context
                            .authorize_pressure(&tick, &store, record, ActiveMode::Enforce)
                            .is_ok()
                    } else {
                        context
                            .authorize_maintenance(
                                fixture.directory.path(),
                                store.root(),
                                level,
                                ActiveMode::Enforce,
                            )
                            .is_ok()
                    }
                };
                let now = if mode == "ttl" {
                    record.expires_at
                } else {
                    record.quarantined_at
                };
                let swept = if pressured {
                    store.sweep_with_pressure_gate(now, QuarantineSweepMode::Pressure, gate)
                } else {
                    store.sweep_with_gates(
                        now,
                        QuarantineSweepMode::Maintenance { cap_bytes: Some(0) },
                        |_| panic!("maintenance cannot borrow resource selection"),
                        |_| panic!("maintenance cannot borrow pressure authority"),
                        gate,
                    )
                }
                .unwrap();
                assert_eq!(calls, 2, "{mode}: {cleanup:?}");
                assert_eq!(swept.drained.counts(), (0, 0));
                assert_eq!(swept.held_bytes, 8);
                assert_eq!(swept.drained.deferred_entries, 1);
                assert!(swept.drained.completed.is_empty());
                assert!(swept.drained.failures.is_empty());
                assert!(!swept.drained.budget_exhausted);
                assert!(store.stuck_entries().unwrap().is_empty());
                assert_eq!(
                    fs::read(record.quarantine_path.join("payload.bin")).unwrap(),
                    b"retained"
                );
                let restored = store.restore("late", false).unwrap();
                assert_eq!(
                    fs::read(restored.restored_to.join("payload.bin")).unwrap(),
                    b"retained"
                );
            }
        }
    }

    #[test]
    fn quarantine_resource_relief_retains_its_own_authority_and_allowance() {
        for ram in [false, true] {
            for cleanup in [CleanupAction::None, CleanupAction::IdentifyOnly] {
                let mut fixture = Fixture::new(false);
                let legacy = fixture.hold_legacy("a-legacy", Duration::from_hours(24));
                let approved = fixture.hold("b-approved", "RustTarget", Duration::from_hours(24));
                fixture.daemon.platform = Arc::new(resource_platform(&fixture.root, ram));
                let table = BehaviorDispatchTable::from_config(&peer_behavior(
                    PressureLevel::Orange,
                    cleanup,
                ))
                .unwrap();
                fixture.daemon.shared_executor_config.set_behavior_policy(
                    &table,
                    MemoryPressureLevel::Normal,
                    PressureLevel::Critical,
                );
                assert_eq!(
                    fixture
                        .daemon
                        .shared_executor_config
                        .dispatch_certainty_for(PressureLevel::Orange, false, false,),
                    Err(SkipReason::PolicyChanged),
                );
                let mut tick = fixture.tick(PressureLevel::Orange, &fixture.root);
                tick.filesystem_response.level = PressureLevel::Green;
                if ram {
                    tick.ram_reclaim = Some(RamReclaimRequest::new(
                        fixture.root.clone(),
                        approved.device_id,
                        8,
                        std::slice::from_ref(&fixture.root),
                    ));
                } else {
                    let mut policy = fixture
                        .daemon
                        .shared_executor_config
                        .inode_pressure
                        .read()
                        .clone();
                    policy.enabled = true;
                    *fixture.daemon.shared_executor_config.inode_pressure.write() = policy.clone();
                    tick.inode_reclaim = Some(InodeReclaimRequest::new(
                        fixture.root.clone(),
                        approved.device_id,
                        10_000,
                        2_000,
                        1,
                        &policy,
                        std::slice::from_ref(&fixture.root),
                    ));
                }
                let completion = QuarantineSweepContext::new(&fixture.daemon).run_inline(
                    &tick,
                    vec![fixture.root.clone()],
                    &fixture.daemon.config,
                );
                assert!(completion.attempted);
                assert_eq!(completion.held_bytes, Some(8), "ram={ram}: {cleanup:?}");
                assert!(!approved.quarantine_path.exists());
                assert_eq!(fs::read(&legacy.quarantine_path).unwrap(), b"retained");
                let store = QuarantineStore::under(&fixture.root);
                assert_eq!(store.record("a-legacy").unwrap(), Some(legacy));
                assert!(store.record("b-approved").unwrap().is_none());
                assert!(store.stuck_entries().unwrap().is_empty());
                if let Some(relief) = &tick.ram_reclaim {
                    assert_eq!(relief.remaining_bytes(), 0);
                }
                if let Some(relief) = &tick.inode_reclaim {
                    assert_eq!(relief.remaining_artifacts(), 0);
                }
                let restored = store.restore("a-legacy", false).unwrap();
                assert_eq!(fs::read(restored.restored_to).unwrap(), b"retained");
            }
        }
    }

    #[test]
    fn ordinary_quarantine_sweeps_keep_newly_protected_records_and_purge_eligible_siblings() {
        for mode in ["pressure", "ttl", "cap"] {
            for restriction in [
                "protected",
                "protected-descendant",
                "protected-glob-descendant",
                "excluded",
                "excluded-descendant",
                "marker",
                "suspended",
            ] {
                let pressured = mode == "pressure";
                let mut fixture = Fixture::new(pressured);
                let ttl = if mode == "ttl" {
                    Duration::ZERO
                } else {
                    Duration::from_hours(24)
                };
                let kept = fixture.hold("a", "RustTarget", ttl);
                let eligible = fixture.hold("b", "GoCache", ttl);
                let mut updated = fixture.daemon.config.clone();
                match restriction {
                    "protected" => updated
                        .scanner
                        .protected_paths
                        .push(kept.original_path.parent().unwrap().display().to_string()),
                    "protected-descendant" => updated
                        .scanner
                        .protected_paths
                        .push(kept.original_path.join("keep").display().to_string()),
                    "protected-glob-descendant" => updated
                        .scanner
                        .protected_paths
                        .push(format!("{}/keep/**", kept.original_path.display())),
                    "excluded" => updated
                        .scanner
                        .excluded_paths
                        .push(kept.original_path.clone()),
                    "excluded-descendant" => updated
                        .scanner
                        .excluded_paths
                        .push(kept.original_path.join("keep")),
                    "marker" => fs::write(
                        kept.original_path.parent().unwrap().join(".sbh-protect"),
                        b"",
                    )
                    .unwrap(),
                    "suspended" => {
                        let mut calibrator = fixture.daemon.regret.calibrator.lock();
                        for _ in 0..10 {
                            calibrator.record(
                                "RustTarget",
                                ArtifactCertainty::Definite,
                                Outcome::Regret,
                                Instant::now(),
                            );
                        }
                        assert!(calibrator.suspended("RustTarget", Instant::now()));
                        drop(calibrator);
                    }
                    _ => unreachable!(),
                }
                fixture.daemon.apply_config_reload(Ok(updated));
                let completion = fixture.sweep(pressured);
                assert!(completion.attempted, "{mode}: {restriction}");
                assert_eq!(completion.held_bytes, Some(8), "{mode}: {restriction}");
                assert_eq!(
                    fs::read(kept.quarantine_path.join("payload.bin")).unwrap(),
                    b"retained"
                );
                assert!(!eligible.quarantine_path.exists(), "{mode}: {restriction}");
                let store = QuarantineStore::under(&fixture.root);
                assert_eq!(store.record("a").unwrap(), Some(kept));
                assert!(store.record("b").unwrap().is_none());
                let held = store.inspect_stuck_entries().unwrap();
                assert_eq!(held.len(), 1, "{mode}: {restriction}");
                let expected = match restriction {
                    "marker" => PolicyHold::Marker,
                    "suspended" => PolicyHold::CategorySuspended,
                    "excluded" | "excluded-descendant" => PolicyHold::Excluded,
                    _ => PolicyHold::Protected,
                };
                assert_eq!(held[0].policy_hold, Some(expected), "{mode}: {restriction}");
                assert_eq!((held[0].failures, held[0].retry_failures), (0, 0));
                assert!(held[0].needs_operator());
                assert_eq!(held[0].next_retry_at(), None);
            }
        }
    }

    #[test]
    fn target_only_quarantine_renews_exact_root_and_reports_legacy_policy_holds() {
        use crate::scanner::deletion::{DeletionConfig, DeletionExecutor, DeletionMode};
        use crate::scanner::patterns::ArtifactCategory;
        use std::os::unix::fs::MetadataExt;

        for pressured in [false, true] {
            let mut fixture = Fixture::new(pressured);
            fs::create_dir_all(&fixture.root).unwrap();
            let root = fs::canonicalize(&fixture.root).unwrap();
            let parent = root.join("dsr-build-root");
            let target = parent.join("dsr-source-1/cargo-target");
            fs::create_dir_all(target.join("debug")).unwrap();
            fs::write(target.join("debug/a.o"), b"retained").unwrap();
            fs::write(
                target.join("CACHEDIR.TAG"),
                b"Signature: 8a477f597d28d172789f06886806bc55\n",
            )
            .unwrap();
            assert!(crate::daemon::target_tier::still_pure(&target));
            let mut config = fixture.daemon.config.clone();
            config.scanner.target_only_roots = vec![root.clone()];
            fixture.daemon.apply_config_reload(Ok(config.clone()));
            let mut candidate = super::super::tests::test_candidate(target.to_str().unwrap(), 3.0);
            candidate.classification.category = ArtifactCategory::CacheDir;
            candidate.identity =
                Some(crate::scanner::walker::identity_for_path(&target, false).unwrap());
            candidate.size_bytes = 8;
            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: false,
                    require_identity: true,
                    mode: DeletionMode::Quarantine,
                    quarantine_roots: vec![fixture.root.clone()],
                    quarantine_ttl: Duration::ZERO,
                    ..Default::default()
                },
                None,
            )
            .with_target_only_root(Some(root.clone()));
            let report = executor.execute(&executor.plan(vec![candidate]), None);
            assert_eq!(
                report.items_quarantined, 1,
                "{:?}",
                report.skipped_by_reason
            );
            let store = QuarantineStore::under(&fixture.root);
            let record = store.records().unwrap().pop().unwrap();
            assert_eq!(
                record.decision.as_ref().unwrap()["target_only_root"],
                root.to_str().unwrap()
            );
            let sidecar = store.root().join(format!("{}.stuck", record.decision_id));
            let legacy = serde_json::json!({
                "decision_id": record.decision_id, "path": record.quarantine_path,
                "failures": 143_806, "first_failed_at": 1, "last_failed_at": 2,
                "last_error": "quarantine payload identity changed"
            });
            fs::write(&sidecar, legacy.to_string()).unwrap();
            config.scanner.excluded_paths = vec![root.clone()];
            config.scanner.dry_run = true;
            fixture.daemon.apply_config_reload(Ok(config.clone()));
            fs::write(parent.join(".sbh-protect"), b"").unwrap();
            fixture.sweep(pressured);
            assert_eq!(fs::read_to_string(&sidecar).unwrap(), legacy.to_string());

            config.scanner.dry_run = false;
            fixture.daemon.apply_config_reload(Ok(config.clone()));
            assert_eq!(fixture.sweep(pressured).held_bytes, Some(8));
            let held = store.inspect_stuck_entries().unwrap().pop().unwrap();
            assert_eq!(held.policy_hold, Some(PolicyHold::Marker));
            assert!(held.reason().contains(".sbh-protect"));
            assert_eq!((held.failures, held.retry_failures), (143_806, 0));
            assert!(held.needs_operator());
            assert_eq!(held.next_retry_at(), None);
            let inode = fs::metadata(&sidecar).unwrap().ino();
            fixture.sweep(pressured);
            assert_eq!(fs::metadata(&sidecar).unwrap().ino(), inode);

            // The original parents have gone. Removing tier consent leaves
            // only the exclusion, and invalidates an already admitted sweep.
            fs::rename(&parent, root.join("archived")).unwrap();
            let admitted = QuarantineSweepContext::new(&fixture.daemon);
            config.scanner.target_only_roots.clear();
            fixture.daemon.apply_config_reload(Ok(config.clone()));
            assert!(!admitted.current(None));
            assert_eq!(fixture.sweep(pressured).held_bytes, Some(8));
            assert_eq!(
                store.inspect_stuck_entries().unwrap()[0].policy_hold,
                Some(PolicyHold::Excluded)
            );
            assert_eq!(
                fs::read(record.quarantine_path.join("debug/a.o")).unwrap(),
                b"retained"
            );
            config.scanner.target_only_roots = vec![root];
            fixture.daemon.apply_config_reload(Ok(config));
            assert_eq!(fixture.sweep(pressured).held_bytes, Some(0));
            assert!(!sidecar.exists());
            assert!(!record.quarantine_path.exists());
            assert!(store.records().unwrap().is_empty());
        }
    }

    #[test]
    fn quarantine_target_exception_requires_tier_evidence_and_keeps_narrower_exclusions() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new(false);
        let mut record = fixture.hold("a", "CacheDir", Duration::ZERO);
        let root = fs::canonicalize(&fixture.root).unwrap();
        let mut scanner = fixture.daemon.config.scanner.clone();
        scanner.target_only_roots = vec![root.clone()];
        scanner.excluded_paths = vec![root.clone()];
        let excluded = Err(PolicyHold::Excluded);
        // A legacy or ordinary cache has no target-only evidence.
        assert_eq!(authorize_original_path(&record, &scanner, true), excluded);
        record.original_path = root.join("a/target");
        record.decision.as_mut().unwrap()["target_only_root"] = serde_json::json!(root);
        assert_eq!(authorize_original_path(&record, &scanner, true), Ok(()));
        assert_eq!(authorize_original_path(&record, &scanner, false), excluded);
        for extra in [
            root.parent().unwrap().to_path_buf(),
            root.join("a"),
            root.join("a/target/keep"),
        ] {
            scanner.excluded_paths.push(extra);
            assert_eq!(authorize_original_path(&record, &scanner, true), excluded);
            scanner.excluded_paths.pop();
        }
        scanner.protected_paths.push(root.display().to_string());
        assert_eq!(
            authorize_original_path(&record, &scanner, true),
            Err(PolicyHold::Protected)
        );
        scanner.protected_paths.clear();
        for (category, certainty) in [("GoCache", "Definite"), ("RustTarget", "Probable")] {
            let mut weak = record.clone();
            let decision = weak.decision.as_mut().unwrap();
            decision["category"] = serde_json::json!(category);
            decision["certainty"] = serde_json::json!(certainty);
            assert_eq!(authorize_original_path(&weak, &scanner, true), excluded);
        }
        // The current spelling escapes the original root through a rebuilt parent.
        fs::rename(root.join("a"), root.join("retired")).unwrap();
        symlink(fixture.directory.path(), root.join("a")).unwrap();
        assert_eq!(authorize_original_path(&record, &scanner, true), excluded);
    }

    #[test]
    fn quarantine_protection_renews_config_aliases_without_a_discovery_cache_delay() {
        use std::os::unix::fs::symlink;

        let fixture = Fixture::new(true);
        let kept = fixture.hold("a", "RustTarget", Duration::from_hours(24));
        let outside = fixture.directory.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let alias = fixture.directory.path().join("protected-alias");
        symlink(&outside, &alias).unwrap();
        let mut scanner = fixture.daemon.config.scanner.clone();
        scanner.protected_paths = vec![format!("{}/target/keep/**", alias.display())];
        assert_eq!(authorize_original_path(&kept, &scanner, true), Ok(()));
        let _ = crate::core::paths::resolve_absolute_path(&alias);
        fs::rename(&alias, fixture.directory.path().join("old-alias")).unwrap();
        symlink(kept.original_path.parent().unwrap(), &alias).unwrap();
        assert_eq!(
            authorize_original_path(&kept, &scanner, true),
            Err(PolicyHold::Protected)
        );
        assert_eq!(
            fs::read(kept.quarantine_path.join("payload.bin")).unwrap(),
            b"retained"
        );
    }

    #[test]
    fn rebuilt_original_files_and_missing_original_parents_do_not_block_eligible_records() {
        let fixture = Fixture::new(true);
        let rebuilt = fixture.hold("a", "RustTarget", Duration::from_hours(24));
        fs::write(&rebuilt.original_path, b"new artifact").unwrap();
        assert_eq!(
            authorize_original_path(&rebuilt, &fixture.daemon.config.scanner, true),
            Ok(())
        );
        assert_eq!(fixture.sweep(true).held_bytes, Some(0));
        assert!(!rebuilt.quarantine_path.exists());
        assert_eq!(fs::read(&rebuilt.original_path).unwrap(), b"new artifact");

        let missing = fixture.hold("b", "RustTarget", Duration::from_hours(24));
        fs::rename(
            missing.original_path.parent().unwrap(),
            fixture.root.join("retired-parent"),
        )
        .unwrap();
        assert_eq!(
            authorize_original_path(&missing, &fixture.daemon.config.scanner, true),
            Ok(())
        );
        assert_eq!(fixture.sweep(true).held_bytes, Some(0));
        assert!(!missing.quarantine_path.exists());
    }

    type SchedulerFixture = (
        Fixture,
        Vec<MountTickResponse>,
        Vec<(PathBuf, Option<PathBuf>)>,
        Config,
    );

    fn scheduler_fixture() -> SchedulerFixture {
        let fixture = Fixture::new(false);
        let device = crate::scanner::walker::device_id(&fs::metadata(&fixture.root).unwrap());
        let mut ticks = Vec::new();
        let mut roots = Vec::new();
        for name in ["a-mount", "b-mount"] {
            let mount = fixture.directory.path().join(name);
            let root = mount.join("scan");
            fs::create_dir_all(&root).unwrap();
            let mut tick = fixture.tick(PressureLevel::Green, &mount);
            tick.device_id = Some(device);
            ticks.push(tick);
            roots.push((root, Some(mount)));
        }
        let mut config = fixture.daemon.config.clone();
        config.scanner.cross_devices = false;
        config.scanner.root_paths = roots.iter().map(|(root, _)| root.clone()).collect();
        (fixture, ticks, roots, config)
    }

    #[test]
    fn maintenance_scheduler_groups_native_device_labels_and_keeps_missing_root_hints() {
        let (fixture, mut ticks, mut roots, mut config) = scheduler_fixture();
        let device = ticks[0].device_id.unwrap();
        ticks[1].response.level = PressureLevel::Yellow;
        let absent = fixture.directory.path().join("moved-whole-root");
        roots.push((absent.clone(), None));
        config.scanner.root_paths.push(absent.clone());
        let unrelated = fixture.directory.path().join("other-device");
        let unrelated_root = unrelated.join("scan");
        let mut other = fixture.tick(PressureLevel::Green, &unrelated);
        other.device_id = Some(device.wrapping_add(1));
        ticks.push(other);
        roots.push((unrelated_root.clone(), Some(unrelated)));
        config.scanner.root_paths.push(unrelated_root.clone());
        let mut sweeper = QuarantineSweeper::default();
        let now = Instant::now();
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            now,
        );
        assert_eq!(sweeper.pending.len(), 2);
        let group = sweeper.pending.front().unwrap();
        assert_eq!(group.key(), SweepKey::MaintenanceDevice(device));
        assert_eq!(group.mount(), ticks[0].response.causing_mount);
        assert_eq!(group.maintenance_peers.len(), 1);
        assert_eq!(
            group.maintenance_peers[0].response.level,
            PressureLevel::Yellow
        );
        assert!(
            group.cap_complete,
            "the worker can prove a moved root's fallback store"
        );
        assert!(group.roots.contains(&absent));
        assert!(!group.roots.contains(&unrelated_root));
        let order: Vec<_> = sweeper.pending.iter().map(SweepTask::key).collect();

        ticks.reverse();
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            now,
        );
        assert_eq!(
            sweeper
                .pending
                .iter()
                .map(SweepTask::key)
                .collect::<Vec<_>>(),
            order
        );
        assert_eq!(sweeper.pending.front().unwrap().roots.len(), 3);

        // A sampled root whose owner stopped responding may hide a same-device
        // store. Keep the discovery hint, while withholding cap-only removal.
        roots.last_mut().unwrap().1 = Some(fixture.directory.path().join("unobserved-mount"));
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            now,
        );
        let group = sweeper
            .pending
            .iter()
            .find(|task| task.key() == order[0])
            .unwrap();
        assert!(!group.cap_complete);
        assert!(group.roots.contains(&unrelated_root));
    }

    #[test]
    fn maintenance_scheduler_never_groups_pressure_or_resource_allowances() {
        let (fixture, mut ticks, mut roots, mut config) = scheduler_fixture();
        let device = ticks[0].device_id.unwrap();
        for kind in ["disk", "ram", "inode"] {
            let mount = fixture.directory.path().join(kind);
            let root = mount.join("scan");
            fs::create_dir_all(&root).unwrap();
            let mut tick = fixture.tick(PressureLevel::Orange, &mount);
            tick.device_id = Some(device);
            if kind == "ram" {
                tick.ram_reclaim = Some(RamReclaimRequest::new(
                    mount.clone(),
                    device,
                    64,
                    std::slice::from_ref(&root),
                ));
            } else if kind == "inode" {
                let mut policy = config.pressure.inodes.clone();
                policy.enabled = true;
                tick.inode_reclaim = Some(InodeReclaimRequest::new(
                    mount.clone(),
                    device,
                    10_000,
                    2_000,
                    3,
                    &policy,
                    std::slice::from_ref(&root),
                ));
            }
            ticks.push(tick);
            config.scanner.root_paths.push(root.clone());
            roots.push((root, Some(mount)));
        }
        let mut sweeper = QuarantineSweeper::default();
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            Instant::now(),
        );
        assert_eq!(sweeper.pending.len(), 4);
        let maintenance = sweeper
            .pending
            .iter()
            .find(|task| task.key() == SweepKey::MaintenanceDevice(device))
            .unwrap();
        assert_eq!(maintenance.maintenance_peers.len(), 1);
        assert!(
            !maintenance.cap_complete,
            "separate pressure stores are not a complete cap view"
        );
        for tick in &ticks[2..] {
            let task = sweeper
                .pending
                .iter()
                .find(|task| task.mount() == tick.response.causing_mount)
                .unwrap();
            assert_eq!(
                task.key(),
                SweepKey::Mount(tick.response.causing_mount.clone())
            );
            assert!(task.maintenance_peers.is_empty());
            assert_eq!(task.roots.len(), 1);
            assert!(!task.cap_complete);
            if let Some(relief) = &task.tick.ram_reclaim {
                assert_eq!(relief.remaining_bytes(), 64);
            }
            if let Some(relief) = &task.tick.inode_reclaim {
                assert_eq!(relief.remaining_artifacts(), 3);
            }
            assert!(!sweeper.resource_scan_waits(&tick.response.causing_mount));
        }

        // Byte-pressure passes need native discovery of a configured ancestor
        // across devices too. A bounded RAM/inode pass cannot borrow it.
        config.scanner.cross_devices = true;
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            Instant::now(),
        );
        for tick in &ticks[2..] {
            let task = sweeper
                .pending
                .iter()
                .find(|task| task.mount() == tick.response.causing_mount)
                .unwrap();
            assert_eq!(
                task.roots.len(),
                if task.resource_scoped() {
                    1
                } else {
                    roots.len()
                }
            );
        }
    }

    #[test]
    fn a_cancelled_sweep_that_hangs_gives_its_slot_and_its_mounts_back() {
        let (_fixture, ticks, roots, config) = scheduler_fixture();
        let mut sweeper = QuarantineSweeper::default();
        let mut lost = LostWorkers::default();
        let now = Instant::now();
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            now,
        );
        let task = sweeper.pending.pop_front().unwrap();
        let mount = task.mount().to_path_buf();
        let lease = SweepLease {
            generation: Arc::clone(&sweeper.generation),
            admitted_generation: sweeper.generation.load(Ordering::Acquire),
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: now + Duration::from_secs(30),
        };
        let first = QuarantineFirst::default();
        first.install(vec![mount.clone()], lease.clone());
        let (answer, silence) = bounded::<()>(0);
        sweeper.running = Some(RunningSweep {
            task,
            lease,
            worker: thread::spawn(move || {
                let _ = silence.recv();
                SweepResult::default()
            }),
        });
        sweeper.give_up_cancelled(&first, &mut lost);
        assert!(sweeper.busy() && first.holds_mount(&mount), "still allowed");
        sweeper.cancel();
        sweeper.give_up_cancelled(&first, &mut lost);
        assert!(!sweeper.busy() && !first.holds_mount(&mount));
        drop(answer);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn maintenance_group_revokes_all_members_when_admission_changes() {
        let (fixture, ticks, roots, config) = scheduler_fixture();
        for change in [
            "missing-peer",
            "device",
            "pressure",
            "cell",
            "new-peer",
            "unknown",
            "recovery",
            "root",
        ] {
            let mut sweeper = QuarantineSweeper::default();
            let now = Instant::now();
            sweeper.observe(
                &ticks,
                &roots,
                &HashSet::new(),
                &config,
                (ActiveMode::Enforce, 0),
                now,
            );
            let mut task = sweeper.pending.pop_front().unwrap();
            // Rotation must not make an otherwise identical observation
            // revoke the worker's own shared-budget turn.
            task.roots.rotate_left(1);
            let lease = SweepLease {
                generation: Arc::clone(&sweeper.generation),
                admitted_generation: sweeper.generation.load(Ordering::Acquire),
                cancelled: Arc::new(AtomicBool::new(false)),
                deadline: now + Duration::from_secs(30),
            };
            let first = QuarantineFirst::default();
            first.install(
                task.ticks()
                    .map(|tick| tick.response.causing_mount.clone())
                    .collect(),
                lease.clone(),
            );
            let (finish_tx, finish_rx) = bounded(1);
            let peer = ticks[1].response.causing_mount.clone();
            let worker = thread::spawn(move || {
                finish_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                SweepResult {
                    held_bytes: Some(11),
                    peer_held_bytes: vec![(peer, Some(22))],
                    authorized_at_finish: true,
                    finished_at: Some(Instant::now()),
                    ..SweepResult::default()
                }
            });
            sweeper.running = Some(RunningSweep {
                task,
                lease: lease.clone(),
                worker,
            });
            sweeper.observe(
                &ticks,
                &roots,
                &HashSet::new(),
                &config,
                (ActiveMode::Enforce, 0),
                now,
            );
            assert!(
                lease.current(),
                "rotation is not a namespace change: {change}"
            );
            for tick in &ticks {
                assert!(first.holds_mount(&tick.response.causing_mount));
            }
            assert!(!first.holds_mount(&fixture.root));

            let mut renewed = ticks.clone();
            let mut updated_roots = roots.clone();
            let mut recovering = HashSet::new();
            match change {
                "missing-peer" => {
                    renewed.pop();
                }
                "device" => {
                    renewed[1].device_id = Some(ticks[1].device_id.unwrap().wrapping_add(1));
                }
                "pressure" => {
                    renewed[1].response.level = PressureLevel::Orange;
                }
                "cell" => {
                    renewed[1].response.level = PressureLevel::Yellow;
                }
                "new-peer" => {
                    let mut peer = ticks[1].clone();
                    peer.response.causing_mount = fixture.directory.path().join("new-peer");
                    renewed.push(peer);
                }
                "unknown" => {
                    renewed[1].device_id = None;
                }
                "recovery" => {
                    recovering.insert(ticks[1].response.causing_mount.clone());
                }
                "root" => {
                    updated_roots[1].0 = fixture.directory.path().join("replacement-root");
                }
                _ => unreachable!(),
            }
            sweeper.observe(
                &renewed,
                &updated_roots,
                &recovering,
                &config,
                (ActiveMode::Enforce, 0),
                now,
            );
            assert!(!lease.current(), "{change}");
            for tick in &ticks {
                assert!(!first.holds_mount(&tick.response.causing_mount), "{change}");
            }
            // A recovered sample never revives a worker that lost authority.
            sweeper.observe(
                &ticks,
                &roots,
                &HashSet::new(),
                &config,
                (ActiveMode::Enforce, 0),
                now,
            );
            assert!(!lease.current(), "{change}");
            finish_tx.send(()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !sweeper.finished() {
                assert!(Instant::now() < deadline, "worker did not finish: {change}");
                thread::yield_now();
            }
            let completion = sweeper.poll(&first, Instant::now()).unwrap();
            assert_eq!(completion.held_bytes, None, "{change}");
            assert_eq!(
                completion.peer_held_bytes,
                vec![(ticks[1].response.causing_mount.clone(), None)],
                "{change}"
            );
            assert!(sweeper.completed_relief.is_empty());
        }
    }

    #[test]
    fn maintenance_group_publishes_partitions_once_and_shares_its_cooldown_and_rotation() {
        let (_fixture, ticks, roots, config) = scheduler_fixture();
        let mut sweeper = QuarantineSweeper::default();
        let now = Instant::now();
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            now,
        );
        let task = sweeper.pending.pop_front().unwrap();
        let key = task.key();
        let lease = SweepLease {
            generation: Arc::clone(&sweeper.generation),
            admitted_generation: sweeper.generation.load(Ordering::Acquire),
            cancelled: Arc::new(AtomicBool::new(false)),
            deadline: now + Duration::from_secs(QUARANTINE_FIRST_CHANCE_SECS),
        };
        let first = QuarantineFirst::default();
        first.install(
            task.ticks()
                .map(|tick| tick.response.causing_mount.clone())
                .collect(),
            lease.clone(),
        );
        let peer = ticks[1].response.causing_mount.clone();
        let worker = thread::spawn(move || SweepResult {
            held_bytes: Some(11),
            peer_held_bytes: vec![(peer, Some(22))],
            next_root_advance: 1,
            authorized_at_finish: true,
            finished_at: Some(Instant::now()),
            ..SweepResult::default()
        });
        sweeper.running = Some(RunningSweep {
            task,
            lease,
            worker,
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sweeper.finished() {
            assert!(Instant::now() < deadline, "worker did not finish");
            thread::yield_now();
        }
        // A late poll does not expire already-finished native work. Both
        // labels keep their own deduplicated totals, not two copies of 33.
        let polled_at = now + Duration::from_secs(QUARANTINE_FIRST_CHANCE_SECS * 2);
        let completion = sweeper.poll(&first, polled_at).unwrap();
        assert_eq!(completion.mount, ticks[0].response.causing_mount);
        assert_eq!(completion.held_bytes, Some(11));
        assert_eq!(
            completion.peer_held_bytes,
            vec![(ticks[1].response.causing_mount.clone(), Some(22))]
        );
        assert_eq!(sweeper.last_finished.len(), 1);
        assert_eq!(sweeper.next_root.get(&key), Some(&1));
        assert!(sweeper.completed_relief.is_empty());
        for tick in &ticks {
            assert!(!first.holds_mount(&tick.response.causing_mount));
        }
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            polled_at,
        );
        assert!(sweeper.pending.is_empty());
        sweeper.observe(
            &ticks,
            &roots,
            &HashSet::new(),
            &config,
            (ActiveMode::Enforce, 0),
            polled_at + QUARANTINE_SWEEP_INTERVAL,
        );
        assert_eq!(sweeper.pending.len(), 1);
        assert_eq!(sweeper.pending.front().unwrap().first_root, 1);
    }
}
