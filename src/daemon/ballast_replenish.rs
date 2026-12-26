//! Bounded, per-pool background workers for automatic reserve growth.
//!
//! Admission and completion are memory-only. The worker owns a separate pool
//! snapshot, so a slow allocation never owns the monitor's coordinator. A
//! cancelled worker retains its slot until it actually exits; native I/O cannot
//! be killed safely and must not turn repeated ticks into unbounded threads.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::ballast::coordinator::BallastReplenishment;
use crate::ballast::manager::ProvisionReport;
use crate::core::errors::Result;
use crate::daemon::recovery_probe::RecoveryHolds;
use crate::platform::types::MemoryPressureLevel;

/// Expired monitor evidence cannot authorize another allocation chunk.
const PERMISSION_MAX_AGE: Duration = Duration::from_secs(60);

// One blocked filesystem can retain a slot while another pool rebuilds.
const MAX_REFILL_WORKERS: usize = 2;

type ReplenishmentResult = (BallastReplenishment, Result<ProvisionReport>);

struct Permission {
    cancelled: Arc<AtomicBool>,
    observed_at: Mutex<Instant>,
    shutdown: Arc<AtomicBool>,
}

impl Permission {
    fn allowed(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire)
            && !self.shutdown.load(Ordering::Acquire)
            && self.observed_at.lock().elapsed() < PERMISSION_MAX_AGE
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

struct Worker {
    mount: PathBuf,
    permission: Arc<Permission>,
    handle: JoinHandle<ReplenishmentResult>,
}

/// Automatic refill scheduling state; never waits for a running worker.
#[derive(Default)]
pub(super) struct BallastReplenisher {
    workers: Vec<Worker>,
    last_started: Option<PathBuf>,
    memory_suppressed: AtomicBool,
    recovery_holds: Arc<RecoveryHolds>,
}

impl BallastReplenisher {
    pub(super) fn with_recovery_holds(mut self, recovery_holds: Arc<RecoveryHolds>) -> Self {
        self.recovery_holds = recovery_holds;
        self
    }

    /// Reserve writes are optional maintenance during a memory emergency.
    /// An observed escalation vetoes growth even while behavior hysteresis
    /// defers its cell; recovery waits until that cell has also recovered.
    pub(super) fn observe_memory_pressure(
        &self,
        applied: MemoryPressureLevel,
        latest: MemoryPressureLevel,
    ) {
        let suppressed =
            applied == MemoryPressureLevel::Critical || latest == MemoryPressureLevel::Critical;
        self.memory_suppressed.store(suppressed, Ordering::Release);
        if suppressed {
            self.cancel();
        }
    }

    pub(super) fn memory_suppressed(&self) -> bool {
        self.memory_suppressed.load(Ordering::Acquire)
    }

    pub(super) fn busy(&self) -> bool {
        !self.workers.is_empty()
    }

    pub(super) fn at_capacity(&self) -> bool {
        self.workers.len() >= MAX_REFILL_WORKERS
    }

    pub(super) fn busy_mount(&self, mount: &Path) -> bool {
        self.workers.iter().any(|worker| worker.mount == mount)
    }

    /// Cancelled workers retain ownership until they exit, but are no longer
    /// rebuilding protection.
    pub(super) fn active_mounts(&self) -> impl Iterator<Item = &Path> {
        self.workers
            .iter()
            .filter(|worker| worker.permission.allowed())
            .map(|worker| worker.mount.as_path())
    }

    /// Rotate physical pools after the last successful start. This also
    /// shares the remaining slot if a native call hangs on the other mount.
    pub(super) fn refill_order(&self, pools: impl Iterator<Item = PathBuf>) -> Vec<PathBuf> {
        let mut pools: Vec<_> = pools.collect();
        pools.sort();
        if let Some(last) = &self.last_started {
            let split = pools.partition_point(|pool| pool <= last);
            pools.rotate_left(split);
        }
        pools
    }

    pub(super) fn start(
        &mut self,
        mut task: BallastReplenishment,
        shutdown: Arc<AtomicBool>,
        now: Instant,
    ) -> std::io::Result<bool> {
        let mount = task.mount();
        if self.memory_suppressed()
            || self.at_capacity()
            || self.busy_mount(mount)
            || shutdown.load(Ordering::Acquire)
        {
            return Ok(false);
        }
        let mount = mount.to_path_buf();
        let permission = Arc::new(Permission {
            cancelled: Arc::new(AtomicBool::new(false)),
            observed_at: Mutex::new(now),
            shutdown,
        });
        let (directory, device_id) = task.allocation_surface();
        // Register and check existing holds under the same recovery lock.
        // A native refusal cancels the worker at once, including through a
        // same-device alias, without waiting for the next monitor tick. The
        // captured device also covers a pool directory not yet created.
        if !self.recovery_holds.register_stop(
            &[(directory.to_path_buf(), device_id)],
            &permission.cancelled,
        ) {
            return Ok(false);
        }
        let worker_permission = Arc::clone(&permission);
        let handle = std::thread::Builder::new()
            .name("sbh-ballast-refill".into())
            .spawn(move || {
                let report = task.run(&|| worker_permission.allowed());
                (task, report)
            })?;
        self.last_started = Some(mount.clone());
        self.workers.push(Worker {
            mount,
            permission,
            handle,
        });
        Ok(true)
    }

    /// Renew only from this tick's eligible physical pools. Cancellation is
    /// irreversible even if pressure recovers before a blocked syscall returns.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn observe(&self, eligible: &HashSet<PathBuf>, now: Instant) {
        if self.memory_suppressed() {
            self.cancel();
            return;
        }
        for worker in &self.workers {
            if eligible.contains(&worker.mount) && worker.permission.allowed() {
                *worker.permission.observed_at.lock() = now;
            } else {
                worker.permission.cancel();
            }
        }
    }

    /// Renew eligible pools and immediately cancel explicitly refused pools,
    /// while letting pools that merely missed a single monitor tick (e.g. a
    /// slow sleeping USB volume) remain bounded by [`PERMISSION_MAX_AGE`]
    /// instead of cancelling mid-allocation on the first skipped tick.
    pub(super) fn observe_with_refusals(
        &self,
        eligible: &HashSet<PathBuf>,
        refused: &HashSet<PathBuf>,
        now: Instant,
    ) {
        if self.memory_suppressed() {
            self.cancel();
            return;
        }
        for worker in &self.workers {
            if eligible.contains(&worker.mount) && worker.permission.allowed() {
                *worker.permission.observed_at.lock() = now;
            } else if refused.contains(&worker.mount) {
                worker.permission.cancel();
            }
        }
    }

    pub(super) fn cancel_mount(&self, mount: &Path) {
        if let Some(worker) = self.workers.iter().find(|worker| worker.mount == mount) {
            worker.permission.cancel();
        }
    }

    pub(super) fn cancel(&self) {
        for worker in &self.workers {
            worker.permission.cancel();
        }
    }

    /// Join only a finished thread. The result's generation is checked again
    /// by the coordinator before its inventory can become current.
    pub(super) fn poll(&mut self) -> Option<(PathBuf, std::thread::Result<ReplenishmentResult>)> {
        let finished = self
            .workers
            .iter()
            .position(|worker| worker.handle.is_finished())?;
        let worker = self.workers.swap_remove(finished);
        Some((worker.mount, worker.handle.join()))
    }
}

impl Drop for BallastReplenisher {
    fn drop(&mut self) {
        self.cancel();
        // Dropping a JoinHandle detaches it. Its irreversible cancellation and
        // shared shutdown flag remain live until native I/O returns.
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ballast::coordinator::BallastPoolCoordinator;
    use crate::core::config::BallastConfig;
    use crate::platform::pal::{
        FsStats, MemoryInfo, MockPlatform, MountPoint, Platform, PlatformPaths, ServiceManager,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::AtomicUsize;

    struct BlockingPlatform {
        inner: MockPlatform,
        block_next: AtomicBool,
        block_allocation: AtomicBool,
        calls: AtomicUsize,
        allocations: AtomicUsize,
        entered: crossbeam_channel::Sender<()>,
        release: crossbeam_channel::Receiver<()>,
    }

    impl Platform for BlockingPlatform {
        fn fs_stats(&self, path: &Path) -> Result<FsStats> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.block_next.swap(false, Ordering::AcqRel) {
                let _ = self.entered.send(());
                let _ = self.release.recv();
            }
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

        fn preallocate_open_file(
            &self,
            file: &std::fs::File,
            path: &Path,
            size: u64,
        ) -> Result<()> {
            self.allocations.fetch_add(1, Ordering::Relaxed);
            if self.block_allocation.swap(false, Ordering::AcqRel) {
                let _ = self.entered.send(());
                let _ = self.release.recv();
            }
            crate::platform::current().preallocate_open_file(file, path, size)
        }
    }

    struct Fixture {
        directory: tempfile::TempDir,
        coordinator: BallastPoolCoordinator,
        platform: Arc<BlockingPlatform>,
        entered: crossbeam_channel::Receiver<()>,
        release: crossbeam_channel::Sender<()>,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let mount = directory.path().to_path_buf();
            let (entered_tx, entered) = crossbeam_channel::bounded(1);
            let (release, release_rx) = crossbeam_channel::bounded(1);
            let platform = Arc::new(BlockingPlatform {
                inner: MockPlatform::new(
                    vec![MountPoint {
                        path: mount.clone(),
                        device: "refill-test-device".into(),
                        fs_type: "ext4".into(),
                        is_ram_backed: false,
                    }],
                    HashMap::from([(
                        mount.clone(),
                        FsStats {
                            total_bytes: 1 << 30,
                            free_bytes: 1 << 29,
                            available_bytes: 1 << 29,
                            fs_type: "ext4".into(),
                            mount_point: mount.clone(),
                            is_readonly: false,
                        },
                    )]),
                    MockPlatform::healthy().memory_info().unwrap(),
                    PlatformPaths::default(),
                ),
                block_next: AtomicBool::new(false),
                block_allocation: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
                allocations: AtomicUsize::new(0),
                entered: entered_tx,
                release: release_rx,
            });
            let manager_platform: Arc<dyn Platform> = platform.clone();
            let coordinator = BallastPoolCoordinator::discover_with_manager_platform(
                &BallastConfig {
                    file_count: 2,
                    file_size_bytes: 8192,
                    replenish_cooldown_minutes: 0,
                    auto_provision: true,
                    overrides: BTreeMap::new(),
                },
                &[mount],
                platform.as_ref(),
                &manager_platform,
            )
            .unwrap();
            Self {
                directory,
                coordinator,
                platform,
                entered,
                release,
            }
        }

        fn task(&self) -> BallastReplenishment {
            self.coordinator
                .prepare_replenishment(self.directory.path())
                .unwrap()
        }

        fn growth_task(&self, initial: bool) -> BallastReplenishment {
            if initial {
                self.coordinator
                    .prepare_initial_provision(self.directory.path())
                    .unwrap()
            } else {
                self.task()
            }
        }

        fn wait_for_probe(&self) {
            self.entered.recv_timeout(Duration::from_secs(10)).unwrap();
        }
    }

    fn finish(worker: &mut BallastReplenisher) -> ReplenishmentResult {
        // Only bounds a hang: on a saturated disk one fsync takes seconds.
        let deadline = Instant::now() + Duration::from_mins(5);
        loop {
            if let Some((_, result)) = worker.poll() {
                return result.unwrap();
            }
            assert!(Instant::now() < deadline, "refill worker did not finish");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn recovery_refuses_new_growth_before_native_work_or_attempt_accounting() {
        for initial in [false, true] {
            for known_device in [false, true] {
                let mut fixture = Fixture::new();
                let task = fixture.growth_task(initial);
                let (directory, device) = task.allocation_surface();
                let directory = directory.to_path_buf();
                let device = device.unwrap();
                assert!(!directory.exists(), "fixture begins with a missing pool");
                // An unresolved refusal in the parent covers creation of the
                // absent pool. A known refusal covers other names for its device.
                let failed_path = if known_device {
                    fixture.directory.path().join("other-alias/failed-entry")
                } else {
                    directory.parent().unwrap().to_path_buf()
                };
                let holds = Arc::new(RecoveryHolds::default());
                let failed_at = Instant::now();
                assert!(holds.note_failure(
                    &failed_path,
                    known_device.then_some(device),
                    failed_at,
                ));
                let mut worker =
                    BallastReplenisher::default().with_recovery_holds(Arc::clone(&holds));
                let calls = fixture.platform.calls.load(Ordering::Relaxed);
                assert!(
                    !worker
                        .start(task, Arc::new(AtomicBool::new(false)), Instant::now())
                        .unwrap()
                );
                assert!(!worker.busy());
                assert!(worker.last_started.is_none());
                assert_eq!(fixture.platform.calls.load(Ordering::Relaxed), calls);
                assert_eq!(fixture.platform.allocations.load(Ordering::Relaxed), 0);
                assert!(!directory.exists());

                if !known_device {
                    assert!(holds.resolve_path(&failed_path, failed_at, device));
                }
                assert!(holds.release(holds.generation(device)));
                assert!(
                    worker
                        .start(
                            fixture.growth_task(initial),
                            Arc::new(AtomicBool::new(false)),
                            Instant::now(),
                        )
                        .unwrap()
                );
                let (task, report) = finish(&mut worker);
                assert_eq!(report.unwrap().files_created, if initial { 2 } else { 1 });
                assert!(fixture.coordinator.finish_replenishment(task));
            }
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn native_recovery_cancels_paused_growth_without_a_monitor_tick() {
        for initial in [false, true] {
            for allocation in [false, true] {
                for failure in ["device_alias", "ancestor", "descendant", "promoted_alias"] {
                    let fixture = Fixture::new();
                    let task = fixture.growth_task(initial);
                    let (directory, device) = task.allocation_surface();
                    let directory = directory.to_path_buf();
                    let device = device.unwrap();
                    let holds = Arc::new(RecoveryHolds::default());
                    let mut worker =
                        BallastReplenisher::default().with_recovery_holds(Arc::clone(&holds));
                    if allocation {
                        fixture
                            .platform
                            .block_allocation
                            .store(true, Ordering::Release);
                    } else {
                        fixture.platform.block_next.store(true, Ordering::Release);
                    }
                    assert!(
                        worker
                            .start(task, Arc::new(AtomicBool::new(false)), Instant::now())
                            .unwrap()
                    );
                    fixture.wait_for_probe();
                    let failed_path = match failure {
                        "ancestor" => directory.parent().unwrap().to_path_buf(),
                        "descendant" => directory.join("failed-entry"),
                        _ => fixture.directory.path().join("other-alias/failed-entry"),
                    };
                    let failed_at = Instant::now();
                    assert!(holds.note_failure(
                        &failed_path,
                        (failure == "device_alias").then_some(device),
                        failed_at,
                    ));
                    if failure == "promoted_alias" {
                        assert!(
                            worker.active_mounts().next().is_some(),
                            "an unidentified unrelated path cannot stop this pool",
                        );
                        assert!(holds.resolve_path(&failed_path, failed_at, device));
                    }
                    assert!(worker.active_mounts().next().is_none(), "{failure}");
                    assert!(worker.busy(), "native work retains its occupied slot");
                    assert!(worker.poll().is_none());

                    if matches!(failure, "ancestor" | "descendant") {
                        assert!(holds.resolve_path(&failed_path, failed_at, device));
                    }
                    assert!(holds.release(holds.generation(device)));
                    worker.observe_with_refusals(
                        &HashSet::from([fixture.directory.path().to_path_buf()]),
                        &HashSet::new(),
                        Instant::now(),
                    );
                    assert!(worker.active_mounts().next().is_none());
                    assert!(
                        !worker
                            .start(
                                fixture.growth_task(initial),
                                Arc::new(AtomicBool::new(false)),
                                Instant::now(),
                            )
                            .unwrap(),
                        "successful recovery cannot replace a still-occupied worker",
                    );
                    fixture.release.send(()).unwrap();
                    let (_, report) = finish(&mut worker);
                    let report = report.unwrap();
                    assert_eq!(
                        report.files_created, 0,
                        "{failure}; allocation={allocation}"
                    );
                    assert!(report.created.is_empty());
                    assert!(!directory.join("SBH_BALLAST_FILE_00001.dat").exists());
                    assert!(!directory.join("SBH_BALLAST_FILE_00002.dat").exists());
                    assert_eq!(
                        fixture.platform.allocations.load(Ordering::Relaxed),
                        usize::from(allocation),
                    );
                }
            }
        }
    }

    #[test]
    fn recovery_on_an_independent_device_does_not_stop_reserve_growth() {
        let fixture = Fixture::new();
        let task = fixture.task();
        let device = task.allocation_surface().1.unwrap();
        let holds = Arc::new(RecoveryHolds::default());
        let mut worker = BallastReplenisher::default().with_recovery_holds(Arc::clone(&holds));
        fixture.platform.block_next.store(true, Ordering::Release);
        assert!(
            worker
                .start(task, Arc::new(AtomicBool::new(false)), Instant::now())
                .unwrap()
        );
        fixture.wait_for_probe();
        holds.note_failure(
            Path::new("/independent-device/failure"),
            Some(device ^ 1),
            Instant::now(),
        );
        assert!(worker.active_mounts().next().is_some());
        fixture.release.send(()).unwrap();
        assert_eq!(finish(&mut worker).1.unwrap().files_created, 1);
    }

    #[test]
    fn critical_memory_refuses_initial_and_periodic_growth_without_spending_a_slot() {
        for initial in [false, true] {
            let mut fixture = Fixture::new();
            let mount = fixture.directory.path();
            let task = || {
                if initial {
                    fixture
                        .coordinator
                        .prepare_initial_provision(mount)
                        .unwrap()
                } else {
                    fixture.task()
                }
            };
            let mut worker = BallastReplenisher::default();
            let shutdown = Arc::new(AtomicBool::new(false));
            let before = fixture.platform.calls.load(Ordering::Relaxed);
            // The observation is already a veto while the behavior cell is
            // still Warn, and stays one while Critical recovery dwells.
            for (applied, latest) in [
                (MemoryPressureLevel::Warn, MemoryPressureLevel::Critical),
                (MemoryPressureLevel::Critical, MemoryPressureLevel::Normal),
            ] {
                worker.observe_memory_pressure(applied, latest);
                assert!(worker.memory_suppressed());
                assert!(
                    !worker
                        .start(task(), Arc::clone(&shutdown), Instant::now())
                        .unwrap()
                );
                assert!(!worker.busy());
                assert_eq!(fixture.platform.calls.load(Ordering::Relaxed), before);
                assert_eq!(fixture.coordinator.total_releasable(), 0);
            }
            worker
                .observe_memory_pressure(MemoryPressureLevel::Normal, MemoryPressureLevel::Normal);
            assert!(!worker.memory_suppressed());
            assert!(worker.start(task(), shutdown, Instant::now()).unwrap());
            let (task, report) = finish(&mut worker);
            let expected = if initial { 2 } else { 1 };
            assert_eq!(report.unwrap().files_created, expected);
            assert!(fixture.coordinator.finish_replenishment(task));
            assert_eq!(
                fixture.coordinator.total_releasable(),
                expected as u64 * 8192
            );
        }
    }

    #[test]
    fn critical_memory_revokes_all_pools_and_recovery_never_revives_old_permits() {
        let mut first = Fixture::new();
        let second = Fixture::new();
        let waiting = Fixture::new();
        let mut worker = BallastReplenisher::default();
        let shutdown = Arc::new(AtomicBool::new(false));
        for fixture in [&first, &second] {
            fixture.platform.block_next.store(true, Ordering::Release);
            assert!(
                worker
                    .start(fixture.task(), Arc::clone(&shutdown), Instant::now())
                    .unwrap()
            );
            fixture.wait_for_probe();
        }
        let eligible = HashSet::from([
            first.directory.path().to_path_buf(),
            second.directory.path().to_path_buf(),
        ]);
        worker.observe_memory_pressure(MemoryPressureLevel::Warn, MemoryPressureLevel::Critical);
        assert!(
            worker.at_capacity(),
            "blocked native calls retain their slots"
        );
        assert!(worker.active_mounts().next().is_none());
        worker.observe_with_refusals(&eligible, &HashSet::new(), Instant::now());
        worker.observe(&eligible, Instant::now());
        assert!(worker.active_mounts().next().is_none());

        // Recover before the kernel calls return. Cancellation remains final
        // even if fresh, healthy disk observations arrive in the meantime.
        worker.observe_memory_pressure(MemoryPressureLevel::Normal, MemoryPressureLevel::Normal);
        worker.observe_with_refusals(&eligible, &HashSet::new(), Instant::now());
        assert!(worker.active_mounts().next().is_none());
        assert!(
            !worker
                .start(waiting.task(), Arc::clone(&shutdown), Instant::now())
                .unwrap()
        );
        for fixture in [&first, &second] {
            fixture.release.send(()).unwrap();
            let (_, report) = finish(&mut worker);
            assert_eq!(report.unwrap().files_created, 0);
            assert_eq!(fixture.coordinator.total_releasable(), 0);
        }
        assert!(!worker.busy());
        assert!(
            worker
                .start(first.task(), shutdown, Instant::now())
                .unwrap()
        );
        let (task, report) = finish(&mut worker);
        assert_eq!(report.unwrap().files_created, 1);
        assert!(first.coordinator.finish_replenishment(task));
        assert_eq!(first.coordinator.total_releasable(), 8192);
    }

    #[test]
    fn ballast_refill_blocked_probe_keeps_one_slot_and_irreversible_cancellation() {
        let mut fixture = Fixture::new();
        let mut worker = BallastReplenisher::default();
        let shutdown = Arc::new(AtomicBool::new(false));
        fixture.platform.block_next.store(true, Ordering::Release);
        let before = fixture.platform.calls.load(Ordering::Relaxed);
        let task = fixture.task();
        assert_eq!(fixture.platform.calls.load(Ordering::Relaxed), before);
        assert!(
            worker
                .start(task, Arc::clone(&shutdown), Instant::now())
                .unwrap()
        );
        fixture.wait_for_probe();

        // The real worker is blocked in fs_stats. Monitor operations still
        // return, and recovery never starts another worker alongside it.
        assert!(worker.poll().is_none());
        worker.observe(&HashSet::new(), Instant::now());
        let eligible = HashSet::from([fixture.directory.path().to_path_buf()]);
        for _ in 0..3 {
            worker.observe(&eligible, Instant::now());
            assert!(
                !worker
                    .start(fixture.task(), Arc::clone(&shutdown), Instant::now())
                    .unwrap()
            );
        }
        assert!(worker.busy());
        fixture.release.send(()).unwrap();
        let (task, report) = finish(&mut worker);
        let report = report.unwrap();
        assert_eq!(report.files_created, 0);
        assert!(report.created.is_empty());
        assert!(!report.errors.is_empty());
        assert!(fixture.coordinator.finish_replenishment(task));
        assert_eq!(fixture.coordinator.total_releasable(), 0);

        // A new generation can rebuild a reserve after the cancelled worker
        // has exited. Publication remains one completed file at a time.
        assert!(
            worker
                .start(fixture.task(), shutdown, Instant::now())
                .unwrap()
        );
        let (task, report) = finish(&mut worker);
        assert_eq!(report.unwrap().files_created, 1);
        assert!(fixture.coordinator.finish_replenishment(task));
        assert_eq!(fixture.coordinator.total_releasable(), 8192);
    }

    #[test]
    fn blocked_pool_leaves_bounded_capacity_for_other_reserves() {
        let stalled = Fixture::new();
        let mut healthy = Fixture::new();
        let mut waiting = Fixture::new();
        let mut worker = BallastReplenisher::default();
        let shutdown = Arc::new(AtomicBool::new(false));

        for fixture in [&stalled, &healthy] {
            fixture.platform.block_next.store(true, Ordering::Release);
            assert!(
                worker
                    .start(fixture.task(), Arc::clone(&shutdown), Instant::now())
                    .unwrap()
            );
            fixture.wait_for_probe();
        }
        let eligible = HashSet::from([
            healthy.directory.path().to_path_buf(),
            waiting.directory.path().to_path_buf(),
        ]);
        worker.observe(&eligible, Instant::now());
        let active: Vec<_> = worker.active_mounts().collect();
        assert_eq!(active, vec![healthy.directory.path()]);
        assert!(worker.at_capacity());
        assert!(
            !worker
                .start(waiting.task(), Arc::clone(&shutdown), Instant::now())
                .unwrap()
        );

        healthy.release.send(()).unwrap();
        let (task, report) = finish(&mut worker);
        assert_eq!(task.mount(), healthy.directory.path());
        assert_eq!(report.unwrap().files_created, 1);
        assert!(healthy.coordinator.finish_replenishment(task));
        assert_eq!(healthy.coordinator.total_releasable(), 8192);
        assert!(worker.busy_mount(stalled.directory.path()));
        assert!(!worker.at_capacity());
        let order = worker.refill_order(eligible.into_iter());
        assert_eq!(order[0], waiting.directory.path());
        assert!(
            worker
                .start(waiting.task(), shutdown, Instant::now())
                .unwrap()
        );
        let (task, report) = finish(&mut worker);
        assert_eq!(task.mount(), waiting.directory.path());
        assert_eq!(report.unwrap().files_created, 1);
        assert!(waiting.coordinator.finish_replenishment(task));
        assert_eq!(waiting.coordinator.total_releasable(), 8192);

        stalled.release.send(()).unwrap();
        assert_eq!(finish(&mut worker).1.unwrap().files_created, 0);
        assert!(!worker.busy());
    }

    #[test]
    fn ballast_refill_pressure_cancels_only_its_own_pool() {
        let fixture = Fixture::new();
        let mut worker = BallastReplenisher::default();
        fixture.platform.block_next.store(true, Ordering::Release);
        worker
            .start(
                fixture.task(),
                Arc::new(AtomicBool::new(false)),
                Instant::now(),
            )
            .unwrap();
        fixture.wait_for_probe();
        worker.cancel_mount(&fixture.directory.path().join("unrelated"));
        worker.observe(
            &HashSet::from([fixture.directory.path().to_path_buf()]),
            Instant::now(),
        );
        fixture.release.send(()).unwrap();
        assert_eq!(finish(&mut worker).1.unwrap().files_created, 1);
    }

    #[test]
    fn ballast_refill_stale_evidence_and_shutdown_stop_blocked_work() {
        for expired in [false, true] {
            let fixture = Fixture::new();
            let mut worker = BallastReplenisher::default();
            let shutdown = Arc::new(AtomicBool::new(false));
            fixture.platform.block_next.store(true, Ordering::Release);
            worker
                .start(fixture.task(), Arc::clone(&shutdown), Instant::now())
                .unwrap();
            fixture.wait_for_probe();
            if expired {
                *worker
                    .workers
                    .first()
                    .unwrap()
                    .permission
                    .observed_at
                    .lock() = Instant::now().checked_sub(PERMISSION_MAX_AGE).unwrap();
            } else {
                shutdown.store(true, Ordering::Release);
            }
            fixture.release.send(()).unwrap();
            let report = finish(&mut worker).1.unwrap();
            assert_eq!(report.files_created, 0, "expired={expired}");
            assert!(report.created.is_empty());
            assert!(!report.errors.is_empty());
        }
    }

    #[test]
    fn missed_tick_does_not_cancel_refill_until_refused_or_expired() {
        let mut fixture = Fixture::new();
        let mut worker = BallastReplenisher::default();
        fixture.platform.block_next.store(true, Ordering::Release);
        worker
            .start(
                fixture.task(),
                Arc::new(AtomicBool::new(false)),
                Instant::now(),
            )
            .unwrap();
        fixture.wait_for_probe();

        // A single tick where a slow USB volume isn't sampled (neither eligible
        // nor explicitly refused) must not cancel the in-flight refill.
        worker.observe_with_refusals(&HashSet::new(), &HashSet::new(), Instant::now());
        fixture.release.send(()).unwrap();
        let (task, report) = finish(&mut worker);
        assert_eq!(report.unwrap().files_created, 1);
        assert!(fixture.coordinator.finish_replenishment(task));
        assert_eq!(fixture.coordinator.total_releasable(), 8192);

        // Explicit refusal still cancels immediately.
        fixture.platform.block_next.store(true, Ordering::Release);
        worker
            .start(
                fixture.task(),
                Arc::new(AtomicBool::new(false)),
                Instant::now(),
            )
            .unwrap();
        fixture.wait_for_probe();
        let refused = HashSet::from([fixture.directory.path().to_path_buf()]);
        worker.observe_with_refusals(&HashSet::new(), &refused, Instant::now());
        fixture.release.send(()).unwrap();
        assert_eq!(finish(&mut worker).1.unwrap().files_created, 0);
    }
}
