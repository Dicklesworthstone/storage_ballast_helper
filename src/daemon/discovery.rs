//! Bounded read-only startup and reload discovery.
//!
//! A native lookup cannot be cancelled safely. Its single slot remains occupied
//! across new requests, expiry and shutdown until the thread has really exited,
//! or the folder it hangs in is no longer looked up (`give_up_outdated`).
//! Complete discovery is atomic. A separate bounded operation may open the
//! existing configured reserve for release while unrelated layout work waits.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::ballast::coordinator::{
    BallastDiscoveryRevision, BallastPoolCoordinator, PoolInventory,
};
use crate::ballast::release::BallastReleaseController;
use crate::core::config::Config;
use crate::core::errors::Result;
use crate::daemon::root_access::LostWorkers;
use crate::daemon::self_monitor::{
    BallastPoolState, LoggingState, SelfMonitor, assess_logging_placement,
    nearest_existing_ancestor,
};
use crate::monitor::fs_stats::FsStatsCollector;
use crate::monitor::special_locations::SpecialLocationRegistry;
use crate::platform::pal::{MountPoint, Platform};

const DISCOVERY_MAX_AGE: Duration = Duration::from_secs(60);
const DISCOVERY_RETRY: Duration = Duration::from_secs(30);

struct Worker<T> {
    generation: u64,
    started_at: Instant,
    /// A poll found it still running after `DISCOVERY_MAX_AGE`.
    overdue: bool,
    handle: JoinHandle<std::result::Result<T, String>>,
}

/// One read-only operation, coalescing requests without replacing blocked jobs.
pub(super) struct RetainedDiscovery<T> {
    generation: u64,
    pending: bool,
    worker: Option<Worker<T>>,
    retry_at: Option<Instant>,
    error: Option<String>,
}

impl<T> Default for RetainedDiscovery<T> {
    fn default() -> Self {
        Self {
            generation: 0,
            pending: false,
            worker: None,
            retry_at: None,
            error: None,
        }
    }
}

impl<T: Send + 'static> RetainedDiscovery<T> {
    pub(super) fn request(&mut self) {
        let Some(next) = self
            .generation
            .checked_add(1)
            .filter(|next| *next < u64::MAX)
        else {
            self.generation = u64::MAX;
            self.pending = true;
            self.retry_at = None;
            self.error = Some("discovery generation exhausted; restart the daemon".into());
            return;
        };
        self.generation = next;
        self.pending = true;
        self.retry_at = None;
        self.error = None;
    }

    pub(super) fn pending(&self) -> bool {
        self.pending
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// Free the slot of a worker whose result a newer request made worthless,
    /// if it still runs: it hangs in a folder that has been left out since.
    pub(super) fn give_up_outdated(&mut self, lost: &mut LostWorkers) {
        if let Some(worker) = self
            .worker
            .take_if(|worker| worker.generation != self.generation && !worker.handle.is_finished())
            && let Err(handle) = lost.give_up("discovery", worker.handle)
        {
            self.worker = Some(Worker { handle, ..worker });
        }
    }

    #[cfg(test)]
    pub(super) fn occupied(&self) -> bool {
        self.worker.is_some()
    }

    /// Poll without native I/O or waiting. A result whose read outlived
    /// `DISCOVERY_MAX_AGE` is dropped: it may predate a blocked mount. Only a
    /// poll can tell, so the age of a result nobody could collect sooner does
    /// not count. The slowest tick throttle polls once a minute, and a retry
    /// would come back just as old, forever (bd-a92q).
    pub(super) fn poll(
        &mut self,
        now: Instant,
        work: impl FnOnce() -> std::result::Result<T, String> + Send + 'static,
    ) -> Option<T> {
        if let Some(worker) = &mut self.worker
            && !worker.handle.is_finished()
        {
            worker.overdue |= now.saturating_duration_since(worker.started_at) > DISCOVERY_MAX_AGE;
        } else if let Some(worker) = self.worker.take() {
            let result = worker
                .handle
                .join()
                .unwrap_or_else(|_| Err("discovery worker panicked".into()));
            if worker.generation == self.generation {
                let result = if worker.overdue {
                    Err("discovery result expired before it could be accepted".into())
                } else {
                    result
                };
                match result {
                    Ok(result) => {
                        self.pending = false;
                        self.error = None;
                        return Some(result);
                    }
                    Err(error) => {
                        self.error = Some(error);
                        self.retry_at = Some(now + DISCOVERY_RETRY);
                    }
                }
            }
        }
        if self.pending
            && self.generation < u64::MAX
            && self.worker.is_none()
            && self.retry_at.is_none_or(|at| now >= at)
        {
            match std::thread::Builder::new()
                .name("sbh-discovery".into())
                .spawn(work)
            {
                Ok(handle) => {
                    self.worker = Some(Worker {
                        generation: self.generation,
                        started_at: now,
                        overdue: false,
                        handle,
                    });
                }
                Err(error) => {
                    self.error = Some(format!("could not start discovery: {error}"));
                    self.retry_at = Some(now + DISCOVERY_RETRY);
                }
            }
        }
        None
    }
}

/// A complete discovery result. All native inventory and placement work is
/// finished before this value crosses onto the monitoring thread.
pub(super) struct DiscoverySnapshot {
    pub(super) prior_revision: Option<BallastDiscoveryRevision>,
    pub(super) special_locations: SpecialLocationRegistry,
    pub(super) ballast_coordinator: BallastPoolCoordinator,
    pub(super) logging_placement: LoggingState,
    pub(super) inventory: Vec<PoolInventory>,
    pub(super) release_controller: BallastReleaseController,
}

/// Existing configured reserve, independent of global mount/legacy discovery.
/// The daemon keeps allocation blocked until a complete plan is adopted.
pub(super) struct BootstrapDiscoverySnapshot {
    pub(super) prior_revision: Option<BallastDiscoveryRevision>,
    pub(super) owner: MountPoint,
    pub(super) ballast_coordinator: BallastPoolCoordinator,
    pub(super) inventory: Vec<PoolInventory>,
    pub(super) release_controller: BallastReleaseController,
}

impl BootstrapDiscoverySnapshot {
    pub(super) fn collect_with_history(
        config: &Config,
        platform: &Arc<dyn Platform>,
        previous_pools: Vec<BallastPoolState>,
    ) -> Result<Option<Self>> {
        use crate::core::errors::SbhError;
        use crate::monitor::fs_stats::ObservedDirectory;

        let configured_binding = ObservedDirectory::collect(&config.paths.ballast_dir);
        let Some((mut ballast_coordinator, owner)) =
            BallastPoolCoordinator::discover_existing_configured_pool(
                &config.ballast,
                platform,
                &config.paths.ballast_dir,
            )?
        else {
            return Ok(None);
        };
        ballast_coordinator.set_provision_floor_rule(config.ballast_provision_floor());
        // The configured pool has already been verified. Optional orphan
        // reporting follows directory entries and can reach an unrelated
        // filesystem through a symlink; keep it out of this startup path.
        let inventory = ballast_coordinator.inventory_cached();
        let release_controller =
            restored_release_controller(config, &ballast_coordinator, &inventory, previous_pools);
        let pool = ballast_coordinator
            .pool_for_mount(&owner.path)
            .expect("configured discovery opens exactly one pool");
        if configured_binding.is_none()
            || ObservedDirectory::collect(&config.paths.ballast_dir) != configured_binding
            || platform.mount_identity(&pool.ballast_dir)? != owner
        {
            return Err(SbhError::SafetyVeto {
                path: config.paths.ballast_dir.clone(),
                reason: "configured ballast binding changed while restoring history".into(),
            });
        }
        Ok(Some(Self {
            prior_revision: None,
            owner,
            ballast_coordinator,
            inventory,
            release_controller,
        }))
    }
}

impl DiscoverySnapshot {
    pub(super) fn collect(config: &Config, platform: &Arc<dyn Platform>) -> Result<Self> {
        let previous = SelfMonitor::read_state(&config.paths.state_file)
            .map(|state| state.ballast_pools)
            .unwrap_or_default();
        Self::collect_with_history(config, platform, previous)
    }

    pub(super) fn collect_with_history(
        config: &Config,
        platform: &Arc<dyn Platform>,
        previous_pools: Vec<BallastPoolState>,
    ) -> Result<Self> {
        let special_locations = SpecialLocationRegistry::discover(platform.as_ref(), &[])?;
        let paths = super::loop_main::ballast_discovery_paths(config, &special_locations);
        let mut ballast_coordinator = BallastPoolCoordinator::discover_inner(
            &config.ballast,
            &paths,
            platform.as_ref(),
            platform,
            Some(&config.paths.ballast_dir),
        )?;
        ballast_coordinator.set_provision_floor_rule(config.ballast_provision_floor());
        let inventory = ballast_coordinator.inventory();
        let fs_collector = FsStatsCollector::new(
            Arc::clone(platform),
            Duration::from_millis(config.telemetry.fs_cache_ttl_ms),
        );
        let mut monitored = BTreeSet::new();
        for path in config.scanner.root_paths.iter().chain(
            special_locations
                .all()
                .iter()
                .map(|location| &location.path),
        ) {
            if let Ok(stats) = fs_collector.collect(path) {
                monitored.insert(stats.mount_point);
            }
        }
        monitored.extend(
            inventory
                .iter()
                .filter(|pool| !pool.skipped)
                .map(|pool| pool.mount_point.clone()),
        );
        let logging_placement = assess_logging_placement(
            |path| {
                nearest_existing_ancestor(path)
                    .and_then(|existing| fs_collector.collect(&existing).ok())
                    .map(|stats| stats.mount_point)
            },
            &[
                &config.paths.sqlite_db,
                &config.paths.jsonl_log,
                &config.paths.state_file,
            ],
            &monitored,
        );
        let release_controller =
            restored_release_controller(config, &ballast_coordinator, &inventory, previous_pools);
        Ok(Self {
            prior_revision: None,
            special_locations,
            ballast_coordinator,
            logging_placement,
            inventory,
            release_controller,
        })
    }
}

fn restored_release_controller(
    config: &Config,
    ballast_coordinator: &BallastPoolCoordinator,
    inventory: &[PoolInventory],
    previous_pools: Vec<BallastPoolState>,
) -> BallastReleaseController {
    let mut release_controller =
        BallastReleaseController::new(config.ballast.replenish_cooldown_minutes);
    for saved in previous_pools {
        let mount = std::path::PathBuf::from(&saved.mount);
        let Some(pool) = ballast_coordinator.pool_for_mount(&mount) else {
            continue;
        };
        if !saved.skipped
            && let Some(history) = saved.release_history
            && release_controller.restore_pool_history(&mount, &pool.ballast_dir, history)
            && let Some(efficiency) = saved.release_efficiency
        {
            release_controller.set_release_efficiency(&mount, efficiency);
        }
    }
    for pool in inventory.iter().filter(|pool| !pool.skipped) {
        let _ = release_controller.pool_history(
            &pool.mount_point,
            &pool.ballast_dir,
            pool.files_available,
        );
    }
    release_controller
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn finish<T>(discovery: &RetainedDiscovery<T>) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !discovery.worker.as_ref().unwrap().handle.is_finished() {
            assert!(Instant::now() < deadline, "worker did not finish");
            std::thread::yield_now();
        }
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn configured_bootstrap_restores_physical_history_without_reading_state_or_peer_paths() {
        use crate::ballast::manager::BallastManager;
        use crate::core::config::PathsConfig;
        use crate::monitor::pid::{PressureLevel, PressureResponse};
        use crate::platform::pal::{FsStats, MemoryInfo, MockPlatform, PlatformPaths};
        use std::collections::HashMap;

        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("ballast");
        let unavailable = root.path().join("unavailable");
        let mut config = Config::with_paths(PathsConfig {
            config_file: unavailable.join("config.toml"),
            ballast_dir: directory.clone(),
            state_file: unavailable.join("state.json"),
            sqlite_db: unavailable.join("activity.sqlite3"),
            jsonl_log: unavailable.join("activity.jsonl"),
        });
        config.scanner.root_paths = vec![unavailable.clone()];
        config.ballast.file_count = 3;
        config.ballast.file_size_bytes = 8192;
        let mut manager =
            BallastManager::new_unfloored(directory.clone(), config.ballast.clone()).unwrap();
        assert_eq!(manager.provision(None).unwrap().files_created, 3);
        let mut previous_controller = BallastReleaseController::new(10);
        previous_controller
            .pool_history(root.path(), &directory, 3)
            .unwrap();
        assert_eq!(manager.release(1).unwrap().files_released, 1);
        let history = previous_controller
            .pool_history(root.path(), &directory, 2)
            .unwrap();
        let previous = vec![BallastPoolState {
            mount: root.path().display().to_string(),
            ballast_dir: directory.display().to_string(),
            available: 2,
            total: 3,
            release_history: Some(history),
            release_efficiency: Some(0.5),
            ..BallastPoolState::default()
        }];
        let owner = MountPoint {
            path: root.path().to_path_buf(),
            device: "/dev/bootstrap".into(),
            fs_type: "ext4".into(),
            is_ram_backed: false,
        };
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::new(
            vec![owner.clone()],
            HashMap::from([(
                owner.path.clone(),
                FsStats {
                    total_bytes: 100_000_000_000,
                    free_bytes: 50_000_000_000,
                    available_bytes: 50_000_000_000,
                    fs_type: owner.fs_type.clone(),
                    mount_point: owner.path.clone(),
                    is_readonly: false,
                },
            )]),
            MemoryInfo {
                total_bytes: 16_000_000_000,
                available_bytes: 8_000_000_000,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        ));
        let mut snapshot =
            BootstrapDiscoverySnapshot::collect_with_history(&config, &platform, previous)
                .unwrap()
                .unwrap();
        assert_eq!(snapshot.owner, owner);
        assert!(snapshot.prior_revision.is_none());
        assert_eq!(snapshot.ballast_coordinator.pool_count(), 1);
        assert_eq!(snapshot.inventory.len(), 1);
        assert_eq!(snapshot.inventory[0].files_available, 2);
        assert_eq!(
            snapshot.release_controller.cached_pool_history(root.path()),
            Some(history)
        );
        assert_eq!(
            snapshot.release_controller.release_efficiency(root.path()),
            0.5
        );
        let response = PressureResponse {
            level: PressureLevel::Orange,
            urgency: 0.4,
            scan_interval: Duration::from_secs(1),
            release_ballast_files: 0,
            max_delete_batch: 0,
            fallback_active: false,
            causing_mount: root.path().to_path_buf(),
            free_pct: 10.0,
            predicted_seconds: None,
        };
        assert_eq!(
            snapshot
                .release_controller
                .files_to_release(root.path(), &response, 2, 3),
            1,
            "restored efficiency and depletion both govern the next release"
        );
        assert!(
            !unavailable.exists(),
            "bootstrap accessed unrelated configured state"
        );
    }

    #[test]
    fn configured_bootstrap_missing_pool_does_not_create_a_snapshot_or_directory() {
        let root = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.paths.ballast_dir = root.path().join("missing").join("ballast");
        let platform: Arc<dyn Platform> = Arc::new(crate::platform::pal::MockPlatform::healthy());
        assert!(
            BootstrapDiscoverySnapshot::collect_with_history(&config, &platform, Vec::new())
                .unwrap()
                .is_none()
        );
        assert!(!root.path().join("missing").exists());
    }

    #[test]
    fn reload_retains_occupied_slot_and_discards_obsolete_completion() {
        let mut discovery = RetainedDiscovery::default();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        discovery.request();
        let now = Instant::now();
        assert!(
            discovery
                .poll(now, move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(1)
                })
                .is_none()
        );
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        for _ in 0..32 {
            discovery.request();
            assert!(
                discovery
                    .poll(now, || panic!("occupied slot replaced"))
                    .is_none()
            );
        }
        release_tx.send(()).unwrap();
        finish(&discovery);
        assert!(discovery.poll(now, || Ok(2)).is_none());
        finish(&discovery);
        assert_eq!(discovery.poll(now, || unreachable!()), Some(2));
        assert!(!discovery.pending());
    }

    #[test]
    fn only_an_outdated_lookup_that_still_runs_is_given_up() {
        let mut discovery = RetainedDiscovery::default();
        let mut lost = LostWorkers::default();
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        let now = Instant::now();
        discovery.request();
        discovery.poll(now, move || {
            let _ = release_rx.recv();
            Ok(1)
        });
        discovery.give_up_outdated(&mut lost);
        assert!(discovery.occupied(), "nobody asked again");

        discovery.request();
        discovery.give_up_outdated(&mut lost);
        assert!(!discovery.occupied());
        assert!(discovery.poll(now, || Ok(2)).is_none());
        finish(&discovery);
        discovery.request();
        discovery.give_up_outdated(&mut lost);
        assert!(discovery.occupied(), "it is done and gets collected");
        discovery.poll(now, || Ok(3));
        finish(&discovery);
        assert_eq!(discovery.poll(now, || unreachable!()), Some(3));
        drop(release_tx);
    }

    /// The slowest tick throttle sleeps a minute, plus the tick itself. A
    /// reload is polled twice in the tick that requests it (bd-a92q).
    #[test]
    fn a_result_nobody_could_collect_sooner_is_accepted_at_the_next_slow_tick() {
        let mut discovery = RetainedDiscovery::default();
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        discovery.request();
        let now = Instant::now();
        assert!(
            discovery
                .poll(now, move || {
                    release_rx.recv().unwrap();
                    Ok(1)
                })
                .is_none()
        );
        assert!(discovery.poll(now, || unreachable!()).is_none());
        release_tx.send(()).unwrap();
        finish(&discovery);
        let next_tick = now + 2 * DISCOVERY_MAX_AGE;
        assert_eq!(discovery.poll(next_tick, || unreachable!()), Some(1));
        assert!(!discovery.pending());
    }

    #[test]
    fn expired_results_and_panics_retry_without_granting_authority() {
        let mut discovery = RetainedDiscovery::default();
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        discovery.request();
        let now = Instant::now();
        assert!(
            discovery
                .poll(now, move || {
                    release_rx.recv().unwrap();
                    Ok(1)
                })
                .is_none()
        );
        let late = now + DISCOVERY_MAX_AGE + Duration::from_secs(1);
        assert!(discovery.poll(late, || unreachable!()).is_none());
        release_tx.send(()).unwrap();
        finish(&discovery);
        assert!(discovery.poll(late, || unreachable!()).is_none());
        assert!(discovery.pending());
        assert!(discovery.error().unwrap().contains("expired"));
        assert!(
            discovery
                .poll(late + DISCOVERY_RETRY, || panic!("native failure"))
                .is_none()
        );
        finish(&discovery);
        assert!(
            discovery
                .poll(late + DISCOVERY_RETRY, || unreachable!())
                .is_none()
        );
        assert!(discovery.error().unwrap().contains("panicked"));
    }

    #[test]
    fn generation_exhaustion_never_reuses_old_authority() {
        let mut discovery = RetainedDiscovery::<()> {
            generation: u64::MAX - 1,
            ..RetainedDiscovery::default()
        };
        discovery.request();
        assert!(discovery.pending());
        assert!(discovery.error().unwrap().contains("generation exhausted"));
        assert!(
            discovery
                .poll(Instant::now(), || panic!("exhausted generation spawned"))
                .is_none()
        );
    }

    #[test]
    fn dropping_discovery_does_not_wait_for_native_io() {
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (exited_tx, exited_rx) = mpsc::sync_channel(1);
        let mut discovery = RetainedDiscovery::<()>::default();
        discovery.request();
        discovery.poll(Instant::now(), move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            exited_tx.send(()).unwrap();
            Ok(())
        });
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(discovery);
        release_tx.send(()).unwrap();
        exited_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }
}
