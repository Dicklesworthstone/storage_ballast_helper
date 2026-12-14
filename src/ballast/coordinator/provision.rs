//! Grow only the uncovered portion of a pool's configured reserve.
//!
//! Adopted files already reserve space on this filesystem. Allocating a second
//! full pool wastes that headroom and can immediately trigger another release.
//! Credit verified bytes, never legacy file counts or a temporary smaller config:
//! lowering file_count would make the manager prune valid high-index files.

use std::path::Path;

use super::BallastPool;
use crate::ballast::manager::{BallastManager, ProvisionReport};
use crate::core::errors::{Result, SbhError};

fn directory_device(meta: &std::fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.is_dir().then(|| meta.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

pub(super) fn mount_device(mount: &Path) -> Option<u64> {
    directory_device(&std::fs::metadata(mount).ok()?)
}

/// A new reserve may need several directories. Verify the device that
/// would receive them, then verify the managed directory itself once it
/// exists. Follow an ancestor alias, but never a replaced final entry.
pub(super) fn refill_device_matches(mount: &Path, directory: &Path, expected: u64) -> bool {
    if mount_device(mount) != Some(expected) {
        return false;
    }
    for path in directory.ancestors() {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if path != directory && meta.is_symlink() => {
                return mount_device(path) == Some(expected);
            }
            Ok(meta) => return directory_device(&meta) == Some(expected),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    false
}

pub(super) fn provision(
    pool: &mut BallastPool,
    free_pct_check: Option<&dyn Fn() -> f64>,
) -> Result<ProvisionReport> {
    grow(pool, free_pct_check, usize::MAX, None)
}

pub(super) fn replenish_one(
    pool: &mut BallastPool,
    free_pct_check: Option<&dyn Fn() -> f64>,
) -> Result<ProvisionReport> {
    grow(pool, free_pct_check, 1, None)
}

pub(super) fn replenish_one_guarded(
    pool: &mut BallastPool,
    still_allowed: &dyn Fn() -> bool,
) -> Result<ProvisionReport> {
    grow(pool, None, 1, Some(still_allowed))
}

pub(super) fn provision_guarded(
    pool: &mut BallastPool,
    free_pct_check: Option<&dyn Fn() -> f64>,
    still_allowed: &dyn Fn() -> bool,
) -> Result<ProvisionReport> {
    grow(pool, free_pct_check, usize::MAX, Some(still_allowed))
}

fn check_permission(pool: &BallastPool, guard: Option<&dyn Fn() -> bool>) -> Result<()> {
    if guard.is_some_and(|allowed| !allowed()) {
        return Err(SbhError::io(
            &pool.ballast_dir,
            std::io::Error::new(std::io::ErrorKind::Interrupted, "ballast refill cancelled"),
        ));
    }
    Ok(())
}

fn empty_report(manager: &BallastManager) -> ProvisionReport {
    ProvisionReport {
        files_created: 0,
        files_skipped: 0,
        total_bytes: 0,
        errors: Vec::new(),
        skipped_for_floor: 0,
        floor_pct: manager.provision_floor_pct(),
        free_pct_after: None,
        created: Vec::new(),
    }
}

#[derive(Default)]
struct VerifiedBytes {
    total: u64,
    configured: u64,
}

fn verified_bytes(manager: &BallastManager) -> VerifiedBytes {
    let mut bytes = VerifiedBytes::default();
    for file in manager.inventory().iter().filter(|file| file.integrity_ok) {
        bytes.total = bytes.total.saturating_add(file.size);
        if file.index as usize <= manager.config().file_count {
            bytes.configured = bytes.configured.saturating_add(file.size);
        }
    }
    bytes
}

fn missing_bytes(target: u64, adopted: u64, managed: u64) -> u64 {
    target.saturating_sub(adopted.saturating_add(managed))
}

fn grow(
    pool: &mut BallastPool,
    free_pct_check: Option<&dyn Fn() -> f64>,
    max_files: usize,
    guard: Option<&dyn Fn() -> bool>,
) -> Result<ProvisionReport> {
    check_permission(pool, guard)?;
    if pool.stranded.files().is_empty() && guard.is_none() {
        // Preserve the manager's normal idempotent provision/repair behavior
        // when there is no retired reserve to credit.
        return if max_files == 1 {
            pool.manager.replenish_one(free_pct_check)
        } else {
            pool.manager.provision(free_pct_check)
        };
    }

    let mut report = empty_report(&pool.manager);
    report.errors = pool.stranded.refresh();
    check_permission(pool, guard)?;
    if !report.errors.is_empty() {
        // Unknown is not empty. A provisioner holding an old pool's lock must
        // not cause us to allocate a duplicate pool, nor block this caller.
        return Ok(report);
    }

    // Updating with the SAME config performs the manager's read-only rescan.
    // Refresh external CLI releases/provisioning without changing its index
    // range, platform, allocation strategy, or configured headroom floor.
    let config = pool.manager.config().clone();
    pool.manager.update_config(config);
    check_permission(pool, guard)?;
    report.files_skipped = pool
        .manager
        .inventory()
        .iter()
        .filter(|file| file.integrity_ok)
        .count();
    let target = pool.manager.configured_pool_bytes();
    let adopted = pool.stranded.bytes();
    let mut verified = verified_bytes(&pool.manager);

    for _ in 0..max_files.min(pool.expected_count()) {
        if let Err(error) = check_permission(pool, guard) {
            // Startup may have already completed another slot. Preserve its
            // report and inventory when shutdown revokes the next allocation.
            report.errors.push(error.to_string());
            break;
        }
        if missing_bytes(target, adopted, verified.total) == 0 {
            break;
        }
        // Keep the full config. Each step still rechecks actual file integrity
        // and applies the live after-allocation free-space floor under .lock.
        let attempt = if let Some(guard) = guard {
            pool.manager.replenish_one_guarded(free_pct_check, guard)
        } else {
            pool.manager.replenish_one(free_pct_check)
        };
        let step = match attempt {
            Ok(step) => step,
            Err(error) => {
                report
                    .errors
                    .push(format!("reserve growth failed: {error}"));
                break;
            }
        };
        let made_progress = step.files_created > 0;
        let halt = !made_progress || !step.errors.is_empty() || step.skipped_for_floor > 0;
        report.files_created = report.files_created.saturating_add(step.files_created);
        report.total_bytes = report.total_bytes.saturating_add(step.total_bytes);
        report.skipped_for_floor = report
            .skipped_for_floor
            .saturating_add(step.skipped_for_floor);
        report.free_pct_after = step.free_pct_after.or(report.free_pct_after);
        report.errors.extend(step.errors);
        report.created.extend(step.created);
        if halt {
            break;
        }
        // Explicit growth prunes verified surplus slots under the lock before
        // replacing a configured slot. The first replacement can therefore
        // leave total bytes flat or lower. Require real configured progress,
        // then recompute the deficit from all surviving reserve. Guarded
        // growth preserves surplus and must also increase the total.
        let before = verified;
        verified = verified_bytes(&pool.manager);
        if verified.configured <= before.configured
            || (guard.is_some() && verified.total <= before.total)
        {
            report.errors.push(
                "created ballast did not increase verified reserve; stopping growth".to_string(),
            );
            break;
        }
    }
    Ok(report)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::ballast::coordinator::{ProvisionStrategy, stranded::StrandedReserve};
    use crate::ballast::release::BallastReleaseController;
    use crate::core::config::BallastConfig;
    use crate::monitor::pid::PressureLevel;
    use rustix::fs::{FlockOperation, flock};
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::path::{Path, PathBuf};

    const UNIT: u64 = 8192;

    fn config(count: usize, size: u64) -> BallastConfig {
        BallastConfig {
            file_count: count,
            file_size_bytes: size,
            replenish_cooldown_minutes: 0,
            auto_provision: true,
            overrides: BTreeMap::new(),
        }
    }

    fn fixture(
        count: usize,
        size: u64,
        retired_count: usize,
        retired_size: u64,
    ) -> (tempfile::TempDir, BallastPool) {
        let temp = tempfile::tempdir().unwrap();
        let active = temp.path().join("active");
        let retired = temp.path().join("retired");
        let mut legacy =
            BallastManager::new_unfloored(retired.clone(), config(retired_count, retired_size))
                .unwrap();
        let report = legacy.provision(None).unwrap();
        assert_eq!(report.files_created, retired_count, "{report:?}");
        let stranded = StrandedReserve::discover(&[retired], &active, temp.path());
        assert_eq!(stranded.files().len(), retired_count);
        let mut manager = BallastManager::new(active.clone(), config(count, size)).unwrap();
        manager.set_provision_floor(0.0);
        let pool = BallastPool {
            refill_device: mount_device(temp.path()),
            mount_point: temp.path().to_path_buf(),
            ballast_dir: active,
            fs_type: "ext4".to_string(),
            strategy: ProvisionStrategy::Fallocate,
            manager,
            stranded,
            unreachable_reserve: Vec::new(),
        };
        (temp, pool)
    }

    fn file(dir: &Path, index: u32) -> PathBuf {
        dir.join(format!("SBH_BALLAST_FILE_{index:05}.dat"))
    }

    fn mixed_reserve(surplus_size: u64) -> (tempfile::TempDir, BallastPool) {
        let (temp, pool) = fixture(4, UNIT, 1, UNIT);
        // A previous configuration left one verified slot above the new
        // count. Use a real slot with its original index, size and header.
        let seed = temp.path().join("seed");
        let mut old = BallastManager::new_unfloored(seed.clone(), config(5, surplus_size)).unwrap();
        assert_eq!(old.provision(None).unwrap().files_created, 5);
        fs::create_dir_all(&pool.ballast_dir).unwrap();
        fs::rename(file(&seed, 5), file(&pool.ballast_dir, 5)).unwrap();
        (temp, pool)
    }

    #[test]
    fn explicit_growth_replaces_pruned_surplus_and_fills_the_remaining_deficit() {
        for surplus_size in [UNIT, 2 * UNIT] {
            let (_temp, mut pool) = mixed_reserve(surplus_size);
            pool.manager.refresh_inventory();
            assert_eq!(pool.releasable_bytes(), UNIT + surplus_size);
            let report = provision(&mut pool, None).unwrap();
            assert!(report.errors.is_empty(), "{report:?}");
            assert_eq!(report.files_created, 3);
            assert_eq!(report.total_bytes, 3 * UNIT);
            assert_eq!(report.created.len(), 3);
            assert!(!file(&pool.ballast_dir, 5).exists());
            assert_eq!(pool.stranded.bytes(), UNIT);
            assert_eq!(verified_bytes(&pool.manager).configured, 3 * UNIT);
            assert_eq!(pool.releasable_bytes(), 4 * UNIT);
            assert_eq!(provision(&mut pool, None).unwrap().files_created, 0);
        }
    }

    #[test]
    fn one_slot_refill_reports_progress_even_when_surplus_was_pruned() {
        let (_temp, mut pool) = mixed_reserve(UNIT);
        for count in 1..=3 {
            let report = replenish_one(&mut pool, None).unwrap();
            assert!(report.errors.is_empty(), "{report:?}");
            assert_eq!(report.files_created, 1);
            assert_eq!(pool.actual_count(), count);
        }
        assert_eq!(replenish_one(&mut pool, None).unwrap().files_created, 0);
        assert_eq!(pool.releasable_bytes(), 4 * UNIT);
    }

    #[test]
    fn guarded_growth_credits_surplus_and_full_mixed_reserve_remains_untouched() {
        let (_temp, mut pool) = mixed_reserve(2 * UNIT);
        let surplus = file(&pool.ballast_dir, 5);
        let original = fs::read(&surplus).unwrap();
        let report = provision_guarded(&mut pool, None, &|| true).unwrap();
        assert!(report.errors.is_empty(), "{report:?}");
        assert_eq!(report.files_created, 1);
        assert_eq!(pool.releasable_bytes(), 4 * UNIT);
        let again = provision(&mut pool, Some(&|| panic!("already covered"))).unwrap();
        assert!(again.errors.is_empty(), "{again:?}");
        assert_eq!(again.files_created, 0);
        assert_eq!(fs::read(surplus).unwrap(), original);
    }

    #[test]
    fn a_creation_receipt_without_verified_allocation_still_stops_growth() {
        use crate::platform::pal::MockPlatform;
        use std::sync::Arc;

        let (_temp, mut pool) = mixed_reserve(UNIT);
        // This platform reports zero allocated blocks for all new slots.
        pool.manager = BallastManager::with_platform(
            pool.ballast_dir.clone(),
            config(4, UNIT),
            Arc::new(MockPlatform::healthy()),
        )
        .unwrap();
        pool.manager.set_provision_floor(0.0);
        pool.manager.set_skip_fallocate(true);
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 1, "{report:?}");
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("did not increase verified reserve"));
        assert_eq!(verified_bytes(&pool.manager).configured, 0);
        assert!(!file(&pool.ballast_dir, 2).exists());
    }

    #[test]
    fn a_fully_adopted_reserve_does_not_allocate_a_second_pool() {
        let (_temp, mut pool) = fixture(3, UNIT, 1, 3 * UNIT);
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 0);
        assert_eq!(report.total_bytes, 0);
        assert!(report.errors.is_empty());
        assert!(!pool.ballast_dir.exists());
        assert_eq!(pool.expected_count(), 3, "configured intent is unchanged");
        assert_eq!(pool.releasable_bytes(), 3 * UNIT);
        assert_eq!(replenish_one(&mut pool, None).unwrap().files_created, 0);
        assert!(!pool.ballast_dir.exists());
    }

    #[test]
    fn partial_adoption_creates_only_the_rounded_up_byte_deficit() {
        let (_temp, mut pool) = fixture(5, UNIT, 1, UNIT + UNIT / 2);
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 4, "{report:?}");
        assert_eq!(report.total_bytes, 4 * UNIT);
        assert_eq!(report.created.len(), 4);
        assert!(report.errors.is_empty());
        assert_eq!(pool.expected_count(), 5);
        assert_eq!(pool.actual_count(), 4);
        assert_eq!(pool.stranded.files().len(), 1);
        assert!(!file(&pool.ballast_dir, 5).exists());
        assert!(pool.releasable_bytes() >= 5 * UNIT);
        assert!(pool.releasable_bytes() < 6 * UNIT);
    }

    #[test]
    fn many_small_legacy_files_do_not_satisfy_a_larger_byte_target() {
        let (_temp, mut pool) = fixture(3, 2 * UNIT, 4, UNIT);
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(
            report.files_created, 1,
            "four old files cover only two new slots"
        );
        assert_eq!(report.total_bytes, 2 * UNIT);
        assert_eq!(pool.releasable_bytes(), 6 * UNIT);
    }

    #[test]
    fn daemon_replenishment_remains_one_file_at_a_time() {
        let (_temp, mut pool) = fixture(5, UNIT, 1, UNIT);
        for count in 1..=4 {
            let report = replenish_one(&mut pool, None).unwrap();
            assert_eq!(report.files_created, 1);
            assert_eq!(report.total_bytes, UNIT);
            assert_eq!(pool.actual_count(), count);
        }
        assert_eq!(replenish_one(&mut pool, None).unwrap().files_created, 0);
        assert_eq!(pool.releasable_bytes(), 5 * UNIT);
    }

    #[test]
    fn externally_released_legacy_files_are_not_credited() {
        let (_temp, mut pool) = fixture(3, UNIT, 3, UNIT);
        fs::remove_file(&pool.stranded.files()[0].0).unwrap();
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 1);
        assert_eq!(pool.stranded.files().len(), 2);
        assert_eq!(pool.releasable_bytes(), 3 * UNIT);
        assert!(report.errors.is_empty());
    }

    #[test]
    fn corrupt_legacy_bytes_do_not_hide_a_missing_reserve() {
        let (_temp, mut pool) = fixture(3, UNIT, 1, 3 * UNIT);
        let retired = pool.stranded.files()[0].0.clone();
        fs::write(&retired, b"not reserve any longer").unwrap();
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 3);
        assert_eq!(pool.stranded.files().len(), 0);
        assert_eq!(fs::read(retired).unwrap(), b"not reserve any longer");
    }

    #[test]
    fn refreshing_managed_inventory_preserves_high_index_files() {
        use std::os::unix::fs::MetadataExt;
        let (_temp, mut pool) = fixture(3, UNIT, 1, UNIT);
        pool.manager.provision(None).unwrap();
        let retained = file(&pool.ballast_dir, 3);
        let inode = fs::metadata(&retained).unwrap().ino();
        fs::remove_file(file(&pool.ballast_dir, 1)).unwrap();
        fs::remove_file(file(&pool.ballast_dir, 2)).unwrap();
        // Cached inventory still claims three managed files. A re-scan must
        // see the loss, without lowering file_count and pruning index three.
        assert_eq!(pool.actual_count(), 3);
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 1);
        assert_eq!(pool.actual_count(), 2);
        assert_eq!(pool.expected_count(), 3);
        assert_eq!(fs::metadata(retained).unwrap().ino(), inode);
        assert_eq!(pool.releasable_bytes(), 3 * UNIT);
    }

    #[test]
    fn broken_managed_files_are_not_credited_as_verified_reserve() {
        let (_temp, mut pool) = fixture(3, UNIT, 1, UNIT);
        fs::create_dir_all(&pool.ballast_dir).unwrap();
        fs::write(file(&pool.ballast_dir, 1), b"partial old allocation").unwrap();
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 2);
        assert_eq!(verified_bytes(&pool.manager).total, 2 * UNIT);
        assert_eq!(pool.expected_count(), 3);
        assert!(report.errors.is_empty());
    }

    #[test]
    fn adopted_credit_never_bypasses_the_live_headroom_floor() {
        let (_temp, mut pool) = fixture(3, UNIT, 1, UNIT);
        pool.manager.set_provision_floor(20.0);
        let report = provision(&mut pool, Some(&|| 0.0)).unwrap();
        assert_eq!(report.files_created, 0);
        assert!(report.skipped_for_floor > 0);
        assert_eq!(report.floor_pct, 20.0);
        assert!(report.errors.is_empty());
        assert!(pool.stranded.files()[0].0.exists());
        assert!(!file(&pool.ballast_dir, 1).exists());
    }

    #[test]
    fn unavailable_legacy_inventory_defers_growth_without_waiting_or_allocating() {
        let (_temp, mut pool) = fixture(3, UNIT, 1, UNIT);
        let retired_dir = pool.stranded.files()[0].0.parent().unwrap().to_path_buf();
        let lock = File::open(retired_dir.join(".lock")).unwrap();
        flock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 0);
        assert!(!report.errors.is_empty());
        assert!(!pool.ballast_dir.exists());
        flock(&lock, FlockOperation::Unlock).unwrap();
        drop(lock);
        assert_eq!(provision(&mut pool, None).unwrap().files_created, 2);
    }

    #[test]
    fn managed_lock_failure_is_reported_without_discarding_adopted_reserve() {
        let (_temp, mut pool) = fixture(3, UNIT, 1, UNIT);
        fs::write(&pool.ballast_dir, b"not a directory").unwrap();
        let report = provision(&mut pool, None).unwrap();
        assert_eq!(report.files_created, 0);
        assert!(!report.errors.is_empty());
        assert!(pool.stranded.files()[0].0.exists());
        assert_eq!(pool.stranded.bytes(), UNIT);
    }

    #[test]
    fn zero_target_preserves_old_reserve_without_creating_an_active_pool() {
        let (_temp, mut pool) = fixture(0, UNIT, 2, UNIT);
        assert_eq!(provision(&mut pool, None).unwrap().files_created, 0);
        assert!(!pool.ballast_dir.exists());
        assert_eq!(pool.stranded.files().len(), 2);
    }

    #[test]
    fn a_pool_without_adopted_files_keeps_normal_provision_and_replenish_behavior() {
        let (_temp, mut pool) = fixture(3, UNIT, 0, UNIT);
        assert_eq!(provision(&mut pool, None).unwrap().files_created, 3);
        pool.manager.release(2).unwrap();
        assert_eq!(replenish_one(&mut pool, None).unwrap().files_created, 1);
        assert_eq!(pool.actual_count(), 2);
    }

    #[test]
    fn guarded_startup_cancellation_preserves_completed_file_evidence() {
        let (_temp, mut pool) = fixture(3, UNIT, 0, UNIT);
        let first = file(&pool.ballast_dir, 1);
        let lock_path = pool.ballast_dir.join(".lock");
        // Revoke only after the first manager operation has returned and
        // released its lock, so its finalized file must remain credited.
        let allowed = || {
            if !first.exists() {
                return true;
            }
            let lock = File::open(&lock_path).unwrap();
            if flock(&lock, FlockOperation::NonBlockingLockExclusive).is_err() {
                return true;
            }
            flock(&lock, FlockOperation::Unlock).unwrap();
            false
        };
        let report = provision_guarded(&mut pool, None, &allowed).unwrap();
        assert_eq!(report.files_created, 1, "{report:?}");
        assert_eq!(report.total_bytes, UNIT);
        assert_eq!(report.created, vec![(first.clone(), UNIT)]);
        assert_eq!(report.errors.len(), 1, "{report:?}");
        assert!(report.errors[0].contains("cancelled"));
        assert_eq!(pool.actual_count(), 1);
        assert!(first.exists());
        assert!(!file(&pool.ballast_dir, 2).exists());
    }

    #[test]
    fn guarded_growth_revalidates_a_cached_full_pool_before_crediting_it() {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt;

        for sparse in [false, true] {
            let (_temp, mut pool) = fixture(3, UNIT, 0, UNIT);
            assert_eq!(provision(&mut pool, None).unwrap().files_created, 3);
            let damaged = file(&pool.ballast_dir, 1);
            if sparse {
                let header = fs::read(&damaged).unwrap()[..4096].to_vec();
                let mut slot = File::create(&damaged).unwrap();
                slot.set_len(UNIT).unwrap();
                slot.write_all(&header).unwrap();
                slot.sync_all().unwrap();
                // The case needs a hole. APFS allocates the extended range
                // here, so the slot is a real, fully allocated reserve and
                // keeping it is right; only a filesystem that kept the hole
                // can build this damage.
                if fs::metadata(&damaged).unwrap().blocks().saturating_mul(512) >= UNIT {
                    continue;
                }
            } else {
                fs::write(&damaged, vec![7; usize::try_from(UNIT).unwrap()]).unwrap();
            }
            assert_eq!(verified_bytes(&pool.manager).total, 3 * UNIT);
            let report = replenish_one_guarded(&mut pool, &|| true).unwrap();
            assert_eq!(report.files_created, 1, "sparse={sparse}: {report:?}");
            assert_eq!(report.total_bytes, UNIT);
            assert!(report.errors.is_empty(), "{report:?}");
            assert_eq!(pool.manager.verify().unwrap().files_ok, 3);
        }
    }

    #[test]
    fn byte_deficit_saturates_instead_of_wrapping() {
        assert_eq!(missing_bytes(u64::MAX, u64::MAX, u64::MAX), 0);
        assert_eq!(missing_bytes(0, 0, 0), 0);
        assert_eq!(missing_bytes(u64::MAX, 1, 1), u64::MAX - 2);
        assert_eq!(missing_bytes(100, 40, 20), 40);
        assert_eq!(missing_bytes(100, 120, 0), 0);
    }

    /// The monitor observes pressure, admits one attempt, invokes the same
    /// provisioner as replenish_for_mount, and acknowledges actual creations.
    /// Keep the controller in the test: direct provisioner tests alone cannot
    /// catch a scheduler that never lets a byte-deficient pool reach it.
    fn maintenance_tick(
        pool: &mut BallastPool,
        controller: &mut BallastReleaseController,
        level: PressureLevel,
        free_pct_check: Option<&dyn Fn() -> f64>,
    ) -> Option<ProvisionReport> {
        controller.observe_level(&pool.mount_point, level);
        if !controller.is_ready_for_replenish(
            &pool.mount_point,
            level,
            pool.available_count(),
            pool.expected_count(),
        ) {
            return None;
        }
        let report = replenish_one(pool, free_pct_check).unwrap();
        if report.files_created > 0 {
            controller.on_replenished(&pool.mount_point, report.files_created);
        }
        Some(report)
    }

    #[test]
    fn scheduled_maintenance_rebuilds_bytes_despite_a_surplus_legacy_count() {
        let (_temp, mut pool) = fixture(3, 2 * UNIT, 4, UNIT);
        let mut controller = BallastReleaseController::new(0);
        assert_eq!(pool.available_count(), 4);
        assert_eq!(pool.expected_count(), 3);
        assert_eq!(pool.releasable_bytes(), 4 * UNIT);
        let retired = pool.stranded.files()[0].0.clone();
        let retained = fs::read(&retired).unwrap();

        let report =
            maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).unwrap();
        assert!(report.errors.is_empty(), "{report:?}");
        assert_eq!(report.files_created, 1);
        assert_eq!(report.total_bytes, 2 * UNIT);
        assert_eq!(pool.releasable_bytes(), 6 * UNIT);
        assert_eq!(pool.actual_count(), 1);
        assert_eq!(pool.expected_count(), 3);
        assert_eq!(fs::read(retired).unwrap(), retained);
        assert!(maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).is_none());
    }

    #[test]
    fn scheduled_full_adopted_pool_is_a_paced_noop_not_a_duplicate_allocation() {
        let (_temp, mut pool) = fixture(3, UNIT, 1, 3 * UNIT);
        let mut controller = BallastReleaseController::new(0);
        let report =
            maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).unwrap();
        assert_eq!(report.files_created, 0);
        assert_eq!(report.total_bytes, 0);
        assert!(report.errors.is_empty());
        assert!(!pool.ballast_dir.exists());
        assert_eq!(pool.releasable_bytes(), 3 * UNIT);
        // No successful-creation callback was sent, but the probe is paced.
        assert!(maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).is_none());
        assert!(!pool.ballast_dir.exists());
    }

    #[test]
    fn scheduled_rebuild_still_obeys_headroom_and_paces_floor_refusals() {
        let (_temp, mut pool) = fixture(3, 2 * UNIT, 4, UNIT);
        pool.manager.set_provision_floor(20.0);
        let mut controller = BallastReleaseController::new(0);
        let report = maintenance_tick(
            &mut pool,
            &mut controller,
            PressureLevel::Green,
            Some(&|| 0.0),
        )
        .unwrap();
        assert_eq!(report.files_created, 0);
        assert!(report.skipped_for_floor > 0);
        assert!(report.errors.is_empty());
        assert_eq!(pool.stranded.bytes(), 4 * UNIT);
        assert!(!file(&pool.ballast_dir, 1).exists());
        // Better headroom does not turn a single monitor tick into a busy retry.
        assert!(
            maintenance_tick(
                &mut pool,
                &mut controller,
                PressureLevel::Green,
                Some(&|| 100.0),
            )
            .is_none()
        );
        assert!(!file(&pool.ballast_dir, 1).exists());
    }

    #[test]
    fn scheduled_busy_legacy_pool_is_preserved_and_the_failed_probe_is_paced() {
        let (_temp, mut pool) = fixture(3, 2 * UNIT, 4, UNIT);
        let mut controller = BallastReleaseController::new(0);
        let retired = pool.stranded.files()[0].0.clone();
        let lock = File::open(retired.parent().unwrap().join(".lock")).unwrap();
        flock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
        let report =
            maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).unwrap();
        assert_eq!(report.files_created, 0);
        assert!(!report.errors.is_empty());
        assert!(retired.exists());
        assert!(!pool.ballast_dir.exists());
        flock(&lock, FlockOperation::Unlock).unwrap();
        drop(lock);
        assert!(maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).is_none());
        assert!(!pool.ballast_dir.exists());
    }

    #[test]
    fn scheduled_validation_replaces_missing_coverage_hidden_by_a_full_legacy_count() {
        let (_temp, mut pool) = fixture(3, UNIT, 3, UNIT);
        let retired = pool.stranded.files()[0].0.clone();
        fs::write(&retired, b"not a valid reserve").unwrap();
        assert_eq!(
            pool.available_count(),
            3,
            "cached inventory still looks full"
        );
        let mut controller = BallastReleaseController::new(0);
        let report =
            maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).unwrap();
        assert!(report.errors.is_empty(), "{report:?}");
        assert_eq!(report.files_created, 1);
        assert_eq!(pool.stranded.files().len(), 2);
        assert_eq!(pool.releasable_bytes(), 3 * UNIT);
        // Rebuild in the managed pool, never overwrite an invalid legacy file.
        assert_eq!(fs::read(retired).unwrap(), b"not a valid reserve");
        assert_eq!(pool.actual_count(), 1);
    }

    #[test]
    fn scheduled_disabled_pool_never_creates_an_active_reserve() {
        let (_temp, mut pool) = fixture(0, UNIT, 2, UNIT);
        let mut controller = BallastReleaseController::new(0);
        assert!(maintenance_tick(&mut pool, &mut controller, PressureLevel::Green, None).is_none());
        assert!(!pool.ballast_dir.exists());
        assert_eq!(pool.stranded.files().len(), 2);
    }
}
