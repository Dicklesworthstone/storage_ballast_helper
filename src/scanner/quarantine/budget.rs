//! Cooperative traversal budgets for quarantine drains.
//!
//! A paused purge leaves its manifest and remaining payload in place. The
//! filesystem itself is the continuation: the next call opens and validates
//! the record again, then visits only the children still present. No deletion
//! authority, open descriptor, or mutable traversal cursor survives a call.
//!
//! This bounds traversal work, not elapsed time. Directory inventory, record
//! I/O, synchronization, and an individual kernel operation can still block.

#[cfg(any(test, feature = "daemon"))]
use super::{
    DrainOutcome, QuarantineInventoryIssue, QuarantineRecord, QuarantineRecoveryFailure,
    QuarantineStore,
};
#[cfg(any(test, feature = "daemon"))]
use crate::core::errors::{Result, SbhError};
#[cfg(any(test, feature = "daemon"))]
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    time::Instant,
};

/// Traversal checkpoints shared by all payloads in one default drain call.
///
/// Checkpoints occur before record attempts, payload lookup, descent,
/// directory iteration and unlink. This is not a count of reclaimed files
/// or a wall-clock deadline. Explicit single-entry `purge` keeps its
/// synchronous completion semantics.
pub const DEFAULT_DRAIN_WORK: usize = 16_384;

/// Maximum payload unlink attempts authorized by one live pressure sample.
/// Manifest admission always renews separately, even for a smaller payload.
pub(super) const PRESSURE_RECHECK_UNLINKS: usize = 64;

#[derive(Debug)]
pub(super) struct PurgeBudget {
    remaining: Option<usize>,
}

impl PurgeBudget {
    pub(super) const fn bounded(steps: usize) -> Self {
        Self {
            remaining: Some(steps),
        }
    }

    pub(super) const fn unlimited() -> Self {
        Self { remaining: None }
    }

    pub(super) const fn exhausted(&self) -> bool {
        matches!(self.remaining, Some(0))
    }

    pub(super) fn take(&mut self) -> bool {
        match &mut self.remaining {
            None => true,
            Some(0) => false,
            Some(remaining) => {
                *remaining -= 1;
                true
            }
        }
    }
}

#[cfg(any(test, feature = "daemon"))]
pub struct StoreMaintenanceOutcome {
    pub(crate) root: PathBuf,
    /// Remaining decision-time estimates for this deduplicated store. Unknown
    /// aggregate coverage makes every store's attribution unknown as well.
    pub(crate) held_bytes: Option<u64>,
    pub(crate) reason: &'static str,
    pub(crate) drained: DrainOutcome,
}

#[cfg(any(test, feature = "daemon"))]
pub struct MaintenanceSweepOutcome {
    pub(crate) held_bytes: Option<u64>,
    pub(crate) stores: Vec<StoreMaintenanceOutcome>,
    pub(crate) issues: Vec<QuarantineInventoryIssue>,
}

#[cfg(any(test, feature = "daemon"))]
struct StoreInventory {
    store: QuarantineStore,
    identity: Option<(u64, u64)>,
    records: Vec<QuarantineRecord>,
    issues: Vec<QuarantineInventoryIssue>,
}

#[cfg(any(test, feature = "daemon"))]
fn store_identity(path: &Path) -> io::Result<Option<(u64, u64)>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "quarantine store is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(Some((metadata.dev(), metadata.ino())))
    }
    #[cfg(not(unix))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "quarantine capacity requires native store identities",
        ))
    }
}

#[cfg(any(test, feature = "daemon"))]
fn read_inventory(store: &QuarantineStore, device: Option<u64>) -> Result<StoreInventory> {
    let before = store_identity(store.root()).map_err(|error| SbhError::io(store.root(), error))?;
    if let (Some(expected), Some((actual, _))) = (device, before)
        && expected != actual
    {
        return Err(SbhError::io(
            store.root(),
            io::Error::new(
                io::ErrorKind::InvalidData,
                "quarantine store changed filesystem",
            ),
        ));
    }
    let inventory = store.inventory()?;
    let after = store_identity(store.root()).map_err(|error| SbhError::io(store.root(), error))?;
    if before != after {
        return Err(SbhError::io(
            store.root(),
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "quarantine store changed during inventory",
            ),
        ));
    }
    Ok(StoreInventory {
        store: store.clone(),
        identity: before,
        records: inventory.records,
        issues: inventory.issues,
    })
}

#[cfg(any(test, feature = "daemon"))]
// An error adapter: callers hand over owned errors and messages.
#[allow(clippy::needless_pass_by_value)]
fn inventory_issue(path: &Path, error: impl ToString) -> QuarantineInventoryIssue {
    QuarantineInventoryIssue {
        path: path.to_path_buf(),
        error: error.to_string(),
    }
}

#[cfg(any(test, feature = "daemon"))]
fn ordered_records(inventories: &[StoreInventory]) -> Vec<(usize, usize)> {
    let mut ordered: Vec<_> = inventories
        .iter()
        .enumerate()
        .flat_map(|(store, inventory)| {
            (0..inventory.records.len()).map(move |entry| (store, entry))
        })
        .collect();
    ordered.sort_by(|&(left_store, left_entry), &(right_store, right_entry)| {
        let left = &inventories[left_store].records[left_entry];
        let right = &inventories[right_store].records[right_entry];
        left.quarantined_at
            .cmp(&right.quarantined_at)
            .then_with(|| left.decision_id.cmp(&right.decision_id))
            .then_with(|| {
                inventories[left_store]
                    .store
                    .root()
                    .cmp(inventories[right_store].store.root())
            })
    });
    ordered
}

/// A cap is authority to discard still-recoverable data. Read-only renewal
/// takes no store locks, so a concurrent undo cannot leave old peer bytes
/// authorizing admission of another cap purge. Only this attempt's active
/// recovery-state transition and its finalized removals may differ from the
/// reviewed view. One admitted artifact retains cap authority for its bounded
/// traversal; ongoing policy/native checks remain separate and live.
#[cfg(any(test, feature = "daemon"))]
fn cap_inventory_current(
    inventories: &[StoreInventory],
    completed: &HashSet<(usize, usize)>,
    active: (usize, usize),
    fresh: &QuarantineRecord,
    current: &dyn Fn() -> bool,
    recovery: &dyn Fn(&QuarantineRecoveryFailure),
) -> std::result::Result<(), QuarantineInventoryIssue> {
    for (index, reviewed) in inventories.iter().enumerate() {
        if !current() {
            return Err(inventory_issue(
                reviewed.store.root(),
                "quarantine sweep was cancelled",
            ));
        }
        let renewed = read_inventory(
            &reviewed.store,
            reviewed.identity.map(|identity| identity.0),
        )
        .map_err(|error| {
            if let Some(failure) =
                QuarantineRecoveryFailure::from_error(&error, None, Instant::now())
            {
                recovery(&failure);
            }
            inventory_issue(reviewed.store.root(), error)
        })?;
        if renewed.identity != reviewed.identity || !renewed.issues.is_empty() {
            return Err(inventory_issue(
                reviewed.store.root(),
                "quarantine capacity inventory became incomplete or changed identity",
            ));
        }
        let expected = reviewed
            .records
            .iter()
            .enumerate()
            .filter(|(entry, _)| !completed.contains(&(index, *entry)))
            .map(|(entry, record)| {
                if active == (index, entry) {
                    fresh
                } else {
                    record
                }
            });
        if !expected.eq(renewed.records.iter()) {
            return Err(inventory_issue(
                reviewed.store.root(),
                "quarantine capacity inventory changed; retain remaining entries for a fresh sweep",
            ));
        }
    }
    Ok(())
}

/// Maintain all known stores of one monitored filesystem under one byte cap.
/// TTL honors the caller's store rotation before the global oldest-first cap;
/// both share one traversal budget.
/// Zero work inventories only. Incomplete inventories permit independently
/// verified expiry but never authorize cap-only removal or a complete held sum.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
#[cfg(any(test, feature = "daemon"))]
pub(crate) fn sweep_maintenance_stores<S: Into<super::DrainSelection>>(
    stores: &[QuarantineStore],
    now_unix: u64,
    cap_bytes: Option<u64>,
    mut device: Option<u64>,
    max_steps: usize,
    current: &dyn Fn() -> bool,
    select: &mut dyn FnMut(&QuarantineStore, &QuarantineRecord) -> S,
    gate: &mut dyn FnMut(&QuarantineStore, &QuarantineRecord) -> bool,
    recovery: &mut dyn FnMut(&QuarantineRecoveryFailure),
) -> MaintenanceSweepOutcome {
    let recovery = RefCell::new(recovery);
    let recovering = Cell::new(false);
    let observe_recovery = |failure: &QuarantineRecoveryFailure| {
        recovering.set(true);
        (*recovery.borrow_mut())(failure);
    };
    let mut inventories: Vec<StoreInventory> = Vec::new();
    let mut issues = Vec::new();
    for store in stores {
        if !current() {
            issues.push(inventory_issue(
                store.root(),
                "quarantine sweep was cancelled",
            ));
            break;
        }
        match read_inventory(store, device) {
            Ok(inventory) => {
                if let Some(identity) = inventory.identity {
                    device.get_or_insert(identity.0);
                    if let Some(prior) = inventories
                        .iter_mut()
                        .find(|prior| prior.identity == Some(identity))
                    {
                        // An alias may not match the spelling recorded in a
                        // manifest. Prefer a complete view of this same store,
                        // never sum both names or discard distinct nested stores.
                        if !prior.issues.is_empty() && inventory.issues.is_empty() {
                            *prior = inventory;
                        }
                        continue;
                    }
                }
                inventories.push(inventory);
            }
            Err(error) => {
                if let Some(failure) =
                    QuarantineRecoveryFailure::from_error(&error, None, Instant::now())
                {
                    observe_recovery(&failure);
                }
                issues.push(inventory_issue(store.root(), error));
                if recovering.get() {
                    break;
                }
            }
        }
    }
    let mut outcomes: Vec<_> = inventories
        .iter()
        .map(|inventory| StoreMaintenanceOutcome {
            root: inventory.store.root().to_path_buf(),
            held_bytes: None,
            reason: "ttl",
            drained: DrainOutcome::default(),
        })
        .collect();
    let mut budget = PurgeBudget::bounded(max_steps);
    let mut paused = HashSet::new();
    let mut ttl_attempted = false;
    if max_steps > 0 && !recovering.get() {
        let expiry_order = inventories
            .iter()
            .enumerate()
            .flat_map(|(index, inventory)| {
                (0..inventory.records.len()).map(move |entry| (index, entry))
            });
        for (index, entry) in expiry_order {
            let inventory = &inventories[index];
            if !current() {
                issues.push(inventory_issue(
                    inventory.store.root(),
                    "quarantine sweep was cancelled",
                ));
                break;
            }
            let record = &inventory.records[entry];
            if record.expires_at > now_unix || paused.contains(&index) {
                continue;
            }
            let out = &mut outcomes[index].drained;
            if inventory.store.cooling_down(&record.decision_id, now_unix) {
                out.skipped_stuck += 1;
                continue;
            }
            ttl_attempted = true;
            let keep_going = inventory.store.try_purge_with_receipts(
                record,
                now_unix,
                out,
                &mut budget,
                &mut |fresh| select(&inventory.store, fresh),
                &mut |fresh| gate(&inventory.store, fresh),
                None,
                Some(&mut |failure| observe_recovery(failure)),
            );
            if !keep_going {
                paused.insert(index);
            }
            if budget.exhausted() || recovering.get() {
                break;
            }
        }
    }
    // Idle sweeps parse once. Actual expiry can change recovery state as well
    // as remove records, so renew the remaining view before deriving cap work.
    if ttl_attempted && !recovering.get() {
        for inventory in &mut inventories {
            if !current() {
                issues.push(inventory_issue(
                    inventory.store.root(),
                    "quarantine sweep was cancelled",
                ));
                break;
            }
            match read_inventory(&inventory.store, device) {
                Ok(current) if current.identity == inventory.identity => {
                    inventory.records = current.records;
                    inventory.issues.extend(current.issues);
                }
                Ok(_) => issues.push(inventory_issue(
                    inventory.store.root(),
                    "quarantine store changed identity after expiry",
                )),
                Err(error) => {
                    if let Some(failure) =
                        QuarantineRecoveryFailure::from_error(&error, None, Instant::now())
                    {
                        observe_recovery(&failure);
                    }
                    issues.push(inventory_issue(inventory.store.root(), error));
                    if recovering.get() {
                        break;
                    }
                }
            }
        }
    }
    let mut held = inventories
        .iter()
        .flat_map(|inventory| &inventory.records)
        .fold(0u64, |sum, record| sum.saturating_add(record.size_bytes));
    let mut complete = issues.is_empty()
        && inventories
            .iter()
            .all(|inventory| inventory.issues.is_empty())
        && !recovering.get()
        && current();
    let mut completed = HashSet::new();
    if complete
        && max_steps > 0
        && !budget.exhausted()
        && let Some(cap) = cap_bytes
        && held > cap
    {
        for (index, entry) in ordered_records(&inventories) {
            if held <= cap || budget.exhausted() || recovering.get() {
                break;
            }
            let inventory = &inventories[index];
            let record = &inventory.records[entry];
            if paused.contains(&index) {
                continue;
            }
            let out = &mut outcomes[index].drained;
            if inventory.store.cooling_down(&record.decision_id, now_unix) {
                out.skipped_stuck += 1;
                continue;
            }
            let before_entries = out.entries;
            let before_completed = out.completed.len();
            let before_bytes = out.bytes;
            let mut invalidated = None;
            let mut policy_denied = false;
            // The native purge calls its gate at admission and after durable
            // recovery-state revocation, before touching payload bytes. Later
            // checkpoints keep policy live without reparsing every peer's
            // manifest for each 64 unlinks of this already admitted artifact.
            let mut admission_checks = 2;
            let keep_going = inventory.store.try_purge_with_receipts(
                record,
                now_unix,
                out,
                &mut budget,
                &mut |fresh| select(&inventory.store, fresh),
                &mut |fresh| {
                    if !gate(&inventory.store, fresh) {
                        policy_denied = true;
                        return false;
                    }
                    if admission_checks == 0 {
                        return true;
                    }
                    admission_checks -= 1;
                    match cap_inventory_current(
                        &inventories,
                        &completed,
                        (index, entry),
                        fresh,
                        current,
                        &observe_recovery,
                    ) {
                        Ok(()) => {
                            let allowed = gate(&inventory.store, fresh);
                            policy_denied |= !allowed;
                            allowed
                        }
                        Err(issue) => {
                            invalidated = Some(issue);
                            false
                        }
                    }
                },
                None,
                Some(&mut |failure| observe_recovery(failure)),
            );
            if out.completed.len() > before_completed {
                completed.insert((index, entry));
                held = held.saturating_sub(out.bytes.saturating_sub(before_bytes));
                outcomes[index].reason = "size cap";
            } else if out.entries > before_entries {
                out.entries = before_entries;
                out.deferred_entries += 1;
                invalidated = Some(inventory_issue(
                    inventory.store.root(),
                    "reviewed quarantine entry disappeared without a completed purge",
                ));
            }
            if let Some(issue) = invalidated {
                complete = false;
                issues.push(issue);
                break;
            }
            if !keep_going {
                // Changed selection and lock contention must not let stale
                // peer totals authorize the next cap-only deletion. A policy
                // hold alone does not turn a complete inventory into a gap.
                complete &= policy_denied;
                break;
            }
        }
    }
    let held_bytes = if complete && !recovering.get() && current() {
        let mut total = 0u64;
        for (index, inventory) in inventories.iter().enumerate() {
            let remaining = inventory
                .records
                .iter()
                .enumerate()
                .filter(|(entry, _)| !completed.contains(&(index, *entry)))
                .fold(0u64, |sum, (_, record)| {
                    sum.saturating_add(record.size_bytes)
                });
            outcomes[index].held_bytes = Some(remaining);
            total = total.saturating_add(remaining);
        }
        Some(total)
    } else {
        None
    };
    for inventory in inventories {
        issues.extend(inventory.issues);
    }
    MaintenanceSweepOutcome {
        held_bytes,
        stores: outcomes,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::quarantine::{
        DrainOutcome, QuarantineReceiptOutcome, QuarantineRecord, QuarantineStore, RecoveryState,
    };
    use std::cell::Cell;
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    fn held_tree(base: &Path, id: &str, files: usize) -> (QuarantineStore, QuarantineRecord) {
        retained_tree(base, id, files, 1234, Duration::ZERO)
    }

    fn retained_tree(
        base: &Path,
        id: &str,
        files: usize,
        bytes: u64,
        ttl: Duration,
    ) -> (QuarantineStore, QuarantineRecord) {
        let source = base.join(format!("artifact-{id}"));
        fs::create_dir_all(source.join("children")).unwrap();
        for i in 0..files {
            fs::write(source.join("children").join(format!("{i:04}")), b"held").unwrap();
        }
        let store = QuarantineStore::under(base);
        let record = store.quarantine(&source, id, bytes, ttl, None).unwrap();
        (store, record)
    }

    #[cfg(unix)]
    fn maintain_stores(
        stores: &[QuarantineStore],
        cap: Option<u64>,
        steps: usize,
    ) -> MaintenanceSweepOutcome {
        sweep_maintenance_stores(
            stores,
            super::super::now_secs(),
            cap,
            None,
            steps,
            &|| true,
            &mut |_, _| true,
            &mut |_, _| true,
            &mut |_| panic!("healthy fixture must not enter filesystem recovery"),
        )
    }

    #[test]
    #[cfg(unix)]
    fn aggregate_cap_uses_global_age_across_distinct_nested_stores() {
        let temp = tempfile::tempdir().unwrap();
        let outer = temp.path().join("outer");
        let nested = outer.join("nested");
        let (older_store, older) =
            retained_tree(&nested, "a-old", 128, 40, Duration::from_hours(24));
        let (younger_store, younger) =
            retained_tree(&outer, "z-young", 1, 40, Duration::from_hours(24));

        let swept = maintain_stores(&[younger_store, older_store], Some(50), DEFAULT_DRAIN_WORK);
        assert_eq!(swept.held_bytes, Some(40));
        assert_eq!(
            swept
                .stores
                .iter()
                .map(|store| store.held_bytes)
                .collect::<Vec<_>>(),
            [Some(40), Some(0)],
        );
        assert!(swept.issues.is_empty());
        let completed: Vec<_> = swept
            .stores
            .iter()
            .flat_map(|store| &store.drained.completed)
            .map(|completion| completion.record.decision_id.as_str())
            .collect();
        assert_eq!(completed, ["a-old"]);
        assert!(!older.quarantine_path.exists());
        assert_eq!(remaining_files(&younger), 1);
        assert!(
            swept
                .stores
                .iter()
                .all(|store| store.drained.failures.is_empty())
        );
    }

    #[test]
    #[cfg(unix)]
    fn aggregate_cap_counts_physical_store_aliases_once() {
        let temp = tempfile::tempdir().unwrap();
        let real = temp.path().join("real");
        let alias = temp.path().join("alias");
        let (store, record) = retained_tree(&real, "held", 1, 40, Duration::from_hours(24));
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let alias_store = QuarantineStore::under(&alias);
        for stores in [
            vec![alias_store.clone(), store.clone(), store.clone()],
            vec![store.clone(), alias_store, store],
        ] {
            let swept = maintain_stores(&stores, Some(50), DEFAULT_DRAIN_WORK);
            assert_eq!(swept.held_bytes, Some(40));
            assert_eq!(swept.stores.len(), 1);
            assert_eq!(swept.stores[0].held_bytes, Some(40));
            assert!(swept.issues.is_empty());
            assert_eq!(swept.stores[0].drained.counts(), (0, 0));
            assert_eq!(remaining_files(&record), 1);
        }
    }

    #[test]
    #[cfg(unix)]
    fn incomplete_aggregate_inventory_allows_expiry_but_withholds_cap_and_total() {
        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let (store, held) = retained_tree(&first, "held", 1, 40, Duration::from_hours(24));
        let (_, damaged) = retained_tree(&first, "damaged", 1, 40, Duration::from_hours(24));
        fs::write(store.record_path("damaged"), b"{broken").unwrap();
        let (expired_store, expired) = retained_tree(
            &temp.path().join("second"),
            "expired",
            1,
            40,
            Duration::ZERO,
        );
        let stores = [store, expired_store];

        let observed = maintain_stores(&stores, Some(0), 0);
        assert_eq!(observed.held_bytes, None);
        assert!(
            observed
                .stores
                .iter()
                .all(|store| store.held_bytes.is_none())
        );
        assert!(!observed.issues.is_empty());
        assert!(expired.quarantine_path.exists());

        let swept = maintain_stores(&stores, Some(0), DEFAULT_DRAIN_WORK);
        assert_eq!(swept.held_bytes, None);
        assert!(swept.stores.iter().all(|store| store.held_bytes.is_none()));
        assert!(!swept.issues.is_empty());
        assert!(!expired.quarantine_path.exists());
        assert_eq!(remaining_files(&held), 1);
        assert_eq!(remaining_files(&damaged), 1);
        assert_eq!(
            swept
                .stores
                .iter()
                .map(|store| store.drained.bytes)
                .sum::<u64>(),
            40
        );
        for store in &stores {
            assert!(store.stuck_entries().unwrap().is_empty());
        }
    }

    #[test]
    #[cfg(unix)]
    fn aggregate_expiry_shares_work_and_honors_next_store_rotation() {
        let temp = tempfile::tempdir().unwrap();
        let (first_store, first) = held_tree(&temp.path().join("first"), "a", 96);
        let (second_store, second) = held_tree(&temp.path().join("second"), "b", 96);
        let swept = maintain_stores(&[first_store.clone(), second_store.clone()], None, 32);
        let first_remaining = remaining_files(&first);
        assert!(first_remaining > 0 && first_remaining < 96);
        assert_eq!(remaining_files(&second), 96);
        assert!(
            swept
                .stores
                .iter()
                .any(|store| store.drained.budget_exhausted)
        );
        assert!(
            swept
                .stores
                .iter()
                .all(|store| store.drained.counts() == (0, 0))
        );

        let rotated = maintain_stores(&[second_store, first_store], None, 32);
        assert_eq!(remaining_files(&first), first_remaining);
        let second_remaining = remaining_files(&second);
        assert!(second_remaining > 0 && second_remaining < 96);
        assert!(
            rotated
                .stores
                .iter()
                .all(|store| store.drained.counts() == (0, 0))
        );
        assert_eq!(rotated.held_bytes, Some(2468));
    }

    #[test]
    #[cfg(unix)]
    fn aggregate_cap_does_not_reuse_peer_bytes_after_concurrent_undo() {
        for after_admission in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let (first_store, first) = retained_tree(
                &temp.path().join("first"),
                "a",
                128,
                40,
                Duration::from_hours(24),
            );
            let (peer_store, peer) = retained_tree(
                &temp.path().join("peer"),
                "b",
                1,
                40,
                Duration::from_hours(24),
            );
            let (last_store, last) = retained_tree(
                &temp.path().join("last"),
                "c",
                1,
                40,
                Duration::from_hours(24),
            );
            let mut restored = false;
            let swept = sweep_maintenance_stores(
                &[first_store.clone(), peer_store.clone(), last_store.clone()],
                super::super::now_secs(),
                Some(0),
                None,
                DEFAULT_DRAIN_WORK,
                &|| true,
                &mut |_, _| true,
                &mut |_, fresh| {
                    if fresh.decision_id == "a"
                        && !restored
                        && (!after_admission || remaining_files(fresh) < 128)
                    {
                        // This is a different store from the active locked
                        // purge. No nested acquisition of its own lock.
                        peer_store.restore("b", false).unwrap();
                        restored = true;
                    }
                    true
                },
                &mut |_| panic!("undo is not a filesystem recovery failure"),
            );
            assert!(restored);
            assert_eq!(swept.held_bytes, None);
            assert!(!swept.issues.is_empty());
            let completed = swept
                .stores
                .iter()
                .map(|store| store.drained.completed.len())
                .sum::<usize>();
            assert_eq!(completed, usize::from(after_admission));
            assert_eq!(
                swept
                    .stores
                    .iter()
                    .map(|store| store.drained.bytes)
                    .sum::<u64>(),
                if after_admission { 40 } else { 0 }
            );
            assert_eq!(first.quarantine_path.exists(), !after_admission);
            assert_eq!(remaining_files(&last), 1);
            assert!(peer.original_path.join("children/0000").exists());
            if !after_admission {
                assert_eq!(remaining_files(&first), 128);
                assert_eq!(
                    first_store.record("a").unwrap().unwrap().recovery_state,
                    RecoveryState::Intact
                );
            }
            for store in [&first_store, &peer_store, &last_store] {
                assert!(store.stuck_entries().unwrap().is_empty());
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn aggregate_inventory_refuses_a_store_on_a_different_observed_device() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "held", 1);
        let swept = sweep_maintenance_stores(
            &[store],
            super::super::now_secs(),
            Some(0),
            Some(record.device_id.wrapping_add(1)),
            DEFAULT_DRAIN_WORK,
            &|| true,
            &mut |_, _| -> bool { panic!("foreign store cannot admit a record") },
            &mut |_, _| panic!("foreign store cannot mutate"),
            &mut |_| panic!("device mismatch is not a filesystem recovery failure"),
        );
        assert_eq!(swept.held_bytes, None);
        assert_eq!(swept.issues.len(), 1);
        assert_eq!(remaining_files(&record), 1);
    }

    fn remaining_files(record: &QuarantineRecord) -> usize {
        let children = record.quarantine_path.join("children");
        match fs::read_dir(children) {
            Ok(entries) => entries
                .map(|entry| {
                    entry.unwrap();
                    1usize
                })
                .sum(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => panic!("cannot inspect remaining payload: {error}"),
        }
    }

    #[test]
    fn work_allowance_is_exact_and_cannot_underflow() {
        for limit in [0, 1, 3, 256, DEFAULT_DRAIN_WORK] {
            let mut budget = PurgeBudget::bounded(limit);
            for _ in 0..limit {
                assert!(!budget.exhausted());
                assert!(budget.take());
            }
            assert!(budget.exhausted());
            assert!(!budget.take());
            assert!(!budget.take());
        }
        let mut unlimited = PurgeBudget::unlimited();
        for _ in 0..DEFAULT_DRAIN_WORK * 2 {
            assert!(unlimited.take());
            assert!(!unlimited.exhausted());
        }
    }

    #[test]
    fn zero_work_preserves_payload_and_does_not_manufacture_a_stuck_entry() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "zero", 8);
        let out = store.drain_all_with_budget(0).unwrap();
        assert_eq!(out.counts(), (0, 0));
        assert!(out.budget_exhausted);
        assert_eq!(out.deferred_entries, 1);
        assert!(out.failures.is_empty());
        assert_eq!(out.skipped_stuck, 0);
        assert_eq!(remaining_files(&record), 8);
        assert_eq!(store.record("zero").unwrap(), Some(record));
        assert!(!store.root().join("zero.stuck").exists());
    }

    #[test]
    fn emergency_receipt_precedes_mutation_and_completion_releases_the_store_lock() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "audited", 8);
        let mut events = Vec::new();
        let outcome = store
            .drain_emergency_with_receipts(
                1_000,
                |_| true,
                |_| true,
                |fresh, attempt, outcome| {
                    assert_eq!(fresh, &record);
                    let phase = match outcome {
                        QuarantineReceiptOutcome::Attempt => {
                            assert_eq!(remaining_files(fresh), 8);
                            assert!(store.root().join("audited.intact").exists());
                            "attempt"
                        }
                        QuarantineReceiptOutcome::Completed(completed) => {
                            assert_eq!(completed.record.inode, record.inode);
                            assert!(!record.quarantine_path.exists());
                            // Even a missing-id purge takes the store lock again.
                            // The outcome observer must not hold the purge's lock.
                            assert_eq!(store.purge("audited").unwrap(), 0);
                            "completed"
                        }
                        other => panic!("unexpected audit outcome: {other:?}"),
                    };
                    events.push((attempt.to_owned(), phase));
                },
            )
            .unwrap();
        assert_eq!(outcome.counts(), (1, record.size_bytes));
        assert_eq!(outcome.completed.len(), 1);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, events[1].0);
        assert!(!events[0].0.is_empty());
        assert_eq!((events[0].1, events[1].1), ("attempt", "completed"));
    }

    #[test]
    fn emergency_receipt_wait_cannot_preserve_withdrawn_pressure_authority() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "withdrawn", 8);
        let allowed = Cell::new(true);
        let mut events = Vec::new();
        let outcome = store
            .drain_emergency_with_receipts(
                1_000,
                |_| true,
                |_| allowed.get(),
                |fresh, attempt, outcome| {
                    assert_eq!(fresh, &record);
                    let phase = match outcome {
                        QuarantineReceiptOutcome::Attempt => {
                            allowed.set(false);
                            "attempt"
                        }
                        QuarantineReceiptOutcome::Cancelled => {
                            assert_eq!(store.record("withdrawn").unwrap(), Some(record.clone()));
                            "cancelled"
                        }
                        other => panic!("unexpected audit outcome: {other:?}"),
                    };
                    events.push((attempt.to_owned(), phase));
                },
            )
            .unwrap();
        assert_eq!(outcome.counts(), (0, 0));
        assert_eq!(outcome.deferred_entries, 1);
        assert!(!outcome.budget_exhausted);
        assert!(outcome.failures.is_empty());
        assert_eq!(remaining_files(&record), 8);
        assert!(store.root().join("withdrawn.intact").exists());
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, events[1].0);
        assert_eq!((events[0].1, events[1].1), ("attempt", "cancelled"));
    }

    #[test]
    fn emergency_partial_purge_is_audited_and_resume_gets_a_distinct_attempt() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "partial-audit", 96);
        let mut first = DrainOutcome::default();
        let mut events = Vec::new();
        let mut observe =
            |fresh: &QuarantineRecord, attempt: &str, outcome: QuarantineReceiptOutcome<'_>| {
                assert_eq!(fresh.inode, record.inode);
                let phase = match outcome {
                    QuarantineReceiptOutcome::Attempt => "attempt",
                    QuarantineReceiptOutcome::Incomplete(None) => {
                        assert!(store.record("partial-audit").unwrap().is_some());
                        "incomplete"
                    }
                    QuarantineReceiptOutcome::Completed(_) => "completed",
                    other => panic!("unexpected audit outcome: {other:?}"),
                };
                events.push((attempt.to_owned(), phase));
            };
        assert!(!store.try_purge_with_receipts(
            &record,
            1_000,
            &mut first,
            &mut PurgeBudget::bounded(32),
            &mut |_| true,
            &mut |_| true,
            Some(&mut observe),
            None,
        ));
        assert_eq!(first.counts(), (0, 0));
        assert!(first.completed.is_empty());
        assert!(first.failures.is_empty());
        assert!(first.budget_exhausted);
        assert!((1..96).contains(&remaining_files(&record)));
        let resumed = store
            .drain_emergency_with_receipts(1_001, |_| true, |_| true, &mut observe)
            .unwrap();
        assert_eq!(resumed.counts(), (1, record.size_bytes));
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].0, events[1].0);
        assert_eq!(events[2].0, events[3].0);
        assert_ne!(events[0].0, events[2].0);
        assert_eq!(
            events.iter().map(|event| event.1).collect::<Vec<_>>(),
            ["attempt", "incomplete", "attempt", "completed"]
        );
    }

    #[test]
    fn emergency_receipt_wait_cannot_authorize_a_replacement_payload() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "replaced-audit", 8);
        let preserved = temp.path().join("preserved-payload");
        let mut events = Vec::new();
        let outcome = store
            .drain_emergency_with_receipts(
                1_000,
                |_| true,
                |_| true,
                |fresh, attempt, outcome| {
                    assert_eq!(fresh, &record);
                    let phase = match outcome {
                        QuarantineReceiptOutcome::Attempt => {
                            fs::rename(&record.quarantine_path, &preserved).unwrap();
                            fs::create_dir(&record.quarantine_path).unwrap();
                            fs::write(record.quarantine_path.join("keep"), b"replacement").unwrap();
                            "attempt"
                        }
                        QuarantineReceiptOutcome::Incomplete(Some(_)) => "failed",
                        other => panic!("unexpected audit outcome: {other:?}"),
                    };
                    events.push((attempt.to_owned(), phase));
                },
            )
            .unwrap();
        assert_eq!(outcome.counts(), (0, 0));
        assert!(outcome.completed.is_empty());
        assert_eq!(outcome.failures.len(), 1);
        assert_eq!(
            fs::read(record.quarantine_path.join("keep")).unwrap(),
            b"replacement"
        );
        assert_eq!(fs::read_dir(preserved.join("children")).unwrap().count(), 8);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, events[1].0);
        assert_eq!((events[0].1, events[1].1), ("attempt", "failed"));
    }

    #[test]
    fn emergency_root_disappearance_after_child_unlinks_is_not_a_cancellation() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "disappeared-audit", PRESSURE_RECHECK_UNLINKS);
        let disappeared = Cell::new(false);
        let mut events = Vec::new();
        let outcome = store
            .drain_emergency_with_receipts(
                1_000,
                |_| true,
                |_| {
                    let children = record.quarantine_path.join("children");
                    if children.is_dir() && remaining_files(&record) == 0 {
                        // The purge removed every child. Model a concurrent
                        // actor removing the now-empty root before the purge
                        // reaches its own final root unlink.
                        fs::remove_dir(&children).unwrap();
                        fs::remove_dir(&record.quarantine_path).unwrap();
                        disappeared.set(true);
                    }
                    true
                },
                |fresh, attempt, outcome| {
                    assert_eq!(fresh.inode, record.inode);
                    let phase = match outcome {
                        QuarantineReceiptOutcome::Attempt => "attempt",
                        QuarantineReceiptOutcome::Incomplete(_) => "incomplete",
                        other => panic!("unexpected audit outcome: {other:?}"),
                    };
                    events.push((attempt.to_owned(), phase));
                },
            )
            .unwrap();
        assert!(
            disappeared.get(),
            "fixture must remove the root during traversal"
        );
        assert!(!record.quarantine_path.exists());
        assert_eq!(outcome.bytes, 0);
        assert!(outcome.completed.is_empty());
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].0, events[1].0);
        assert_eq!((events[0].1, events[1].1), ("attempt", "incomplete"));
    }

    #[test]
    fn rejected_selection_and_zero_work_do_not_emit_attempt_receipts() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "unattempted", 8);
        let mut receipts = 0;
        let mut observe = |_: &QuarantineRecord, _: &str, _: QuarantineReceiptOutcome<'_>| {
            receipts += 1;
        };
        let selected = store
            .drain_emergency_with_receipts(1_000, |_| false, |_| true, &mut observe)
            .unwrap();
        assert_eq!(selected.counts(), (0, 0));
        let mut no_work = DrainOutcome::default();
        assert!(!store.try_purge_with_receipts(
            &record,
            1_000,
            &mut no_work,
            &mut PurgeBudget::bounded(0),
            &mut |_| true,
            &mut |_| true,
            Some(&mut observe),
            None,
        ));
        assert_eq!(receipts, 0);
        assert_eq!(remaining_files(&record), 8);
        assert_eq!(store.record("unattempted").unwrap(), Some(record));
    }

    #[test]
    fn a_large_payload_resumes_after_reopening_without_double_counting_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "wide", 96);
        let mut partial_record = record.clone();
        partial_record.recovery_state = RecoveryState::PurgeStarted;
        let outside = temp.path().join("outside");
        fs::write(&outside, b"outside survives").unwrap();
        fs::create_dir(&record.original_path).unwrap();
        fs::write(record.original_path.join("new-build"), b"keep rebuild").unwrap();
        let mut entries = 0;
        let mut bytes = 0;
        let mut completed = Vec::new();
        let mut previous = 96;
        let mut paused = false;
        for _ in 0..100 {
            // No in-memory continuation or lock is retained across calls.
            let reopened = QuarantineStore::at(store.root().to_path_buf());
            let out = reopened.drain_all_with_budget(32).unwrap();
            assert!(out.failures.is_empty());
            assert_eq!(out.skipped_stuck, 0);
            entries += out.entries;
            bytes += out.bytes;
            if reopened.record("wide").unwrap().is_none() {
                assert!(!out.budget_exhausted);
                completed.extend(out.completed);
                break;
            }
            assert!(out.completed.is_empty(), "a partial root has no receipt");
            paused = true;
            assert!(out.budget_exhausted);
            assert_eq!(out.deferred_entries, 1);
            assert_eq!(out.counts(), (0, 0), "do not credit a still-held entry");
            let remaining = remaining_files(&record);
            assert!(
                remaining < previous,
                "each adequately sized slice makes progress"
            );
            previous = remaining;
            assert_eq!(
                reopened.record("wide").unwrap(),
                Some(partial_record.clone())
            );
            assert!(!reopened.root().join("wide.stuck").exists());
        }
        assert!(
            paused,
            "fixture must exercise continuation, not only completion"
        );
        assert_eq!((entries, bytes), (1, 1234));
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].record, partial_record);
        assert!(store.record("wide").unwrap().is_none());
        assert_eq!(store.drain_all_with_budget(32).unwrap().counts(), (0, 0));
        assert_eq!(fs::read(outside).unwrap(), b"outside survives");
        assert_eq!(
            fs::read(record.original_path.join("new-build")).unwrap(),
            b"keep rebuild"
        );
    }

    #[test]
    fn one_budget_is_shared_across_payloads_instead_of_restarting_for_each_entry() {
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::under(temp.path());
        for id in ["a", "b", "c"] {
            let source = temp.path().join(id);
            fs::write(&source, b"payload").unwrap();
            store
                .quarantine(&source, id, 100, Duration::ZERO, None)
                .unwrap();
        }
        // A file consumes record-attempt, lookup, entry and pre-unlink checks.
        let first = store.drain_all_with_budget(4).unwrap();
        assert_eq!(first.counts(), (1, 100));
        assert!(first.budget_exhausted);
        assert_eq!(first.deferred_entries, 1);
        assert_eq!(store.records().unwrap().len(), 2);
        let rest = store.drain_all().unwrap();
        assert_eq!(rest.counts(), (2, 200));
        assert!(rest.failures.is_empty());
        let merged = first.merged(rest);
        assert_eq!(merged.counts(), (3, 300));
        assert_eq!(
            merged
                .completed
                .iter()
                .map(|entry| entry.record.decision_id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b", "c"],
        );
    }

    #[test]
    fn partial_payload_remains_restorable_and_explicit_purge_can_finish_it() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "undo", 96);
        assert!(store.drain_all_with_budget(32).unwrap().budget_exhausted);
        let remaining = remaining_files(&record);
        assert!(remaining > 0 && remaining < 96);
        let reopened = QuarantineStore::at(store.root().to_path_buf());
        let restored = reopened.restore("undo", false).unwrap();
        assert_eq!(restored.restored_to, record.original_path);
        assert_eq!(restored.completeness, RecoveryState::PurgeStarted);
        assert_eq!(restored.original_size_bytes, record.size_bytes);
        assert_eq!(restored.size_bytes, None);
        assert!(!store.root().join("undo.intact").exists());
        assert_eq!(
            fs::read_dir(restored.restored_to.join("children"))
                .unwrap()
                .count(),
            remaining
        );
        assert!(store.record("undo").unwrap().is_none());
        let (_, second) = held_tree(temp.path(), "finish", 96);
        assert!(store.drain_all_with_budget(32).unwrap().budget_exhausted);
        assert_eq!(store.purge("finish").unwrap(), 1234);
        assert!(!second.quarantine_path.exists());
        assert_eq!(store.purge("finish").unwrap(), 0);
    }

    #[test]
    fn resumed_purge_refuses_a_replaced_payload_and_still_drains_other_entries() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "replaced", 96);
        assert!(store.drain_all_with_budget(32).unwrap().budget_exhausted);
        let saved = temp.path().join("saved-partial");
        fs::rename(&record.quarantine_path, &saved).unwrap();
        fs::create_dir(&record.quarantine_path).unwrap();
        fs::write(
            record.quarantine_path.join("new"),
            b"do not delete replacement",
        )
        .unwrap();
        let (_, healthy) = held_tree(temp.path(), "healthy", 1);
        let out = store.drain_all_with_budget(256).unwrap();
        assert_eq!(out.counts(), (1, 1234));
        assert_eq!(out.failures.len(), 1);
        assert_eq!(out.failures[0].decision_id, "replaced");
        assert!(!healthy.quarantine_path.exists());
        assert!(saved.is_dir());
        assert_eq!(
            fs::read(record.quarantine_path.join("new")).unwrap(),
            b"do not delete replacement"
        );
        assert!(store.record("replaced").unwrap().is_some());
    }

    #[test]
    fn expired_slices_do_not_touch_entries_whose_ttl_has_not_elapsed() {
        let temp = tempfile::tempdir().unwrap();
        let (store, expired) = held_tree(temp.path(), "expired", 48);
        let source = temp.path().join("future");
        fs::write(&source, b"retain until expiry").unwrap();
        let future = store
            .quarantine(&source, "future", 100, Duration::from_hours(24), None)
            .unwrap();
        let now = expired.expires_at.max(future.quarantined_at);
        assert!(future.expires_at > now);
        let mut total = 0;
        for _ in 0..100 {
            let out = store.drain_expired_with_budget(now, 32).unwrap();
            assert!(out.failures.is_empty());
            total += out.bytes;
            assert_eq!(
                fs::read(&future.quarantine_path).unwrap(),
                b"retain until expiry"
            );
            if !out.budget_exhausted {
                break;
            }
        }
        assert_eq!(total, expired.size_bytes);
        assert!(store.record("expired").unwrap().is_none());
        assert_eq!(store.record("future").unwrap(), Some(future));
    }

    #[test]
    fn pressure_recovery_preserves_payload_manifest_and_failure_history() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "recovered", 8);
        let marker = store.note_stuck(&record, "previous refusal", record.quarantined_at);
        let next_retry = marker.next_retry_at().unwrap();
        let manifest = fs::read(store.record_path("recovered")).unwrap();
        let stuck = fs::read(store.root().join("recovered.stuck")).unwrap();
        let mut checks = 0;
        let out = store
            .sweep_with_pressure_gate(
                next_retry,
                crate::scanner::quarantine::SweepMode::Pressure,
                |selected| {
                    assert_eq!(selected, &record);
                    checks += 1;
                    false
                },
            )
            .unwrap();

        assert_eq!(checks, 1);
        assert_eq!(out.drained.counts(), (0, 0));
        assert_eq!(out.drained.deferred_entries, 1);
        assert!(!out.drained.budget_exhausted);
        assert!(out.drained.failures.is_empty());
        assert_eq!(out.drained.skipped_stuck, 0);
        assert_eq!(out.held_bytes, record.size_bytes);
        assert_eq!(remaining_files(&record), 8);
        assert_eq!(store.record("recovered").unwrap(), Some(record));
        assert_eq!(fs::read(store.record_path("recovered")).unwrap(), manifest);
        assert_eq!(
            fs::read(store.root().join("recovered.stuck")).unwrap(),
            stuck
        );
    }

    #[test]
    fn pressure_recovery_during_witness_sync_stops_before_any_payload_unlink() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "post-sync-hold", 8);
        let manifest = fs::read(store.record_path("post-sync-hold")).unwrap();
        let mut checks = 0;
        let out = store
            .sweep_with_pressure_gate(
                record.quarantined_at,
                crate::scanner::quarantine::SweepMode::Pressure,
                |selected| {
                    checks += 1;
                    assert_eq!(
                        selected.recovery_state,
                        if checks == 1 {
                            RecoveryState::Intact
                        } else {
                            RecoveryState::PurgeStarted
                        },
                    );
                    checks == 1
                },
            )
            .unwrap();

        assert_eq!(checks, 2, "renew after durable witness revocation");
        assert_eq!(remaining_files(&record), 8);
        assert_eq!(out.drained.counts(), (0, 0));
        assert_eq!(out.drained.deferred_entries, 1);
        assert!(!out.drained.budget_exhausted);
        assert!(out.drained.completed.is_empty());
        assert!(out.drained.failures.is_empty());
        assert!(store.stuck_entries().unwrap().is_empty());
        assert_eq!(
            fs::read(store.record_path("post-sync-hold")).unwrap(),
            manifest
        );
        assert!(!store.root().join("post-sync-hold.intact").exists());
        let reopened = QuarantineStore::at(store.root().to_path_buf());
        let restored = reopened.restore("post-sync-hold", false).unwrap();
        assert_eq!(restored.completeness, RecoveryState::PurgeStarted);
        assert_eq!(restored.size_bytes, None);
        assert_eq!(
            fs::read_dir(restored.restored_to.join("children"))
                .unwrap()
                .count(),
            8,
            "conservative uncertainty must still preserve every available child",
        );
    }

    #[test]
    fn pressure_sweep_renews_authority_for_each_completed_entry() {
        for recover_after_first in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let store = QuarantineStore::under(temp.path());
            let mut records = Vec::new();
            for id in ["a", "b"] {
                let source = temp.path().join(id);
                fs::write(&source, b"held").unwrap();
                records.push(
                    store
                        .quarantine(&source, id, 100, Duration::ZERO, None)
                        .unwrap(),
                );
            }
            let mut checks = 0;
            let out = store
                .sweep_with_pressure_gate(
                    records[0].quarantined_at,
                    crate::scanner::quarantine::SweepMode::Pressure,
                    |_| {
                        checks += 1;
                        !recover_after_first || records[0].quarantine_path.exists()
                    },
                )
                .unwrap();
            let expected_entries = if recover_after_first { 1 } else { 2 };

            assert_eq!(
                checks,
                if recover_after_first { 3 } else { 4 },
                "each admitted manifest renews before and after durable revocation",
            );
            assert_eq!(out.drained.entries, expected_entries);
            assert_eq!(out.drained.bytes, expected_entries as u64 * 100);
            assert_eq!(out.held_bytes, if recover_after_first { 100 } else { 0 });
            assert_eq!(
                out.drained.deferred_entries,
                usize::from(recover_after_first),
            );
            assert!(!out.drained.budget_exhausted);
            assert!(out.drained.failures.is_empty());
            assert!(!records[0].quarantine_path.exists());
            assert_eq!(records[1].quarantine_path.exists(), recover_after_first);
            assert_eq!(
                store.records().unwrap().len(),
                usize::from(recover_after_first)
            );
            assert!(!store.root().join("a.stuck").exists());
            assert!(!store.root().join("b.stuck").exists());
        }
    }

    #[test]
    fn pressure_recovery_pauses_a_resumed_payload_within_the_mutation_bound() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "partial-pressure", 128);
        let first = store.drain_all_with_budget(32).unwrap();
        assert!(first.budget_exhausted);
        assert_eq!(first.counts(), (0, 0));
        let before = remaining_files(&record);
        assert!(before > PRESSURE_RECHECK_UNLINKS && before < 128);
        fs::create_dir(&record.original_path).unwrap();
        fs::write(record.original_path.join("new-build"), b"retain rebuild").unwrap();

        let mut checks = 0;
        let out = store
            .sweep_with_pressure_gate(
                record.quarantined_at,
                crate::scanner::quarantine::SweepMode::Pressure,
                |_| {
                    checks += 1;
                    // Recovery occurs as soon as the first held child is gone.
                    remaining_files(&record) == before
                },
            )
            .unwrap();

        assert_eq!(checks, 3, "two admission checks and one bounded renewal");
        assert_eq!(remaining_files(&record), before - PRESSURE_RECHECK_UNLINKS,);
        assert_eq!(out.drained.counts(), (0, 0));
        assert_eq!(out.drained.deferred_entries, 1);
        assert!(
            !out.drained.budget_exhausted,
            "policy hold is not work exhaustion"
        );
        assert!(out.drained.failures.is_empty());
        assert_eq!(out.held_bytes, record.size_bytes);
        let mut partial_record = record.clone();
        partial_record.recovery_state = RecoveryState::PurgeStarted;
        assert_eq!(
            store.record("partial-pressure").unwrap(),
            Some(partial_record)
        );
        assert!(!store.root().join("partial-pressure.stuck").exists());

        let resumed = store
            .sweep_with_pressure_gate(
                record.quarantined_at,
                crate::scanner::quarantine::SweepMode::Pressure,
                |_| true,
            )
            .unwrap();
        assert_eq!(resumed.drained.counts(), (1, record.size_bytes));
        assert_eq!(resumed.held_bytes, 0);
        assert!(resumed.drained.failures.is_empty());
        assert_eq!(store.drain_all().unwrap().counts(), (0, 0));
        assert_eq!(
            fs::read(record.original_path.join("new-build")).unwrap(),
            b"retain rebuild",
        );
    }

    #[test]
    fn maintenance_ttl_and_cap_keep_their_own_authority() {
        for cap_bytes in [None, Some(0)] {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "maintenance", 4);
            let now = if cap_bytes.is_some() {
                record.quarantined_at - 1
            } else {
                record.expires_at
            };
            let out = store
                .sweep_with_pressure_filter(
                    now,
                    crate::scanner::quarantine::SweepMode::Maintenance { cap_bytes },
                    |_| panic!("maintenance must not borrow resource selection"),
                    |_| panic!("maintenance must not borrow pressure authority"),
                )
                .unwrap();

            assert_eq!(out.drained.counts(), (1, record.size_bytes));
            assert_eq!(out.held_bytes, 0);
            assert_eq!(
                out.reason,
                if cap_bytes.is_some() {
                    "size cap"
                } else {
                    "ttl"
                }
            );
            assert!(!out.drained.budget_exhausted);
            assert!(out.drained.failures.is_empty());
        }
    }

    #[test]
    fn a_zero_byte_root_still_produces_a_completion_with_its_original_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("go-build");
        fs::create_dir(&source).unwrap();
        let store = QuarantineStore::under(temp.path());
        let record = store
            .quarantine(
                &source,
                "zero-receipt",
                0,
                Duration::ZERO,
                Some(serde_json::json!({"category": "RustTarget"})),
            )
            .unwrap();
        let before = std::time::SystemTime::now();
        let mut out = store.drain_all().unwrap();
        let after = std::time::SystemTime::now();

        assert_eq!(out.counts(), (1, 0));
        assert_eq!(out.completed.len(), 1);
        let mut completed = out.completed.pop().unwrap();
        let mut purged_record = record;
        purged_record.recovery_state = RecoveryState::PurgeStarted;
        assert_eq!(completed.record, purged_record);
        assert!(completed.completed_at >= before && completed.completed_at <= after);
        assert_eq!(
            completed.category(),
            Some(crate::scanner::patterns::ArtifactCategory::RustTarget),
        );
        // The original spelling is deliberately cache-shaped. Missing or
        // malformed legacy evidence still cannot be guessed from that name.
        for snapshot in [
            None,
            Some(serde_json::json!({})),
            Some(serde_json::json!({"category": "not-a-category"})),
            Some(serde_json::json!({"category": 1})),
        ] {
            completed.record.decision = snapshot;
            assert_eq!(completed.category(), None);
        }
        assert!(store.drain_all().unwrap().completed.is_empty());
    }

    #[test]
    fn pressure_selection_retains_weak_records_without_starving_definite_successors() {
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::under(temp.path());
        let mut records = Vec::new();
        for (id, snapshot) in [
            (
                "a",
                Some(serde_json::json!({"category": "GoCache", "certainty": "Likely"})),
            ),
            ("b", None),
            (
                "c",
                Some(serde_json::json!({"category": "GoCache", "certainty": "Definite"})),
            ),
        ] {
            let source = temp.path().join(format!("go-build-{id}"));
            fs::create_dir(&source).unwrap();
            fs::write(source.join("cached"), b"recoverable").unwrap();
            records.push(
                store
                    .quarantine(&source, id, 100, Duration::from_hours(24), snapshot)
                    .unwrap(),
            );
        }
        let mut authorized = Vec::new();
        let swept = store
            .sweep_with_pressure_filter(
                0,
                crate::scanner::quarantine::SweepMode::Pressure,
                |record| record.definite_category().is_some(),
                |record| {
                    authorized.push(record.decision_id.clone());
                    true
                },
            )
            .unwrap();
        assert_eq!(authorized, ["c", "c"]);
        assert_eq!(swept.drained.counts(), (1, 100));
        assert_eq!(swept.drained.completed.len(), 1);
        assert_eq!(swept.drained.deferred_entries, 2);
        assert_eq!(swept.held_bytes, 200);
        assert!(!swept.drained.budget_exhausted);
        assert!(swept.drained.failures.is_empty());
        assert!(store.stuck_entries().unwrap().is_empty());
        for record in &records[..2] {
            let restored = store.restore(&record.decision_id, false).unwrap();
            assert_eq!(restored.completeness, RecoveryState::Intact);
            assert_eq!(restored.size_bytes, Some(record.size_bytes));
            assert_eq!(
                fs::read(restored.restored_to.join("cached")).unwrap(),
                b"recoverable"
            );
        }
        assert!(!records[2].quarantine_path.exists());
    }

    #[test]
    fn rejected_pressure_records_consume_the_shared_work_budget() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held_tree(temp.path(), "ineligible", 2);
        let mut out = DrainOutcome::default();
        let mut budget = PurgeBudget::bounded(3);
        let mut selected = 0;
        let mut select = |_record: &QuarantineRecord| {
            selected += 1;
            false
        };
        for expected_continue in [true, true, false] {
            assert_eq!(
                store.try_purge_with_filter(
                    &record,
                    0,
                    &mut out,
                    &mut budget,
                    &mut select,
                    &mut |_| panic!("an ineligible record cannot spend pressure authority"),
                ),
                expected_continue,
            );
        }
        assert_eq!(selected, 2);
        assert_eq!(out.deferred_entries, 3);
        assert!(out.budget_exhausted);
        assert_eq!(out.counts(), (0, 0));
        assert!(out.completed.is_empty());
        assert!(out.failures.is_empty());
        assert_eq!(remaining_files(&record), 2);
        assert!(store.stuck_entries().unwrap().is_empty());
    }

    #[test]
    fn absent_payloads_and_interrupted_restores_do_not_create_completion_receipts() {
        for (id, restored, pending) in [
            ("absent", false, false),
            ("restored", true, false),
            ("pending-restore", true, true),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let source = temp.path().join("original");
            fs::write(&source, b"held bytes").unwrap();
            let store = QuarantineStore::under(temp.path());
            let record = store
                .quarantine(&source, id, 100, Duration::ZERO, None)
                .unwrap();
            if restored {
                fs::rename(&record.quarantine_path, &record.original_path).unwrap();
            } else {
                fs::remove_file(&record.quarantine_path).unwrap();
            }
            if pending {
                fs::rename(
                    store.record_path(id),
                    store.root().join(format!("{id}.pending")),
                )
                .unwrap();
            }

            let out = store.drain_all().unwrap();
            assert_eq!(out.bytes, 0);
            assert!(out.completed.is_empty());
            assert!(out.failures.is_empty());
            assert!(store.drain_all().unwrap().completed.is_empty());
            if restored {
                assert_eq!(fs::read(&record.original_path).unwrap(), b"held bytes");
            }
        }
    }

    #[test]
    fn merged_outcomes_retain_pending_work_without_turning_it_into_failure() {
        let first = DrainOutcome {
            entries: 1,
            bytes: 100,
            ..DrainOutcome::default()
        };
        let paused = DrainOutcome {
            deferred_entries: 1,
            budget_exhausted: true,
            ..DrainOutcome::default()
        };
        let merged = first.merged(paused);
        assert_eq!(merged.counts(), (1, 100));
        assert_eq!(merged.deferred_entries, 1);
        assert!(merged.budget_exhausted);
        assert!(merged.failures.is_empty());
    }
}
