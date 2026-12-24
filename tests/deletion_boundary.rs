//! Exercise the public mutation APIs, not just the planner's filters.
//! A forged/stale plan must not bypass a refusal, and a recoverable cleanup
//! must not become an irreversible unlink when its recovery store is busy.

#![cfg(unix)]

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use storage_ballast_helper::logger::dual::ActivityEvent;
use storage_ballast_helper::platform::types::{SacredPath, SacredPathKind, SacredPathSource};
use storage_ballast_helper::scanner::active_lease::{ActiveLease, LeasePolicy};
use storage_ballast_helper::scanner::decision_record::stable_decision_id;
use storage_ballast_helper::scanner::deletion::{
    CheckedDeletion, DeletionConfig, DeletionConfirmation, DeletionExecutor, DeletionMode,
    DeletionPlan, SkipReason, UnlinkReceiptOutcome,
};
use storage_ballast_helper::scanner::patterns::{ArtifactCategory, ArtifactClassification};
use storage_ballast_helper::scanner::protection::sacred_paths_from_protected_patterns;
use storage_ballast_helper::scanner::quarantine::{
    QuarantineRecord, QuarantineStore, RecoveryState, SweepMode,
};
use storage_ballast_helper::scanner::scoring::{
    ArtifactCertainty, CandidacyScore, DecisionAction, DecisionOutcome, EvidenceLedger,
    ScoreFactors,
};
use storage_ballast_helper::scanner::source_roots::SourceRootPolicy;
use storage_ballast_helper::scanner::walker::identity_for_path;

mod common;

const PAYLOAD: &[u8] = b"artifact data";

fn scratch() -> tempfile::TempDir {
    // Do not inherit a TMPDIR redirected under the protected source roots.
    tempfile::tempdir_in("/tmp").expect("neutral filesystem fixture")
}

fn candidate(path: &Path) -> CandidacyScore {
    CandidacyScore {
        path: path.to_path_buf(),
        identity: Some(identity_for_path(path, false).unwrap()),
        total_score: 0.9,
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
        size_bytes: PAYLOAD.len() as u64,
        age: Duration::from_secs(3600),
        decision: DecisionOutcome {
            action: DecisionAction::Delete,
            posterior_abandoned: 0.92,
            expected_loss_keep: 1.5,
            expected_loss_delete: 0.3,
            calibration_score: 0.85,
            fallback_active: false,
            certainty: ArtifactCertainty::Definite,
            posterior_floor_applied: false,
            regret_calibration: 1.0,
            category_suspended: false,
        },
        ledger: EvidenceLedger {
            terms: Vec::new(),
            summary: "execution boundary fixture".to_string(),
        },
    }
}

fn artifact(root: &Path, name: &str) -> CandidacyScore {
    let path = root.join(name);
    fs::write(&path, PAYLOAD).unwrap();
    candidate(&path)
}

fn config(root: &Path, mode: DeletionMode) -> DeletionConfig {
    DeletionConfig {
        mode,
        check_open_files: false,
        require_identity: true,
        quarantine_roots: vec![root.to_path_buf()],
        ..DeletionConfig::default()
    }
}

fn raw_plan(candidates: Vec<CandidacyScore>, mode: DeletionMode) -> DeletionPlan {
    DeletionPlan {
        estimated_items: candidates.len(),
        total_reclaimable_bytes: candidates
            .iter()
            .map(|item| item.size_bytes)
            .fold(0, u64::saturating_add),
        candidates,
        mode,
        refused: Vec::new(),
    }
}

fn descendant_lease(root: &Path) -> ActiveLease {
    ActiveLease::acquire_with_policy(
        &[root.to_path_buf()],
        &root.join("leased-target"),
        Duration::from_secs(30),
        1024 * 1024,
        LeasePolicy {
            max_active_leases_per_root: 1,
            max_bytes_per_lease: 1024 * 1024,
            max_reserved_bytes_per_root: 1024 * 1024,
            max_lifetime: Duration::from_secs(60),
            emergency_reserve_bytes: 0,
            watch_interval: Duration::from_millis(10),
            termination_grace: Duration::from_millis(20),
        },
    )
    .unwrap()
}

#[cfg(feature = "cli")]
#[test]
fn emergency_receipts_survive_later_cleanup_of_the_file_or_its_ancestors() {
    use storage_ballast_helper::cli::emergency_receipt::EmergencyReceipts;

    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let parent = dir.path().join("target");
        let receipts_dir = parent.join("a/b/c/d/e/receipts");
        let first = artifact(dir.path(), "first.o");
        let receipts = EmergencyReceipts::new(Some(receipts_dir.clone()));
        let writer = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None)
            .with_unlink_receipt(move |item, meta, attempt, outcome| {
                receipts.unlink(item, meta, attempt, outcome);
            });
        assert_eq!(
            writer.delete_candidate_checked(&first, None).unwrap(),
            CheckedDeletion::Deleted
        );
        drop(writer);
        let receipt = fs::read_dir(&receipts_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let evidence = fs::read_to_string(&receipt).unwrap();
        assert_eq!(evidence.lines().count(), 2);
        let legacy_parent = dir.path().join("legacy-target");
        let legacy_dir = legacy_parent.join("a/b/c/d/e/receipts");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy = legacy_dir.join("20261129T012345.123456789Z-1040-0.jsonl");
        fs::write(&legacy, &evidence).unwrap();

        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        let sibling = artifact(&receipts_dir, "20261129T012345.123456789Z-1040-build.jsonl");
        let plan = raw_plan(
            vec![
                candidate(&parent),
                candidate(&legacy_parent),
                candidate(&receipt),
                candidate(&legacy),
                sibling.clone(),
            ],
            mode,
        );
        let result = executor.execute(&plan, None);
        assert_eq!(result.items_deleted, 1, "{mode:?}: {result:?}");
        assert_eq!(result.skipped_by_reason.get("sacred_stowaway"), Some(&4));
        assert!(!sibling.path.exists());
        assert_eq!(fs::read_to_string(&receipt).unwrap(), evidence);
        assert_eq!(fs::read_to_string(&legacy).unwrap(), evidence);
    }
}

#[test]
fn standalone_git_databases_survive_direct_ancestor_and_partial_reclamation() {
    use std::process::Command;

    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let temp = scratch();
        let base = temp.path().canonicalize().unwrap();
        let enclosing = base.join("target");
        let db = enclosing.join("stale/bundle/history");
        fs::create_dir_all(&db).unwrap();
        let working = base.join("working-tree");
        let status = Command::new("git")
            .args(["init", "--quiet", "--template=", "--separate-git-dir"])
            .arg(&db)
            .arg(&working)
            .status()
            .unwrap();
        assert!(status.success());
        let head = db.join("HEAD");
        let original = fs::read(&head).unwrap();
        let executor = DeletionExecutor::new(config(&base, mode), None);
        for path in [&enclosing, &db, &db.join("objects"), &head] {
            let result = executor.execute(&raw_plan(vec![candidate(path)], mode), None);
            assert_eq!(
                result.skipped_by_reason.get("contains_git"),
                Some(&1),
                "{path:?}: {result:?}"
            );
            assert_eq!(fs::read(&head).unwrap(), original);
        }
        let peer = artifact(&base, "sibling.o");
        let result = executor.execute(&raw_plan(vec![peer.clone()], mode), None);
        assert_eq!(result.items_deleted, 1, "{mode:?}: {result:?}");
        assert!(!peer.path.exists());
    }
}

#[test]
fn cargo_git_database_is_reclaimable_only_as_its_recognized_store() {
    let temp = scratch();
    let base = temp.path().canonicalize().unwrap();
    let store = base.join(".cargo/git/db");
    let db = store.join("dependency-0123456789abcdef");
    fs::create_dir_all(&db).unwrap();
    assert!(
        std::process::Command::new("git")
            .args(["init", "--bare", "--quiet", "--template="])
            .arg(&db)
            .status()
            .unwrap()
            .success()
    );
    let executor = DeletionExecutor::new(config(&base, DeletionMode::Unlink), None);
    // The cache boundary refuses every strict descendant of git/db before
    // the Git walk. The enclosing directory still reaches that walk.
    let head = fs::read(db.join("HEAD")).unwrap();
    for (path, reason) in [
        (&base.join(".cargo/git"), SkipReason::ContainsGit),
        (&db, SkipReason::Vetoed),
        (&db.join("objects"), SkipReason::Vetoed),
        (&db.join("HEAD"), SkipReason::Vetoed),
    ] {
        assert_eq!(
            executor
                .delete_candidate_checked(&candidate(path), None)
                .unwrap(),
            CheckedDeletion::Skipped(reason),
            "{path:?}"
        );
        assert!(path.exists());
        assert_eq!(fs::read(db.join("HEAD")).unwrap(), head);
    }
    // A Cargo-shaped bare database can still own live linked worktrees.
    fs::create_dir(db.join("worktrees")).unwrap();
    assert_eq!(
        executor
            .delete_candidate_checked(&candidate(&store), None)
            .unwrap(),
        CheckedDeletion::Skipped(SkipReason::ContainsGit)
    );
    fs::remove_dir(db.join("worktrees")).unwrap();
    assert_eq!(
        executor
            .delete_candidate_checked(&candidate(&store), None)
            .unwrap(),
        CheckedDeletion::Deleted
    );
}

#[test]
fn descendant_active_lease_preserves_parent_in_public_mutation_paths() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let parent = dir.path().join("target");
        let nested_root = parent.join("deep/scratch");
        fs::create_dir_all(&nested_root).unwrap();
        let lease = descendant_lease(&nested_root);
        let payload = nested_root.join("leased-target/live.o");
        fs::write(&payload, PAYLOAD).unwrap();
        let item = candidate(&parent);
        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        let plan = raw_plan(vec![item.clone()], mode);

        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.skipped_by_reason.get("active_lease"), Some(&1));
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_quarantined, 0);
        assert_eq!(fs::read(&payload).unwrap(), PAYLOAD);
        assert_eq!(
            executor.delete_candidate_checked(&item, None).unwrap(),
            CheckedDeletion::Skipped(SkipReason::ActiveLease)
        );

        // No permanent marker was added: unlocked sidecars cannot pin a
        // formerly leased subtree forever, even when the old plan is reused.
        drop(lease);
        let retry = executor.execute(&plan, None);
        assert_eq!(retry.items_deleted, 1, "{mode:?}: {retry:?}");
        assert_eq!(retry.items_failed, 0);
        assert!(!parent.exists());
        if mode == DeletionMode::Quarantine {
            assert_eq!(retry.items_quarantined, 1);
            assert_eq!(retry.bytes_freed, 0);
            let store = QuarantineStore::under(dir.path());
            let held = store.records().unwrap();
            assert_eq!(held.len(), 1);
            assert_eq!(held[0].original_path, parent);
            store.restore(&held[0].decision_id, false).unwrap();
            assert_eq!(fs::read(&payload).unwrap(), PAYLOAD);
        }
    }
}

#[test]
fn descendant_active_lease_acquired_after_open_sweep_still_vetoes_parent() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let last_renewal = if mode == DeletionMode::Quarantine {
            3
        } else {
            2
        };
        for acquire_on_call in 1..=last_renewal {
            let dir = scratch();
            let parent = dir.path().join("target");
            let nested_root = parent.join("deep/scratch");
            fs::create_dir_all(&nested_root).unwrap();
            let payload = nested_root.join("leased-target/live.o");
            let item = candidate(&parent);
            let mut settings = config(dir.path(), mode);
            settings.check_open_files = true;
            let executor = DeletionExecutor::new(settings, None).with_platform(
                std::sync::Arc::new(storage_ballast_helper::platform::pal::MockPlatform::healthy()),
            );
            let plan = executor.plan(vec![item]);
            assert_eq!(plan.candidates.len(), 1);
            let lease = RefCell::new(None);
            let calls = Cell::new(0);
            let report = executor.execute_with_guard(
                &plan,
                None,
                Some(&|_| {
                    calls.set(calls.get() + 1);
                    if calls.get() == acquire_on_call {
                        // The completed open-reference snapshot and first
                        // content preflight both preceded this new build. Also
                        // exercise the renewal after the final content walk and
                        // the one after durable quarantine-store preparation.
                        *lease.borrow_mut() = Some(descendant_lease(&nested_root));
                        fs::write(&payload, PAYLOAD).unwrap();
                    }
                    Ok(())
                }),
            );
            assert!(
                lease.borrow().is_some(),
                "renewal {acquire_on_call} must run"
            );
            assert_eq!(
                report.items_deleted, 0,
                "{mode:?} at {acquire_on_call}: {report:?}"
            );
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.skipped_by_reason.get("active_lease"), Some(&1));
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(report.bytes_quarantined, 0);
            assert_eq!(fs::read(&payload).unwrap(), PAYLOAD);
        }
    }
}

#[test]
fn descendant_active_lease_protects_its_sidecars_and_aliased_parent() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let actual = dir.path().join("actual");
        let parent = actual.join("target");
        let nested_root = parent.join("deep/scratch");
        fs::create_dir_all(&nested_root).unwrap();
        let lease = descendant_lease(&nested_root);
        let metadata = lease.metadata_path().to_path_buf();
        let lock = metadata.with_extension("lock");
        // Even an incomplete publication or damaged record must preserve
        // the kernel-owned lock and the target until its holder exits.
        fs::write(&metadata, b"malformed metadata").unwrap();
        let alias = dir.path().join("view");
        symlink(&actual, &alias).unwrap();
        let aliased_parent = alias.join("target");
        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        for path in [&lock, &metadata, &aliased_parent] {
            let item = candidate(path);
            let report = executor.execute(&raw_plan(vec![item.clone()], mode), None);
            assert_eq!(report.items_deleted, 0, "{mode:?} {path:?}: {report:?}");
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.skipped_by_reason.get("active_lease"), Some(&1));
            assert_eq!(
                executor.delete_candidate_checked(&item, None).unwrap(),
                CheckedDeletion::Skipped(SkipReason::ActiveLease)
            );
        }
        assert!(lock.is_file());
        assert_eq!(fs::read(&metadata).unwrap(), b"malformed metadata");
        assert!(nested_root.join("leased-target").is_dir());
    }
}

#[test]
fn descendant_active_lease_lock_alias_is_uncertain_not_released() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let parent = dir.path().join("target");
        let nested_root = parent.join("deep/scratch");
        fs::create_dir_all(&nested_root).unwrap();
        let lease = descendant_lease(&nested_root);
        let lock = lease.metadata_path().with_extension("lock");
        let retained = dir.path().join("retained-lock");
        fs::rename(&lock, &retained).unwrap();
        // The named sidecar no longer supplies a stable lock identity.
        // Do not follow it or interpret the replacement as a released lease.
        symlink(&retained, &lock).unwrap();
        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        let report = executor.execute(&raw_plan(vec![candidate(&parent)], mode), None);
        assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.skipped_by_reason.get("active_lease"), Some(&1));
        assert!(
            fs::symlink_metadata(&lock)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(retained.is_file());
        assert!(nested_root.join("leased-target").is_dir());
    }
}

#[test]
fn direct_tree_cleanup_does_not_follow_links_or_open_special_entries() {
    let dir = scratch();
    let root = dir.path().join("target");
    let nested = root.join("debug/deps");
    fs::create_dir_all(&nested).unwrap();
    fs::write(nested.join("artifact.o"), PAYLOAD).unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious"), b"outside data").unwrap();
    fs::write(dir.path().join("sibling"), b"unrelated sibling").unwrap();
    symlink(&outside, nested.join("directory-link")).unwrap();
    symlink(outside.join("precious"), root.join("file-link")).unwrap();
    symlink("absent", root.join("dangling-link")).unwrap();
    nix::unistd::mkfifo(
        &root.join("pipe"),
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();

    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
    assert_eq!(
        executor
            .delete_candidate_checked(&candidate(&root), None)
            .unwrap(),
        CheckedDeletion::Deleted
    );
    assert!(fs::symlink_metadata(&root).is_err());
    assert_eq!(fs::read(outside.join("precious")).unwrap(), b"outside data");
    assert_eq!(
        fs::read(dir.path().join("sibling")).unwrap(),
        b"unrelated sibling"
    );
    // Direct and emergency cleanup cannot allocate a recovery store first.
    assert!(!dir.path().join(".sbh").exists());
}

#[test]
fn direct_cache_cleanup_preserves_external_hardlink_permissions() {
    for (name, pattern, category) in [
        ("gomodcache", "go-module-cache", ArtifactCategory::GoCache),
        (
            "cargo-cache",
            "opaque-cargo-cache",
            ArtifactCategory::CacheDir,
        ),
    ] {
        let dir = scratch();
        let root = dir.path().join(name);
        let module = root.join("module");
        fs::create_dir_all(&module).unwrap();
        if category == ArtifactCategory::GoCache {
            // A cache label alone cannot authorize permission widening:
            // admission re-verifies the GOMODCACHE marker on disk.
            fs::create_dir_all(root.join("cache").join("download")).unwrap();
        }
        let leaf = module.join("artifact.bin");
        fs::write(&leaf, PAYLOAD).unwrap();
        let retained = dir.path().join("retained-hardlink");
        fs::hard_link(&leaf, &retained).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&module, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
        let original_mode = fs::metadata(&retained).unwrap().permissions().mode();
        let mut item = candidate(&root);
        item.classification.pattern_name = Cow::Borrowed(pattern);
        item.classification.category = category;
        let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);

        let report = executor.execute(&executor.plan(vec![item]), None);
        // Restore fixture directories on failure so a failed regression still
        // leaves TempDir able to clean up. Never change the hardlinked file.
        let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&module, fs::Permissions::from_mode(0o755));
        assert_eq!(report.items_deleted, 1, "{pattern}: {:?}", report.errors);
        assert_eq!(report.items_failed, 0, "{pattern}");
        assert_eq!(report.items_skipped, 0, "{pattern}");
        assert_eq!(report.items_quarantined, 0, "{pattern}");
        assert!(fs::symlink_metadata(&root).is_err(), "{pattern}");
        assert_eq!(fs::read(&retained).unwrap(), PAYLOAD, "{pattern}");
        assert_eq!(
            fs::metadata(&retained).unwrap().permissions().mode(),
            original_mode,
            "cleanup must not chmod surviving hardlinks: {pattern}"
        );
        assert!(!dir.path().join(".sbh").exists(), "{pattern}");
    }
}

#[test]
fn ordinary_direct_cleanup_keeps_readonly_directories_as_a_permission_boundary() {
    let dir = scratch();
    let root = dir.path().join("target");
    let locked = root.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::write(locked.join("artifact.bin"), PAYLOAD).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
    // UID 0 can still lack DAC override in a user namespace. Probe the actual
    // permission boundary rather than skipping a meaningful test by UID alone.
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(locked.join("permission-probe"))
    {
        Ok(_) => {
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            eprintln!("TEST SKIP: this process bypasses readonly directory permissions");
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
        Err(error) => panic!("readonly-directory fixture probe failed: {error}"),
    }
    let item = candidate(&root);
    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
    let preflight = executor.explain_preflight(&item, None);
    let report = executor.execute(&executor.plan(vec![item]), None);
    let unchanged_mode = fs::metadata(&locked).map(|meta| meta.permissions().mode() & 0o777);
    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));

    assert!(
        preflight.is_ok(),
        "the fixture must reach removal: {preflight:?}"
    );
    assert_eq!(report.items_deleted, 0);
    assert_eq!(report.items_failed, 1);
    assert_eq!(report.items_skipped, 0);
    assert_eq!(report.bytes_freed, 0);
    assert_eq!(unchanged_mode.unwrap(), 0o555);
    assert_eq!(fs::read(locked.join("artifact.bin")).unwrap(), PAYLOAD);
    assert!(!dir.path().join(".sbh").exists());
}

#[test]
fn live_category_refusal_is_a_typed_skip_in_both_modes_and_dry_runs() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        for dry_run in [false, true] {
            for include_review in [false, true] {
                let dir = scratch();
                let target = dir.path().join("target");
                fs::create_dir(&target).unwrap();
                fs::write(target.join("artifact.o"), PAYLOAD).unwrap();
                let mut item = candidate(&target);
                if include_review {
                    item.decision.action = DecisionAction::Review;
                }
                let mut cfg = config(dir.path(), mode);
                cfg.dry_run = dry_run;
                cfg.include_review = include_review;
                let executor = DeletionExecutor::new(cfg, None);
                let plan = executor.plan(vec![item]);
                assert_eq!(plan.estimated_items, 1);
                let calls = Cell::new(0);
                let authorize = |item: &CandidacyScore| {
                    assert_eq!(item.path, target);
                    assert_eq!(item.classification.category, ArtifactCategory::RustTarget);
                    calls.set(calls.get() + 1);
                    Err(SkipReason::CategorySuspended)
                };

                let report = executor.execute_with_guard(&plan, None, Some(&authorize));
                assert_eq!(calls.get(), 1);
                assert_eq!(
                    report.sacred_scans, 1,
                    "full preflight must precede the guard"
                );
                assert_eq!(report.items_skipped, 1);
                assert_eq!(report.skipped_by_reason.get("category_suspended"), Some(&1));
                assert!(!report.skipped_by_reason.contains_key("target_free_reached"));
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.items_would_delete, 0);
                assert_eq!(report.items_quarantined, 0);
                assert_eq!(report.quarantine_unavailable, 0);
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_freed_observed, Some(0));
                assert_eq!(report.bytes_would_free, 0);
                assert_eq!(report.bytes_quarantined, 0);
                assert!(report.errors.is_empty());
                assert!(report.deleted_paths.is_empty());
                assert!(report.backoff_candidates.is_empty());
                assert!(!report.circuit_breaker_tripped);
                assert_eq!(fs::read(target.join("artifact.o")).unwrap(), PAYLOAD);
                assert!(!dir.path().join(".sbh").exists());
            }
        }
    }
}

#[test]
fn live_authorization_cannot_bypass_preflight_protection() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let target = dir.path().join("target");
        let nested = target.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(target.join("artifact.o"), PAYLOAD).unwrap();
        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        let plan = executor.plan(vec![candidate(&target)]);
        assert_eq!(plan.estimated_items, 1);
        // Descendant protection appears after planning. It must be found
        // by the full preflight before any live authorization is requested.
        fs::write(nested.join(".sbh-protect"), b"").unwrap();
        let calls = Cell::new(0);
        let authorize = |_: &CandidacyScore| {
            calls.set(calls.get() + 1);
            Ok(())
        };

        let report = executor.execute_with_guard(&plan, None, Some(&authorize));
        assert_eq!(calls.get(), 0);
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
        assert_eq!(report.bytes_freed, 0);
        assert!(nested.join(".sbh-protect").exists());
        assert_eq!(fs::read(target.join("artifact.o")).unwrap(), PAYLOAD);
        assert!(!dir.path().join(".sbh").exists());
    }
}

#[test]
fn final_authorization_renews_nested_sacred_rules_in_both_mutation_modes() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let last_renewal = if mode == DeletionMode::Quarantine {
            3
        } else {
            2
        };
        for protect_on_call in 2..=last_renewal {
            for name in ["state.db", ".beads", "operator.keep"] {
                let dir = scratch();
                let target = dir.path().join("target");
                let nested = target.join("debug");
                fs::create_dir_all(&nested).unwrap();
                let payload = target.join("artifact.o");
                fs::write(&payload, PAYLOAD).unwrap();
                let protected = nested.join(name);
                let item = candidate(&target);
                let mut settings = config(dir.path(), mode);
                settings.sacred_paths.push(SacredPath {
                    pattern: "**/*.keep".to_string(),
                    kind: SacredPathKind::StowawayMarker,
                    reason: "operator-owned data".to_string(),
                    source: SacredPathSource::UserConfig,
                });
                let executor = DeletionExecutor::new(settings, None);
                assert!(executor.explain_preflight(&item, None).is_ok());
                let plan = executor.plan(vec![item.clone()]);
                assert_eq!(plan.estimated_items, 1);
                let calls = Cell::new(0);
                let report = executor.execute_with_guard(
                    &plan,
                    None,
                    Some(&|_| {
                        calls.set(calls.get() + 1);
                        if calls.get() == protect_on_call {
                            // This is after the ordinary full content walk,
                            // or after durable quarantine-store preparation.
                            if name == ".beads" {
                                fs::create_dir(&protected).unwrap();
                            } else {
                                fs::write(&protected, b"protected data").unwrap();
                                fs::set_permissions(&protected, fs::Permissions::from_mode(0o400))
                                    .unwrap();
                            }
                        }
                        Ok(())
                    }),
                );

                assert_eq!(calls.get(), protect_on_call);
                assert_eq!(
                    report.items_deleted, 0,
                    "{mode:?}, {name}, renewal {protect_on_call}: {report:?}"
                );
                assert_eq!(report.items_quarantined, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.items_skipped, 1);
                assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
                assert_eq!(report.quarantine_unavailable, 0);
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_quarantined, 0);
                assert_eq!(identity_for_path(&target, false).ok(), item.identity);
                assert_eq!(fs::read(payload).unwrap(), PAYLOAD);
                assert!(protected.exists());
                if name != ".beads" {
                    assert_eq!(fs::read(&protected).unwrap(), b"protected data");
                }
                let store = QuarantineStore::under(dir.path());
                if store.root().exists() {
                    assert!(store.records().unwrap().is_empty());
                }
                assert!(report.sacred_scans >= protect_on_call);
            }
        }
    }
}

#[test]
fn quarantine_final_authorization_renews_ancestor_markers_for_files_and_directories() {
    for directory in [false, true] {
        let dir = scratch();
        let target = dir.path().join("target");
        let payload = if directory {
            fs::create_dir(&target).unwrap();
            target.join("artifact.o")
        } else {
            target.clone()
        };
        fs::write(&payload, PAYLOAD).unwrap();
        let item = candidate(&target);
        let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Quarantine), None);
        let plan = executor.plan(vec![item.clone()]);
        assert_eq!(plan.estimated_items, 1);
        let id = stable_decision_id(&item.path, item.identity, item.size_bytes);
        let pending = QuarantineStore::under(dir.path())
            .root()
            .join(format!("{id}.pending"));
        let prepared = Cell::new(false);
        let calls = Cell::new(0);
        let report = executor.execute_with_guard(
            &plan,
            None,
            Some(&|_| {
                calls.set(calls.get() + 1);
                if pending.is_file() && !prepared.replace(true) {
                    assert_eq!(calls.get(), 4, "first renewal after durable preparation");
                    fs::write(dir.path().join(".sbh-protect"), b"new operator instruction")
                        .unwrap();
                }
                Ok(())
            }),
        );

        assert!(prepared.get(), "must reach the prepared-store renewal");
        assert_eq!(report.items_deleted, 0, "directory={directory}: {report:?}");
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
        assert_eq!(report.quarantine_unavailable, 0);
        assert_eq!(identity_for_path(&target, false).ok(), item.identity);
        assert_eq!(fs::read(payload).unwrap(), PAYLOAD);
        assert!(
            QuarantineStore::under(dir.path())
                .records()
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn final_authorization_still_allows_unprotected_contents_and_quarantine_restore() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let target = dir.path().join("target");
        let nested = target.join("debug");
        fs::create_dir_all(&nested).unwrap();
        let payload = target.join("artifact.o");
        fs::write(&payload, PAYLOAD).unwrap();
        let late_payload = nested.join("ordinary.bin");
        let item = candidate(&target);
        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        let plan = executor.plan(vec![item.clone()]);
        assert_eq!(plan.estimated_items, 1);
        // Admission plus two checks around each renewed content observation.
        // Quarantine repeats that pair after preparing its durable store.
        let last_renewal = if mode == DeletionMode::Quarantine {
            5
        } else {
            3
        };
        let calls = Cell::new(0);
        let report = executor.execute_with_guard(
            &plan,
            None,
            Some(&|_| {
                calls.set(calls.get() + 1);
                if calls.get() == last_renewal {
                    fs::write(&late_payload, b"unprotected artifact").unwrap();
                }
                Ok(())
            }),
        );

        assert_eq!(calls.get(), last_renewal);
        assert_eq!(report.items_deleted, 1, "{mode:?}: {report:?}");
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 0);
        assert!(!target.exists());
        if mode == DeletionMode::Quarantine {
            assert_eq!(report.items_quarantined, 1);
            let store = QuarantineStore::under(dir.path());
            let records = store.records().unwrap();
            assert_eq!(records.len(), 1);
            store.restore(&records[0].decision_id, false).unwrap();
            assert_eq!(identity_for_path(&target, false).ok(), item.identity);
            assert_eq!(fs::read(payload).unwrap(), PAYLOAD);
            assert_eq!(fs::read(late_payload).unwrap(), b"unprotected artifact");
        }
    }
}

// Only a clean checkout backed by the sibling Cargo database can reach
// configured protections inside .git. Extra files there revoke that proof.
fn checkout_with_protected_head(root: &Path) -> (PathBuf, PathBuf, String, bool) {
    let root = root.canonicalize().unwrap();
    let git = |args: &[&str]| {
        let output = std::process::Command::new("git")
            .current_dir(&root)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.name=Cache fixture",
                "-c",
                "user.email=cache@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    git(&["init", "--quiet", "--template=", "seed"]);
    fs::write(root.join("seed/lib.rs"), b"pub fn pristine() {}\n").unwrap();
    git(&["-C", "seed", "add", "lib.rs"]);
    git(&["-C", "seed", "commit", "--quiet", "-m", "dependency"]);
    let head = git(&["-C", "seed", "rev-parse", "HEAD"]);
    let database = ".cargo/git/db/dependency-0123456789abcdef";
    let store = root.join(".cargo/git/checkouts");
    let checkout = store.join("dependency-0123456789abcdef").join(&head[..7]);
    git(&["clone", "--quiet", "--bare", "seed", database]);
    git(&["clone", "--quiet", database, checkout.to_str().unwrap()]);
    fs::write(checkout.join(".cargo-ok"), b"").unwrap();
    (
        store,
        checkout.join(".git/HEAD"),
        "**/.git/HEAD".into(),
        false,
    )
}

fn configured_glob_fixture(root: &Path, shape: &str) -> (PathBuf, PathBuf, String, bool) {
    let mut target = root.join("target");
    let (protected, pattern, directory) = match shape {
        "root-directory" => {
            target = root.join("keep");
            (target.clone(), "**/keep/**".to_string(), true)
        }
        "nested-directory" => (target.join("a/b/c/d/keep"), "**/keep/**".to_string(), true),
        "alias" => {
            let physical = root.join("physical");
            fs::create_dir(&physical).unwrap();
            let alias = root.join("alias");
            symlink(&physical, &alias).unwrap();
            target = alias.join("target");
            (
                target.join("a/b/c/d/operator.keep"),
                format!("{}/**/*.keep", physical.display()),
                false,
            )
        }
        "cargo-git" => return checkout_with_protected_head(root),
        _ => (
            target.join("a/b/c/d/operator.keep"),
            "**/*.keep".to_string(),
            false,
        ),
    };
    if directory {
        fs::create_dir_all(&protected).unwrap();
    } else {
        fs::create_dir_all(protected.parent().unwrap()).unwrap();
        fs::write(&protected, PAYLOAD).unwrap();
    }
    (target, protected, pattern, directory)
}

#[test]
fn configured_globs_protect_complete_cleanup_subtrees() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        for shape in [
            "root-directory",
            "nested-directory",
            "deep-file",
            "alias",
            "cargo-git",
        ] {
            let dir = scratch();
            let (target, protected, pattern, directory) =
                configured_glob_fixture(dir.path(), shape);
            let original = (!directory).then(|| fs::read(&protected).unwrap());
            let item = candidate(&target);
            let mut settings = config(dir.path(), mode);
            settings.source_roots = SourceRootPolicy::new(std::slice::from_ref(&target), true);
            if shape == "cargo-git" {
                let baseline = DeletionExecutor::new(settings.clone(), None);
                assert_eq!(baseline.explain_preflight(&item, None), Ok(()));
            }
            settings
                .sacred_paths
                .extend(sacred_paths_from_protected_patterns(&[pattern]));
            // Source-root opt-in never grants an exemption from operator
            // protection, including inside an otherwise valid Cargo cache.
            let executor = DeletionExecutor::new(settings, None);
            let plan = executor.plan(vec![item.clone()]);
            if shape == "root-directory" {
                // The protected root itself is visible to the depth-zero
                // matcher. Its descendants must instead reach the full walk.
                assert_eq!(plan.estimated_items, 0);
                assert_eq!(plan.refused.len(), 1);
                assert_eq!(plan.refused[0].1, SkipReason::SacredStowaway);
            } else {
                assert_eq!(
                    plan.estimated_items, 1,
                    "{shape}: must reach full containment"
                );
            }
            let report = executor.execute(&plan, None);
            assert_eq!(report.items_deleted, 0, "{mode:?}, {shape}: {report:?}");
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.items_skipped, 1);
            assert_eq!(
                report.skipped_by_reason.get("sacred_stowaway"),
                Some(&1),
                "{mode:?}, {shape}: {report:?}"
            );
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(report.bytes_quarantined, 0);
            assert_eq!(
                executor.delete_candidate_checked(&item, None).unwrap(),
                CheckedDeletion::Skipped(SkipReason::SacredStowaway)
            );
            assert_eq!(identity_for_path(&target, false).ok(), item.identity);
            assert!(protected.exists());
            if let Some(bytes) = original {
                assert_eq!(fs::read(&protected).unwrap(), bytes);
            }
            assert!(!QuarantineStore::under(dir.path()).root().exists());
        }
    }
}

#[test]
fn configured_glob_alias_retarget_is_renewed_after_authorization() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let target = dir.path().join("target");
        let protected = target.join("a/b/c/d/operator.keep");
        fs::create_dir_all(protected.parent().unwrap()).unwrap();
        fs::write(&protected, PAYLOAD).unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let alias = dir.path().join("protected-scope");
        symlink(&outside, &alias).unwrap();
        let mut settings = config(dir.path(), mode);
        settings
            .sacred_paths
            .extend(sacred_paths_from_protected_patterns(&[format!(
                "{}/**/*.keep",
                alias.display()
            )]));
        settings.source_roots = SourceRootPolicy::new(std::slice::from_ref(&target), true);
        let item = candidate(&target);
        let executor = DeletionExecutor::new(settings, None);
        assert!(executor.explain_preflight(&item, None).is_ok());
        let plan = executor.plan(vec![item.clone()]);
        assert_eq!(plan.estimated_items, 1);
        let last_renewal = if mode == DeletionMode::Quarantine {
            3
        } else {
            2
        };
        let calls = Cell::new(0);
        let report = executor.execute_with_guard(
            &plan,
            None,
            Some(&|_| {
                calls.set(calls.get() + 1);
                if calls.get() == last_renewal {
                    fs::rename(&alias, dir.path().join("previous-scope")).unwrap();
                    symlink(&target, &alias).unwrap();
                }
                Ok(())
            }),
        );
        assert_eq!(calls.get(), last_renewal);
        assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
        assert_eq!(report.quarantine_unavailable, 0);
        assert_eq!(identity_for_path(&target, false).ok(), item.identity);
        assert_eq!(fs::read(protected).unwrap(), PAYLOAD);
        let store = QuarantineStore::under(dir.path());
        if store.root().exists() {
            assert!(store.records().unwrap().is_empty());
        }
    }
}

#[test]
fn configured_globs_refuse_unresolved_alias_scope() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        for looping in [false, true] {
            let dir = scratch();
            let target = dir.path().join("target");
            fs::create_dir(&target).unwrap();
            let payload = target.join("artifact.o");
            fs::write(&payload, PAYLOAD).unwrap();
            let alias = dir.path().join("unknown-scope");
            let destination = if looping {
                alias.clone()
            } else {
                dir.path().join("missing")
            };
            symlink(destination, &alias).unwrap();
            let mut settings = config(dir.path(), mode);
            settings
                .sacred_paths
                .extend(sacred_paths_from_protected_patterns(&[format!(
                    "{}/**/*.keep",
                    alias.display()
                )]));
            settings.source_roots = SourceRootPolicy::new(std::slice::from_ref(&target), true);
            let item = candidate(&target);
            let executor = DeletionExecutor::new(settings, None);
            let plan = executor.plan(vec![item.clone()]);
            assert_eq!(plan.estimated_items, 0);
            assert_eq!(plan.refused.len(), 1);
            assert_eq!(plan.refused[0].1, SkipReason::ContainmentIncomplete);
            let report = executor.execute(&raw_plan(vec![item.clone()], mode), None);
            assert_eq!(
                report.items_deleted, 0,
                "{mode:?}, looping={looping}: {report:?}"
            );
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.items_skipped, 1);
            assert_eq!(
                report.skipped_by_reason.get("containment_incomplete"),
                Some(&1)
            );
            assert_eq!(
                executor.delete_candidate_checked(&item, None).unwrap(),
                CheckedDeletion::Skipped(SkipReason::ContainmentIncomplete)
            );
            assert_eq!(fs::read(payload).unwrap(), PAYLOAD);
            assert!(!QuarantineStore::under(dir.path()).root().exists());
        }
    }
}

#[test]
fn configured_globs_allow_siblings_and_missing_literal_suffixes() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let target = dir.path().join("target");
        let sibling = target.join("a/b/c/d/keep-other");
        fs::create_dir_all(&sibling).unwrap();
        let payload = sibling.join("operator.keep-extra");
        fs::write(&payload, PAYLOAD).unwrap();
        let mut settings = config(dir.path(), mode);
        settings
            .sacred_paths
            .extend(sacred_paths_from_protected_patterns(&[
                "**/keep/**".to_string(),
                "**/*.keep".to_string(),
                format!("{}/future/rules/*.keep", dir.path().display()),
            ]));
        let item = candidate(&target);
        let executor = DeletionExecutor::new(settings, None);
        let plan = executor.plan(vec![item]);
        assert_eq!(plan.estimated_items, 1);
        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 1, "{mode:?}: {report:?}");
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 0);
        assert!(!target.exists());
        if mode == DeletionMode::Quarantine {
            let store = QuarantineStore::under(dir.path());
            let records = store.records().unwrap();
            assert_eq!(records.len(), 1);
            store.restore(&records[0].decision_id, false).unwrap();
            assert_eq!(fs::read(payload).unwrap(), PAYLOAD);
        }
    }
}

#[test]
fn incomplete_deep_containment_retains_payloads_across_public_mutation_boundaries() {
    // Probe the permission boundary itself: root in a user namespace can
    // still lack the capability that bypasses these mode bits.
    let probe = scratch();
    let unreadable = probe.path().join("unreadable");
    fs::create_dir(&unreadable).unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let observed = fs::read_dir(&unreadable);
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700)).unwrap();
    match observed {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
        Ok(_) => {
            eprintln!("TEST SKIP: this process bypasses directory read permissions");
            return;
        }
        Err(error) => panic!("unreadable-directory fixture probe failed: {error}"),
    }

    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        for boundary in ["preflight", "authorization", "confirmation"] {
            let dir = scratch();
            let target = dir.path().join("target");
            // The general sacred-path scan stops at depth three. The final
            // containment proof must refuse an unseen subtree below it.
            let hidden = target.join("a/b/c/d");
            fs::create_dir_all(&hidden).unwrap();
            let payload = hidden.join("important.bin");
            let sibling = target.join("artifact.o");
            fs::write(&payload, b"protected data").unwrap();
            fs::write(&sibling, PAYLOAD).unwrap();
            let item = candidate(&target);
            let executor = DeletionExecutor::new(config(dir.path(), mode), None);
            let plan = executor.plan(vec![item.clone()]);
            assert_eq!(plan.estimated_items, 1);
            assert!(executor.explain_preflight(&item, None).is_ok());
            let original_permissions = fs::metadata(&hidden).unwrap().permissions();
            let hide_marker = || {
                fs::write(hidden.join(".sbh-protect"), b"keep").unwrap();
                fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
                assert_eq!(
                    fs::read_dir(&hidden).unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "fixture must prevent containment inspection"
                );
            };
            let checked = if boundary == "preflight" {
                hide_marker();
                Some(executor.delete_candidate_checked(&item, None))
            } else {
                None
            };
            let calls = Cell::new(0);
            let report = if boundary == "confirmation" {
                executor
                    .execute_confirmed(&plan, None, |index, confirmed| {
                        assert_eq!(index, 0);
                        assert_eq!(confirmed.path, target);
                        calls.set(calls.get() + 1);
                        hide_marker();
                        Ok::<_, std::convert::Infallible>(DeletionConfirmation::Accept)
                    })
                    .unwrap()
            } else {
                executor.execute_with_guard(
                    &plan,
                    None,
                    Some(&|_| {
                        calls.set(calls.get() + 1);
                        if boundary == "authorization" && calls.get() == 1 {
                            hide_marker();
                        }
                        Ok(())
                    }),
                )
            };
            // Restore before assertions so a regression cannot strand a
            // permission-denied fixture or obscure its retained contents.
            fs::set_permissions(&hidden, original_permissions).unwrap();

            if let Some(checked) = checked {
                assert_eq!(
                    checked.unwrap(),
                    CheckedDeletion::Skipped(SkipReason::ContainmentIncomplete),
                    "{mode:?}: direct checked mutation"
                );
            }
            assert_eq!(calls.get(), usize::from(boundary != "preflight"));
            assert_eq!(report.items_deleted, 0, "{mode:?}/{boundary}: {report:?}");
            assert_eq!(report.items_quarantined, 0);
            assert_eq!(report.items_failed, 0, "incomplete proof is a refusal");
            assert_eq!(report.items_skipped, 1);
            assert_eq!(
                report.skipped_by_reason.get("containment_incomplete"),
                Some(&1)
            );
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(report.bytes_quarantined, 0);
            assert_eq!(fs::read(&payload).unwrap(), b"protected data");
            assert_eq!(fs::read(&sibling).unwrap(), PAYLOAD);
            assert!(!QuarantineStore::under(dir.path()).root().exists());
            assert_eq!(
                executor.explain_preflight(&item, None),
                Err(SkipReason::SacredStowaway),
                "restored visibility must reveal the hidden protection"
            );
        }
    }
}

#[test]
fn unreadable_deep_gitfiles_are_unknown_instead_of_disposable_cache_markers() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let target = dir.path().join("target");
        let nested = target.join("a/b/c/d");
        fs::create_dir_all(&nested).unwrap();
        let marker = nested.join(".git");
        fs::write(&marker, b"gitdir: /elsewhere/repo/.git/worktrees/live\n").unwrap();
        fs::write(target.join("artifact.o"), PAYLOAD).unwrap();
        let item = candidate(&target);
        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        let original_permissions = fs::metadata(&marker).unwrap().permissions();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
        let observed = fs::read(&marker);
        let checked = executor.delete_candidate_checked(&item, None);
        let report = executor.execute(&raw_plan(vec![item.clone()], mode), None);
        fs::set_permissions(&marker, original_permissions).unwrap();

        match observed {
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {}
            Ok(_) => {
                eprintln!("TEST SKIP: this process bypasses gitfile read permissions");
                return;
            }
            Err(error) => panic!("unreadable-gitfile fixture probe failed: {error}"),
        }
        assert_eq!(
            checked.unwrap(),
            CheckedDeletion::Skipped(SkipReason::ContainmentIncomplete)
        );
        assert_eq!(report.items_deleted, 0, "{mode:?}: {report:?}");
        assert_eq!(report.items_quarantined, 0);
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(
            report.skipped_by_reason.get("containment_incomplete"),
            Some(&1)
        );
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_quarantined, 0);
        assert_eq!(fs::read(target.join("artifact.o")).unwrap(), PAYLOAD);
        assert!(!QuarantineStore::under(dir.path()).root().exists());
        assert_eq!(
            executor.explain_preflight(&item, None),
            Err(SkipReason::ContainsGit),
            "readable gitdir evidence must still veto the candidate"
        );
    }
}

#[test]
fn regular_file_protection_admission_checks_parent_markers_without_enotdir() {
    use storage_ballast_helper::scanner::protection::{MARKER_FILENAME, ProtectionRegistry};

    for protected in [false, true] {
        let dir = scratch();
        let item = artifact(dir.path(), "artifact.o");
        if protected {
            fs::write(dir.path().join(MARKER_FILENAME), b"").unwrap();
        }
        let registry = RefCell::new(ProtectionRegistry::new(None).unwrap());
        let checks = Cell::new(0usize);
        let admission = |path: &Path| {
            checks.set(checks.get() + 1);
            let mut registry = registry.borrow_mut();
            if registry.discover_ancestor_markers(path).is_err() {
                return Some(SkipReason::ContainmentIncomplete);
            }
            registry
                .is_protected(path)
                .then_some(SkipReason::SacredStowaway)
        };
        let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
        let plan = raw_plan(vec![item.clone()], DeletionMode::Unlink);
        let report = executor.execute(&plan, Some(&admission));

        assert!(checks.get() > 0, "registry admission must actually execute");
        assert_eq!(report.items_failed, 0);
        assert!(report.interrupted_paths.is_empty());
        if protected {
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_skipped, 1);
            assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD);
        } else {
            assert_eq!(report.items_deleted, 1, "{report:?}");
            assert_eq!(report.items_skipped, 0);
            assert_eq!(report.bytes_freed, item.size_bytes);
            assert!(!item.path.exists());
        }
    }
}

fn recursive_artifact(root: &Path, files: usize) -> CandidacyScore {
    let path = root.join("target");
    fs::create_dir(&path).unwrap();
    for index in 0..files {
        fs::write(path.join(format!("object-{index}.o")), PAYLOAD).unwrap();
    }
    let mut item = candidate(&path);
    item.size_bytes = u64::try_from(files).unwrap() * PAYLOAD.len() as u64;
    item
}

#[test]
#[allow(clippy::too_many_lines)]
fn recursive_unlink_revocation_records_partial_native_progress() {
    for explicit_continuation in [false, true] {
        let dir = scratch();
        let item = recursive_artifact(dir.path(), 128);
        let receipts = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&receipts);
        let events = Arc::new(Mutex::new(Vec::new()));
        let activity = Arc::clone(&events);
        let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None)
            .with_unlink_receipt(move |_, _, id, outcome| {
                let (phase, detail) = match outcome {
                    UnlinkReceiptOutcome::Attempt => ("attempted", String::new()),
                    UnlinkReceiptOutcome::Failed(error) => ("interrupted", error.to_string()),
                    other => panic!("partial mutation cannot complete or cancel: {other:?}"),
                };
                captured
                    .lock()
                    .unwrap()
                    .push((id.to_owned(), phase, detail));
            })
            .with_activity_observer(move |event| {
                activity.lock().unwrap().push(event.clone());
            });
        let plan = executor.plan(vec![item.clone()]);
        assert_eq!(plan.candidates.len(), 1);
        // Revoke only after real unlink progress, never during preflight.
        let skip = |_: &Path| {
            (fs::read_dir(&item.path).unwrap().count() < 128).then_some(SkipReason::ShuttingDown)
        };
        let continuing = |_: &CandidacyScore| skip(&item.path).map_or(Ok(()), Err);
        let completed = |_: &CandidacyScore, _: Instant| {
            panic!("an interrupted root must not notify successful completion");
        };
        let report = if explicit_continuation {
            executor.execute_with_live_hooks(&plan, None, None, Some(&continuing), Some(&completed))
        } else {
            executor.execute_with_hooks(&plan, Some(&skip), None, Some(&completed))
        };

        let remaining = fs::read_dir(&item.path).unwrap().count();
        let removed = 128 - remaining;
        assert!(remaining > 0 && remaining < 128, "{report:?}");
        assert!(
            removed <= 64,
            "live revocation must bound later native unlinks"
        );
        assert_eq!(report.interrupted_paths, vec![item.path.clone()]);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.skipped_by_reason.get("shutting_down"), Some(&1));
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_deleted, 0);
        assert_eq!(report.bytes_freed, 0);
        assert_eq!(report.bytes_freed_observed, None);
        assert!(report.deleted_paths.is_empty());
        assert!(report.errors.is_empty());
        assert!(report.backoff_candidates.is_empty());
        assert!(report.recovery_incidents.is_empty());
        assert!(!report.circuit_breaker_tripped);
        assert!(!report.stalled());
        for entry in fs::read_dir(&item.path).unwrap() {
            assert_eq!(fs::read(entry.unwrap().path()).unwrap(), PAYLOAD);
        }
        let receipts = receipts.lock().unwrap();
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[0].1, "attempted");
        assert_eq!(receipts[1].1, "interrupted");
        assert_eq!(receipts[0].0, receipts[1].0);
        assert!(receipts[1].2.contains(&format!("{removed} native unlinks")));
        drop(receipts);
        let events = events.lock().unwrap();
        assert!(events.iter().any(|event| matches!(
            event,
            ActivityEvent::Info { message }
                if message.contains("artifact_unlink_interrupted")
                    && message.contains(item.path.to_string_lossy().as_ref())
                    && message.contains("shutting_down")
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

#[test]
fn recursive_unlink_keeps_full_admission_checks_before_native_removal() {
    let dir = scratch();
    let item = recursive_artifact(dir.path(), 128);
    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
    let plan = executor.plan(vec![item.clone()]);
    let inspections = Cell::new(0usize);
    let inspect_contents = |_: &Path| {
        inspections.set(inspections.get() + 1);
        assert_eq!(fs::read_dir(&item.path).unwrap().count(), 128);
        None
    };
    let admission = |_: &CandidacyScore| {
        assert_eq!(fs::read_dir(&item.path).unwrap().count(), 128);
        Ok(())
    };
    let renewals = Cell::new(0usize);
    let continuing = |_: &CandidacyScore| {
        assert!(
            item.path.is_dir(),
            "continuation must precede the root unlink"
        );
        renewals.set(renewals.get() + 1);
        Ok(())
    };
    let completed = Cell::new(0usize);
    let on_unlinked = |_: &CandidacyScore, _: Instant| {
        assert!(!item.path.exists());
        completed.set(completed.get() + 1);
    };
    let report = executor.execute_with_live_hooks(
        &plan,
        Some(&inspect_contents),
        Some(&admission),
        Some(&continuing),
        Some(&on_unlinked),
    );

    assert!(!item.path.exists());
    assert!(inspections.get() > 0);
    assert!(renewals.get() > 1);
    assert_eq!(completed.get(), 1);
    assert_eq!(report.items_deleted, 1);
    assert_eq!(report.items_failed, 0);
    assert_eq!(report.items_skipped, 0);
    assert_eq!(report.bytes_freed, item.size_bytes);
    assert!(report.interrupted_paths.is_empty());
}

#[test]
fn recursive_unlink_refused_before_native_progress_is_cancelled() {
    let dir = scratch();
    let item = recursive_artifact(dir.path(), 1);
    let receipts = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&receipts);
    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None)
        .with_unlink_receipt(move |_, _, id, outcome| {
            let phase = match outcome {
                UnlinkReceiptOutcome::Attempt => "attempted",
                UnlinkReceiptOutcome::Cancelled(SkipReason::ShuttingDown) => "cancelled",
                other => panic!("no native progress was authorized: {other:?}"),
            };
            captured.lock().unwrap().push((id.to_owned(), phase));
        });
    let plan = executor.plan(vec![item.clone()]);
    let report = executor.execute_with_live_hooks(
        &plan,
        None,
        None,
        Some(&|_| Err(SkipReason::ShuttingDown)),
        None,
    );

    assert_eq!(fs::read(item.path.join("object-0.o")).unwrap(), PAYLOAD);
    assert_eq!(report.items_skipped, 1);
    assert_eq!(report.items_failed, 0);
    assert_eq!(report.items_deleted, 0);
    assert_eq!(report.bytes_freed, 0);
    assert!(report.interrupted_paths.is_empty());
    assert!(report.backoff_candidates.is_empty());
    assert!(report.stalled());
    let receipts = receipts.lock().unwrap();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].1, "attempted");
    assert_eq!(receipts[1].1, "cancelled");
    assert_eq!(receipts[0].0, receipts[1].0);
}

#[test]
fn unlink_observer_runs_before_the_next_candidate_with_its_completion_time() {
    let dir = scratch();
    let first = artifact(dir.path(), "first");
    let second = artifact(dir.path(), "second");
    let plan = raw_plan(vec![first.clone(), second.clone()], DeletionMode::Unlink);
    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
    let observed = RefCell::new(Vec::new());
    let started = Instant::now();
    let on_unlinked = |item: &CandidacyScore, completed_at: Instant| {
        assert!(completed_at >= started);
        assert!(completed_at <= Instant::now());
        assert!(!item.path.exists());
        if observed.borrow().is_empty() {
            assert_eq!(item.path, first.path);
            assert!(
                second.path.exists(),
                "observer must run before the next deletion"
            );
            // Registration may wait for a detector lock. The timestamp
            // handed to it must remain the earlier removal completion.
            let delay = Duration::from_millis(10);
            std::thread::sleep(delay);
            assert!(completed_at.elapsed() >= delay);
        } else {
            assert_eq!(item.path, second.path);
        }
        observed
            .borrow_mut()
            .push((item.path.clone(), completed_at));
    };

    let report = executor.execute_with_hooks(&plan, None, None, Some(&on_unlinked));
    assert_eq!(report.items_deleted, 2);
    assert_eq!(report.items_failed, 0);
    assert_eq!(report.items_skipped, 0);
    let observed = observed.into_inner();
    assert_eq!(observed.len(), 2);
    assert_eq!(observed[0].0, first.path);
    assert_eq!(observed[1].0, second.path);
    assert!(observed[0].1 < observed[1].1);
    assert_eq!(report.deleted_paths, vec![first.path, second.path]);
}

#[test]
fn unlink_observer_notifies_only_successful_real_permanent_removals() {
    for (mode, dry_run, refuse, replace_before_mutation) in [
        (DeletionMode::Unlink, false, false, false),
        (DeletionMode::Quarantine, false, false, false),
        (DeletionMode::Unlink, true, false, false),
        (DeletionMode::Quarantine, true, false, false),
        (DeletionMode::Unlink, false, true, false),
        (DeletionMode::Quarantine, false, true, false),
        (DeletionMode::Unlink, false, false, true),
        (DeletionMode::Quarantine, false, false, true),
    ] {
        let dir = scratch();
        let item = artifact(dir.path(), "target");
        let original = dir.path().join("original");
        let mut cfg = config(dir.path(), mode);
        cfg.dry_run = dry_run;
        let executor = DeletionExecutor::new(cfg, None);
        let plan = executor.plan(vec![item.clone()]);
        assert_eq!(plan.estimated_items, 1);
        let authorize = |candidate: &CandidacyScore| {
            if refuse {
                return Err(SkipReason::CategorySuspended);
            }
            if replace_before_mutation {
                // Deterministic late identity refusal, independent of uid and
                // permission overrides: keep the original inode alive and
                // substitute a different one after preflight has passed.
                fs::rename(&candidate.path, &original).unwrap();
                fs::write(&candidate.path, b"replacement data").unwrap();
            }
            Ok(())
        };
        let notifications = Cell::new(0);
        let on_unlinked = |candidate: &CandidacyScore, _: Instant| {
            assert_eq!(candidate.path, item.path);
            notifications.set(notifications.get() + 1);
        };

        let report = executor.execute_with_hooks(&plan, None, Some(&authorize), Some(&on_unlinked));
        let removed = !dry_run && !refuse && !replace_before_mutation;
        assert_eq!(report.items_deleted, usize::from(removed));
        assert_eq!(report.items_failed, 0);
        assert!(report.errors.is_empty());
        assert_eq!(report.quarantine_unavailable, 0);
        assert_eq!(
            report.items_skipped,
            usize::from(refuse || replace_before_mutation)
        );
        let reason = if refuse {
            Some(SkipReason::CategorySuspended)
        } else if replace_before_mutation {
            Some(SkipReason::IdentityMismatch)
        } else {
            None
        };
        assert_eq!(
            report.skipped_by_reason.len(),
            usize::from(reason.is_some())
        );
        if let Some(reason) = reason {
            assert_eq!(report.skipped_by_reason.get(reason.as_str()), Some(&1));
        }
        assert_eq!(report.items_would_delete, usize::from(dry_run));
        assert_eq!(
            report.items_quarantined,
            usize::from(removed && mode == DeletionMode::Quarantine)
        );
        assert_eq!(
            notifications.get(),
            usize::from(removed && mode == DeletionMode::Unlink)
        );
        if !removed {
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(report.bytes_quarantined, 0);
            assert!(report.deleted_paths.is_empty());
        }
        if replace_before_mutation {
            assert_eq!(identity_for_path(&original, false).ok(), item.identity);
            assert_ne!(identity_for_path(&item.path, false).ok(), item.identity);
            assert_eq!(fs::read(&original).unwrap(), PAYLOAD);
            assert_eq!(fs::read(&item.path).unwrap(), b"replacement data");
        } else if !removed {
            assert_eq!(fs::read(item.path).unwrap(), PAYLOAD);
        }
    }
}

#[test]
fn unlink_observer_does_not_notify_on_backend_failure() {
    use std::os::unix::fs::FileTypeExt;

    let dir = scratch();
    let path = dir.path().join("target");
    nix::unistd::mkfifo(
        &path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .unwrap();
    let item = candidate(&path);
    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
    // Unix identities include special entries, but the removal backend only
    // accepts a regular file or directory as its root. Inspect metadata only:
    // opening this FIFO for payload I/O could block waiting for another process.
    assert_eq!(executor.explain_preflight(&item, None), Ok(()));
    let plan = executor.plan(vec![item.clone()]);
    assert_eq!(plan.estimated_items, 1);
    let notifications = Cell::new(0);
    let on_unlinked = |candidate: &CandidacyScore, _: Instant| {
        assert_eq!(candidate.path, path);
        notifications.set(notifications.get() + 1);
    };

    let report = executor.execute_with_hooks(&plan, None, None, Some(&on_unlinked));
    assert_eq!(report.items_failed, 1);
    assert_eq!(report.errors.len(), 1);
    assert!(
        report.errors[0]
            .error
            .contains("artifact root must be a regular file or directory")
    );
    assert_eq!(report.items_skipped, 0);
    assert!(report.skipped_by_reason.is_empty());
    assert_eq!(report.items_deleted, 0);
    assert_eq!(report.items_quarantined, 0);
    assert_eq!(report.quarantine_unavailable, 0);
    assert_eq!(report.bytes_freed, 0);
    assert_eq!(report.bytes_quarantined, 0);
    assert!(report.deleted_paths.is_empty());
    assert_eq!(notifications.get(), 0);
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
    assert_eq!(identity_for_path(&path, false).ok(), item.identity);
    assert!(!QuarantineStore::under(dir.path()).root().exists());
}

type RefusalCase = (&'static str, fn(&mut CandidacyScore), SkipReason);

#[test]
#[allow(clippy::too_many_lines)] // one table of refusal cases
fn public_plans_and_direct_calls_cannot_bypass_decision_refusals() {
    let cases: &[RefusalCase] = &[
        ("veto", |c| c.vetoed = true, SkipReason::Vetoed),
        (
            "veto-reason",
            |c| c.veto_reason = Some("protected by scorer".into()),
            SkipReason::Vetoed,
        ),
        (
            "suspended",
            |c| c.decision.category_suspended = true,
            SkipReason::Vetoed,
        ),
        (
            "keep",
            |c| c.decision.action = DecisionAction::Keep,
            SkipReason::Vetoed,
        ),
        (
            "review",
            |c| c.decision.action = DecisionAction::Review,
            SkipReason::Vetoed,
        ),
        ("weak", |c| c.total_score = 0.1, SkipReason::BelowThreshold),
        (
            "nan-score",
            |c| c.total_score = f64::NAN,
            SkipReason::BelowThreshold,
        ),
        (
            "infinite-score",
            |c| c.total_score = f64::INFINITY,
            SkipReason::BelowThreshold,
        ),
        (
            "negative-score",
            |c| c.total_score = -1.0,
            SkipReason::BelowThreshold,
        ),
        (
            "nan-posterior",
            |c| c.decision.posterior_abandoned = f64::NAN,
            SkipReason::Vetoed,
        ),
        (
            "large-posterior",
            |c| c.decision.posterior_abandoned = 1.1,
            SkipReason::Vetoed,
        ),
        (
            "negative-posterior",
            |c| c.decision.posterior_abandoned = -0.1,
            SkipReason::Vetoed,
        ),
        (
            "negative-loss",
            |c| c.decision.expected_loss_delete = -1.0,
            SkipReason::Vetoed,
        ),
        (
            "infinite-loss",
            |c| c.decision.expected_loss_keep = f64::INFINITY,
            SkipReason::Vetoed,
        ),
        (
            "nan-calibration",
            |c| c.decision.calibration_score = f64::NAN,
            SkipReason::Vetoed,
        ),
        (
            "nan-regret",
            |c| c.decision.regret_calibration = f64::NAN,
            SkipReason::Vetoed,
        ),
    ];
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let executor = DeletionExecutor::new(config(dir.path(), mode), None);
        for &(name, corrupt, expected) in cases {
            let mut item = artifact(dir.path(), name);
            corrupt(&mut item);
            assert!(
                executor.plan(vec![item.clone()]).candidates.is_empty(),
                "{name}"
            );
            // Deliberately bypass plan() and supply an otherwise plausible plan.
            let report = executor.execute(&raw_plan(vec![item.clone()], mode), None);
            assert_eq!(report.items_deleted, 0, "{name} {mode:?}");
            assert_eq!(report.items_skipped, 1, "{name} {mode:?}");
            assert_eq!(
                report.skipped_by_reason.get(expected.as_str()),
                Some(&1),
                "{name}"
            );
            assert_eq!(report.bytes_freed, 0, "{name}");
            assert_eq!(
                executor.delete_candidate_checked(&item, None).unwrap(),
                CheckedDeletion::Skipped(expected),
                "{name} {mode:?}"
            );
            assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD, "{name}");
        }
        assert!(!QuarantineStore::under(dir.path()).root().exists());
    }
}

#[test]
fn receiving_executor_rechecks_a_plan_made_under_a_weaker_policy() {
    let dir = scratch();
    let mut item = artifact(dir.path(), "review-target");
    item.decision.action = DecisionAction::Review;
    let mut emergency_config = config(dir.path(), DeletionMode::Unlink);
    emergency_config.include_review = true;
    let emergency = DeletionExecutor::new(emergency_config, None);
    let plan = emergency.plan(vec![item.clone()]);
    assert_eq!(plan.estimated_items, 1);

    let normal = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
    let refused = normal.execute(&plan, None);
    assert_eq!(refused.items_deleted, 0);
    assert_eq!(refused.skipped_by_reason.get("vetoed"), Some(&1));
    assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD);

    // Explicit emergency consent still works; it cannot bypass suspension.
    item.decision.category_suspended = true;
    assert_eq!(
        emergency.delete_candidate_checked(&item, None).unwrap(),
        CheckedDeletion::Skipped(SkipReason::Vetoed)
    );
    item.decision.category_suspended = false;
    assert_eq!(
        emergency.delete_candidate_checked(&item, None).unwrap(),
        CheckedDeletion::Deleted
    );
    assert!(!item.path.exists());
}

#[test]
fn changing_the_threshold_invalidates_previously_planned_candidates() {
    let dir = scratch();
    let item = artifact(dir.path(), "target");
    let old = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
    let plan = old.plan(vec![item.clone()]);
    let mut strict = config(dir.path(), DeletionMode::Unlink);
    strict.min_score = 0.95;
    let executor = DeletionExecutor::new(strict, None);
    let report = executor.execute(&plan, None);
    assert_eq!(report.skipped_by_reason.get("below_threshold"), Some(&1));
    assert_eq!(report.items_deleted, 0);
    assert_eq!(fs::read(item.path).unwrap(), PAYLOAD);
}

#[test]
fn invalid_thresholds_fail_closed_at_both_public_entry_points() {
    let dir = scratch();
    let item = artifact(dir.path(), "target");
    for threshold in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1] {
        let mut cfg = config(dir.path(), DeletionMode::Unlink);
        cfg.min_score = threshold;
        let executor = DeletionExecutor::new(cfg, None);
        assert!(executor.plan(vec![item.clone()]).candidates.is_empty());
        let report = executor.execute(&raw_plan(vec![item.clone()], DeletionMode::Unlink), None);
        assert_eq!(report.skipped_by_reason.get("below_threshold"), Some(&1));
        assert_eq!(
            executor.delete_candidate_checked(&item, None).unwrap(),
            CheckedDeletion::Skipped(SkipReason::BelowThreshold)
        );
        assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD);
    }
}

#[test]
fn dry_run_does_not_count_ineligible_candidates_as_would_delete() {
    let dir = scratch();
    let mut refused = artifact(dir.path(), "refused");
    refused.vetoed = true;
    let good = artifact(dir.path(), "good");
    let mut cfg = config(dir.path(), DeletionMode::Unlink);
    cfg.dry_run = true;
    cfg.check_open_files = true;
    let executor = DeletionExecutor::new(cfg, None);
    let report = executor.execute(
        &raw_plan(vec![refused.clone(), good.clone()], DeletionMode::Unlink),
        None,
    );
    assert_eq!(report.items_deleted, 0);
    assert_eq!(report.items_would_delete, 1);
    assert_eq!(report.bytes_would_free, good.size_bytes);
    assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
    assert!(executor.delete_candidate_checked(&good, None).is_err());
    assert_eq!(fs::read(refused.path).unwrap(), PAYLOAD);
    assert_eq!(fs::read(good.path).unwrap(), PAYLOAD);
}

#[test]
fn required_open_file_evidence_is_not_optional_for_direct_mutations() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let dir = scratch();
        let item = artifact(dir.path(), "target");
        let mut cfg = config(dir.path(), mode);
        cfg.check_open_files = true;
        let executor = DeletionExecutor::new(cfg, None);
        assert_eq!(
            executor.delete_candidate_checked(&item, None).unwrap(),
            CheckedDeletion::Skipped(SkipReason::OpenScanIncomplete)
        );
        assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD);
        assert!(!QuarantineStore::under(dir.path()).root().exists());
        // The executor looks again itself before it deletes, whatever the
        // caller's scan said, and that look has to see every process.
        if !common::sees_every_process() {
            continue;
        }
        let empty_complete_scan = HashSet::new();
        let outcome = common::repeat_while_spoiled(
            || {
                executor
                    .delete_candidate_checked(&item, Some(&empty_complete_scan))
                    .unwrap()
            },
            |outcome| *outcome == CheckedDeletion::Skipped(SkipReason::OpenScanIncomplete),
        );
        match mode {
            DeletionMode::Unlink => assert_eq!(outcome, CheckedDeletion::Deleted),
            DeletionMode::Quarantine => {
                assert_eq!(outcome, CheckedDeletion::Quarantined);
                let store = QuarantineStore::under(dir.path());
                let id = stable_decision_id(&item.path, item.identity, item.size_bytes);
                store.restore(&id, false).unwrap();
                assert_eq!(fs::read(item.path).unwrap(), PAYLOAD);
            }
        }
    }
}

#[test]
fn a_known_open_path_remains_a_veto_with_explicit_review_consent() {
    let dir = scratch();
    let mut item = artifact(dir.path(), "target");
    item.decision.action = DecisionAction::Review;
    let mut cfg = config(dir.path(), DeletionMode::Unlink);
    cfg.check_open_files = true;
    cfg.include_review = true;
    let executor = DeletionExecutor::new(cfg, None);
    let handle = fs::File::open(&item.path).unwrap();
    let open = HashSet::from([fs::canonicalize(&item.path).unwrap()]);
    assert_eq!(
        executor
            .delete_candidate_checked(&item, Some(&open))
            .unwrap(),
        CheckedDeletion::Skipped(SkipReason::FileOpen)
    );
    assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD);
    drop(handle);
}

#[test]
fn a_busy_quarantine_store_preserves_the_candidate_and_can_be_retried() {
    use rustix::fs::{FlockOperation, flock};

    let dir = scratch();
    let item = artifact(dir.path(), "target");
    let store = QuarantineStore::under(dir.path());
    fs::create_dir_all(store.root()).unwrap();
    let lock = fs::File::open(store.root()).unwrap();
    flock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Quarantine), None);
    let plan = executor.plan(vec![item.clone()]);

    let report = executor.execute(&plan, None);
    assert_eq!(report.items_failed, 1);
    assert_eq!(report.quarantine_unavailable, 1);
    assert_eq!(report.items_deleted, 0);
    assert_eq!(report.bytes_freed, 0);
    assert_eq!(report.backoff_candidates.len(), 1);
    assert!(report.errors[0].error.contains("candidate retained"));
    assert!(executor.delete_candidate_checked(&item, None).is_err());
    assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD);

    drop(lock);
    let retried = executor.execute(&plan, None);
    assert_eq!(retried.items_failed, 0);
    assert_eq!(retried.items_quarantined, 1);
    assert_eq!(retried.bytes_freed, 0);
    let id = stable_decision_id(&item.path, item.identity, item.size_bytes);
    store.restore(&id, false).unwrap();
    assert_eq!(fs::read(item.path).unwrap(), PAYLOAD);
}

#[test]
fn duplicate_recovery_ids_never_delete_the_rebuilt_original() {
    let dir = scratch();
    let mut item = artifact(dir.path(), "target");
    // Legacy callers may omit identities. Equal path/size then produces an
    // equal decision id when a build recreates the candidate.
    item.identity = None;
    let mut cfg = config(dir.path(), DeletionMode::Quarantine);
    cfg.require_identity = false;
    let executor = DeletionExecutor::new(cfg, None);
    assert_eq!(
        executor.delete_candidate_checked(&item, None).unwrap(),
        CheckedDeletion::Quarantined
    );
    let rebuilt = b"rebuilt bytes";
    fs::write(&item.path, rebuilt).unwrap();
    let report = executor.execute(
        &raw_plan(vec![item.clone()], DeletionMode::Quarantine),
        None,
    );
    assert_eq!(report.items_deleted, 0);
    assert_eq!(report.quarantine_unavailable, 1);
    assert!(executor.delete_candidate_checked(&item, None).is_err());
    assert_eq!(fs::read(&item.path).unwrap(), rebuilt);

    let store = QuarantineStore::under(dir.path());
    let id = stable_decision_id(&item.path, item.identity, item.size_bytes);
    let held = store.record(&id).unwrap().unwrap();
    assert_eq!(fs::read(&held.quarantine_path).unwrap(), PAYLOAD);
    let restored = store.restore(&id, true).unwrap();
    assert_eq!(fs::read(restored.restored_to).unwrap(), PAYLOAD);
    assert_eq!(fs::read(item.path).unwrap(), rebuilt);
}

fn block_store(root: &Path) -> PathBuf {
    let store = QuarantineStore::under(root);
    fs::create_dir_all(store.root().parent().unwrap()).unwrap();
    fs::write(store.root(), b"unusable store").unwrap();
    store.root().to_path_buf()
}

#[test]
fn unavailable_quarantine_needs_an_explicit_unlink_plan_to_remove() {
    let dir = scratch();
    let item = artifact(dir.path(), "target");
    let blocked = block_store(dir.path());
    let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Quarantine), None);
    let error = executor.delete_candidate_checked(&item, None).unwrap_err();
    assert!(error.to_string().contains("candidate retained"));
    assert_eq!(fs::read(&item.path).unwrap(), PAYLOAD);

    let mut plan = executor.plan(vec![item.clone()]);
    let refused = executor.execute(&plan, None);
    assert_eq!(refused.items_failed, 1);
    assert!(refused.deleted_paths.is_empty());
    assert_eq!(refused.bytes_freed, 0);
    // Preserve the existing explicit pressure/emergency path. A failure
    // must not choose it on the caller's behalf.
    plan.mode = DeletionMode::Unlink;
    let removed = executor.execute(&plan, None);
    assert_eq!(removed.items_deleted, 1);
    assert_eq!(removed.bytes_freed, item.size_bytes);
    assert_eq!(removed.quarantine_unavailable, 0);
    assert!(!item.path.exists());
    assert_eq!(fs::read(blocked).unwrap(), b"unusable store");
}

#[test]
fn repeated_quarantine_failures_trip_the_breaker_without_losing_payloads() {
    let dir = scratch();
    block_store(dir.path());
    let items = (0..5)
        .map(|i| artifact(dir.path(), &format!("target-{i}")))
        .collect::<Vec<_>>();
    let mut cfg = config(dir.path(), DeletionMode::Quarantine);
    cfg.circuit_breaker_threshold = 2;
    let executor = DeletionExecutor::new(cfg, None);
    let report = executor.execute(&executor.plan(items.clone()), None);
    assert!(report.circuit_breaker_tripped);
    assert_eq!(report.items_failed, 2);
    assert_eq!(report.quarantine_unavailable, 2);
    assert_eq!(report.items_deleted, 0);
    assert_eq!(report.bytes_freed, 0);
    for item in items {
        assert_eq!(fs::read(item.path).unwrap(), PAYLOAD);
    }
}

#[test]
fn one_unavailable_store_does_not_prevent_an_independent_quarantine() {
    let dir = scratch();
    let first_root = dir.path().join("blocked");
    let second_root = dir.path().join("healthy");
    fs::create_dir_all(&first_root).unwrap();
    fs::create_dir_all(&second_root).unwrap();
    block_store(&first_root);
    let first = artifact(&first_root, "target");
    let second = artifact(&second_root, "target");
    let mut cfg = config(dir.path(), DeletionMode::Quarantine);
    cfg.quarantine_roots = vec![first_root, second_root.clone()];
    let executor = DeletionExecutor::new(cfg, None);
    let report = executor.execute(
        &raw_plan(
            vec![first.clone(), second.clone()],
            DeletionMode::Quarantine,
        ),
        None,
    );
    assert_eq!(report.items_failed, 1);
    assert_eq!(report.quarantine_unavailable, 1);
    assert_eq!(report.items_quarantined, 1);
    assert_eq!(report.bytes_freed, 0);
    assert_eq!(report.deleted_paths, vec![second.path.clone()]);
    assert_eq!(fs::read(first.path).unwrap(), PAYLOAD);
    let store = QuarantineStore::under(&second_root);
    let id = stable_decision_id(&second.path, second.identity, second.size_bytes);
    store.restore(&id, false).unwrap();
    assert_eq!(fs::read(second.path).unwrap(), PAYLOAD);
}

#[test]
fn byte_estimates_saturate_instead_of_overflowing_a_valid_plan_or_report() {
    let dir = scratch();
    let mut first = artifact(dir.path(), "first");
    let mut second = artifact(dir.path(), "second");
    first.size_bytes = u64::MAX;
    second.size_bytes = u64::MAX;
    let mut cfg = config(dir.path(), DeletionMode::Unlink);
    cfg.dry_run = true;
    let executor = DeletionExecutor::new(cfg, None);
    let plan = executor.plan(vec![first, second]);
    assert_eq!(plan.total_reclaimable_bytes, u64::MAX);
    let report = executor.execute(&plan, None);
    assert_eq!(report.items_would_delete, 2);
    assert_eq!(report.bytes_would_free, u64::MAX);
    assert_eq!(report.bytes_freed, 0);
}

fn held_quarantine_tree(
    root: &Path,
    id: &str,
    files: usize,
    ttl: Duration,
) -> (QuarantineStore, QuarantineRecord) {
    let source = root.join(format!("artifact-{id}"));
    fs::create_dir(&source).unwrap();
    for index in 0..files {
        fs::write(source.join(format!("part-{index:04}")), PAYLOAD).unwrap();
    }
    let store = QuarantineStore::under(root);
    let bytes = u64::try_from(files * PAYLOAD.len()).unwrap();
    let record = store.quarantine(&source, id, bytes, ttl, None).unwrap();
    (store, record)
}

#[test]
fn quarantine_maintenance_selection_keeps_protected_entries_without_starving_siblings() {
    for expired in [true, false] {
        let dir = scratch();
        let ttl = if expired {
            Duration::ZERO
        } else {
            Duration::from_hours(24)
        };
        let (store, kept) = held_quarantine_tree(dir.path(), "a", 2, ttl);
        let (_, eligible) = held_quarantine_tree(dir.path(), "b", 1, ttl);
        let now = if expired {
            kept.expires_at.max(eligible.expires_at)
        } else {
            kept.quarantined_at
        };
        let mode = SweepMode::Maintenance {
            cap_bytes: if expired { None } else { Some(0) },
        };
        let out = store
            .sweep_with_filters_and_gates(
                now,
                mode,
                |_| panic!("maintenance cannot borrow resource selection"),
                |_| panic!("maintenance cannot borrow pressure authority"),
                |record| record.decision_id != kept.decision_id,
                |_| true,
            )
            .unwrap();
        assert_eq!(out.drained.counts(), (1, eligible.size_bytes));
        assert_eq!(out.held_bytes, kept.size_bytes);
        assert_eq!(out.drained.deferred_entries, 1);
        assert_eq!(out.drained.completed[0].record.decision_id, "b");
        assert!(out.drained.failures.is_empty());
        assert!(!out.drained.budget_exhausted);
        assert!(!eligible.quarantine_path.exists());
        assert_eq!(store.record("a").unwrap(), Some(kept.clone()));
        assert!(store.record("b").unwrap().is_none());
        assert!(store.stuck_entries().unwrap().is_empty());
        let restored = store.restore("a", false).unwrap();
        for index in 0..2 {
            assert_eq!(
                fs::read(restored.restored_to.join(format!("part-{index:04}"))).unwrap(),
                PAYLOAD,
            );
        }
    }
}

#[test]
fn quarantine_maintenance_selection_is_renewed_inside_payloads_and_continues() {
    let dir = scratch();
    let (store, kept) = held_quarantine_tree(dir.path(), "a", 128, Duration::ZERO);
    let (_, eligible) = held_quarantine_tree(dir.path(), "b", 1, Duration::ZERO);
    let mut selections = 0;
    let out = store
        .sweep_with_filters_and_gates(
            kept.expires_at.max(eligible.expires_at),
            SweepMode::Maintenance { cap_bytes: None },
            |_| panic!("maintenance cannot borrow resource selection"),
            |_| panic!("maintenance cannot borrow pressure authority"),
            |record| {
                if record.decision_id == kept.decision_id {
                    selections += 1;
                    // Revoke after admission and the durable witness update.
                    selections < 3
                } else {
                    true
                }
            },
            |_| true,
        )
        .unwrap();
    assert_eq!(selections, 3);
    assert_eq!(out.drained.counts(), (1, eligible.size_bytes));
    assert_eq!(out.drained.completed[0].record.decision_id, "b");
    assert_eq!(out.drained.deferred_entries, 1);
    assert_eq!(out.held_bytes, kept.size_bytes);
    assert!(out.drained.failures.is_empty());
    assert!(!out.drained.budget_exhausted);
    assert!(!eligible.quarantine_path.exists());
    let remaining = fs::read_dir(&kept.quarantine_path).unwrap().count();
    assert!(remaining > 0 && remaining < 128, "remaining={remaining}");
    assert!(
        128 - remaining <= 64,
        "selection must renew at the unlink bound"
    );
    assert_eq!(
        store.record("a").unwrap().unwrap().recovery_state,
        RecoveryState::PurgeStarted,
    );
    assert!(store.record("b").unwrap().is_none());
    assert!(store.stuck_entries().unwrap().is_empty());
}

#[test]
fn quarantine_maintenance_renews_permission_between_payloads_and_stops_both_phases() {
    for (expired, cap_bytes) in [(true, None), (true, Some(0)), (false, Some(0))] {
        let dir = scratch();
        let ttl = if expired {
            Duration::ZERO
        } else {
            Duration::from_hours(24)
        };
        let (store, first) = held_quarantine_tree(dir.path(), "a", 1, ttl);
        let (_, second) = held_quarantine_tree(dir.path(), "b", 1, ttl);
        let now = if expired {
            first.expires_at.max(second.expires_at)
        } else {
            first.quarantined_at
        };
        let mode = SweepMode::Maintenance { cap_bytes };
        let mut refusals = 0;
        let out = store
            .sweep_with_gates(
                now,
                mode,
                |_| panic!("maintenance cannot borrow resource selection"),
                |_| panic!("maintenance cannot borrow pressure authority"),
                |_| {
                    if first.quarantine_path.exists() {
                        true
                    } else {
                        refusals += 1;
                        // A later invocation would permit work again. Once
                        // refused, this sweep must not restart at its cap phase.
                        refusals > 1
                    }
                },
            )
            .unwrap();
        assert_eq!(out.drained.counts(), (1, first.size_bytes));
        assert_eq!(out.held_bytes, second.size_bytes);
        assert_eq!(out.drained.deferred_entries, 1);
        assert_eq!(refusals, 1, "expired={expired}, cap={cap_bytes:?}");
        assert!(out.drained.failures.is_empty());
        assert!(!out.drained.budget_exhausted);
        assert_eq!(
            fs::read(second.quarantine_path.join("part-0000")).unwrap(),
            PAYLOAD
        );
        assert_eq!(
            store.record("b").unwrap().unwrap().recovery_state,
            RecoveryState::Intact
        );
        assert!(store.stuck_entries().unwrap().is_empty());

        let retry = store
            .sweep_with_gates(now, mode, |_| false, |_| false, |_| true)
            .unwrap();
        assert_eq!(retry.drained.counts(), (1, second.size_bytes));
        assert_eq!(retry.held_bytes, 0);
        assert_eq!(retry.drained.completed[0].record.decision_id, "b");
        assert!(store.record("a").unwrap().is_none());
        assert!(store.record("b").unwrap().is_none());
    }
}

#[test]
fn quarantine_maintenance_stops_inside_a_large_payload_and_resumes_without_double_credit() {
    let dir = scratch();
    let (store, record) = held_quarantine_tree(dir.path(), "wide", 128, Duration::ZERO);
    let outside = dir.path().join("unrelated");
    fs::write(&outside, b"operator data").unwrap();
    let mut calls = 0;
    let mode = SweepMode::Maintenance { cap_bytes: Some(0) };
    let out = store
        .sweep_with_gates(
            record.expires_at,
            mode,
            |_| false,
            |_| false,
            |_| {
                calls += 1;
                // Admission and the durable witness update are allowed. Revoke
                // at the first bounded payload checkpoint, then permit a fresh
                // sweep; a second cap phase in this call must not exploit that.
                calls != 3
            },
        )
        .unwrap();
    assert_eq!(calls, 3);
    assert_eq!(out.drained.counts(), (0, 0));
    assert_eq!(out.drained.deferred_entries, 1);
    assert_eq!(out.held_bytes, record.size_bytes);
    assert!(out.drained.completed.is_empty());
    assert!(out.drained.failures.is_empty());
    assert!(!out.drained.budget_exhausted);
    let remaining = fs::read_dir(&record.quarantine_path).unwrap().count();
    assert!(remaining > 0 && remaining < 128, "remaining={remaining}");
    assert!(
        128 - remaining <= 64,
        "revocation is renewed within its unlink bound"
    );
    assert_eq!(
        store.record("wide").unwrap().unwrap().recovery_state,
        RecoveryState::PurgeStarted
    );
    assert!(store.stuck_entries().unwrap().is_empty());

    let reopened = QuarantineStore::under(dir.path());
    let retry = reopened
        .sweep_with_gates(record.expires_at, mode, |_| false, |_| false, |_| true)
        .unwrap();
    assert_eq!(retry.drained.counts(), (1, record.size_bytes));
    assert_eq!(retry.drained.completed.len(), 1);
    assert_eq!(retry.held_bytes, 0);
    assert!(!record.quarantine_path.exists());
    assert_eq!(fs::read(outside).unwrap(), b"operator data");
}

#[test]
fn quarantine_maintenance_renews_permission_after_the_durable_witness_update() {
    let dir = scratch();
    let (store, record) = held_quarantine_tree(dir.path(), "witness", 4, Duration::ZERO);
    let mut calls = 0;
    let out = store
        .sweep_with_gates(
            record.expires_at,
            SweepMode::Maintenance { cap_bytes: Some(0) },
            |_| false,
            |_| false,
            |_| {
                calls += 1;
                calls == 1
            },
        )
        .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(out.drained.counts(), (0, 0));
    assert_eq!(out.drained.deferred_entries, 1);
    assert!(out.drained.failures.is_empty());
    assert_eq!(fs::read_dir(&record.quarantine_path).unwrap().count(), 4);
    assert_eq!(
        store.record("witness").unwrap().unwrap().recovery_state,
        RecoveryState::PurgeStarted
    );
    assert!(store.stuck_entries().unwrap().is_empty());
    let restored = store.restore("witness", false).unwrap();
    for index in 0..4 {
        assert_eq!(
            fs::read(restored.restored_to.join(format!("part-{index:04}"))).unwrap(),
            PAYLOAD
        );
    }
}

mod standalone_incremental {
    use super::*;
    use std::io::Read as _;
    use std::process::{Child, Command, Stdio};
    use std::time::SystemTime;

    use storage_ballast_helper::core::config::ScoringConfig;
    use storage_ballast_helper::scanner::patterns::ArtifactPatternRegistry;
    use storage_ballast_helper::scanner::protection::ProtectionRegistry;
    use storage_ballast_helper::scanner::scoring::{
        ActiveReferenceSummary, CandidateInput, ScoringEngine,
    };
    use storage_ballast_helper::scanner::walker::{
        DirectoryWalker, WalkerConfig, classify_dir_as_walked, structural_signals_for_path,
    };

    const PATTERN_NAME: &str = "rustc-incremental-cache";
    const SESSION: &str = "s-0123456789-0abcdef-0123456789abcdefghijklmno";
    const LOCK: &str = "s-0123456789-0abcdef.lock";
    const OBJECT: &str = "0123456789abcdefghijklmno.o";
    const METADATA: &[u8] = b"RSIC\0\0\x07fixture\x01";

    struct Fixture {
        root: PathBuf,
        crate_dir: PathBuf,
        session: PathBuf,
        lock: PathBuf,
        object: PathBuf,
    }

    impl Fixture {
        fn new(parent: &Path) -> Self {
            // The operator controls -C incremental=DIR. Recognition must not
            // depend on "incremental", "target", or "cache" in its basename.
            let root = parent.join("unrelated-name");
            let crate_dir = root.join("ee-2f1eohql34ytd");
            let session = crate_dir.join(SESSION);
            let lock = crate_dir.join(LOCK);
            let object = session.join(OBJECT);
            fs::create_dir_all(&session).unwrap();
            fs::write(&lock, b"").unwrap();
            for name in ["dep-graph.bin", "query-cache.bin", "work-products.bin"] {
                fs::write(session.join(name), METADATA).unwrap();
            }
            fs::write(&object, PAYLOAD).unwrap();
            let old =
                filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_hours(48));
            set_old_mtime(&root, old);
            Self {
                root,
                crate_dir,
                session,
                lock,
                object,
            }
        }

        fn candidate(&self) -> CandidacyScore {
            let registry = ArtifactPatternRegistry::default();
            let signals = structural_signals_for_path(&self.root);
            let (classification, _) =
                classify_dir_as_walked(&registry, &self.root, signals).unwrap();
            assert_eq!(classification.pattern_name.as_ref(), PATTERN_NAME);
            let mut item = candidate(&self.root);
            item.classification = classification;
            item
        }

        fn assert_intact(&self) {
            assert_eq!(fs::read(&self.object).unwrap(), PAYLOAD);
            assert_eq!(
                fs::read(self.session.join("dep-graph.bin")).unwrap(),
                METADATA
            );
            assert!(self.lock.is_file());
        }
    }

    fn set_old_mtime(path: &Path, old: filetime::FileTime) {
        if fs::symlink_metadata(path).unwrap().is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                set_old_mtime(&entry.unwrap().path(), old);
            }
        }
        filetime::set_file_mtime(path, old).unwrap();
    }

    #[test]
    fn members_cannot_bypass_whole_cache_locks_through_public_mutation_apis() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for dry_run in [false, true] {
                for compiler_running in [false, true] {
                    let dir = scratch();
                    let fixture = Fixture::new(dir.path());
                    let held = compiler_running.then(|| {
                        CompilerLock::acquire(&fixture.lock, dir.path(), "flock-exclusive")
                    });
                    let mut cfg = config(dir.path(), mode);
                    cfg.dry_run = dry_run;
                    let executor = DeletionExecutor::new(cfg, None);
                    for path in [
                        &fixture.crate_dir,
                        &fixture.session,
                        &fixture.lock,
                        &fixture.object,
                    ] {
                        // Public candidates need not use the scanner's cache
                        // label. The actual membership remains load-bearing.
                        let item = candidate(path);
                        let plan = executor.plan(vec![item.clone()]);
                        assert!(plan.candidates.is_empty(), "{mode:?}/{path:?}");
                        assert_eq!(plan.refused[0].1, SkipReason::Vetoed);
                        assert_eq!(
                            executor.explain_preflight(&item, None),
                            Err(SkipReason::Vetoed)
                        );
                        for public_mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
                            let report =
                                executor.execute(&raw_plan(vec![item.clone()], public_mode), None);
                            assert_eq!(report.items_skipped, 1, "{report:?}");
                            assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
                            assert_eq!(report.items_deleted, 0);
                            assert_eq!(report.items_quarantined, 0);
                            assert_eq!(report.items_would_delete, 0);
                            assert_eq!(report.items_failed, 0);
                            assert_eq!(report.bytes_freed, 0);
                            assert_eq!(report.bytes_quarantined, 0);
                            assert_eq!(report.bytes_would_free, 0);
                        }
                        if !dry_run {
                            assert_eq!(
                                executor.delete_candidate_checked(&item, None).unwrap(),
                                CheckedDeletion::Skipped(SkipReason::Vetoed)
                            );
                        }
                        fixture.assert_intact();
                        assert!(!dir.path().join(".sbh").exists());
                    }
                    drop(held);
                    // The denial is confined to partial-cache mutations:
                    // the complete, idle cache remains reclaimable with its
                    // full proof and all compiler locks held by the executor.
                    let executor =
                        DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
                    assert_eq!(
                        executor
                            .delete_candidate_checked(&fixture.candidate(), None)
                            .unwrap(),
                        CheckedDeletion::Deleted
                    );
                    assert!(!fixture.root.exists());
                }
            }
        }
    }

    #[test]
    fn ordinary_crate_shaped_executables_remain_reclaimable() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let dir = scratch();
            let item = artifact(dir.path(), "example-0123456789abc");
            fs::set_permissions(&item.path, fs::Permissions::from_mode(0o755)).unwrap();
            let executor = DeletionExecutor::new(config(dir.path(), mode), None);
            let plan = executor.plan(vec![item.clone()]);
            assert_eq!(plan.estimated_items, 1, "{mode:?}: {:?}", plan.refused);
            assert!(plan.refused.is_empty());
            assert_eq!(executor.explain_preflight(&item, None), Ok(()));
            let report = executor.execute(&plan, None);
            assert_eq!(report.items_deleted, 1, "{mode:?}: {report:?}");
            assert_eq!(report.items_skipped, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(
                report.items_quarantined,
                usize::from(mode == DeletionMode::Quarantine)
            );
            assert!(!item.path.exists());
        }
    }

    #[test]
    fn malformed_cache_members_and_parent_aliases_remain_protected() {
        let dir = scratch();
        let fixture = Fixture::new(dir.path());
        fs::write(fixture.root.join("operator-data.bin"), b"root is malformed").unwrap();
        let stowaway = fixture.crate_dir.join("operator-data.bin");
        fs::write(&stowaway, b"not a rustc session").unwrap();
        let alias = dir.path().join("session-alias");
        symlink(&fixture.session, &alias).unwrap();
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let executor = DeletionExecutor::new(config(dir.path(), mode), None);
            for path in [
                fixture.crate_dir.clone(),
                fixture.session.clone(),
                fixture.lock.clone(),
                fixture.object.clone(),
                stowaway.clone(),
                alias.join(OBJECT),
            ] {
                for label in ["target", PATTERN_NAME] {
                    let mut item = candidate(&path);
                    item.classification.pattern_name = Cow::Borrowed(label);
                    assert!(executor.plan(vec![item.clone()]).candidates.is_empty());
                    assert_eq!(
                        executor.delete_candidate_checked(&item, None).unwrap(),
                        CheckedDeletion::Skipped(SkipReason::Vetoed)
                    );
                    let report = executor.execute(&raw_plan(vec![item], mode), None);
                    assert_eq!(report.items_skipped, 1, "{path:?}/{label}: {report:?}");
                    assert_eq!(report.items_deleted, 0);
                    assert_eq!(report.items_failed, 0);
                    fixture.assert_intact();
                    assert_eq!(fs::read(&stowaway).unwrap(), b"not a rustc session");
                    assert!(!dir.path().join(".sbh").exists());
                }
            }
        }
    }

    #[test]
    fn a_member_veto_survives_callbacks_that_remove_its_structural_evidence() {
        for boundary in ["confirmation", "skip"] {
            let dir = scratch();
            let fixture = Fixture::new(dir.path());
            let alias = dir.path().join("selected");
            let detached = dir.path().join("detached");
            fs::create_dir(&detached).unwrap();
            symlink(&fixture.session, &alias).unwrap();
            let item = candidate(&alias.join(OBJECT));
            let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
            let plan = raw_plan(vec![item], DeletionMode::Unlink);
            let calls = Cell::new(0);
            let mutate = || {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    // The same inode now has no cache-shaped ancestors. It
                    // must retain the veto bound before the caller's hook.
                    fs::rename(&fixture.object, detached.join(OBJECT)).unwrap();
                    fs::rename(&alias, dir.path().join("old-alias")).unwrap();
                    symlink(&detached, &alias).unwrap();
                }
            };
            let report = if boundary == "confirmation" {
                executor
                    .execute_confirmed(&plan, None, |_, _| {
                        mutate();
                        Ok::<_, std::convert::Infallible>(DeletionConfirmation::Accept)
                    })
                    .unwrap()
            } else {
                executor.execute(
                    &plan,
                    Some(&|_| {
                        mutate();
                        None
                    }),
                )
            };
            assert!(calls.get() > 0, "fixture must reach {boundary}");
            assert_eq!(report.items_skipped, 1, "{boundary}: {report:?}");
            assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(fs::read(detached.join(OBJECT)).unwrap(), PAYLOAD);
            assert!(fixture.lock.is_file());
            assert_eq!(
                fs::read(fixture.session.join("dep-graph.bin")).unwrap(),
                METADATA
            );
            assert!(!dir.path().join(".sbh").exists());
        }
    }

    #[test]
    fn a_new_cache_membership_after_live_authorization_still_blocks_mutation() {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            let dir = scratch();
            let fixture = Fixture::new(dir.path());
            let ordinary = dir.path().join("ordinary");
            let alias = dir.path().join("selected");
            fs::create_dir(&ordinary).unwrap();
            let initial = artifact(&ordinary, "incoming.o");
            symlink(&ordinary, &alias).unwrap();
            let item = candidate(&alias.join("incoming.o"));
            let executor = DeletionExecutor::new(config(dir.path(), mode), None);
            let plan = executor.plan(vec![item]);
            assert_eq!(plan.estimated_items, 1);
            let calls = Cell::new(0);
            let report = executor.execute_with_guard(
                &plan,
                None,
                Some(&|_| {
                    calls.set(calls.get() + 1);
                    if calls.get() == 1 {
                        fs::rename(&initial.path, fixture.session.join("incoming.o")).unwrap();
                        fs::rename(&alias, dir.path().join("old-alias")).unwrap();
                        symlink(&fixture.session, &alias).unwrap();
                    }
                    Ok(())
                }),
            );
            assert!(calls.get() > 0, "fixture must reach live authorization");
            assert_eq!(report.items_skipped, 1, "{mode:?}: {report:?}");
            assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(
                fs::read(fixture.session.join("incoming.o")).unwrap(),
                PAYLOAD
            );
            fixture.assert_intact();
            assert!(!dir.path().join(".sbh").exists());
        }
    }

    #[test]
    fn walker_and_scoring_deliver_a_standalone_cache_to_real_unlink() {
        let dir = scratch();
        let fixture = Fixture::new(dir.path());
        let registry = ArtifactPatternRegistry::default();
        let walker = DirectoryWalker::new(
            WalkerConfig {
                root_paths: vec![dir.path().to_path_buf()],
                max_depth: 6,
                follow_symlinks: false,
                cross_devices: false,
                parallelism: 1,
                excluded_paths: HashSet::new(),
                opaque_pruning: true,
            },
            ProtectionRegistry::new(None).unwrap(),
        );
        let entries = walker.walk().unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry.path == fixture.root)
            .expect("arbitrarily named standalone incremental root is discoverable");
        assert!(
            !entries
                .iter()
                .any(|entry| entry.path.starts_with(&fixture.root) && entry.path != fixture.root),
            "the cache must be one reclaim unit, not independent session payloads"
        );
        let (classification, classified_tree_modified) =
            entry.walk_classification(&registry).unwrap();
        assert_eq!(classification.pattern_name.as_ref(), PATTERN_NAME);
        assert_eq!(classification.category, ArtifactCategory::RustTarget);
        assert_eq!(
            classify_dir_as_walked(
                &registry,
                &fixture.root,
                structural_signals_for_path(&fixture.root),
            ),
            Some((classification.clone(), classified_tree_modified)),
            "priority scans and index replay must use the same classification"
        );
        assert!(entry.metadata.content_size_bytes >= PAYLOAD.len() as u64);
        let input = CandidateInput {
            path: fixture.root.clone(),
            size_bytes: entry.metadata.content_size_bytes,
            // The fixture's birth time is necessarily now. Supply an old
            // observation age at the public scoring boundary; the live
            // executor independently reads the 48-hour-old tree mtimes.
            age: Duration::from_hours(48),
            classification,
            signals: entry.structural_signals,
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);
        let mut item = engine.score_candidate(&input, 0.9);
        assert!(!item.vetoed, "{:?}", item.veto_reason);
        assert_eq!(item.decision.certainty, ArtifactCertainty::Definite);
        assert_eq!(item.decision.action, DecisionAction::Delete, "{item:?}");
        item.identity = Some(entry.metadata.identity());

        let mut fresh = input.clone();
        fresh.age = Duration::ZERO;
        assert!(engine.score_candidate(&fresh, 0.9).vetoed);
        let mut active = input;
        active
            .active_references
            .add_open_file_descriptor(42, Some("rustc".to_string()));
        assert!(engine.score_candidate(&active, 0.9).vetoed);

        let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
        let plan = executor.plan(vec![item]);
        assert_eq!(plan.estimated_items, 1, "{:?}", plan.refused);
        let report = executor.execute(&plan, None);
        assert_eq!(report.items_deleted, 1, "{report:?}");
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 0);
        assert_eq!(report.items_quarantined, 0);
        assert!(!fixture.root.exists());
        assert!(!dir.path().join(".sbh").exists());
    }

    #[test]
    fn stale_labels_cannot_authorize_unknown_contents_or_aliases() {
        for changed in ["root", "crate", "session", "metadata", "symlink"] {
            let dir = scratch();
            let fixture = Fixture::new(dir.path());
            let item = fixture.candidate();
            let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
            let plan = executor.plan(vec![item.clone()]);
            assert_eq!(plan.estimated_items, 1);
            let outside = dir.path().join("outside-data");
            fs::write(&outside, b"operator data").unwrap();
            match changed {
                "root" => fs::write(fixture.root.join("notes.txt"), b"keep").unwrap(),
                "crate" => fs::write(fixture.crate_dir.join("notes.txt"), b"keep").unwrap(),
                "session" => fs::write(fixture.session.join("source.rs"), b"keep").unwrap(),
                "metadata" => {
                    fs::write(fixture.session.join("query-cache.bin"), b"not rustc data").unwrap();
                }
                "symlink" => {
                    symlink(
                        &outside,
                        fixture.session.join("zzzzzzzzzzzzzzzzzzzzzzzzz.o"),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                executor.plan(vec![item.clone()]).candidates.is_empty(),
                "{changed}"
            );
            let report = executor.execute(&plan, None);
            assert_eq!(report.items_skipped, 1, "{changed}: {report:?}");
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.items_failed, 0);
            assert_eq!(report.bytes_freed, 0);
            assert_eq!(
                executor.delete_candidate_checked(&item, None).unwrap(),
                CheckedDeletion::Skipped(SkipReason::Vetoed),
                "{changed}"
            );
            fixture.assert_intact();
            assert_eq!(fs::read(&outside).unwrap(), b"operator data");
            assert!(!dir.path().join(".sbh").exists());
        }

        // A public caller can fabricate the label without ever running the
        // classifier. A regular file is not an incremental root.
        let dir = scratch();
        let mut item = artifact(dir.path(), "ordinary-data");
        item.classification.pattern_name = Cow::Borrowed(PATTERN_NAME);
        let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
        assert_eq!(
            executor.delete_candidate_checked(&item, None).unwrap(),
            CheckedDeletion::Skipped(SkipReason::Vetoed)
        );
        assert_eq!(fs::read(item.path).unwrap(), PAYLOAD);
    }

    #[test]
    fn marker_protection_and_open_file_evidence_survive_the_new_classification() {
        for marker_depth in ["ancestor", "root", "session"] {
            let dir = scratch();
            let fixture = Fixture::new(dir.path());
            let item = fixture.candidate();
            let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
            let plan = executor.plan(vec![item]);
            assert_eq!(plan.estimated_items, 1);
            let marker_parent = match marker_depth {
                "ancestor" => dir.path(),
                "root" => fixture.root.as_path(),
                "session" => fixture.session.as_path(),
                _ => unreachable!(),
            };
            fs::write(marker_parent.join(".sbh-protect"), b"keep").unwrap();
            let report = executor.execute(&plan, None);
            assert_eq!(report.items_skipped, 1, "{marker_depth}: {report:?}");
            assert_eq!(report.items_deleted, 0);
            assert_eq!(report.bytes_freed, 0);
            fixture.assert_intact();
        }

        let dir = scratch();
        let fixture = Fixture::new(dir.path());
        let item = fixture.candidate();
        let mut cfg = config(dir.path(), DeletionMode::Unlink);
        cfg.check_open_files = true;
        let executor = DeletionExecutor::new(cfg, None);
        let _open_object = fs::File::open(&fixture.object).unwrap();
        let open_paths = HashSet::from([fs::canonicalize(&fixture.root).unwrap()]);
        assert_eq!(
            executor
                .delete_candidate_checked(&item, Some(&open_paths))
                .unwrap(),
            CheckedDeletion::Skipped(SkipReason::FileOpen)
        );
        fixture.assert_intact();
    }

    #[test]
    fn whole_cache_quarantine_refuses_without_falling_back_to_unlink() {
        for dry_run in [false, true] {
            for configured_mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
                let dir = scratch();
                let fixture = Fixture::new(dir.path());
                let item = fixture.candidate();
                let mut cfg = config(dir.path(), configured_mode);
                cfg.dry_run = dry_run;
                let executor = DeletionExecutor::new(cfg, None);
                if configured_mode == DeletionMode::Quarantine {
                    let plan = executor.plan(vec![item.clone()]);
                    assert!(plan.candidates.is_empty());
                    assert_eq!(
                        plan.refused[0].1,
                        SkipReason::IncrementalQuarantineUnsupported
                    );
                }
                // The actual plan mode is public, independent of the
                // receiving executor's configured default.
                let report = executor.execute(
                    &raw_plan(vec![item.clone()], DeletionMode::Quarantine),
                    None,
                );
                assert_eq!(report.items_skipped, 1, "{report:?}");
                assert_eq!(
                    report
                        .skipped_by_reason
                        .get("incremental_quarantine_unsupported"),
                    Some(&1)
                );
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_quarantined, 0);
                assert_eq!(report.items_would_delete, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_quarantined, 0);
                assert_eq!(report.bytes_would_free, 0);
                if configured_mode == DeletionMode::Quarantine && !dry_run {
                    assert_eq!(
                        executor.delete_candidate_checked(&item, None).unwrap(),
                        CheckedDeletion::Skipped(SkipReason::IncrementalQuarantineUnsupported)
                    );
                }
                fixture.assert_intact();
                assert!(!QuarantineStore::under(dir.path()).root().exists());
            }
        }
    }

    #[test]
    fn live_authorization_and_confirmation_renew_layout_and_recent_activity() {
        for boundary in ["authorization", "confirmation"] {
            for change in ["unknown", "fresh"] {
                let dir = scratch();
                let fixture = Fixture::new(dir.path());
                let item = fixture.candidate();
                let executor =
                    DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
                let plan = executor.plan(vec![item]);
                assert_eq!(plan.estimated_items, 1);
                let calls = Cell::new(0);
                let mutate = || {
                    calls.set(calls.get() + 1);
                    if calls.get() == 1 {
                        if change == "unknown" {
                            fs::write(fixture.crate_dir.join("operator-notes.txt"), b"keep")
                                .unwrap();
                        } else {
                            // Even a still-valid object filename can become
                            // active after an old plan was authorized.
                            fs::write(&fixture.object, PAYLOAD).unwrap();
                        }
                    }
                };
                let report = if boundary == "confirmation" {
                    executor
                        .execute_confirmed(&plan, None, |_, _| {
                            mutate();
                            Ok::<_, std::convert::Infallible>(DeletionConfirmation::Accept)
                        })
                        .unwrap()
                } else {
                    executor.execute_with_guard(
                        &plan,
                        None,
                        Some(&|_| {
                            mutate();
                            Ok(())
                        }),
                    )
                };
                assert!(calls.get() > 0, "fixture must reach {boundary}");
                assert_eq!(report.items_deleted, 0, "{boundary}/{change}: {report:?}");
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.items_skipped, 1);
                let expected = if change == "unknown" {
                    SkipReason::Vetoed
                } else {
                    SkipReason::FileOpen
                };
                assert_eq!(report.skipped_by_reason.get(expected.as_str()), Some(&1));
                assert_eq!(report.bytes_freed, 0);
                fixture.assert_intact();
                assert!(!dir.path().join(".sbh").exists());
            }
        }
    }

    #[test]
    fn generic_label_cannot_drop_compiler_safety_when_the_cache_changes() {
        let dir = scratch();
        let fixture = Fixture::new(dir.path());
        let mut item = fixture.candidate();
        item.classification.pattern_name = Cow::Borrowed("target");
        let executor = DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
        let plan = executor.plan(vec![item]);
        assert_eq!(plan.estimated_items, 1);
        let added = fixture.crate_dir.join("new-owner-data.bin");
        let calls = Cell::new(0);
        let report = executor.execute_with_guard(
            &plan,
            None,
            Some(&|_| {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    // This breaks structural recognition after an ordinary
                    // public label has already been admitted. Losing the
                    // proof must not select unguarded generic deletion.
                    fs::write(&added, b"new owner data").unwrap();
                }
                Ok(())
            }),
        );
        assert!(calls.get() > 0, "the fixture must reach live authorization");
        assert_eq!(report.items_deleted, 0, "{report:?}");
        assert_eq!(report.items_failed, 0);
        assert_eq!(report.items_skipped, 1);
        assert_eq!(report.bytes_freed, 0);
        fixture.assert_intact();
        assert_eq!(fs::read(added).unwrap(), b"new owner data");
        assert!(!dir.path().join(".sbh").exists());
    }

    struct CompilerLock {
        child: Child,
    }

    impl CompilerLock {
        fn acquire(lock: &Path, parent: &Path, protocol: &str) -> Self {
            let ready = parent.join("compiler-lock-ready");
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "standalone_incremental::compiler_lock_child",
                    "--nocapture",
                ])
                .env("SBH_TEST_INCREMENTAL_LOCK_PATH", lock)
                .env("SBH_TEST_INCREMENTAL_LOCK_READY", &ready)
                .env("SBH_TEST_INCREMENTAL_LOCK_PROTOCOL", protocol)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap();
            let mut guard = Self { child };
            let deadline = Instant::now() + Duration::from_secs(10);
            while !ready.exists() {
                assert!(
                    guard.child.try_wait().unwrap().is_none(),
                    "compiler lock helper exited before acquiring {protocol}"
                );
                assert!(
                    Instant::now() < deadline,
                    "compiler lock helper did not become ready"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            guard
        }
    }

    impl Drop for CompilerLock {
        fn drop(&mut self) {
            // Closing the pipe also releases the helper if its parent exits.
            // Kill on unwind as well, so no failed assertion can strand it.
            drop(self.child.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[test]
    #[ignore = "subprocess fixture; invoked by the compiler-lock boundary test"]
    fn compiler_lock_child() {
        let path = std::env::var_os("SBH_TEST_INCREMENTAL_LOCK_PATH").unwrap();
        let ready = std::env::var_os("SBH_TEST_INCREMENTAL_LOCK_READY").unwrap();
        let protocol = std::env::var("SBH_TEST_INCREMENTAL_LOCK_PROTOCOL").unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        match protocol.as_str() {
            "flock-shared" => lock.try_lock_shared().unwrap(),
            "flock-exclusive" => lock.try_lock().unwrap(),
            #[cfg(target_os = "macos")]
            "posix-shared" | "posix-exclusive" => {
                // Pinned rustc uses fcntl on macOS. An independent process
                // matters: POSIX record locks owned by this test process
                // would not model a competing compiler.
                let lock_type = if protocol == "posix-shared" {
                    libc::F_RDLCK
                } else {
                    libc::F_WRLCK
                };
                let record = libc::flock {
                    l_start: 0,
                    l_len: 0,
                    l_pid: 0,
                    l_type: lock_type,
                    l_whence: libc::SEEK_SET.try_into().unwrap(),
                };
                nix::fcntl::fcntl(&lock, nix::fcntl::FcntlArg::F_SETLK(&record)).unwrap();
            }
            _ => panic!("unknown compiler lock protocol: {protocol}"),
        }
        fs::write(ready, b"locked").unwrap();
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).unwrap();
        drop(lock);
    }

    #[test]
    fn a_compiler_starting_in_live_authorization_still_blocks_unlink() {
        for protocol in ["flock-shared", "flock-exclusive"] {
            for relabel in [false, true] {
                let dir = scratch();
                let fixture = Fixture::new(dir.path());
                let mut item = fixture.candidate();
                if relabel {
                    item.classification.pattern_name = Cow::Borrowed("target");
                }
                let executor =
                    DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
                let plan = executor.plan(vec![item]);
                assert_eq!(plan.estimated_items, 1);
                let held = std::sync::Arc::new(std::sync::Mutex::new(None::<CompilerLock>));
                let report = executor.execute_with_guard(
                    &plan,
                    None,
                    Some(&|_| {
                        let mut child = held.lock().unwrap();
                        if child.is_none() {
                            // Preflight has already admitted this cache.
                            // A compiler can acquire its lock before the
                            // final mutation boundary rechecks the proof.
                            *child =
                                Some(CompilerLock::acquire(&fixture.lock, dir.path(), protocol));
                        }
                        drop(child);
                        Ok(())
                    }),
                );
                assert!(held.lock().unwrap().is_some(), "authorizer must be called");
                assert_eq!(
                    report.items_skipped, 1,
                    "{protocol}, relabel={relabel}: {report:?}"
                );
                assert_eq!(report.skipped_by_reason.get("file_open"), Some(&1));
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.bytes_freed, 0);
                fixture.assert_intact();

                drop(held.lock().unwrap().take());
                let retry = executor.execute(&plan, None);
                assert_eq!(retry.items_deleted, 1, "{protocol}: {retry:?}");
                assert_eq!(retry.items_failed, 0);
                assert!(!fixture.root.exists());
            }
        }
    }

    #[test]
    fn a_live_compiler_keeps_the_cache_even_when_a_public_caller_relabels_it() {
        #[cfg(target_os = "macos")]
        let protocols = [
            "flock-shared",
            "flock-exclusive",
            "posix-shared",
            "posix-exclusive",
        ];
        #[cfg(not(target_os = "macos"))]
        let protocols = ["flock-shared", "flock-exclusive"];
        for protocol in protocols {
            for relabel in [false, true] {
                let dir = scratch();
                let fixture = Fixture::new(dir.path());
                let mut item = fixture.candidate();
                if relabel {
                    item.classification.pattern_name = Cow::Borrowed("target");
                }
                let executor =
                    DeletionExecutor::new(config(dir.path(), DeletionMode::Unlink), None);
                let plan = executor.plan(vec![item.clone()]);
                assert_eq!(plan.estimated_items, 1);
                let held = CompilerLock::acquire(&fixture.lock, dir.path(), protocol);
                assert!(executor.plan(vec![item.clone()]).candidates.is_empty());
                assert_eq!(
                    executor.delete_candidate_checked(&item, None).unwrap(),
                    CheckedDeletion::Skipped(SkipReason::FileOpen),
                    "{protocol}, relabel={relabel}"
                );
                let report = executor.execute(&plan, None);
                assert_eq!(report.items_skipped, 1, "{protocol}: {report:?}");
                assert_eq!(report.skipped_by_reason.get("file_open"), Some(&1));
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.bytes_freed, 0);
                fixture.assert_intact();

                drop(held);
                let retry = executor.execute(&plan, None);
                assert_eq!(retry.items_deleted, 1, "{protocol}: {retry:?}");
                assert_eq!(retry.items_failed, 0);
                assert!(!fixture.root.exists());
            }
        }
    }
}
