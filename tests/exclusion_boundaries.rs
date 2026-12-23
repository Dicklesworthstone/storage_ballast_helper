//! Exercise exclusion and maintenance scope through the public production APIs.
//! Fixtures use real directory walks and mutations, without a mock platform.

#![cfg(unix)]

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use storage_ballast_helper::core::config::ScoringConfig;
use storage_ballast_helper::monitor::voi_scheduler::{VoiConfig, VoiScheduler};
use storage_ballast_helper::scanner::coverage::{
    CleanupWalk, CleanupWalkLimits, CleanupWalkStop, WalkRejection,
};
use storage_ballast_helper::scanner::deletion::{
    DeletionConfig, DeletionExecutor, DeletionMode, SkipReason,
};
use storage_ballast_helper::scanner::patterns::{ArtifactPatternRegistry, OpaqueTreeDisposition};
use storage_ballast_helper::scanner::protection::ProtectionRegistry;
use storage_ballast_helper::scanner::scoring::{
    ActiveReferenceSummary, ArtifactCertainty, CandidacyScore, CandidateInput, DecisionAction,
    DecisionOutcome, EvidenceLedger, ScoreFactors, ScoringEngine, WalkScore,
};
use storage_ballast_helper::scanner::walker::{
    DirectoryWalker, WalkEntry, WalkerConfig, identity_for_path, structural_signals_for_path,
};

const PAYLOAD: &[u8] = b"generated artifact bytes";
const CACHE_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

fn cache(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::write(path.join("CACHEDIR.TAG"), CACHE_TAG).unwrap();
    fs::write(path.join("artifact.bin"), PAYLOAD).unwrap();
}

fn walk(roots: Vec<PathBuf>, excluded: Vec<PathBuf>, opaque: bool) -> Vec<WalkEntry> {
    DirectoryWalker::new(
        WalkerConfig {
            root_paths: roots,
            max_depth: 5,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 1,
            excluded_paths: excluded.into_iter().collect(),
            opaque_pruning: opaque,
        },
        ProtectionRegistry::marker_only(),
    )
    .walk()
    .unwrap()
}

// A scored fixture isolates execution admission from score tuning, as in the
// existing deletion-boundary tests. Classification and identity are observed.
fn candidate(path: &Path) -> CandidacyScore {
    CandidacyScore {
        path: path.to_path_buf(),
        identity: Some(identity_for_path(path, false).unwrap()),
        total_score: 0.99,
        factors: ScoreFactors {
            location: 0.9,
            name: 0.9,
            age: 0.9,
            size: 0.9,
            structure: 0.9,
            pressure_multiplier: 1.0,
        },
        vetoed: false,
        veto_reason: None,
        classification: ArtifactPatternRegistry::default()
            .classify(path, structural_signals_for_path(path)),
        size_bytes: fs::metadata(path.join("artifact.bin")).unwrap().len(),
        age: Duration::from_hours(48),
        decision: DecisionOutcome {
            action: DecisionAction::Delete,
            posterior_abandoned: 0.99,
            expected_loss_keep: 1.5,
            expected_loss_delete: 0.1,
            calibration_score: 0.95,
            fallback_active: false,
            certainty: ArtifactCertainty::Definite,
            posterior_floor_applied: false,
            regret_calibration: 1.0,
            category_suspended: false,
        },
        ledger: EvidenceLedger {
            terms: Vec::new(),
            summary: "exclusion boundary fixture".to_string(),
        },
    }
}

fn executor(root: &Path, excluded: Vec<PathBuf>, mode: DeletionMode) -> DeletionExecutor {
    DeletionExecutor::new(
        DeletionConfig {
            min_score: 0.0,
            check_open_files: false,
            require_identity: true,
            excluded_paths: excluded,
            quarantine_roots: vec![root.to_path_buf()],
            mode,
            ..DeletionConfig::default()
        },
        None,
    )
}

fn preview_config(root: &Path, opaque_pruning: bool) -> WalkerConfig {
    WalkerConfig {
        root_paths: vec![root.to_path_buf()],
        max_depth: 8,
        follow_symlinks: false,
        cross_devices: false,
        parallelism: 1,
        excluded_paths: HashSet::new(),
        opaque_pruning,
    }
}

fn preview_score(
    entry: &WalkEntry,
    registry: &ArtifactPatternRegistry,
    engine: &ScoringEngine,
) -> Option<(WalkScore, ())> {
    let (classification, _) = entry.walk_classification(registry)?;
    let input = CandidateInput {
        path: entry.path.clone(),
        size_bytes: entry.metadata.content_size_bytes,
        // Isolate traversal admission from the age threshold. Classification,
        // source markers, filesystem identity and scoring all use production APIs.
        age: Duration::from_hours(48),
        classification,
        signals: entry.structural_signals,
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    };
    Some((
        engine.score_walked_source_container(entry, &input, 0.9, &[]),
        (),
    ))
}

#[test]
fn streamed_preview_matches_collected_scoring_and_keeps_all_admissions_at_top_zero() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let real = base.join("real");
    fs::create_dir(&real).unwrap();
    for index in 0..8 {
        cache(&real.join(format!("cache-{index:02}")));
    }
    let project = real.join("project");
    cache(&project.join("output"));
    fs::write(project.join("Cargo.toml"), b"[package]\nname = 'fixture'\n").unwrap();
    let alias = base.join("root-alias");
    symlink(&real, &alias).unwrap();
    let registry = ArtifactPatternRegistry::default();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0).without_evidence_ledger();

    for root in [&real, &alias] {
        for opaque in [false, true] {
            for top in [0, 1, usize::MAX] {
                let config = preview_config(root, opaque);
                let full = CleanupWalk::collect(config.clone(), ProtectionRegistry::marker_only())
                    .unwrap();
                let mut expected: Vec<_> = full
                    .score_preview_ranked(
                        |entry| preview_score(entry, &registry, &engine),
                        |_, held| !held || top != 0,
                        top,
                        |_| false,
                    )
                    .collect();
                let preview = CleanupWalk::stream_preview_ranked(
                    config,
                    ProtectionRegistry::marker_only(),
                    |entry| preview_score(entry, &registry, &engine),
                    |_, held| !held || top != 0,
                    top,
                    |_| false,
                )
                .unwrap();
                assert_eq!(preview.scanned_entries, full.entries.len());
                let expected_opaque = full
                    .entries
                    .iter()
                    .filter(|entry| {
                        entry.opaque_tree.as_ref().is_some_and(|tree| {
                            tree.disposition == OpaqueTreeDisposition::CandidateOpaque
                        })
                    })
                    .count();
                assert_eq!(preview.opaque_pruned_dirs, expected_opaque);
                let mut actual: Vec<_> = preview.rows.collect();
                expected.sort_by(|left, right| left.0.path.cmp(&right.0.path));
                actual.sort_by(|left, right| left.0.path.cmp(&right.0.path));
                assert_eq!(
                    actual, expected,
                    "root={root:?}, opaque={opaque}, top={top}"
                );
                let admitted: Vec<_> = actual
                    .iter()
                    .filter(|(_, (), reason)| *reason == WalkRejection::Admitted)
                    .collect();
                assert_eq!(
                    admitted.len(),
                    9,
                    "display limits must not truncate planning"
                );
                assert!(
                    admitted
                        .iter()
                        .any(|(score, (), _)| { score.path == root.join("project/output") })
                );
                if top == 0 {
                    assert_eq!(
                        actual.len(),
                        admitted.len(),
                        "source veto detail is omitted"
                    );
                }
                assert!(project.join("Cargo.toml").is_file());
            }
        }
    }
}

#[test]
fn streamed_preview_retains_late_omissions_and_independent_completed_scopes() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let parent = root.join("cache-with-protected-child");
    let hidden = parent.join("protected");
    let independent = root.join("independent-cache");
    cache(&parent);
    cache(&independent);
    fs::create_dir_all(hidden.join("leaf")).unwrap();
    fs::write(hidden.join(".sbh-protect"), b"keep").unwrap();
    let config = preview_config(&root, false);
    let registry = ArtifactPatternRegistry::default();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0).without_evidence_ledger();
    let full = CleanupWalk::collect(config.clone(), ProtectionRegistry::marker_only()).unwrap();
    let mut expected: Vec<_> = full
        .score_preview(
            |entry| preview_score(entry, &registry, &engine),
            |_, _| true,
        )
        .collect();
    let preview = CleanupWalk::stream_preview_ranked(
        config,
        ProtectionRegistry::marker_only(),
        |entry| preview_score(entry, &registry, &engine),
        |_, _| true,
        0,
        |_| false,
    )
    .unwrap();
    assert!(preview.walker.protection().read().is_protected(&hidden));
    assert_eq!(preview.scanned_entries, full.entries.len());
    let mut actual: Vec<_> = preview.rows.collect();
    expected.sort_by(|left, right| left.0.path.cmp(&right.0.path));
    actual.sort_by(|left, right| left.0.path.cmp(&right.0.path));
    assert_eq!(actual, expected);
    assert!(actual.iter().any(|(score, (), reason)| {
        score.path == parent && *reason == WalkRejection::Uncovered
    }));
    assert!(actual.iter().any(|(score, (), reason)| {
        score.path == independent && *reason == WalkRejection::Admitted
    }));
    assert!(hidden.join(".sbh-protect").is_file());
}

#[test]
fn streamed_preview_revalidates_source_markers_after_later_receipts() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let project = root.join("project");
    let output = project.join("output");
    cache(&output);
    let marker = project.join("Cargo.toml");
    fs::write(&marker, b"original manifest").unwrap();
    let original_identity = identity_for_path(&marker, false).unwrap();
    let config = preview_config(&root, false);
    let registry = ArtifactPatternRegistry::default();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0).without_evidence_ledger();
    let baseline = CleanupWalk::stream_preview_ranked(
        config.clone(),
        ProtectionRegistry::marker_only(),
        |entry| preview_score(entry, &registry, &engine),
        |_, held| !held,
        0,
        |_| false,
    )
    .unwrap();
    let baseline: Vec<_> = baseline.rows.collect();
    assert_eq!(baseline.len(), 1);
    assert_eq!(baseline[0].0.path, output);
    assert_eq!(baseline[0].2, WalkRejection::Admitted);

    let mut source_scored = false;
    let preview = CleanupWalk::stream_preview_ranked(
        config,
        ProtectionRegistry::marker_only(),
        |entry| {
            let score = preview_score(entry, &registry, &engine);
            if entry.path == project {
                assert!(score.as_ref().unwrap().0.score().vetoed);
                source_scored = true;
            } else if entry.path == output {
                assert!(
                    source_scored,
                    "one worker receives the parent before its child"
                );
                fs::rename(&marker, root.join("original-manifest")).unwrap();
                fs::write(&marker, b"replacement manifest").unwrap();
                assert_ne!(
                    identity_for_path(&marker, false).unwrap(),
                    original_identity
                );
            }
            score
        },
        |_, held| !held,
        0,
        |_| false,
    )
    .unwrap();
    let rows: Vec<_> = preview.rows.collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.path, output);
    assert_eq!(rows[0].2, WalkRejection::Veto);
    assert!(output.join("artifact.bin").is_file());
}

#[test]
fn bounded_streamed_preview_matches_eof_and_preserves_all_candidates_at_top_zero() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    for index in 0..6 {
        cache(&root.join(format!("cache-{index:02}")));
    }
    let project = root.join("project");
    cache(&project.join("output"));
    fs::write(project.join("Cargo.toml"), b"[package]\nname = 'fixture'\n").unwrap();
    let registry = ArtifactPatternRegistry::default();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0).without_evidence_ledger();

    for opaque in [false, true] {
        for top in [0, 1, usize::MAX] {
            let config = preview_config(&root, opaque);
            let complete = CleanupWalk::stream_preview_ranked(
                config.clone(),
                ProtectionRegistry::marker_only(),
                |entry| preview_score(entry, &registry, &engine),
                |_, held| !held || top != 0,
                top,
                |_| false,
            )
            .unwrap();
            let expected_entries = complete.scanned_entries;
            let expected_opaque = complete.opaque_pruned_dirs;
            let mut expected: Vec<_> = complete.rows.collect();
            expected.sort_by(|left, right| left.0.path.cmp(&right.0.path));

            // Reaching the cap on the final receipt is a complete walk, just
            // like a cap that leaves ample room for every observation.
            for max_entries in [expected_entries, usize::MAX] {
                let preview = CleanupWalk::stream_preview_ranked_bounded(
                    config.clone(),
                    ProtectionRegistry::marker_only(),
                    CleanupWalkLimits {
                        max_entries,
                        time_budget: Duration::from_secs(30),
                    },
                    |entry| preview_score(entry, &registry, &engine),
                    |_, held| !held || top != 0,
                    top,
                    |_| false,
                )
                .unwrap();
                assert_eq!(preview.budget_stop, None);
                assert_eq!(preview.scanned_entries, expected_entries);
                assert_eq!(preview.opaque_pruned_dirs, expected_opaque);
                let mut actual: Vec<_> = preview.rows.collect();
                actual.sort_by(|left, right| left.0.path.cmp(&right.0.path));
                assert_eq!(
                    actual, expected,
                    "opaque={opaque}, top={top}, cap={max_entries}"
                );
                let admitted = actual
                    .iter()
                    .filter(|(_, (), reason)| *reason == WalkRejection::Admitted)
                    .count();
                assert_eq!(admitted, 7, "every eligible candidate reaches planning");
                if top == 0 {
                    assert_eq!(actual.len(), admitted);
                }
            }
        }
    }
    assert!(project.join("Cargo.toml").is_file());
}

#[test]
fn bounded_streamed_preview_holds_enclosing_scope_when_entries_remain_unseen() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let enclosing = root.join("enclosing-cache");
    cache(&enclosing);
    for index in 0..8 {
        cache(&enclosing.join(format!("cache-{index:02}")));
    }
    let hidden = enclosing.join("cache-07/hidden");
    fs::create_dir(&hidden).unwrap();
    fs::write(hidden.join(".sbh-protect"), b"keep").unwrap();
    let registry = ArtifactPatternRegistry::default();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0).without_evidence_ledger();
    let scored_paths = RefCell::new(Vec::new());
    let preview = CleanupWalk::stream_preview_ranked_bounded(
        preview_config(&root, false),
        ProtectionRegistry::marker_only(),
        CleanupWalkLimits {
            max_entries: 1,
            time_budget: Duration::from_secs(30),
        },
        |entry| {
            scored_paths.borrow_mut().push(entry.path.clone());
            preview_score(entry, &registry, &engine)
        },
        |_, _| true,
        0,
        |_| false,
    )
    .unwrap();
    assert_eq!(preview.budget_stop, Some(CleanupWalkStop::EntryLimit));
    assert_eq!(preview.scanned_entries, 1);
    let rows: Vec<_> = preview.rows.collect();
    assert_eq!(
        scored_paths.borrow().as_slice(),
        std::slice::from_ref(&enclosing)
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.path, enclosing);
    assert_eq!(rows[0].2, WalkRejection::Uncovered);
    assert!(hidden.join(".sbh-protect").is_file());
    assert_eq!(fs::read(enclosing.join("artifact.bin")).unwrap(), PAYLOAD);
}

#[test]
fn bounded_streamed_preview_with_zero_time_never_calls_the_scorer() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let path = root.join("cache");
    cache(&path);
    let registry = ArtifactPatternRegistry::default();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0).without_evidence_ledger();
    let calls = Cell::new(0);
    let preview = CleanupWalk::stream_preview_ranked_bounded(
        preview_config(&root, true),
        ProtectionRegistry::marker_only(),
        CleanupWalkLimits {
            max_entries: 32,
            time_budget: Duration::ZERO,
        },
        |entry| {
            calls.set(calls.get() + 1);
            preview_score(entry, &registry, &engine)
        },
        |_, _| true,
        0,
        |_| false,
    )
    .unwrap();
    assert_eq!(preview.budget_stop, Some(CleanupWalkStop::TimeBudget));
    assert_eq!(preview.scanned_entries, 0);
    assert_eq!(preview.opaque_pruned_dirs, 0);
    assert_eq!(preview.rows.count(), 0);
    assert_eq!(calls.get(), 0);
    assert_eq!(fs::read(path.join("artifact.bin")).unwrap(), PAYLOAD);
}

#[test]
fn bounded_streamed_preview_charges_scoring_time_and_keeps_completed_independent_scope() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let paths = [root.join("cache-a"), root.join("cache-b")];
    for path in &paths {
        cache(path);
    }
    let registry = ArtifactPatternRegistry::default();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0);
    let limits = CleanupWalkLimits {
        max_entries: 32,
        time_budget: Duration::from_secs(1),
    };
    let scored_paths = RefCell::new(Vec::new());
    let preview = CleanupWalk::stream_preview_ranked_bounded(
        preview_config(&root, true),
        ProtectionRegistry::marker_only(),
        limits,
        |entry| {
            scored_paths.borrow_mut().push(entry.path.clone());
            let score = preview_score(entry, &registry, &engine);
            // Consume the entire allowance inside scoring. This is a lower
            // bound on work, not an assertion about scheduler responsiveness.
            std::thread::sleep(limits.time_budget);
            score
        },
        |_, _| true,
        0,
        |_| false,
    )
    .unwrap();
    assert_eq!(preview.budget_stop, Some(CleanupWalkStop::TimeBudget));
    assert_eq!(preview.scanned_entries, 1);
    assert_eq!(preview.opaque_pruned_dirs, 1);
    let rows: Vec<_> = preview.rows.collect();
    assert_eq!(
        scored_paths.borrow().len(),
        1,
        "expired scoring cannot start another candidate"
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.path, scored_paths.borrow()[0]);
    assert_eq!(rows[0].2, WalkRejection::Admitted);
    assert!(!rows[0].0.ledger.summary.is_empty());
    assert!(!rows[0].0.ledger.terms.is_empty());
    for path in &paths {
        assert_eq!(fs::read(path.join("artifact.bin")).unwrap(), PAYLOAD);
    }
}

#[test]
fn bounded_cleanup_walk_holds_unseen_subtrees_without_losing_completed_coverage() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let large = root.join("large");
    cache(&large);
    for index in 0..256 {
        cache(&large.join(format!("branch-{index:03}")));
    }
    fs::create_dir_all(large.join("branch-255/hidden")).unwrap();
    fs::write(large.join("branch-255/hidden/.sbh-protect"), b"keep").unwrap();
    let config = WalkerConfig {
        root_paths: vec![large.clone()],
        max_depth: 8,
        follow_symlinks: false,
        cross_devices: false,
        parallelism: 1,
        excluded_paths: HashSet::new(),
        opaque_pruning: false,
    };
    let partial = CleanupWalk::collect_bounded(
        config,
        ProtectionRegistry::marker_only(),
        CleanupWalkLimits {
            max_entries: 8,
            time_budget: Duration::from_secs(30),
        },
    )
    .unwrap();
    assert_eq!(partial.entries.len(), 8);
    assert_eq!(partial.budget_stop, Some(CleanupWalkStop::EntryLimit));
    let enclosing = candidate(&large);
    assert_eq!(partial.rejections([&enclosing]), [WalkRejection::Uncovered]);
    assert!(partial.admit(vec![enclosing]).is_empty());
    assert!(large.join("branch-255/hidden/.sbh-protect").is_file());

    // Exact entry-budget exhaustion at EOF does not suppress valid recovery.
    let small = root.join("small");
    cache(&small.join("cache"));
    let complete = CleanupWalk::collect_bounded(
        WalkerConfig {
            root_paths: vec![small.clone()],
            max_depth: 8,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 1,
            excluded_paths: HashSet::new(),
            opaque_pruning: false,
        },
        ProtectionRegistry::marker_only(),
        CleanupWalkLimits {
            max_entries: 1,
            time_budget: Duration::from_secs(30),
        },
    )
    .unwrap();
    assert_eq!(complete.entries.len(), 1);
    assert_eq!(complete.budget_stop, None);
    let safe = candidate(&small.join("cache"));
    assert_eq!(complete.rejections([&safe]), [WalkRejection::Admitted]);
    let cleaner = executor(&small, Vec::new(), DeletionMode::Unlink);
    let plan = cleaner.plan(complete.admit(vec![safe]));
    assert_eq!(cleaner.execute(&plan, None).items_deleted, 1);
    assert!(!small.join("cache").exists());
}

#[test]
fn expired_cleanup_walk_budget_cannot_authorize_an_unseen_root() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    cache(&root.join("cache"));
    let walk = CleanupWalk::collect_bounded(
        WalkerConfig {
            root_paths: vec![root.clone()],
            max_depth: 8,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 1,
            excluded_paths: HashSet::new(),
            opaque_pruning: false,
        },
        ProtectionRegistry::marker_only(),
        CleanupWalkLimits {
            max_entries: 32,
            time_budget: Duration::ZERO,
        },
    )
    .unwrap();
    assert!(walk.entries.is_empty());
    assert_eq!(walk.budget_stop, Some(CleanupWalkStop::TimeBudget));
    let unseen = candidate(&root.join("cache"));
    assert_eq!(walk.rejections([&unseen]), [WalkRejection::Uncovered]);
    assert!(walk.admit(vec![unseen]).is_empty());
    assert!(root.join("cache/artifact.bin").is_file());
}

#[test]
fn excluded_ancestors_cover_explicit_roots_and_their_aliases() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let base = fs::canonicalize(temp.path()).unwrap();
    let real = base.join("real");
    let excluded = real.join("keep");
    fs::create_dir_all(excluded.join("nested/cache")).unwrap();
    fs::create_dir_all(real.join("keep-other/cache")).unwrap();
    let root_alias = base.join("root-alias");
    let excluded_alias = base.join("excluded-alias");
    let unavailable_root = base.join("unavailable-root");
    symlink(&real, &root_alias).unwrap();
    symlink(&excluded, &excluded_alias).unwrap();
    symlink(base.join("missing-volume"), &unavailable_root).unwrap();

    for root in [&real, &root_alias] {
        for exclusion in [&excluded, &excluded_alias] {
            let blocked = root.join("keep/nested");
            let healthy = root.join("keep-other");
            let entries = walk(
                vec![blocked.clone(), unavailable_root.clone(), healthy.clone()],
                vec![exclusion.clone(), PathBuf::from("/")],
                false,
            );
            assert!(
                entries
                    .iter()
                    .all(|entry| !entry.path.starts_with(&blocked))
            );
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.path == healthy.join("cache"))
            );
        }
    }
}

#[test]
fn excluded_descendant_keeps_opaque_parent_while_safe_sibling_is_reclaimed() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let parent = root.join("cache");
    let kept = parent.join("keep");
    let safe = parent.join("safe-cache");
    cache(&parent);
    cache(&safe);
    fs::create_dir(&kept).unwrap();
    fs::write(kept.join("preserved.dat"), PAYLOAD).unwrap();

    let entries = walk(vec![root.clone()], vec![kept.clone()], true);
    let parent_entry = entries.iter().find(|entry| entry.path == parent).unwrap();
    assert_eq!(
        parent_entry.opaque_tree.as_ref().unwrap().disposition,
        OpaqueTreeDisposition::SignalOnly
    );
    assert!(
        parent_entry
            .walk_classification(&ArtifactPatternRegistry::default())
            .is_none()
    );
    assert!(entries.iter().any(|entry| entry.path == safe));
    assert!(entries.iter().all(|entry| !entry.path.starts_with(&kept)));

    let parent_candidate = candidate(&parent);
    let unrestricted = executor(&root, Vec::new(), DeletionMode::Unlink);
    assert!(
        unrestricted
            .explain_preflight(&parent_candidate, None)
            .is_ok()
    );
    let guarded = executor(
        &root,
        vec![kept.clone(), PathBuf::from("/")],
        DeletionMode::Unlink,
    );
    let plan = guarded.plan(vec![parent_candidate, candidate(&safe)]);
    assert_eq!(plan.candidates.len(), 1);
    assert_eq!(plan.candidates[0].path, safe);
    assert_eq!(plan.refused.len(), 1);
    assert_eq!(plan.refused[0].1, SkipReason::SacredStowaway);
    let report = guarded.execute(&plan, None);
    assert_eq!(report.items_deleted, 1, "{report:?}");
    assert_eq!(report.items_failed, 0, "{report:?}");
    assert!(!safe.exists());
    assert_eq!(fs::read(kept.join("preserved.dat")).unwrap(), PAYLOAD);
    assert_eq!(fs::read(parent.join("artifact.bin")).unwrap(), PAYLOAD);
}

#[test]
fn retargeted_exclusion_revokes_a_plan_without_changing_candidate_identity() {
    for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let path = root.join("cache");
        cache(&path);
        fs::create_dir(path.join("keep")).unwrap();
        fs::write(path.join("keep/preserved.dat"), PAYLOAD).unwrap();
        let outside = root.join("outside");
        fs::create_dir_all(outside.join("keep")).unwrap();
        let alias = root.join("policy-parent");
        symlink(&outside, &alias).unwrap();
        let excluded = alias.join("keep");
        assert_eq!(
            storage_ballast_helper::core::paths::resolve_absolute_path(&excluded),
            outside.join("keep")
        );
        let item = candidate(&path);
        let guarded = executor(&root, vec![excluded], mode);
        let plan = guarded.plan(vec![item.clone()]);
        assert_eq!(plan.candidates.len(), 1);
        assert!(guarded.explain_preflight(&item, None).is_ok());

        fs::rename(&alias, root.join("previous-policy-parent")).unwrap();
        symlink(&path, &alias).unwrap();
        assert_eq!(
            item.identity,
            Some(identity_for_path(&path, false).unwrap())
        );
        let report = guarded.execute(&plan, None);
        assert_eq!(report.items_deleted, 0, "{report:?}");
        assert_eq!(report.items_failed, 0, "{report:?}");
        assert_eq!(report.skipped_by_reason.get("sacred_stowaway"), Some(&1));
        assert_eq!(fs::read(path.join("keep/preserved.dat")).unwrap(), PAYLOAD);
        assert_eq!(fs::read(path.join("artifact.bin")).unwrap(), PAYLOAD);
    }
}

#[test]
fn maintenance_reload_preserves_evidence_and_spends_budget_on_eligible_roots() {
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let removed = root.join("a-removed");
    let recovering = root.join("b-recovering");
    let healthy = root.join("c-healthy");
    fs::create_dir_all(healthy.join("artifact")).unwrap();
    for enabled in [false, true] {
        let now = Instant::now();
        let mut scheduler = VoiScheduler::new(VoiConfig {
            enabled,
            scan_budget_per_interval: 1,
            ..VoiConfig::default()
        });
        scheduler.reconcile_paths(&[removed.clone(), healthy.clone()]);
        scheduler.record_scan_result(&healthy, 4096, 1, 0, 1.0, now);
        scheduler.record_dirty(&healthy, true, now);
        scheduler.reconcile_paths(&[recovering.clone(), healthy.clone()]);
        assert!(scheduler.path_stats(&removed).is_none());
        let stats = scheduler.path_stats(&healthy).unwrap();
        assert_eq!(stats.scan_count, 1);
        assert_eq!(stats.last_scanned, Some(now));
        assert!(stats.dirty_pending);

        let plan = scheduler.schedule_within(
            &[
                healthy.clone(),
                removed.clone(),
                healthy.clone(),
                root.join("unknown"),
            ],
            now,
        );
        assert_eq!(plan.budget_used, 1);
        assert_eq!(plan.paths.len(), 1);
        assert_eq!(plan.paths[0].path, healthy);
        let entries = walk(
            plan.paths.into_iter().map(|entry| entry.path).collect(),
            Vec::new(),
            false,
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.path == healthy.join("artifact"))
        );
        scheduler.record_scan_result(&removed, 8192, 1, 0, 1.0, now);
        assert!(
            scheduler.path_stats(&removed).is_none(),
            "late feedback must not restore revoked scope"
        );
    }
}

#[test]
fn stamped_reference_cache_preserves_age_and_zero_ttl_keeps_shared_evidence() {
    use std::collections::HashMap;
    use storage_ballast_helper::platform::pal::{MemoryInfo, MockPlatform, PlatformPaths};
    use storage_ballast_helper::scanner::walker::collect_active_reference_index_cached_with_timestamp;

    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let roots = [root.clone()];
    let platform = MockPlatform::new(
        Vec::new(),
        HashMap::new(),
        MemoryInfo {
            total_bytes: 1024,
            available_bytes: 512,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
        },
        PlatformPaths::default(),
    )
    .with_name("stamped-reference-integration");
    let incomplete = platform.clone().with_open_files_complete(false);
    let ttl = Duration::from_secs(3600);
    let (first, first_at) =
        collect_active_reference_index_cached_with_timestamp(&incomplete, &roots, ttl);
    assert!(!first.is_complete());

    // Changed PAL evidence does not matter until a fresh survey is requested.
    // A shared hit must keep both the original coverage verdict and its age.
    let (hit, hit_at) =
        collect_active_reference_index_cached_with_timestamp(&platform, &roots, ttl);
    assert!(!hit.is_complete());
    assert_eq!(hit_at, first_at);
    assert!(hit.summary_for(&root).incomplete_reason.is_some());

    let (fresh, fresh_at) =
        collect_active_reference_index_cached_with_timestamp(&platform, &roots, Duration::ZERO);
    assert!(fresh.is_complete());
    assert!(fresh_at >= first_at);

    let (still_cached, cached_at) =
        collect_active_reference_index_cached_with_timestamp(&platform, &roots, ttl);
    assert!(!still_cached.is_complete());
    assert_eq!(
        cached_at, first_at,
        "a fresh uncached survey must not renew shared evidence"
    );
}
