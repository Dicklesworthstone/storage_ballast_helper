//! Cargo's unit-layout profiles and verified tagless build roots must reach
//! cleanup. Ages and process evidence are controlled here; native process
//! observation has separate platform-specific coverage.

#![cfg(unix)]

use std::cell::Cell;
use std::collections::HashSet;
use std::fs;
use std::time::Duration;

use storage_ballast_helper::core::config::ScoringConfig;
use storage_ballast_helper::platform::sacred_catalog::cross_platform_sacred_paths;
use storage_ballast_helper::scanner::coverage::CleanupWalk;
use storage_ballast_helper::scanner::deletion::{
    DeletionConfig, DeletionExecutor, DeletionMode, SkipReason,
};
use storage_ballast_helper::scanner::patterns::ArtifactPatternRegistry;
use storage_ballast_helper::scanner::protection::{ProtectionRegistry, find_sacred_overlaps};
use storage_ballast_helper::scanner::scoring::{
    ActiveReferenceSummary, ArtifactCertainty, CandidacyScore, CandidateInput, DecisionAction,
    ScoringEngine, WalkScore,
};
use storage_ballast_helper::scanner::walker::{WalkerConfig, identity_for_path};

#[test]
#[allow(clippy::too_many_lines)]
fn cargo_unit_profiles_reach_cleanup_without_consuming_shared_build_state() {
    for opaque_pruning in [false, true] {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for late_change in [
                None,
                Some("lock"),
                Some("fingerprint_link"),
                Some("source"),
                Some("final_lock"),
            ] {
                let temporary = tempfile::tempdir_in("/tmp").unwrap();
                let root = temporary.path().canonicalize().unwrap();
                let profile = root.join("debug");
                let unit = profile.join("build/example/0123456789abcdef");
                fs::create_dir_all(unit.join("out")).unwrap();
                fs::create_dir(unit.join("fingerprint")).unwrap();
                fs::write(profile.join(".cargo-build-lock"), "").unwrap();
                fs::write(unit.join("fingerprint/lib-example"), "0123456789abcdef").unwrap();
                fs::write(unit.join("fingerprint/lib-example.json"), "{}").unwrap();
                let payload = unit.join("out/example.o");
                fs::write(&payload, vec![7_u8; 256 * 1024]).unwrap();
                let sibling = root.join("release");
                fs::create_dir(&sibling).unwrap();
                fs::write(sibling.join(".sbh-protect"), "preserve").unwrap();
                fs::write(sibling.join("application.o"), "other profile").unwrap();
                fs::write(root.join("shared-state.bin"), "shared build state").unwrap();

                let walk = CleanupWalk::collect(
                    WalkerConfig {
                        root_paths: vec![root.clone()],
                        max_depth: 12,
                        follow_symlinks: false,
                        cross_devices: false,
                        parallelism: 1,
                        excluded_paths: HashSet::new(),
                        opaque_pruning,
                    },
                    ProtectionRegistry::marker_only(),
                )
                .unwrap();
                let registry = ArtifactPatternRegistry::default();
                let entry = walk
                    .entries
                    .iter()
                    .find(|entry| entry.path == profile)
                    .unwrap();
                assert!(!entry.structural_signals.has_deps);
                assert!(!entry.structural_signals.has_fingerprint);
                assert!(!entry.structural_signals.regenerable_cache_tag());
                let scoring = ScoringConfig::default();
                let engine = ScoringEngine::from_config(&scoring, 30);
                let scores: Vec<_> = walk
                    .entries
                    .iter()
                    .filter_map(|entry| {
                        let (classification, _) = entry.walk_classification(&registry)?;
                        let input = CandidateInput {
                            path: entry.path.clone(),
                            size_bytes: entry.metadata.content_size_bytes,
                            age: Duration::from_hours(48),
                            classification,
                            signals: entry.structural_signals,
                            active_references: ActiveReferenceSummary::default(),
                            is_open: false,
                            excluded: false,
                        };
                        if entry.path == profile {
                            // An idle profile must remain actionable during a
                            // healthy-disk preview or a maintenance pass too.
                            for maintenance in [false, true] {
                                let mut quiet_engine = ScoringEngine::from_config(&scoring, 30);
                                quiet_engine.set_maintenance_pass(maintenance);
                                let quiet = quiet_engine.score_candidate(&input, 0.0);
                                assert!(!quiet.vetoed, "{:?}", quiet.veto_reason);
                                assert_eq!(quiet.decision.certainty, ArtifactCertainty::Definite);
                                assert_eq!(
                                    quiet.decision.action,
                                    DecisionAction::Delete,
                                    "maintenance={maintenance}: {}",
                                    quiet.ledger.summary
                                );
                                assert!(quiet.total_score >= scoring.min_score);
                            }
                        }
                        let score = engine.score_candidate(&input, 0.9);
                        if entry.is_source_container(&input.classification)
                            || (!score.vetoed && score.total_score >= scoring.min_score)
                        {
                            let overlaps =
                                find_sacred_overlaps(&input.path, cross_platform_sacred_paths())
                                    .unwrap();
                            Some(
                                engine.score_walked_source_container(entry, &input, 0.9, &overlaps),
                            )
                        } else {
                            Some(WalkScore::new(score, entry))
                        }
                    })
                    .collect();
                let profile_score = scores
                    .iter()
                    .find(|score| score.score().path == profile)
                    .unwrap()
                    .score();
                assert_eq!(
                    profile_score.classification.pattern_name,
                    "cargo-unit-build-profile"
                );
                assert_eq!(
                    profile_score.decision.certainty,
                    ArtifactCertainty::Definite
                );
                assert_eq!(
                    profile_score.decision.action,
                    DecisionAction::Delete,
                    "{}",
                    profile_score.ledger.summary
                );
                let identity = identity_for_path(&profile, false).unwrap();
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        mode,
                        check_open_files: false,
                        require_identity: true,
                        quarantine_roots: vec![root.clone()],
                        ..DeletionConfig::default()
                    },
                    None,
                );
                let plan = executor.plan(walk.admit_walk_scores(scores));
                assert_eq!(plan.candidates.len(), 1, "{opaque_pruning}: {plan:?}");
                assert_eq!(plan.candidates[0].path, profile);
                let expected_skip = match late_change {
                    Some("lock") => {
                        fs::rename(profile.join(".cargo-build-lock"), root.join("saved-lock"))
                            .unwrap();
                        Some(SkipReason::Vetoed)
                    }
                    Some("fingerprint_link") => {
                        let fingerprint = unit.join("fingerprint");
                        let saved = unit.join("saved-fingerprint");
                        fs::rename(&fingerprint, &saved).unwrap();
                        std::os::unix::fs::symlink(saved, fingerprint).unwrap();
                        Some(SkipReason::Vetoed)
                    }
                    Some("source") => {
                        fs::write(profile.join("customer.rs"), "struct Customer;").unwrap();
                        Some(SkipReason::LooksLikeSourceCode)
                    }
                    Some("final_lock") => Some(SkipReason::Vetoed),
                    None => None,
                    _ => unreachable!(),
                };
                let report = if late_change == Some("final_lock") {
                    let calls = Cell::new(0);
                    let authorize = |_: &CandidacyScore| {
                        calls.set(calls.get() + 1);
                        if calls.get() == 3 {
                            // Withdraw proof only after the renewed recursive
                            // inspection, immediately before final admission.
                            fs::rename(profile.join(".cargo-build-lock"), root.join("saved-lock"))
                                .unwrap();
                        }
                        Ok(())
                    };
                    let report = executor.execute_with_guard(&plan, None, Some(&authorize));
                    assert_eq!(calls.get(), 3);
                    report
                } else {
                    executor.execute(&plan, None)
                };
                assert_eq!(report.items_failed, 0, "{report:?}");
                if let Some(reason) = expected_skip {
                    let reason_count = plan
                        .refused
                        .iter()
                        .filter(|(_, prior)| *prior == reason)
                        .count()
                        + 1;
                    assert_eq!(report.items_deleted, 0, "{report:?}");
                    assert_eq!(report.items_quarantined, 0);
                    assert_eq!(report.items_skipped, plan.refused.len() + 1, "{report:?}");
                    assert_eq!(
                        report.skipped_by_reason.get(reason.as_str()),
                        Some(&reason_count)
                    );
                    assert_eq!(report.bytes_freed, 0);
                    assert_eq!(report.bytes_quarantined, 0);
                    assert_eq!(identity_for_path(&profile, false).unwrap(), identity);
                    assert_eq!(fs::read(&payload).unwrap(), vec![7_u8; 256 * 1024]);
                } else {
                    assert_eq!(
                        report.items_deleted, 1,
                        "{opaque_pruning}, {mode:?}: {report:?}"
                    );
                    assert!(!profile.exists());
                }
                assert_eq!(
                    fs::read_to_string(sibling.join("application.o")).unwrap(),
                    "other profile"
                );
                assert!(sibling.join(".sbh-protect").is_file());
                assert_eq!(
                    fs::read_to_string(root.join("shared-state.bin")).unwrap(),
                    "shared build state"
                );
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn tagless_cargo_roots_reclaim_only_while_their_complete_proof_survives() {
    for opaque_pruning in [false, true] {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for late_change in [
                None,
                Some("marker"),
                Some("lock"),
                Some("fingerprint_link"),
                Some("extra_file"),
                Some("sibling_source"),
                Some("triple_source"),
                Some("final_marker"),
                Some("final_extra_file"),
                Some("final_sibling_source"),
                Some("final_triple_source"),
                Some("final_cargo_alias"),
                Some("final_uv_alias"),
            ] {
                let temporary = tempfile::tempdir_in("/tmp").unwrap();
                let root = temporary.path().canonicalize().unwrap();
                let cache = root.join("session/shared-output");
                let profile = cache.join("release");
                let unit = profile.join("build/example/0123456789abcdef");
                fs::create_dir_all(unit.join("out")).unwrap();
                fs::create_dir(unit.join("fingerprint")).unwrap();
                let other_profile = cache.join("debug");
                let cross_profile = cache.join("x86_64-unknown-linux-gnu/debug");
                fs::create_dir(&other_profile).unwrap();
                fs::create_dir_all(&cross_profile).unwrap();
                fs::write(cache.join(".rustc_info.json"), "{}").unwrap();
                fs::write(profile.join(".cargo-build-lock"), "").unwrap();
                fs::write(unit.join("fingerprint/lib-example"), "0123456789abcdef").unwrap();
                fs::write(unit.join("fingerprint/lib-example.json"), "{}").unwrap();
                let payload = unit.join("out/example.o");
                fs::write(&payload, vec![7_u8; 256 * 1024]).unwrap();
                let sibling = root.join("session-evidence.txt");
                fs::write(&sibling, "keep this session").unwrap();

                let walk = CleanupWalk::collect(
                    WalkerConfig {
                        root_paths: vec![root.clone()],
                        max_depth: 12,
                        follow_symlinks: false,
                        cross_devices: false,
                        parallelism: 1,
                        excluded_paths: HashSet::new(),
                        opaque_pruning,
                    },
                    ProtectionRegistry::marker_only(),
                )
                .unwrap();
                let entry = walk
                    .entries
                    .iter()
                    .find(|entry| entry.path == cache)
                    .unwrap();
                assert!(!entry.structural_signals.has_deps);
                assert!(!entry.structural_signals.has_fingerprint);
                assert!(!entry.structural_signals.regenerable_cache_tag());
                let registry = ArtifactPatternRegistry::default();
                let (classification, _) = entry.walk_classification(&registry).unwrap();
                assert_eq!(classification.pattern_name, "cargo-unit-build-root");
                let config = ScoringConfig::default();
                let engine = ScoringEngine::from_config(&config, 30);
                let input = CandidateInput {
                    path: cache.clone(),
                    size_bytes: entry.metadata.content_size_bytes,
                    age: Duration::from_hours(48),
                    classification,
                    signals: entry.structural_signals,
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                };
                let score = engine.score_candidate(&input, 0.9);
                assert!(!score.vetoed, "{:?}", score.veto_reason);
                assert_eq!(score.decision.certainty, ArtifactCertainty::Definite);
                assert_eq!(score.decision.action, DecisionAction::Delete);
                let scores = vec![WalkScore::new(score, entry)];
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        mode,
                        check_open_files: false,
                        require_identity: true,
                        quarantine_roots: vec![root.clone()],
                        ..DeletionConfig::default()
                    },
                    None,
                );
                let plan = executor.plan(walk.admit_walk_scores(scores));
                assert_eq!(plan.candidates.len(), 1, "{plan:?}");
                assert_eq!(plan.candidates[0].path, cache);

                match late_change {
                    Some("marker") => {
                        fs::rename(cache.join(".rustc_info.json"), root.join("saved-marker"))
                            .unwrap();
                    }
                    Some("lock") => {
                        fs::rename(profile.join(".cargo-build-lock"), root.join("saved-lock"))
                            .unwrap();
                    }
                    Some("fingerprint_link") => {
                        let fingerprint = unit.join("fingerprint");
                        let saved = root.join("saved-fingerprint");
                        fs::rename(&fingerprint, &saved).unwrap();
                        std::os::unix::fs::symlink(saved, fingerprint).unwrap();
                    }
                    Some("extra_file") => {
                        fs::write(cache.join("benchmark-results.txt"), "keep this evidence")
                            .unwrap();
                    }
                    Some("sibling_source") => {
                        fs::write(other_profile.join("Cargo.toml"), "[package]").unwrap();
                    }
                    Some("triple_source") => {
                        fs::write(cross_profile.join("Cargo.toml"), "[package]").unwrap();
                    }
                    _ => {}
                }
                let calls = Cell::new(0);
                let authorize = |_: &CandidacyScore| {
                    calls.set(calls.get() + 1);
                    if calls.get() == 3 {
                        match late_change {
                            Some("final_marker") => {
                                fs::rename(
                                    cache.join(".rustc_info.json"),
                                    root.join("saved-marker"),
                                )
                                .unwrap();
                            }
                            Some("final_extra_file") => {
                                fs::write(
                                    cache.join("benchmark-results.txt"),
                                    "keep this evidence",
                                )
                                .unwrap();
                            }
                            Some("final_sibling_source") => {
                                fs::write(other_profile.join("Cargo.toml"), "[package]").unwrap();
                            }
                            Some("final_triple_source") => {
                                fs::write(cross_profile.join("Cargo.toml"), "[package]").unwrap();
                            }
                            Some("final_cargo_alias" | "final_uv_alias") => {
                                let store = if late_change == Some("final_cargo_alias") {
                                    ".cargo/registry/src/index/package"
                                } else {
                                    "uv/archive-v0/package"
                                };
                                let destination = root.join(store);
                                fs::create_dir_all(destination.parent().unwrap()).unwrap();
                                // Preserve the nominated inode while moving
                                // its physical ancestry into a source store.
                                fs::rename(root.join("session"), &destination).unwrap();
                                std::os::unix::fs::symlink(destination, root.join("session"))
                                    .unwrap();
                            }
                            _ => {}
                        }
                    }
                    Ok(())
                };
                let report = executor.execute_with_guard(&plan, None, Some(&authorize));
                if late_change.is_some() {
                    assert_eq!(report.items_deleted, 0, "{late_change:?}: {report:?}");
                    assert_eq!(report.items_quarantined, 0);
                    assert_eq!(report.items_failed, 0);
                    assert_eq!(report.items_skipped, 1);
                    assert_eq!(report.skipped_by_reason.get("vetoed"), Some(&1));
                    assert_eq!(fs::read(&payload).unwrap(), vec![7_u8; 256 * 1024]);
                    if late_change.is_some_and(|change| change.starts_with("final_")) {
                        assert_eq!(calls.get(), 3);
                    }
                    let source_profile = match late_change {
                        Some("sibling_source" | "final_sibling_source") => Some(&other_profile),
                        Some("triple_source" | "final_triple_source") => Some(&cross_profile),
                        _ => None,
                    };
                    if let Some(source_profile) = source_profile {
                        assert_eq!(
                            fs::read_to_string(source_profile.join("Cargo.toml")).unwrap(),
                            "[package]"
                        );
                    }
                } else {
                    assert_eq!(report.items_deleted, 1, "{mode:?}: {report:?}");
                    assert!(!cache.exists());
                }
                assert_eq!(fs::read_to_string(&sibling).unwrap(), "keep this session");
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn source_in_another_profile_keeps_the_root_without_hiding_idle_cargo_outputs() {
    for opaque_pruning in [false, true] {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for source_profile in ["debug", "x86_64-unknown-linux-gnu/debug"] {
                let temporary = tempfile::tempdir_in("/tmp").unwrap();
                let root = temporary.path().canonicalize().unwrap();
                let cache = root.join("shared-output");
                let profile = cache.join("release");
                let unit = profile.join("build/example/0123456789abcdef");
                fs::create_dir_all(unit.join("out")).unwrap();
                fs::create_dir(unit.join("fingerprint")).unwrap();
                fs::write(cache.join(".rustc_info.json"), "{}").unwrap();
                fs::write(profile.join(".cargo-build-lock"), "").unwrap();
                fs::write(unit.join("fingerprint/lib-example"), "0123456789abcdef").unwrap();
                fs::write(unit.join("fingerprint/lib-example.json"), "{}").unwrap();
                fs::write(unit.join("out/example.o"), vec![7_u8; 256 * 1024]).unwrap();
                let project = cache.join(source_profile);
                fs::create_dir_all(project.join("src")).unwrap();
                fs::write(project.join("Cargo.toml"), "[package]").unwrap();
                fs::write(project.join("src/lib.rs"), "pub fn keep() {}").unwrap();

                let walk = CleanupWalk::collect(
                    WalkerConfig {
                        root_paths: vec![root.clone()],
                        max_depth: 12,
                        follow_symlinks: false,
                        cross_devices: false,
                        parallelism: 1,
                        excluded_paths: HashSet::new(),
                        opaque_pruning,
                    },
                    ProtectionRegistry::marker_only(),
                )
                .unwrap();
                // Whole-root rejection must leave discovery open so an idle
                // sibling remains a separate, actionable reclamation unit.
                let entry = walk
                    .entries
                    .iter()
                    .find(|entry| entry.path == profile)
                    .unwrap_or_else(|| panic!("{source_profile}, opaque={opaque_pruning}"));
                let registry = ArtifactPatternRegistry::default();
                let (classification, _) = entry.walk_classification(&registry).unwrap();
                assert_eq!(classification.pattern_name, "cargo-unit-build-profile");
                let scoring = ScoringConfig::default();
                let engine = ScoringEngine::from_config(&scoring, 30);
                let input = CandidateInput {
                    path: profile.clone(),
                    size_bytes: entry.metadata.content_size_bytes,
                    age: Duration::from_hours(48),
                    classification,
                    signals: entry.structural_signals,
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                };
                let score = engine.score_candidate(&input, 0.9);
                assert!(!score.vetoed, "{:?}", score.veto_reason);
                assert_eq!(score.decision.certainty, ArtifactCertainty::Definite);
                assert_eq!(score.decision.action, DecisionAction::Delete);
                let scores = vec![WalkScore::new(score, entry)];
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        mode,
                        check_open_files: false,
                        require_identity: true,
                        quarantine_roots: vec![root.clone()],
                        ..DeletionConfig::default()
                    },
                    None,
                );
                let plan = executor.plan(walk.admit_walk_scores(scores));
                assert_eq!(plan.candidates.len(), 1, "{plan:?}");
                assert_eq!(plan.candidates[0].path, profile);
                let report = executor.execute(&plan, None);
                assert_eq!(report.items_deleted, 1, "{report:?}");
                assert_eq!(report.items_failed, 0, "{report:?}");
                assert!(!profile.exists());
                assert!(cache.join(".rustc_info.json").is_file());
                assert_eq!(
                    fs::read_to_string(project.join("Cargo.toml")).unwrap(),
                    "[package]"
                );
                assert_eq!(
                    fs::read_to_string(project.join("src/lib.rs")).unwrap(),
                    "pub fn keep() {}"
                );
            }
        }
    }
}
