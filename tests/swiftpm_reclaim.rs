//! SwiftPM discovery must reach real cleanup without consuming workspace or
//! dependency state. Ages and process evidence are deterministic fixtures;
//! native process observation has separate platform-specific coverage.

#![cfg(unix)]

use std::collections::HashSet;
use std::fs;
use std::time::Duration;

use storage_ballast_helper::core::config::ScoringConfig;
use storage_ballast_helper::platform::sacred_catalog::cross_platform_sacred_paths;
use storage_ballast_helper::scanner::coverage::CleanupWalk;
use storage_ballast_helper::scanner::deletion::{DeletionConfig, DeletionExecutor, DeletionMode};
use storage_ballast_helper::scanner::patterns::ArtifactPatternRegistry;
use storage_ballast_helper::scanner::protection::{ProtectionRegistry, find_sacred_overlaps};
use storage_ballast_helper::scanner::scoring::{
    ActiveReferenceSummary, ArtifactCertainty, CandidateInput, DecisionAction, ScoringEngine,
    WalkScore,
};
use storage_ballast_helper::scanner::walker::WalkerConfig;

#[test]
#[allow(clippy::too_many_lines)]
fn swiftpm_products_reach_cleanup_without_consuming_workspace_state() {
    for opaque_pruning in [false, true] {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for late_marker in [None, Some(".sbh-protect"), Some("customer.db")] {
                let temporary = tempfile::tempdir_in("/tmp").unwrap();
                let root = temporary.path().canonicalize().unwrap();
                let workspace = root.join(".build");
                let products = workspace.join("arm64-apple-macosx/debug");
                let checkout = workspace.join("checkouts/Dependency");
                let dependency_artifacts = ["checkouts", "repositories", "artifacts", "plugins"]
                    .map(|store| workspace.join(store).join("Vendor/node_modules"));
                fs::create_dir_all(&products).unwrap();
                fs::create_dir_all(checkout.join(".git")).unwrap();
                for artifact in &dependency_artifacts {
                    fs::create_dir_all(artifact).unwrap();
                    fs::write(artifact.join("index.js"), "dependency artifact").unwrap();
                }
                fs::write(root.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
                fs::write(workspace.join("debug.yaml"), "client: basic\n").unwrap();
                fs::write(workspace.join("plugin-tools.db"), "workspace state").unwrap();
                fs::write(checkout.join("Package.swift"), "dependency source").unwrap();
                fs::write(products.join("description.json"), "{}").unwrap();
                fs::write(products.join("application.o"), vec![7_u8; 256 * 1024]).unwrap();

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
                let workspace_entry = walk
                    .entries
                    .iter()
                    .find(|entry| entry.path == workspace)
                    .expect("the walk must retain its mixed workspace observation");
                assert!(workspace_entry.walk_classification(&registry).is_none());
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
                        let score = engine.score_candidate(&input, 0.9);
                        // The CLI inspects possible nominations and source
                        // containers, retaining every other observation for
                        // the completed walk's scope and veto checks.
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
                let product_score = scores
                    .iter()
                    .find(|score| score.score().path == products)
                    .expect("the walker must discover the verified product directory")
                    .score();
                assert_eq!(
                    product_score.decision.certainty,
                    ArtifactCertainty::Definite
                );
                assert_eq!(
                    product_score.decision.action,
                    DecisionAction::Delete,
                    "{}",
                    product_score.ledger.summary,
                );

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
                assert_eq!(plan.candidates[0].path, products);
                if let Some(marker) = late_marker {
                    fs::write(products.join(marker), "preserve").unwrap();
                }
                let report = executor.execute(&plan, None);
                if late_marker.is_some() {
                    assert_eq!(report.items_deleted, 0, "{report:?}");
                    assert_eq!(report.items_skipped, plan.refused.len() + 1, "{report:?}");
                    assert_eq!(
                        report.skipped_by_reason.get("sacred_stowaway"),
                        Some(&1),
                        "{report:?}",
                    );
                    assert_eq!(report.items_failed, 0, "{report:?}");
                    assert_eq!(report.bytes_freed, 0);
                    assert!(products.join("application.o").is_file());
                } else {
                    assert_eq!(report.items_deleted, 1, "{mode:?}: {report:?}");
                    assert_eq!(report.items_failed, 0, "{report:?}");
                    assert!(!products.exists());
                }
                assert_eq!(
                    fs::read_to_string(workspace.join("plugin-tools.db")).unwrap(),
                    "workspace state",
                );
                assert_eq!(
                    fs::read_to_string(checkout.join("Package.swift")).unwrap(),
                    "dependency source",
                );
                assert!(checkout.join(".git").is_dir());
                for artifact in &dependency_artifacts {
                    assert_eq!(
                        fs::read_to_string(artifact.join("index.js")).unwrap(),
                        "dependency artifact",
                        "protected dependency storage must survive {opaque_pruning}, {mode:?}",
                    );
                }
                assert!(root.join("Package.swift").is_file());
                assert!(workspace.join("debug.yaml").is_file());
            }
        }
    }
}
