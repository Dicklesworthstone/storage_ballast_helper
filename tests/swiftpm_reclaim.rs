//! SwiftPM discovery must reach real cleanup without consuming workspace or
//! dependency state. Ages and process evidence are deterministic fixtures;
//! native process observation has separate platform-specific coverage.

#![cfg(unix)]

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use storage_ballast_helper::core::config::ScoringConfig;
use storage_ballast_helper::platform::sacred_catalog::cross_platform_sacred_paths;
use storage_ballast_helper::platform::types::{SacredPath, SacredPathKind, SacredPathSource};
use storage_ballast_helper::scanner::coverage::CleanupWalk;
use storage_ballast_helper::scanner::deletion::{DeletionConfig, DeletionExecutor, DeletionMode};
use storage_ballast_helper::scanner::patterns::ArtifactPatternRegistry;
use storage_ballast_helper::scanner::protection::{
    ProtectionRegistry, StowawayScanConfig, find_sacred_overlaps,
};
use storage_ballast_helper::scanner::scoring::{
    ActiveReferenceSummary, ArtifactCertainty, CandidateInput, DecisionAction, ScoringEngine,
    WalkScore,
};
use storage_ballast_helper::scanner::walker::WalkerConfig;

#[test]
#[allow(clippy::too_many_lines)]
fn swiftpm_products_reach_cleanup_without_consuming_workspace_state() {
    for scan_from_parent in [false, true] {
        for separate_git_dir in [false, true] {
            for opaque_pruning in [false, true] {
                for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
                    for late_marker in [None, Some(".sbh-protect"), Some("customer.db")] {
                        let temporary = tempfile::tempdir_in("/tmp").unwrap();
                        let temporary_root = temporary.path().canonicalize().unwrap();
                        let scan_root = temporary_root.join("scan");
                        let root = if scan_from_parent {
                            scan_root.join("package")
                        } else {
                            scan_root.clone()
                        };
                        fs::create_dir_all(&root).unwrap();
                        let mut command = Command::new("git");
                        command.arg("init").arg("--quiet");
                        if separate_git_dir {
                            command
                                .arg("--separate-git-dir")
                                .arg(temporary_root.join("git"));
                        }
                        let git = command.arg(&root).output().unwrap();
                        assert!(git.status.success(), "{git:?}");
                        let workspace = root.join(".build");
                        let products = workspace.join("arm64-apple-macosx/debug");
                        let checkout = workspace.join("checkouts/Dependency");
                        let dependency_artifacts =
                            ["checkouts", "repositories", "artifacts", "plugins"]
                                .map(|store| workspace.join(store).join("Vendor/node_modules"));
                        fs::create_dir_all(&products).unwrap();
                        fs::create_dir_all(checkout.join(".git")).unwrap();
                        for artifact in &dependency_artifacts {
                            fs::create_dir_all(artifact).unwrap();
                            fs::write(artifact.join("index.js"), "dependency artifact").unwrap();
                        }
                        fs::write(root.join("Package.swift"), "// swift-tools-version: 6.0\n")
                            .unwrap();
                        fs::write(workspace.join("debug.yaml"), "client: basic\n").unwrap();
                        fs::write(workspace.join("plugin-tools.db"), "workspace state").unwrap();
                        fs::write(workspace.join("build.db"), "build state").unwrap();
                        fs::write(checkout.join("Package.swift"), "dependency source").unwrap();
                        fs::write(products.join("description.json"), "{}").unwrap();
                        fs::write(products.join("application.o"), vec![7_u8; 256 * 1024]).unwrap();

                        let walk = CleanupWalk::collect(
                            WalkerConfig {
                                root_paths: vec![scan_root.clone()],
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
                                    Some(
                                        engine
                                            .score_walked_with_sacred_catalog(
                                                entry,
                                                &input,
                                                0.9,
                                                cross_platform_sacred_paths(),
                                                StowawayScanConfig::default(),
                                            )
                                            .unwrap()
                                            .0,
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
                        assert_eq!(
                            plan.candidates.len(),
                            1,
                            "parent={scan_from_parent}, gitfile={separate_git_dir}, opaque={opaque_pruning}: {plan:?}",
                        );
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
                            fs::read_to_string(workspace.join("build.db")).unwrap(),
                            "build state",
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
                        if separate_git_dir {
                            assert!(root.join(".git").is_file());
                            assert!(temporary_root.join("git/HEAD").is_file());
                        } else {
                            assert!(root.join(".git/HEAD").is_file());
                        }
                        assert!(workspace.join("debug.yaml").is_file());
                    }
                }
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn swiftpm_gitfile_source_scope_preserves_independent_protections() {
    for opaque_pruning in [false, true] {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for case in [
                "build_only",
                "customer_first",
                "customer_last",
                "same_path_rule",
                "glob_rule",
                "glob_sibling",
                "global_rule",
                "truncated",
                "manifest_replaced",
                "build_replaced",
                "plugin_replaced",
                "database_symlink",
                "workspace_marker",
                "incomplete_visibility",
                "overlap_only",
            ] {
                let temporary = tempfile::tempdir_in("/tmp").unwrap();
                let scratch = temporary.path().canonicalize().unwrap();
                let scan_root = scratch.join("scan");
                let root = scan_root.join("package");
                let workspace = root.join(".build");
                let products = workspace.join("arm64-apple-macosx/debug");
                let checkout = workspace.join("checkouts/Dependency");
                fs::create_dir_all(&products).unwrap();
                fs::create_dir_all(checkout.join(".git")).unwrap();
                let git = Command::new("git")
                    .args(["init", "--quiet", "--separate-git-dir"])
                    .arg(scratch.join("git"))
                    .arg(&root)
                    .output()
                    .unwrap();
                assert!(git.status.success(), "{git:?}");
                fs::write(root.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
                fs::write(workspace.join("debug.yaml"), "client: basic\n").unwrap();
                fs::write(checkout.join("Package.swift"), "dependency source").unwrap();
                fs::write(products.join("description.json"), "{}").unwrap();
                fs::write(products.join("application.o"), vec![7_u8; 256 * 1024]).unwrap();
                if case == "customer_first" {
                    fs::write(workspace.join("customer.db"), "customer state").unwrap();
                }
                fs::write(workspace.join("build.db"), "build state").unwrap();
                if case != "build_only" {
                    fs::write(workspace.join("plugin-tools.db"), "workspace state").unwrap();
                }
                if case == "customer_last" {
                    fs::write(workspace.join("customer.db"), "customer state").unwrap();
                }
                if case == "glob_sibling" {
                    fs::create_dir(workspace.join("notes")).unwrap();
                    fs::write(workspace.join("notes/keep.txt"), "operator notes").unwrap();
                }
                if case == "database_symlink" {
                    fs::rename(workspace.join("build.db"), scratch.join("build.db")).unwrap();
                    std::os::unix::fs::symlink(
                        scratch.join("build.db"),
                        workspace.join("build.db"),
                    )
                    .unwrap();
                }
                let mut sacred = cross_platform_sacred_paths().to_vec();
                match case {
                    "same_path_rule" => sacred.push(SacredPath {
                        pattern: "plugin-tools.db".into(),
                        kind: SacredPathKind::StowawayMarker,
                        source: SacredPathSource::UserConfig,
                        reason: "Operator protects this whole containing project".into(),
                    }),
                    "glob_rule" => sacred.push(SacredPath {
                        pattern: "**/*.db".into(),
                        kind: SacredPathKind::GlobMatch,
                        source: SacredPathSource::UserConfig,
                        reason: "Operator database policy".into(),
                    }),
                    "glob_sibling" => sacred.push(SacredPath {
                        pattern: "**/notes/*.txt".into(),
                        kind: SacredPathKind::GlobMatch,
                        source: SacredPathSource::UserConfig,
                        reason: "Operator notes policy".into(),
                    }),
                    "global_rule" => sacred.push(SacredPath {
                        pattern: root.to_string_lossy().into_owned(),
                        kind: SacredPathKind::ExactMatch,
                        source: SacredPathSource::UserConfig,
                        reason: "Operator protects the project".into(),
                    }),
                    _ => {}
                }
                let walk = CleanupWalk::collect(
                    WalkerConfig {
                        root_paths: vec![scan_root],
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
                // A newly protected workspace must still revoke nominations
                // that were discovered before the marker appeared.
                if case == "workspace_marker" {
                    fs::write(workspace.join(".sbh-protect"), "preserve").unwrap();
                }
                let registry = ArtifactPatternRegistry::default();
                let scoring = ScoringConfig::default();
                let engine = ScoringEngine::from_config(&scoring, 30);
                let mut source_overlaps = Vec::new();
                let scores: Vec<_> = walk
                    .entries
                    .iter()
                    .filter_map(|entry| {
                        let (classification, _) = entry.walk_classification(&registry)?;
                        let mut input = CandidateInput {
                            path: entry.path.clone(),
                            size_bytes: entry.metadata.content_size_bytes,
                            age: Duration::from_hours(48),
                            classification,
                            signals: entry.structural_signals,
                            active_references: ActiveReferenceSummary::default(),
                            is_open: false,
                            excluded: false,
                        };
                        if entry.path == root && case == "incomplete_visibility" {
                            input.active_references.incomplete_reason =
                                Some("native process inspection unavailable".into());
                        }
                        let score = engine.score_candidate(&input, 0.9);
                        if !entry.is_source_container(&input.classification)
                            && (score.vetoed || score.total_score < scoring.min_score)
                        {
                            return Some(WalkScore::new(score, entry));
                        }
                        if case == "overlap_only" {
                            let overlaps = find_sacred_overlaps(&input.path, &sacred).unwrap();
                            return Some(
                                engine.score_walked_source_container(entry, &input, 0.9, &overlaps),
                            );
                        }
                        let mut config = StowawayScanConfig::default();
                        if entry.path == root && case == "truncated" {
                            // The first probe sees the DB in its second directory.
                            // The complete probe must stop before its queued
                            // descendants and retain a truncation veto.
                            config.max_dirs = 2;
                        }
                        let (observation, overlaps) = engine
                            .score_walked_with_sacred_catalog(entry, &input, 0.9, &sacred, config)
                            .unwrap();
                        if entry.path == root {
                            source_overlaps = overlaps;
                        }
                        Some(observation)
                    })
                    .collect();
                if case == "truncated" {
                    assert!(
                        source_overlaps
                            .iter()
                            .any(|overlap| overlap.reason.contains("truncated"))
                    );
                }
                if case == "same_path_rule" {
                    assert!(source_overlaps.iter().any(|overlap| {
                        overlap.source == SacredPathSource::UserConfig
                            && overlap.matched_path == workspace.join("plugin-tools.db")
                    }));
                }
                if case == "glob_sibling" {
                    assert!(source_overlaps.iter().any(|overlap| {
                        overlap.source == SacredPathSource::UserConfig
                            && overlap.pattern == "**/notes/*.txt"
                            && overlap.matched_path == workspace.join("notes/keep.txt")
                    }));
                }
                let replaced = match case {
                    "manifest_replaced" => Some(root.join("Package.swift")),
                    "build_replaced" => Some(workspace.join("build.db")),
                    "plugin_replaced" => Some(workspace.join("plugin-tools.db")),
                    _ => None,
                };
                if let Some(path) = replaced {
                    let bytes = fs::read(&path).unwrap();
                    // Keep the old inode alive so the fixture cannot accidentally
                    // reuse it when replacing an admission witness.
                    fs::rename(&path, scratch.join("previous-witness")).unwrap();
                    fs::write(path, bytes).unwrap();
                }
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
                let may_reclaim = case == "build_only";
                assert_eq!(
                    plan.candidates.len(),
                    usize::from(may_reclaim),
                    "case={case}, opaque={opaque_pruning}, mode={mode:?}: {plan:?}",
                );
                let report = executor.execute(&plan, None);
                assert_eq!(report.items_deleted, usize::from(may_reclaim), "{report:?}");
                assert_eq!(report.items_failed, 0, "{report:?}");
                assert_eq!(products.exists(), !may_reclaim);
                if !may_reclaim {
                    assert_eq!(report.bytes_freed, 0, "{report:?}");
                    assert!(products.join("application.o").is_file());
                }
                assert_eq!(
                    fs::read_to_string(workspace.join("build.db")).unwrap(),
                    "build state"
                );
                if case != "build_only" {
                    assert_eq!(
                        fs::read_to_string(workspace.join("plugin-tools.db")).unwrap(),
                        "workspace state"
                    );
                }
                if matches!(case, "customer_first" | "customer_last") {
                    assert_eq!(
                        fs::read_to_string(workspace.join("customer.db")).unwrap(),
                        "customer state"
                    );
                }
                if case == "glob_sibling" {
                    assert_eq!(
                        fs::read_to_string(workspace.join("notes/keep.txt")).unwrap(),
                        "operator notes"
                    );
                }
                assert!(root.join("Package.swift").is_file());
                assert!(root.join(".git").is_file());
                assert!(scratch.join("git/HEAD").is_file());
                assert!(checkout.join(".git").is_dir());
                assert_eq!(
                    fs::read_to_string(checkout.join("Package.swift")).unwrap(),
                    "dependency source"
                );
            }
        }
    }
}

struct ExportedSwiftPackage {
    temporary: tempfile::TempDir,
    scan_root: PathBuf,
    root: PathBuf,
    workspace: PathBuf,
    products: PathBuf,
    with_databases: bool,
}

impl ExportedSwiftPackage {
    fn new(with_databases: bool) -> Self {
        let temporary = tempfile::tempdir_in("/tmp").unwrap();
        let scan_root = temporary.path().canonicalize().unwrap().join("scan");
        let root = scan_root.join("exported-package");
        let workspace = root.join(".build");
        let products = workspace.join("x86_64-unknown-linux-gnu/debug");
        fs::create_dir_all(&products).unwrap();
        fs::create_dir_all(root.join("Sources/App")).unwrap();
        fs::create_dir_all(workspace.join("checkouts/Dependency/node_modules")).unwrap();
        fs::write(root.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
        fs::write(root.join("Sources/App/main.swift"), "print(\"exported\")\n").unwrap();
        fs::write(
            workspace.join("checkouts/Dependency/Package.swift"),
            "dependency source",
        )
        .unwrap();
        fs::write(
            workspace.join("checkouts/Dependency/node_modules/index.js"),
            "dependency artifact",
        )
        .unwrap();
        fs::write(workspace.join("debug.yaml"), "client: basic\n").unwrap();
        fs::write(products.join("description.json"), "{}").unwrap();
        fs::write(products.join("application.o"), vec![7_u8; 256 * 1024]).unwrap();
        if with_databases {
            for name in ["build.db", "plugin-tools.db"] {
                fs::write(workspace.join(name), "workspace state").unwrap();
            }
        }
        assert!(!root.join(".git").exists());
        assert!(!root.join("Cargo.toml").exists());
        Self {
            temporary,
            scan_root,
            root,
            workspace,
            products,
            with_databases,
        }
    }

    fn collect(&self, scan_from_parent: bool, opaque_pruning: bool) -> CleanupWalk {
        CleanupWalk::collect(
            WalkerConfig {
                root_paths: vec![if scan_from_parent {
                    self.scan_root.clone()
                } else {
                    self.root.clone()
                }],
                max_depth: 12,
                follow_symlinks: false,
                cross_devices: false,
                parallelism: 1,
                excluded_paths: HashSet::new(),
                opaque_pruning,
            },
            ProtectionRegistry::marker_only(),
        )
        .unwrap()
    }

    fn executor(&self, mode: DeletionMode) -> DeletionExecutor {
        DeletionExecutor::new(
            DeletionConfig {
                mode,
                check_open_files: false,
                require_identity: true,
                quarantine_roots: vec![self.root.clone()],
                ..DeletionConfig::default()
            },
            None,
        )
    }

    fn assert_source_and_dependencies_survive(&self) {
        assert_eq!(
            fs::read_to_string(self.root.join("Sources/App/main.swift")).unwrap(),
            "print(\"exported\")\n",
        );
        assert_eq!(
            fs::read_to_string(self.workspace.join("checkouts/Dependency/Package.swift")).unwrap(),
            "dependency source",
        );
        assert_eq!(
            fs::read_to_string(
                self.workspace
                    .join("checkouts/Dependency/node_modules/index.js")
            )
            .unwrap(),
            "dependency artifact",
        );
        assert!(self.workspace.join("debug.yaml").is_file());
        for name in ["build.db", "plugin-tools.db"] {
            if self.with_databases {
                assert_eq!(
                    fs::read_to_string(self.workspace.join(name)).unwrap(),
                    "workspace state",
                );
            } else {
                assert!(!self.workspace.join(name).exists());
            }
        }
    }
}

fn score_exported_swift_walk(walk: &CleanupWalk, sacred: &[SacredPath]) -> Vec<WalkScore> {
    let registry = ArtifactPatternRegistry::default();
    let scoring = ScoringConfig::default();
    let engine = ScoringEngine::from_config(&scoring, 30);
    walk.entries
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
            if entry.is_source_container(&input.classification)
                || (!score.vetoed && score.total_score >= scoring.min_score)
            {
                Some(
                    engine
                        .score_walked_with_sacred_catalog(
                            entry,
                            &input,
                            0.9,
                            sacred,
                            StowawayScanConfig::default(),
                        )
                        .unwrap()
                        .0,
                )
            } else {
                Some(WalkScore::new(score, entry))
            }
        })
        .collect()
}

#[test]
fn exported_swiftpm_products_reach_cleanup_from_package_or_parent() {
    for scan_from_parent in [false, true] {
        for with_databases in [false, true] {
            for opaque_pruning in [false, true] {
                for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
                    let fixture = ExportedSwiftPackage::new(with_databases);
                    let walk = fixture.collect(scan_from_parent, opaque_pruning);
                    let scores = score_exported_swift_walk(&walk, cross_platform_sacred_paths());
                    let product = scores
                        .iter()
                        .find(|score| score.score().path == fixture.products)
                        .expect("the walk must discover physical SwiftPM products")
                        .score();
                    assert_eq!(product.decision.certainty, ArtifactCertainty::Definite);
                    assert_eq!(product.decision.action, DecisionAction::Delete);
                    if scan_from_parent {
                        let package = walk
                            .entries
                            .iter()
                            .find(|entry| entry.path == fixture.root)
                            .unwrap();
                        let classification = package
                            .walk_classification(&ArtifactPatternRegistry::default())
                            .unwrap()
                            .0;
                        assert!(package.is_source_container(&classification));
                        let markers = package.source_container_markers(&classification);
                        assert_eq!(markers.len(), 1);
                        assert_eq!(markers[0].0, fixture.root.join("Package.swift"));
                    }
                    let executor = fixture.executor(mode);
                    let plan = executor.plan(walk.admit_walk_scores(scores));
                    assert_eq!(
                        plan.candidates.len(),
                        1,
                        "parent={scan_from_parent}, db={with_databases}, opaque={opaque_pruning}, mode={mode:?}: {plan:?}",
                    );
                    assert_eq!(plan.candidates[0].path, fixture.products);
                    let report = executor.execute(&plan, None);
                    assert_eq!(report.items_deleted, 1, "{report:?}");
                    assert_eq!(report.items_failed, 0, "{report:?}");
                    assert!(!fixture.products.exists());
                    assert_eq!(
                        fs::read_to_string(fixture.root.join("Package.swift")).unwrap(),
                        "// swift-tools-version: 6.0\n",
                    );
                    fixture.assert_source_and_dependencies_survive();
                }
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn exported_swiftpm_source_scope_requires_current_manifest_and_independent_clearance() {
    for opaque_pruning in [false, true] {
        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for case in [
                "manifest_absent",
                "manifest_replaced",
                "manifest_symlink",
                "manifest_directory",
                "customer_db",
                "custom_manifest",
                "late_workspace_marker",
                "late_product_source",
            ] {
                // No workspace database can lend its existing manifest witness
                // to this exported package: Package.swift alone establishes it.
                let fixture = ExportedSwiftPackage::new(false);
                let manifest = fixture.root.join("Package.swift");
                if case == "customer_db" {
                    fs::write(fixture.workspace.join("customer.db"), "customer state").unwrap();
                }
                let mut sacred = cross_platform_sacred_paths().to_vec();
                if case == "custom_manifest" {
                    sacred.push(SacredPath {
                        pattern: "Package.swift".into(),
                        kind: SacredPathKind::StowawayMarker,
                        source: SacredPathSource::UserConfig,
                        reason: "Operator protects the whole containing package".into(),
                    });
                }
                let walk = fixture.collect(true, opaque_pruning);
                let held_manifest = fixture.temporary.path().join("previous-Package.swift");
                if case == "manifest_absent" {
                    // The walk observed a source marker but scoring can no
                    // longer bind it. Its negative signal must keep the full
                    // package held even before an admission witness exists.
                    fs::rename(&manifest, &held_manifest).unwrap();
                }
                let scores = score_exported_swift_walk(&walk, &sacred);
                if case == "manifest_absent" {
                    let source = scores
                        .iter()
                        .find(|score| score.score().path == fixture.root)
                        .unwrap()
                        .score();
                    assert!(source.vetoed);
                    assert!(
                        source
                            .veto_reason
                            .as_deref()
                            .is_some_and(|reason| reason.contains("Package.swift"))
                    );
                } else if case.starts_with("manifest_") {
                    // Preserve the old inode so replacement cannot accidentally
                    // reuse the exact identity held by the source observation.
                    fs::rename(&manifest, &held_manifest).unwrap();
                    match case {
                        "manifest_replaced" => {
                            fs::write(&manifest, "// swift-tools-version: 6.0\n").unwrap();
                        }
                        "manifest_symlink" => {
                            std::os::unix::fs::symlink(&held_manifest, &manifest).unwrap();
                        }
                        "manifest_directory" => fs::create_dir(&manifest).unwrap(),
                        _ => unreachable!(),
                    }
                }
                let executor = fixture.executor(mode);
                let plan = executor.plan(walk.admit_walk_scores(scores));
                let held_at_execution = case.starts_with("late_");
                assert_eq!(
                    plan.candidates.len(),
                    usize::from(held_at_execution),
                    "case={case}, opaque={opaque_pruning}, mode={mode:?}: {plan:?}",
                );
                if held_at_execution {
                    assert_eq!(plan.candidates[0].path, fixture.products);
                    let marker = if case == "late_workspace_marker" {
                        fixture.workspace.join(".sbh-protect")
                    } else {
                        fixture.products.join("Package.swift")
                    };
                    fs::write(marker, "preserve source").unwrap();
                }
                let report = executor.execute(&plan, None);
                assert_eq!(report.items_deleted, 0, "{report:?}");
                assert_eq!(report.items_failed, 0, "{report:?}");
                assert_eq!(report.bytes_freed, 0, "{report:?}");
                assert!(fixture.products.join("application.o").is_file());
                let preserved_manifest = if case.starts_with("manifest_") {
                    &held_manifest
                } else {
                    &manifest
                };
                assert_eq!(
                    fs::read_to_string(preserved_manifest).unwrap(),
                    "// swift-tools-version: 6.0\n",
                );
                if case == "customer_db" {
                    assert_eq!(
                        fs::read_to_string(fixture.workspace.join("customer.db")).unwrap(),
                        "customer state",
                    );
                }
                fixture.assert_source_and_dependencies_survive();
            }
        }
    }
}
