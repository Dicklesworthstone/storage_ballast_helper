//! Native retirement regressions against the public production index API.

#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

use storage_ballast_helper::core::config::ScoringConfig;
use storage_ballast_helper::scanner::index::{
    CandidateIndexRecord, CandidateSafetyState, ScannerCandidateIndex, ScannerIndexContext,
    ScannerIndexLoadStatus,
};
use storage_ballast_helper::scanner::patterns::{
    ArtifactCategory, ArtifactClassification, StructuralSignals,
};
use storage_ballast_helper::scanner::scoring::{
    ActiveReferenceSummary, CandidateInput, ScoringEngine,
};
use storage_ballast_helper::scanner::walker::identity_for_path;

fn index(label: &str) -> ScannerCandidateIndex {
    ScannerCandidateIndex::new(ScannerIndexContext {
        root_fingerprint: format!("retirement-root-{label}"),
        config_fingerprint: format!("retirement-config-{label}"),
    })
}

fn observed(path: &Path, safety: CandidateSafetyState) -> CandidateIndexRecord {
    let input = CandidateInput {
        path: path.to_path_buf(),
        size_bytes: 1024,
        age: Duration::from_hours(24),
        classification: ArtifactClassification {
            pattern_name: "retirement-fixture".into(),
            category: ArtifactCategory::RustTarget,
            name_confidence: 1.0,
            structural_confidence: 1.0,
            combined_confidence: 1.0,
        },
        signals: StructuralSignals::default(),
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    };
    let mut score =
        ScoringEngine::from_config(&ScoringConfig::default(), 0).score_candidate(&input, 1.0);
    score.identity = Some(identity_for_path(path, false).unwrap());
    let mut row = CandidateIndexRecord::from_candidate_score(&score, None, input.signals, 0)
        .unwrap()
        .unwrap();
    // These tests exercise retained index evidence, independently of scoring
    // policy. The public constructor supplies the real observed metadata.
    row.score = Some(0.9);
    row.safety_state = safety;
    row
}

#[test]
fn ordinary_invalidation_retires_deleted_hints_without_generation_overflow() {
    let temp = tempfile::tempdir().unwrap();
    let gone = temp.path().join("gone");
    let live = temp.path().join("live");
    fs::create_dir(&gone).unwrap();
    fs::create_dir(&live).unwrap();
    fs::write(gone.join("keep.txt"), b"retained payload").unwrap();
    let obsolete = observed(&gone, CandidateSafetyState::Safe);
    let current = observed(&live, CandidateSafetyState::Safe);
    let mut index = index("ordinary-event");
    index.upsert(obsolete.clone());
    index.upsert(current.clone());
    let retained = temp.path().join("retained");
    fs::rename(&gone, &retained).unwrap();

    assert_eq!(index.invalidate_paths([gone.as_path()]), 1);
    assert_eq!(index.event_generation(), 0);
    assert_eq!(index.get(obsolete.identity).unwrap().score, None);
    assert_eq!(index.evict_stale(SystemTime::now()), 1);
    assert!(index.get(obsolete.identity).is_none());
    assert_eq!(index.event_generation(), 0);
    assert_eq!(index.ranked_records(SystemTime::now(), 10), vec![current]);
    assert_eq!(
        fs::read(retained.join("keep.txt")).unwrap(),
        b"retained payload"
    );
}

#[test]
fn successive_passes_retire_more_than_one_batch_of_primary_and_alias_bindings() {
    let temp = tempfile::tempdir().unwrap();
    let original = temp.path().join("original");
    let alternate = temp.path().join("alternate");
    let retained = temp.path().join("retained");
    fs::create_dir(&original).unwrap();
    fs::create_dir(&retained).unwrap();
    std::os::unix::fs::symlink(&original, &alternate).unwrap();
    let mut index = index("multiple-batches");
    let count = 273;
    for ordinal in 0..count {
        let name = format!("target-{ordinal:04}");
        let path = original.join(&name);
        fs::create_dir(&path).unwrap();
        index.upsert(observed(&path, CandidateSafetyState::Safe));
        index.upsert(observed(&alternate.join(&name), CandidateSafetyState::Safe));
        // Keep old inodes allocated while retiring both observed spellings.
        fs::rename(&path, retained.join(name)).unwrap();
    }
    assert_eq!(index.len(), count);
    assert_eq!(
        index.invalidate_paths([original.as_path(), alternate.as_path()]),
        count * 2
    );
    let mut total_retired = 0;
    for pass in 0..8 {
        let retired = index.evict_stale(SystemTime::now());
        assert!((1..=256).contains(&retired), "pass {pass}: {retired}");
        total_retired += retired;
        if pass == 0 {
            assert!(
                !index.is_empty(),
                "one pass must retain unexamined bindings"
            );
        }
        if index.is_empty() {
            break;
        }
    }
    assert!(
        index.is_empty(),
        "retained cursors must visit every binding"
    );
    assert_eq!(
        total_retired,
        count * 2,
        "alternate evidence must also retire"
    );
    assert_eq!(index.event_generation(), 0);
    assert_eq!(fs::read_dir(retained).unwrap().count(), count);
}

#[test]
fn live_alias_veto_and_backoff_survive_restart_until_confirmed_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let physical = temp.path().join("physical");
    fs::create_dir_all(physical.join("target")).unwrap();
    fs::write(physical.join("target/keep.txt"), b"original contents").unwrap();
    let views: Vec<_> = ["a-veto", "b-alternate", "c-primary"]
        .into_iter()
        .map(|name| {
            let view = temp.path().join(name);
            std::os::unix::fs::symlink(&physical, &view).unwrap();
            view.join("target")
        })
        .collect();
    let peer = temp.path().join("peer");
    fs::create_dir(&peer).unwrap();
    let mut index = index("retained-alias");
    let held = observed(&views[0], CandidateSafetyState::Vetoed);
    index.upsert(held.clone());
    for view in &views[1..] {
        index.upsert(observed(view, CandidateSafetyState::Safe));
    }
    let peer = observed(&peer, CandidateSafetyState::Safe);
    index.upsert(peer.clone());
    let now = SystemTime::now();
    index.record_failure(
        held.identity,
        now,
        Duration::from_secs(30),
        Duration::from_secs(60),
    );
    let cooldown = index.get(held.identity).unwrap().cooldown_until_nanos;
    fs::rename(
        views[2].parent().unwrap(),
        temp.path().join("retired-primary"),
    )
    .unwrap();

    assert_eq!(index.evict_stale(now), 1);
    let promoted = index.get(held.identity).unwrap();
    assert_eq!(promoted.path, views[0]);
    assert_eq!(promoted.safety_state, CandidateSafetyState::Vetoed);
    assert_eq!(promoted.fail_count, 1);
    assert_eq!(promoted.cooldown_until_nanos, cooldown);
    let checkpoint = temp.path().join("scanner-index.json");
    index.save_checkpoint(&checkpoint).unwrap();
    let (mut restored, status) =
        ScannerCandidateIndex::load_checkpoint(&checkpoint, index.context().clone());
    assert_eq!(status, ScannerIndexLoadStatus::Loaded);
    restored.upsert(observed(&views[1], CandidateSafetyState::Safe));
    assert!(restored.in_cooldown(held.identity, now + Duration::from_secs(1)));
    assert_eq!(
        restored.get(held.identity).unwrap().cooldown_until_nanos,
        cooldown
    );
    let after_cooldown = now + Duration::from_secs(120);
    assert_eq!(restored.ranked_records(after_cooldown, 10), vec![peer]);

    // Replacing only the veto spelling releases that historical veto. The
    // replacement itself acquires no score or deletion authority from it.
    fs::rename(views[0].parent().unwrap(), temp.path().join("retired-veto")).unwrap();
    fs::create_dir_all(&views[0]).unwrap();
    fs::write(views[0].join("keep.txt"), b"replacement contents").unwrap();
    let replacement = observed(&views[0], CandidateSafetyState::Safe);
    assert_ne!(replacement.identity, held.identity);
    assert_eq!(restored.evict_stale(after_cooldown), 1);
    assert!(restored.get(replacement.identity).is_none());
    assert_eq!(restored.get(held.identity).unwrap().fail_count, 1);
    let ranked = restored.ranked_records(after_cooldown, 10);
    assert_eq!(ranked.len(), 2);
    assert!(ranked.iter().any(|row| row.path == views[1]));
    assert!(ranked.iter().all(|row| row.path != views[0]));
    assert_eq!(
        fs::read(views[1].join("keep.txt")).unwrap(),
        b"original contents"
    );
    assert_eq!(
        fs::read(views[0].join("keep.txt")).unwrap(),
        b"replacement contents"
    );
}
