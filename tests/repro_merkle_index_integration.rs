#![allow(missing_docs)]

/// Exercise the production v2 index through its public API independently of
/// the legacy Merkle index below. A zero-byte shortlist is only an inode hint;
/// it must retain the byte, safety, event, backoff and alias boundaries.
#[cfg(test)]
mod inode_replay_tests {
    use std::path::PathBuf;
    use std::time::{Duration, UNIX_EPOCH};

    use storage_ballast_helper::scanner::index::{
        CandidateIndexRecord, CandidateSafetyState, IndexedEntryKind, IndexedIdentity,
        IndexedPruneDecision, ScannerCandidateIndex, ScannerIndexContext,
    };
    use storage_ballast_helper::scanner::patterns::StructuralSignals;

    fn record(inode: u64) -> CandidateIndexRecord {
        CandidateIndexRecord {
            path: PathBuf::from(format!("/cache/target-{inode:04}")),
            identity: IndexedIdentity {
                device_id: 7,
                inode,
                kind: IndexedEntryKind::Directory,
            },
            parent_identity: None,
            parent_mtime_nanos: None,
            candidate_mtime_nanos: 200,
            candidate_ctime_nanos: Some(300),
            size_estimate_bytes: 1024,
            prune_decision: IndexedPruneDecision::CandidateOpaque,
            score: Some(0.9),
            safety_state: CandidateSafetyState::Safe,
            fail_count: 0,
            cooldown_until_nanos: None,
            event_generation: 0,
            structural_signals: StructuralSignals::default(),
        }
    }

    fn index() -> ScannerCandidateIndex {
        ScannerCandidateIndex::new(ScannerIndexContext {
            root_fingerprint: "replay-root".to_string(),
            config_fingerprint: "replay-config".to_string(),
        })
    }

    #[test]
    fn inode_replay_admits_zero_byte_directories_without_widening_byte_shortlists() {
        let mut index = index();
        let roots = [PathBuf::from("/cache")];
        let mut empty = record(1);
        empty.size_estimate_bytes = 0;
        empty.score = Some(0.99);
        index.upsert(empty.clone());
        let positive = record(2);
        index.upsert(positive.clone());
        for (ordinal, kind) in [
            (3, IndexedEntryKind::File),
            (4, IndexedEntryKind::Symlink),
            (5, IndexedEntryKind::Other),
        ] {
            let mut unsuitable = record(ordinal);
            unsuitable.identity.kind = kind;
            unsuitable.size_estimate_bytes = 0;
            unsuitable.score = Some(1.0);
            index.upsert(unsuitable);
        }
        let mut outside = record(6);
        outside.path = PathBuf::from("/cache-other/target");
        outside.size_estimate_bytes = 0;
        outside.score = Some(1.0);
        index.upsert(outside);

        assert_eq!(
            index.ranked_records_within(&roots, UNIX_EPOCH, 1),
            vec![positive.clone()]
        );
        assert_eq!(
            index.ranked_inode_records_within(&roots, UNIX_EPOCH, 1),
            vec![empty.clone()]
        );
        assert_eq!(
            index.ranked_inode_records_within(&roots, UNIX_EPOCH, usize::MAX),
            vec![empty.clone(), positive]
        );
        assert!(
            index
                .ranked_inode_records_within(&roots, UNIX_EPOCH, 0)
                .is_empty()
        );
        assert_eq!(index.get(empty.identity), Some(&empty));
        assert_eq!(
            index.len(),
            6,
            "selecting inode hints never changes stored evidence"
        );
    }

    #[test]
    fn inode_replay_preserves_vetoes_events_and_failed_attempt_backoff() {
        let mut index = index();
        let roots = [PathBuf::from("/cache")];
        let mut empty = record(1);
        empty.path = PathBuf::from("/cache/target");
        empty.size_estimate_bytes = 0;
        index.upsert(empty.clone());
        let mut protected = record(2);
        protected.path = empty.path.join("held");
        protected.safety_state = CandidateSafetyState::ActiveReference;
        protected.score = None;
        index.upsert(protected.clone());
        assert!(
            index
                .ranked_inode_records_within(&roots, UNIX_EPOCH, 1)
                .is_empty()
        );
        protected.safety_state = CandidateSafetyState::Safe;
        index.upsert(protected);
        assert_eq!(
            index.ranked_inode_records_within(&roots, UNIX_EPOCH, 1),
            vec![empty.clone()]
        );

        index.record_failure(
            empty.identity,
            UNIX_EPOCH,
            Duration::from_secs(10),
            Duration::from_secs(10),
        );
        assert!(
            index
                .ranked_inode_records_within(&roots, UNIX_EPOCH + Duration::from_secs(9), 1)
                .is_empty()
        );
        assert_eq!(
            index.ranked_inode_records_within(&roots, UNIX_EPOCH + Duration::from_secs(10), 1)[0]
                .identity,
            empty.identity
        );
        index.invalidate_paths([empty.path.as_path()]);
        assert!(
            index
                .ranked_inode_records_within(&roots, UNIX_EPOCH + Duration::from_secs(11), 1)
                .is_empty()
        );
        index.upsert(empty);
        assert_eq!(
            index
                .ranked_inode_records_within(&roots, UNIX_EPOCH + Duration::from_secs(11), 1)
                .len(),
            1
        );
        index.mark_event_overflow();
        assert!(
            index
                .ranked_inode_records_within(&roots, UNIX_EPOCH + Duration::from_secs(11), 1)
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[test]
    fn inode_replay_renews_zero_byte_alias_bindings_inside_the_requested_scope() {
        use storage_ballast_helper::core::config::ScoringConfig;
        use storage_ballast_helper::scanner::patterns::ArtifactClassification;
        use storage_ballast_helper::scanner::scoring::{
            ActiveReferenceSummary, CandidateInput, ScoringEngine,
        };

        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().join("real");
        let path = parent.join("target");
        let alias = directory.path().join("alias");
        std::fs::create_dir_all(&path).unwrap();
        std::os::unix::fs::symlink(&parent, &alias).unwrap();
        let identity =
            storage_ballast_helper::scanner::walker::identity_for_path(&path, false).unwrap();
        // The public constructor captures the actual mtime/ctime and parent
        // binding. Only the persisted shortlist evidence below is synthetic;
        // the alias must pass the production native binding renewal.
        let input = CandidateInput {
            path: path.clone(),
            size_bytes: 0,
            age: Duration::ZERO,
            classification: ArtifactClassification::unknown(),
            signals: StructuralSignals::default(),
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let mut score =
            ScoringEngine::from_config(&ScoringConfig::default(), 0).score_candidate(&input, 0.0);
        score.identity = Some(identity);
        let mut current = CandidateIndexRecord::from_candidate_score(
            &score,
            None,
            StructuralSignals::default(),
            0,
        )
        .unwrap()
        .unwrap();
        current.size_estimate_bytes = 0;
        current.score = Some(0.9);
        current.safety_state = CandidateSafetyState::Safe;
        let mut index = index();
        index.upsert(current.clone());
        let mut alternate = current.clone();
        alternate.path = alias.join("target");
        index.upsert(alternate.clone());
        assert_eq!(
            index.ranked_inode_records_within(std::slice::from_ref(&parent), UNIX_EPOCH, 1),
            vec![current]
        );
        assert!(
            index
                .ranked_records_within(std::slice::from_ref(&parent), UNIX_EPOCH, 1)
                .is_empty()
        );

        index.invalidate_paths([alternate.path.join("new-output").as_path()]);
        assert!(
            index
                .ranked_inode_records_within(&[parent], UNIX_EPOCH, 1)
                .is_empty()
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};
    use storage_ballast_helper::scanner::merkle::MerkleScanIndex;
    use storage_ballast_helper::scanner::patterns::StructuralSignals;
    use storage_ballast_helper::scanner::walker::{EntryMetadata, FsEntryKind, WalkEntry};

    fn make_entry(path: &str, mtime_secs: u64) -> WalkEntry {
        WalkEntry {
            path: PathBuf::from(path),
            metadata: EntryMetadata {
                size_bytes: 100,
                content_size_bytes: 100,
                modified: SystemTime::UNIX_EPOCH + Duration::from_secs(mtime_secs),
                created: None,
                tree_last_modified: None,
                is_dir: false,
                inode: 0,
                device_id: 0,
                kind: FsEntryKind::File,
                permissions: 0,
            },
            depth: 1,
            structural_signals: StructuralSignals::default(),
            is_open: false,
            opaque_tree: None,
        }
    }

    #[test]
    fn incremental_scan_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let checkpoint = tmp.path().join("index.json");

        // 1. Initial scan (full).
        let mut index = MerkleScanIndex::new();
        let entries = vec![make_entry("/tmp/a", 100), make_entry("/tmp/b", 100)];

        // Simulate scanner loop logic.
        let mut changed = Vec::new();

        for entry in &entries {
            if !index.is_path_changed(&entry.path, entry) {
                continue;
            }
            changed.push(entry.clone());
        }

        // Initial run: everything changed.
        assert_eq!(changed.len(), 2);

        // Update index.
        if index.requires_full_scan() {
            index.build_from_entries(&changed, &[PathBuf::from("/tmp")]);
        } else {
            index.update_entries(&changed);
        }
        index.save_checkpoint(&checkpoint).unwrap();

        // 2. Second scan (incremental).
        let mut index = MerkleScanIndex::load_checkpoint(&checkpoint).unwrap();

        // Modify 'b'.
        let entries_2 = vec![
            make_entry("/tmp/a", 100), // Unchanged
            make_entry("/tmp/b", 200), // Changed mtime
        ];

        let mut changed = Vec::new();

        for entry in &entries_2 {
            if !index.is_path_changed(&entry.path, entry) {
                continue;
            }
            changed.push(entry.clone());
        }

        // Only 'b' should be changed.
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].path, PathBuf::from("/tmp/b"));

        index.update_entries(&changed);
        index.save_checkpoint(&checkpoint).unwrap();

        // 3. Third scan (removal).
        let mut index = MerkleScanIndex::load_checkpoint(&checkpoint).unwrap();
        let entries_3 = vec![
            make_entry("/tmp/a", 100),
            // 'b' removed
        ];

        let mut seen = HashSet::new();
        let mut changed = Vec::new();

        for entry in &entries_3 {
            seen.insert(entry.path.clone());
            if !index.is_path_changed(&entry.path, entry) {
                continue;
            }
            changed.push(entry.clone());
        }

        assert_eq!(changed.len(), 0);

        let removed: Vec<PathBuf> = index
            .tracked_paths()
            .into_iter()
            .filter(|p| !seen.contains(p))
            .collect();

        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0], PathBuf::from("/tmp/b"));

        index.remove_paths(&removed);
        assert_eq!(index.entry_count(), 1);
    }
}
