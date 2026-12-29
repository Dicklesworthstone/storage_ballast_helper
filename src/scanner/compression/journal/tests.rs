use super::*;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn fixture() -> (tempfile::TempDir, AuditSession, File, CompressionFileReport) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let path = root.join("cold.bin");
    fs::write(&path, b"abc").unwrap();
    let file = File::open(&path).unwrap();
    let mut report = CompressionFileReport::new(&path);
    report.logical_bytes = 3;
    report.physical_data_bytes_before = Some(4096);
    report.sha256_before = Some(ABC.into());
    let policy = CompressionPolicy {
        min_size_bytes: 1,
        max_bytes: 64,
        ..Default::default()
    };
    let session = AuditSession::new(root.join("compression-journal"), 2, &policy);
    (temp, session, file, report)
}

fn intent_only() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let (temp, mut session, file, mut report) = fixture();
    session.prepare(&mut report, &file).unwrap();
    let journal = session.path().unwrap().to_path_buf();
    drop(session);
    (temp, journal, report.path)
}

fn private_store(temp: &tempfile::TempDir) -> PathBuf {
    let directory = temp
        .path()
        .canonicalize()
        .unwrap()
        .join("compression-journal");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    directory
}

fn private_history(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
}

#[test]
fn constructing_and_finishing_an_unused_session_writes_nothing() {
    let (temp, mut session, _, _) = fixture();
    assert!(session.path().is_none());
    session.finish(0, 0).unwrap();
    assert!(!session.failed());
    assert!(!temp.path().join("compression-journal").exists());
}

#[test]
fn intent_is_readable_before_mutation_and_live_writer_cannot_be_recovered() {
    let (_temp, mut session, file, mut report) = fixture();
    session.prepare(&mut report, &file).unwrap();
    assert!(!report.mutation_attempted);
    let path = session.path().unwrap();
    let parsed = parse_records(&fs::read(path).unwrap()).unwrap();
    assert_eq!(parsed.operations.len(), 1);
    assert!(parsed.operations[0].1.is_none());
    assert_eq!(parsed.operations[0].0.sha256_before, ABC);
    assert_eq!(
        parsed.operations[0].0.operation_id,
        report.operation_id.as_deref().unwrap()
    );
    assert!(
        recover(path, 64, 30).is_err(),
        "an active run must not appear interrupted"
    );
    assert_eq!(fs::read(&report.path).unwrap(), b"abc");
}

#[test]
fn interrupted_intent_verifies_content_without_rewriting_or_claiming_reclaim() {
    let (_temp, journal, source) = intent_only();
    let before_journal = fs::read(&journal).unwrap();
    let before_source = fs::metadata(&source).unwrap();
    let report = recover(&journal, 64, 30).unwrap();
    assert!(!report.run_finished);
    assert_eq!(report.exit_code, 4);
    assert!(report.recorded_exit_code.is_none());
    assert_eq!(report.operations.len(), 1);
    assert!(report.operations[0].content_verified_now);
    assert!(report.operations[0].recorded_result.is_none());
    assert!(report.operations[0].detail.contains("remain unknown"));
    assert_eq!(fs::read(&journal).unwrap(), before_journal);
    assert_eq!(fs::read(&source).unwrap(), b"abc");
    let after = fs::metadata(&source).unwrap();
    assert_eq!(
        (after.ino(), after.len(), after.mtime(), after.mtime_nsec()),
        (
            before_source.ino(),
            before_source.len(),
            before_source.mtime(),
            before_source.mtime_nsec()
        )
    );
}

#[test]
fn completed_failure_is_durable_and_preserves_its_nonzero_exit_code() {
    let (_temp, mut session, file, mut item) = fixture();
    session.prepare(&mut item, &file).unwrap();
    item.outcome = "failed".into();
    item.detail = "new protection appeared before the first ioctl".into();
    session.complete(&item).unwrap();
    session.finish(2, 0).unwrap();
    let path = session.path().unwrap().to_path_buf();
    drop(session);
    let report = recover(&path, 64, 30).unwrap();
    assert!(report.run_finished);
    assert_eq!(report.recorded_exit_code, Some(2));
    assert_eq!(report.exit_code, 2);
    let operation = &report.operations[0];
    assert_eq!(operation.verification, "recorded_only");
    assert!(!operation.content_verified_now);
    assert!(
        !operation
            .recorded_result
            .as_ref()
            .unwrap()
            .mutation_attempted
    );
}

#[test]
fn a_torn_last_record_is_uncertain_but_a_malformed_complete_record_is_an_error() {
    let (_temp, journal, _) = intent_only();
    let prefix = fs::read(&journal).unwrap();
    let mut torn = prefix.clone();
    torn.extend_from_slice(b"{\"schema\":\"sbh.compression.journal.v1\",\xff");
    let parsed = parse_records(&torn).unwrap();
    assert!(parsed.truncated_tail);
    assert_eq!(parsed.operations.len(), 1);
    assert!(parsed.operations[0].1.is_none());
    torn.push(b'\n');
    assert!(parse_records(&torn).is_err());
    let mut blank = prefix;
    blank.push(b'\n');
    assert!(
        parse_records(&blank).is_err(),
        "complete blank lines must not disappear"
    );
}

#[test]
fn recovery_rejects_forged_sequences_run_ids_and_premature_success_footers() {
    let (_temp, journal, _) = intent_only();
    let text = fs::read_to_string(journal).unwrap();
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for (field, replacement) in [
        ("sequence", serde_json::json!(99)),
        ("run_id", serde_json::json!("another-run")),
        ("schema", serde_json::json!("sbh.compression.journal.v99")),
    ] {
        let mut changed = records.clone();
        changed[1][field] = replacement;
        let bytes = changed.iter().fold(String::new(), |mut out, record| {
            out.push_str(&record.to_string());
            out.push('\n');
            out
        });
        assert!(parse_records(bytes.as_bytes()).is_err(), "{field}");
    }
    let mut bytes = text.into_bytes();
    let footer = serde_json::json!({
        "schema": SCHEMA, "run_id": records[0]["run_id"], "sequence": 2,
        "at": "2026-10-14T00:00:00Z", "entry": {
            "kind": "run_finished", "exit_code": 0, "unvisited_files": 0
        }
    });
    bytes.extend_from_slice(format!("{footer}\n").as_bytes());
    assert!(
        parse_records(&bytes).is_err(),
        "an intent without an outcome is not success"
    );
}

#[test]
fn oversized_outcome_poisoning_leaves_the_original_intent_recoverable() {
    let (_temp, mut session, file, mut item) = fixture();
    session.prepare(&mut item, &file).unwrap();
    let path = session.path().unwrap().to_path_buf();
    let before = fs::read(&path).unwrap();
    item.outcome = "failed".into();
    item.detail = "x".repeat(MAX_RECORD_BYTES);
    assert!(session.complete(&item).is_err());
    assert!(session.failed());
    assert!(session.finish(2, 0).is_err());
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "check the record budget before writing"
    );
    drop(session);
    assert!(!recover(&path, 64, 30).unwrap().run_finished);
}

#[test]
fn refused_journal_creation_never_modifies_the_selected_file() {
    let (temp, _, file, mut item) = fixture();
    let occupied = temp.path().join("occupied");
    fs::write(&occupied, b"retain existing data").unwrap();
    let mut session = AuditSession::new(occupied.clone(), 1, &CompressionPolicy::default());
    assert!(session.prepare(&mut item, &file).is_err());
    assert!(session.failed());
    assert!(!item.mutation_attempted);
    assert_eq!(fs::read(&occupied).unwrap(), b"retain existing data");
    assert_eq!(fs::read(&item.path).unwrap(), b"abc");
}

#[test]
fn native_journal_creation_errors_publish_before_context_and_lock_cleanup() {
    use std::sync::{Arc, Mutex};

    use crate::scanner::compression::CompressionRecoveryIncident;
    use crate::scanner::compression::native_recovery::faults;

    for operation in [
        "journal_parent_open",
        "journal_directory_create",
        "journal_directory_sync",
        "journal_parent_sync",
    ] {
        for errno in [libc::ENOSPC, libc::EROFS] {
            let (temp, session, file, mut item) = fixture();
            let parent = temp.path().canonicalize().unwrap();
            let directory = parent.join("compression-journal");
            let failure_path = if operation.starts_with("journal_parent_") {
                parent.clone()
            } else {
                directory.clone()
            };
            let expected_device = if operation == "journal_parent_open" {
                None
            } else {
                Some(fs::metadata(&parent).unwrap().dev())
            };
            let incidents = Arc::new(Mutex::new(Vec::<CompressionRecoveryIncident>::new()));
            let published = Arc::clone(&incidents);
            let locked_directory = directory.clone();
            let late_failure = operation.ends_with("_sync");
            let mut session = session.with_recovery_observer(Some(Arc::new(move |incident| {
                if late_failure {
                    // Test-only native probe proves the callback precedes
                    // Writer/HeldLock unwinding, where the original errno
                    // would otherwise already have lost its causal ordering.
                    let other = File::open(&locked_directory).unwrap();
                    assert!(matches!(
                        other.try_lock(),
                        Err(std::fs::TryLockError::WouldBlock)
                    ));
                }
                published.lock().unwrap().push(incident.clone());
            })));
            let started = Instant::now();
            let error = faults::with_error(operation, &failure_path, errno, || {
                session.prepare(&mut item, &file)
            })
            .unwrap_err();
            assert!(session.failed());
            assert!(session.recovery().failed());
            assert!(session.path().is_none());
            assert!(item.operation_id.is_none());
            assert!(!item.mutation_attempted);
            if operation == "journal_parent_open" {
                assert!(
                    error
                        .to_string()
                        .contains("initialize the SBH state directory")
                );
                assert!(
                    error.raw_os_error().is_none(),
                    "context replaces the raw error"
                );
            } else {
                assert_eq!(error.raw_os_error(), Some(errno));
            }
            assert!(session.finish(2, 1).is_err());
            let incidents = incidents.lock().unwrap();
            assert_eq!(
                incidents.len(),
                1,
                "poisoned audit never republishes an old error"
            );
            assert_eq!(incidents[0].path, failure_path);
            assert_eq!(incidents[0].device_id, expected_device);
            assert_eq!(incidents[0].errno, errno);
            assert!(incidents[0].failed_at >= started);
            assert!(incidents[0].failed_at <= Instant::now());
            drop(incidents);
            if late_failure {
                let other = File::open(&directory).unwrap();
                other.try_lock().unwrap();
                let journal = fs::read_dir(&directory)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                let parsed = parse_records(&fs::read(journal).unwrap()).unwrap();
                assert!(parsed.operations.is_empty());
                assert!(parsed.footer.is_none());
            }
            assert_eq!(fs::read(&item.path).unwrap(), b"abc");
        }
    }
}

#[test]
fn native_outcome_failure_uses_the_journal_device_and_does_not_rearm_on_finish() {
    use std::sync::{Arc, Mutex};

    use crate::scanner::compression::CompressionRecoveryIncident;
    use crate::scanner::compression::native_recovery::faults;

    for operation in ["journal_write", "journal_sync"] {
        let (_temp, session, mut file, mut item) = fixture();
        // When available, keep the input on a different real filesystem from
        // the journal. Attribution must come from the failing pinned journal.
        let other_filesystem = tempfile::tempdir_in("/dev/shm").ok();
        if let Some(other) = &other_filesystem {
            let path = other.path().canonicalize().unwrap().join("cold.bin");
            fs::write(&path, b"abc").unwrap();
            file = File::open(&path).unwrap();
            item.path = path;
        }
        let incidents = Arc::new(Mutex::new(Vec::<CompressionRecoveryIncident>::new()));
        let published = Arc::clone(&incidents);
        let mut session = session.with_recovery_observer(Some(Arc::new(move |incident| {
            published.lock().unwrap().push(incident.clone());
        })));
        session.prepare(&mut item, &file).unwrap();
        let journal = session.path().unwrap().to_path_buf();
        let device = fs::metadata(&journal).unwrap().dev();
        let prefix = fs::read(&journal).unwrap();
        item.mutation_attempted = true;
        item.content_verified = true;
        item.sha256_after = Some(ABC.into());
        item.outcome = "compressed".into();
        let error = faults::with_error(operation, &journal, libc::ENOSPC, || {
            session.complete(&item)
        })
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
        assert!(session.failed());
        let incident = incidents.lock().unwrap()[0].clone();
        assert_eq!(incident.path, journal);
        assert_eq!(incident.device_id, Some(device));
        if file.metadata().unwrap().dev() != device {
            assert_ne!(incident.device_id, Some(file.metadata().unwrap().dev()));
        }
        assert!(session.finish(4, 0).is_err());
        assert!(session.complete(&item).is_err());
        assert_eq!(*incidents.lock().unwrap(), [incident]);
        let bytes = fs::read(&journal).unwrap();
        if operation == "journal_write" {
            assert_eq!(
                bytes, prefix,
                "failed append leaves the prepared intent intact"
            );
        }
        let parsed = parse_records(&bytes).unwrap();
        assert_eq!(parsed.operations.len(), 1);
        assert!(
            parsed.footer.is_none(),
            "failed durability cannot produce a success footer"
        );
        if operation == "journal_sync" {
            assert_eq!(
                parsed.operations[0].1.as_ref().unwrap().outcome,
                "compressed"
            );
        } else {
            assert!(parsed.operations[0].1.is_none());
        }
        assert_eq!(fs::read(&item.path).unwrap(), b"abc");
    }
}

#[test]
fn pinned_journal_admission_refuses_replacement_after_input_preflight() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::scanner::compression::CompressionJournalAdmission;
    use crate::scanner::walker::identity_for_path;

    for change in [
        "parent",
        "journal",
        "appeared",
        "parent-device",
        "journal-device",
        "missing",
    ] {
        let (temp, _, file, mut item) = fixture();
        let state = temp.path().canonicalize().unwrap().join("state");
        fs::create_dir(&state).unwrap();
        let journal = state.join("compression-journal");
        let existed = matches!(change, "journal" | "journal-device" | "missing");
        if existed {
            fs::create_dir(&journal).unwrap();
            fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mut expected = CompressionJournalAdmission {
            parent: identity_for_path(&state, false).unwrap(),
            directory: existed.then(|| identity_for_path(&journal, false).unwrap()),
        };
        // The daemon captured this evidence before hashing. These changes
        // occur afterward, so only the native writer's pinned checks can
        // prevent the old pass from changing its admitted dependency.
        match change {
            "parent" => {
                fs::rename(&state, temp.path().join("retained-state")).unwrap();
                fs::create_dir(&state).unwrap();
            }
            "journal" | "missing" => {
                fs::rename(&journal, state.join("retained-journal")).unwrap();
                if change == "journal" {
                    fs::create_dir(&journal).unwrap();
                    fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
            "appeared" => {
                fs::create_dir(&journal).unwrap();
                fs::set_permissions(&journal, fs::Permissions::from_mode(0o700)).unwrap();
            }
            "parent-device" => expected.parent.device_id ^= 1,
            "journal-device" => expected.directory.as_mut().unwrap().device_id ^= 1,
            _ => unreachable!(),
        }
        let stop = AtomicBool::new(false);
        let mut session = AuditSession::new(journal.clone(), 1, &CompressionPolicy::default())
            .with_journal_admission(Some(expected));
        let error = session
            .prepare_controlled(&mut item, &file, Some(&stop))
            .unwrap_err();
        if change == "missing" {
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        } else {
            assert_eq!(
                error.kind(),
                io::ErrorKind::Interrupted,
                "{change}: {error}"
            );
            assert!(stop.load(Ordering::Acquire));
        }
        assert!(session.failed());
        assert!(
            !session.recovery().failed(),
            "identity refusal is not a new filesystem incident"
        );
        assert!(session.path().is_none());
        assert!(item.operation_id.is_none());
        assert!(!item.mutation_attempted);
        if existed && change != "missing" || change == "appeared" {
            assert_eq!(fs::read_dir(&journal).unwrap().count(), 0);
        } else {
            assert!(
                !journal.exists(),
                "{change}: admission created an unexpected directory"
            );
        }
        assert_eq!(fs::read(&item.path).unwrap(), b"abc");
    }
}

#[test]
fn cancellation_during_pinned_journal_observation_prevents_the_next_creation() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::scanner::compression::CompressionJournalAdmission;
    use crate::scanner::compression::native_recovery::faults;
    use crate::scanner::walker::identity_for_path;

    for operation in ["journal_parent_metadata", "journal_directory_metadata"] {
        let (temp, session, file, mut item) = fixture();
        let parent = temp.path().canonicalize().unwrap();
        let journal = parent.join("compression-journal");
        let mut session = session.with_journal_admission(Some(CompressionJournalAdmission {
            parent: identity_for_path(&parent, false).unwrap(),
            directory: None,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let revoked = Arc::clone(&stop);
        let path = if operation == "journal_parent_metadata" {
            &parent
        } else {
            &journal
        };
        let error = faults::with_before(
            operation,
            path,
            move || {
                revoked.store(true, Ordering::Release);
            },
            || session.prepare_controlled(&mut item, &file, Some(&stop)),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(session.failed());
        assert!(session.path().is_none());
        assert!(!item.mutation_attempted);
        if operation == "journal_parent_metadata" {
            assert!(
                !journal.exists(),
                "cancelled parent must not create a journal directory"
            );
        } else {
            assert_eq!(
                fs::read_dir(&journal).unwrap().count(),
                0,
                "cancelled directory must not create a run file"
            );
        }
        assert_eq!(fs::read(&item.path).unwrap(), b"abc");
    }
}

#[test]
fn admitted_journal_finishes_started_work_after_cancellation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::scanner::compression::CompressionJournalAdmission;
    use crate::scanner::walker::identity_for_path;

    let (temp, session, file, mut item) = fixture();
    let mut session = session.with_journal_admission(Some(CompressionJournalAdmission {
        parent: identity_for_path(&temp.path().canonicalize().unwrap(), false).unwrap(),
        directory: None,
    }));
    let stop = AtomicBool::new(false);
    session
        .prepare_controlled(&mut item, &file, Some(&stop))
        .unwrap();
    stop.store(true, Ordering::Release);
    item.mutation_attempted = true;
    item.content_verified = true;
    item.sha256_after = Some(ABC.into());
    item.outcome = "partial".into();
    session.complete(&item).unwrap();
    session.finish(4, 0).unwrap();
    let parsed = parse_records(&fs::read(session.path().unwrap()).unwrap()).unwrap();
    assert_eq!(parsed.footer, Some((4, 0)));
    assert_eq!(parsed.operations[0].1.as_ref().unwrap().outcome, "partial");
    assert!(!session.failed());
    assert_eq!(fs::read(&item.path).unwrap(), b"abc");
}

#[test]
fn store_capacity_reserves_one_full_run_and_one_file_without_overflow() {
    use writer::{MAX_STORE_BYTES, MAX_STORE_FILES, require_store_capacity};

    assert!(
        require_store_capacity(MAX_STORE_FILES - 1, MAX_STORE_BYTES - MAX_JOURNAL_BYTES).is_ok()
    );
    assert!(
        require_store_capacity(MAX_STORE_FILES, 0)
            .unwrap_err()
            .to_string()
            .contains("4096-file")
    );
    for bytes in [MAX_STORE_BYTES - MAX_JOURNAL_BYTES + 1, u64::MAX] {
        assert!(
            require_store_capacity(0, bytes)
                .unwrap_err()
                .to_string()
                .contains("1 GiB")
        );
    }
}

#[test]
fn aggregate_limit_counts_sparse_history_before_creating_a_run() {
    for excess in [0, 1] {
        let (temp, mut session, file, mut item) = fixture();
        let directory = private_store(&temp);
        let path = directory.join("unfinished.jsonl");
        let mut previous = private_history(&path);
        let evidence = b"unfinished history must remain available";
        previous.write_all(evidence).unwrap();
        let size = writer::MAX_STORE_BYTES - MAX_JOURNAL_BYTES + excess;
        previous.set_len(size).unwrap();
        let identity = Identity::read(&previous).unwrap();

        let result = session.prepare(&mut item, &file);
        if excess == 0 {
            result.unwrap();
            assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        } else {
            assert!(result.unwrap_err().to_string().contains("1 GiB"));
            assert!(session.failed());
            assert!(session.path().is_none());
            assert!(item.operation_id.is_none());
            assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        }
        assert!(!item.mutation_attempted);
        assert_eq!(fs::read(&item.path).unwrap(), b"abc");
        assert_eq!(Identity::read(&previous).unwrap(), identity);
        let mut retained = vec![0; evidence.len()];
        previous.read_exact_at(&mut retained, 0).unwrap();
        assert_eq!(retained, evidence);
    }
}

/// The journal of one pass over one file, up to and including `last`.
fn history(outcome: &str, rewritten: bool, verified: bool, last: &str) -> Vec<u8> {
    let (_temp, mut session, file, mut item) = fixture();
    session.prepare(&mut item, &file).unwrap();
    if last != "intent" {
        item.outcome = outcome.into();
        item.mutation_attempted = rewritten;
        item.content_verified = verified;
        item.sha256_after = verified.then(|| ABC.into());
        session.complete(&item).unwrap();
    }
    if last == "footer" {
        session.finish(4, 1).unwrap();
    }
    fs::read(session.path().unwrap()).unwrap()
}

#[test]
fn a_full_store_gives_up_only_settled_runs_and_only_to_make_room() {
    let done = history("compressed", true, true, "footer");
    let refused = history("failed", false, false, "footer");
    let stopped = history("skipped", false, false, "footer");
    let interrupted = history("", false, false, "intent");
    let endless = history("compressed", true, true, "outcome");
    let unverified = history("partial", true, false, "footer");
    let mut torn = done.clone();
    torn.extend_from_slice(b"{\"schema\"");
    let notes = b"notes\n".to_vec();
    let full = Some(0);
    for (what, content, over, goes) in [
        ("finished at its time limit", &done, full, true),
        ("refused before any rewrite", &refused, full, true),
        ("stopped before any rewrite", &stopped, full, true),
        ("the store has room", &done, None, false),
        ("no room even without it", &done, Some(1 << 20), false),
        ("interrupted in a file", &interrupted, full, false),
        ("no end of run", &endless, full, false),
        ("contents not verified", &unverified, full, false),
        ("torn", &torn, full, false),
        ("not a journal", &notes, full, false),
    ] {
        let (temp, mut session, file, mut item) = fixture();
        let directory = private_store(&temp);
        // Uses up the budget, is older, and is no settled run.
        let filler = private_history(&directory.join("unfinished.jsonl"));
        if let Some(over) = over {
            filler
                .set_len(writer::MAX_STORE_BYTES - MAX_JOURNAL_BYTES + over)
                .unwrap();
        }
        filler.set_modified(std::time::UNIX_EPOCH).unwrap();
        let path = directory.join("run.jsonl");
        let mut run = private_history(&path);
        run.write_all(content).unwrap();

        let result = session.prepare(&mut item, &file);
        assert_eq!(result.is_ok(), goes || over.is_none(), "{what}: {result:?}");
        assert_eq!(path.exists(), !goes, "{what}");
        assert!(directory.join("unfinished.jsonl").exists(), "{what}");
        if path.exists() {
            assert_eq!(&fs::read(&path).unwrap(), content, "{what}");
        }
    }
}

#[test]
fn a_store_at_its_file_limit_gives_up_one_run_the_oldest_settled() {
    let (temp, mut session, file, mut item) = fixture();
    let directory = private_store(&temp);
    let done = history("compressed", true, true, "footer");
    let day = |days: u64| std::time::UNIX_EPOCH + Duration::from_hours(24 * days);
    for (name, days) in [("newer", 2), ("older", 1)] {
        let mut run = private_history(&directory.join(name));
        run.write_all(&done).unwrap();
        run.set_modified(day(days)).unwrap();
    }
    for index in 2..writer::MAX_STORE_FILES {
        let mut note = private_history(&directory.join(format!("note-{index}")));
        note.write_all(b"notes\n").unwrap();
        note.set_modified(day(0)).unwrap();
    }
    session.prepare(&mut item, &file).unwrap();
    assert!(!directory.join("older").exists());
    assert!(directory.join("newer").exists());
    assert_eq!(
        fs::read_dir(&directory).unwrap().count(),
        writer::MAX_STORE_FILES
    );
}

/// The daemon stops a pass between intent and first range when pressure
/// turns Red or it shuts down. Its journal was refused as malformed.
#[test]
fn a_run_stopped_before_its_first_range_stays_readable() {
    let run = parse_records(&history("skipped", false, false, "footer")).unwrap();
    assert!(run.settled());
    assert_eq!(run.operations[0].1.as_ref().unwrap().outcome, "skipped");
    assert!(parse_records(&history("skipped", true, false, "footer")).is_err());
}

#[test]
fn an_active_store_reservation_refuses_a_second_writer_without_creating_a_file() {
    let (temp, mut first, file, mut item) = fixture();
    first.prepare(&mut item, &file).unwrap();
    let path = first.path().unwrap().to_path_buf();
    let history = fs::read(&path).unwrap();
    let directory = path.parent().unwrap();
    let mut second = AuditSession::new(directory.to_path_buf(), 1, &CompressionPolicy::default());
    let mut other = item.clone();
    other.operation_id = None;
    let error = second.prepare(&mut other, &file).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(error.to_string().contains("live writer"));
    assert!(second.failed());
    assert!(other.operation_id.is_none());
    assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
    assert_eq!(fs::read(&path).unwrap(), history);
    assert_eq!(fs::read(temp.path().join("cold.bin")).unwrap(), b"abc");
}

#[test]
fn a_live_legacy_file_lock_refuses_admission_and_constructor_failure_releases_the_store() {
    let (temp, mut first, file, mut item) = fixture();
    let directory = private_store(&temp);
    let path = directory.join("older-writer.jsonl");
    let mut older = private_history(&path);
    older.write_all(b"legacy writer still running").unwrap();
    older.lock().unwrap();
    let error = first.prepare(&mut item, &file).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(error.to_string().contains("live writer"));
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
    assert!(item.operation_id.is_none());
    older.unlock().unwrap();

    let mut second = AuditSession::new(directory, 1, &CompressionPolicy::default());
    second.prepare(&mut item, &file).unwrap();
    assert_eq!(fs::read(path).unwrap(), b"legacy writer still running");
    assert_eq!(fs::read(&item.path).unwrap(), b"abc");
}

#[test]
fn uncertain_store_entries_are_never_followed_repaired_or_removed() {
    for kind in ["symlink", "fifo", "directory", "public", "hardlink"] {
        let (temp, mut session, file, mut item) = fixture();
        let directory = private_store(&temp);
        let entry = directory.join("unexpected");
        let outside = temp.path().join("precious");
        fs::write(&outside, b"keep unrelated data").unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
        match kind {
            "symlink" => std::os::unix::fs::symlink(&outside, &entry).unwrap(),
            "fifo" => nix::unistd::mkfifo(&entry, nix::sys::stat::Mode::S_IRUSR).unwrap(),
            "directory" => fs::create_dir(&entry).unwrap(),
            "public" => {
                private_history(&entry);
                fs::set_permissions(&entry, fs::Permissions::from_mode(0o644)).unwrap();
            }
            "hardlink" => fs::hard_link(&outside, &entry).unwrap(),
            _ => unreachable!(),
        }
        let before = fs::symlink_metadata(&entry).unwrap();
        assert!(session.prepare(&mut item, &file).is_err(), "{kind}");
        assert!(session.failed());
        assert!(item.operation_id.is_none());
        assert!(!item.mutation_attempted);
        let after = fs::symlink_metadata(&entry).unwrap();
        assert_eq!(
            (
                after.dev(),
                after.ino(),
                after.mode(),
                after.nlink(),
                after.len()
            ),
            (
                before.dev(),
                before.ino(),
                before.mode(),
                before.nlink(),
                before.len()
            ),
            "{kind} must remain untouched"
        );
        assert_eq!(fs::read_dir(directory).unwrap().count(), 1);
        assert_eq!(fs::read(outside).unwrap(), b"keep unrelated data");
        assert_eq!(fs::read(&item.path).unwrap(), b"abc");
    }
}

#[test]
fn journal_permissions_are_private_and_are_never_repaired_by_widening() {
    let (temp, mut session, file, mut item) = fixture();
    let directory = temp.path().join("compression-journal");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(session.prepare(&mut item, &file).is_err());
    assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o755);
    assert!(fs::read_dir(&directory).unwrap().next().is_none());
    let (_temp, journal, _) = intent_only();
    assert_eq!(fs::metadata(&journal).unwrap().mode() & 0o077, 0);
    fs::set_permissions(&journal, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(recover(&journal, 64, 30).is_err());
}

#[test]
fn symlinked_and_multi_link_journals_are_not_recovery_authority() {
    let (temp, journal, _) = intent_only();
    let alias = temp.path().join("alias");
    std::os::unix::fs::symlink(&journal, &alias).unwrap();
    assert!(recover(&alias, 64, 30).is_err());
    fs::hard_link(&journal, temp.path().join("hardlink")).unwrap();
    assert!(recover(&journal, 64, 30).is_err());
}

#[test]
fn changed_bytes_are_detected_even_if_size_and_mtime_were_restored() {
    let (_temp, journal, source) = intent_only();
    let mtime = filetime::FileTime::from_last_modification_time(&fs::metadata(&source).unwrap());
    fs::write(&source, b"xyz").unwrap();
    filetime::set_file_mtime(&source, mtime).unwrap();
    let report = recover(&journal, 64, 30).unwrap();
    assert_eq!(report.operations[0].verification, "content_mismatch");
    assert!(!report.operations[0].content_verified_now);
    assert_eq!(report.exit_code, 4);
    assert_eq!(
        fs::read(source).unwrap(),
        b"xyz",
        "recovery must not repair or replace data"
    );
}

#[test]
fn recovery_budget_exhaustion_is_not_success_or_replay() {
    let (_temp, journal, source) = intent_only();
    let report = recover(&journal, 1, 30).unwrap();
    assert_eq!(report.operations[0].verification, "budget_exhausted");
    assert!(!report.operations[0].content_verified_now);
    assert_eq!(report.exit_code, 4);
    assert_eq!(fs::read(source).unwrap(), b"abc");
    assert!(recover(&journal, 0, 30).is_err());
    assert!(recover(&journal, 64, 0).is_err());
}

#[test]
fn journal_read_budget_is_checked_before_reading_the_payload() {
    let (_temp, journal, _) = intent_only();
    OpenOptions::new()
        .write(true)
        .open(&journal)
        .unwrap()
        .set_len(MAX_JOURNAL_BYTES + 1)
        .unwrap();
    let error = recover(&journal, 64, 30).unwrap_err();
    assert!(error.to_string().contains("32 MiB"));
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "APFS refuses file names that are not UTF-8 (EILSEQ)"
)]
fn native_path_bytes_survive_intent_storage_and_recovery() {
    use std::os::unix::ffi::OsStringExt;
    let (temp, mut session, file, mut item) = fixture();
    let native = temp
        .path()
        .canonicalize()
        .unwrap()
        .join(std::ffi::OsString::from_vec(b"cold-\xff.bin".to_vec()));
    fs::rename(&item.path, &native).unwrap();
    item.path = native.clone();
    session.prepare(&mut item, &file).unwrap();
    let journal = session.path().unwrap().to_path_buf();
    drop(session);
    let parsed = parse_records(&fs::read(&journal).unwrap()).unwrap();
    assert_eq!(
        decode_path(&parsed.operations[0].0.path_hex).unwrap(),
        native
    );
    let recovered = recover(&journal, 64, 30).unwrap();
    assert!(recovered.operations[0].content_verified_now);
    assert!(serde_json::to_value(recovered).is_ok());
}

#[test]
fn native_path_decoding_refuses_nul_relative_traversal_and_invalid_hex() {
    for value in [
        "",
        "00",
        "ffg0",
        "2f746d702f00",
        "72656c6174697665",
        "2f746d702f2e2e2f66696c65",
    ] {
        assert!(decode_path(value).is_err(), "{value}");
    }
}

#[test]
fn appending_a_torn_outcome_does_not_erase_the_prepared_intent() {
    let (_temp, journal, _) = intent_only();
    let mut file = OpenOptions::new().append(true).open(&journal).unwrap();
    file.write_all(b"{\"entry\":{\"kind\":\"file_finished\"")
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    let report = recover(&journal, 64, 30).unwrap();
    assert!(report.truncated_tail);
    assert!(!report.run_finished);
    assert_eq!(report.exit_code, 4);
    assert!(report.operations[0].content_verified_now);
    assert!(report.operations[0].recorded_result.is_none());
}

#[test]
fn recovery_waits_out_a_briefly_held_writer_lock_but_refuses_a_running_pass() {
    let (_temp, journal, _) = intent_only();
    // The writer's descriptor held by a child that has not exec'd yet: released
    // shortly after the pass ended.
    let child_copy = File::open(&journal).unwrap();
    child_copy.lock().unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(child_copy);
    });
    assert!(!recover(&journal, 64, 30).unwrap().run_finished);
    release.join().unwrap();

    // A pass that is still running keeps the lock: recovery refuses within its
    // own deadline and says why.
    let running = File::open(&journal).unwrap();
    running.lock().unwrap();
    let started = Instant::now();
    let error = recover(&journal, 64, 1).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(error.to_string().contains("still running"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_copied_writer_descriptor_does_not_make_a_finished_pass_look_live() {
    let (_temp, mut session, file, mut item) = fixture();
    session.prepare(&mut item, &file).unwrap();
    let path = session.path().unwrap().to_path_buf();
    let child_copy = session.journal_descriptor_copy().unwrap();
    let directory_copy = session.directory_descriptor_copy().unwrap();
    drop(session);
    let started = Instant::now();
    assert!(!recover(&path, 64, 30).unwrap().run_finished);
    assert!(started.elapsed() < LIVE_LOCK_PATIENCE);
    let mut next = AuditSession::new(
        path.parent().unwrap().to_path_buf(),
        1,
        &CompressionPolicy::default(),
    );
    item.operation_id = None;
    next.prepare(&mut item, &file).unwrap();
    drop(directory_copy);
    drop(child_copy);
}
