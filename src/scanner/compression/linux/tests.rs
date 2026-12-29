use super::*;
use crate::platform::pal::MockPlatform;

#[test]
fn incomplete_process_evidence_never_admits_compression() {
    let path = Path::new("/tmp/cold-input");
    let check =
        |platform: MockPlatform| check_processes(path, -1, &mut { INSPECTION_RETRIES }, &platform);
    assert!(check(MockPlatform::healthy()).is_ok());
    assert!(check(MockPlatform::healthy().with_open_files_complete(false)).is_err());
    assert!(check(MockPlatform::healthy().with_executables_complete(false)).is_err());
}

/// A child process of another test shares every open file, also one closed
/// here since, until it starts its program.
fn wait_until_alone(file: &File) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sbh_btrfs::is_only_user(file).unwrap() {
        assert!(Instant::now() < deadline, "somebody keeps the file open");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The kernel's answer for the one file decides. Walking every process only
/// finds out who it is, and what it misses still counts.
#[test]
fn a_file_nobody_else_has_open_is_cleared_without_a_walk_and_no_other_is() {
    let temp = crate::tempdir_outside_git();
    let path = temp.path().canonicalize().unwrap().join("cold.bin");
    fs::write(&path, b"unchanged contents").unwrap();
    let file = File::open(&path).unwrap();
    let check = |platform: &MockPlatform| {
        check_active(&path, &file, &mut BuildDirectories::default(), platform)
            .map_err(|error| error.to_string())
    };
    let blind = MockPlatform::healthy().with_open_files_complete(false);
    let healthy = MockPlatform::healthy();

    wait_until_alone(&file);
    assert_eq!(check(&blind), Ok(()), "the walk was not needed");
    let same_description = file.try_clone().unwrap();
    assert_eq!(check(&blind), Ok(()), "the pass's own descriptor");
    drop(same_description);

    let reader = File::open(&path).unwrap();
    assert_eq!(
        check(&blind).unwrap_err(),
        "open-file inspection was incomplete"
    );
    assert_eq!(
        check(&healthy).unwrap_err(),
        "file is in use, but not by a process sbh can see"
    );
    drop(reader);
    wait_until_alone(&file);
    assert_eq!(check(&blind), Ok(()));
}

#[test]
fn without_an_answer_from_the_kernel_the_walk_decides() {
    // Only regular files have leases.
    let file = File::open("/dev/null").unwrap();
    assert!(sbh_btrfs::is_only_user(&file).is_err());
    let check = |platform: &MockPlatform| {
        let builds = &mut BuildDirectories::default();
        check_active(Path::new("/tmp/cold-input"), &file, builds, platform)
    };
    assert!(check(&MockPlatform::healthy()).is_ok());
    assert!(check(&MockPlatform::healthy().with_open_files_complete(false)).is_err());
}

#[test]
fn build_directories_are_asked_for_once_per_interval_and_apply_to_every_file() {
    let answer = |build: &str, complete: bool| {
        MockPlatform::healthy().with_build_directories(vec![(7, PathBuf::from(build))], complete)
    };
    let mut builds = BuildDirectories::default();
    let mut check = |path: &str, platform: &MockPlatform| {
        builds
            .check(Path::new(path), &mut 0, platform)
            .map_err(|error| error.to_string())
    };
    let in_build = Err("file is inside an active build directory".to_string());
    let incomplete = Err("active build-directory inspection was incomplete".to_string());

    // An incomplete answer refuses every file and is not kept for the next.
    let partly = answer("/build/a", false);
    assert_eq!(check("/build/a/cold.bin", &partly), in_build);
    assert_eq!(check("/build/b/cold.bin", &partly), incomplete);
    assert_eq!(check("/build/b/cold.bin", &partly), incomplete);

    // A complete one is kept, also when it refuses the file that asked.
    let complete = answer("/build/a", true);
    assert_eq!(check("/build/a/cold.bin", &complete), in_build);
    let later = answer("/build/b", true);
    assert_eq!(check("/build/b/cold.bin", &later), Ok(()));
    assert_eq!(check("/build/a/cold.bin", &later), in_build);
    assert_eq!(check("/build/ab/cold.bin", &later), Ok(()));

    let (asked, _) = builds.0.as_mut().unwrap();
    *asked = asked.checked_sub(ACTIVE_RECHECK_INTERVAL).unwrap();
    let error = builds.check(Path::new("/build/b/cold.bin"), &mut 0, &later);
    assert!(error.is_err(), "asked again after the interval");
}

/// Answers each query of one check in turn; `Clear` once the list runs out.
fn inspect(answers: Vec<Inspection>) -> (io::Result<()>, u32, u32) {
    let mut answers = answers.into_iter();
    let mut queries = 0;
    let mut retries = INSPECTION_RETRIES;
    let result = inspect_until_complete(&mut retries, || {
        queries += 1;
        answers.next().unwrap_or(Inspection::Clear)
    });
    (result, queries, INSPECTION_RETRIES - retries)
}

#[test]
fn a_process_missed_in_passing_is_looked_for_again() {
    let missed = |pid: i32| Inspection::Unproven(format!("pid {pid} could not be inspected"));

    let (result, queries, spent) = inspect(vec![missed(7), missed(9)]);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!((queries, spent), (3, 2));

    // The retry finds the file in use: that refuses it, whatever else was seen.
    let (result, queries, _) = inspect(vec![missed(7), Inspection::InUse("in use".into())]);
    assert_eq!(result.unwrap_err().to_string(), "in use");
    assert_eq!(queries, 2);
}

#[test]
fn a_process_that_stays_unreadable_refuses_the_file() {
    let missed = |pid: i32| Inspection::Unproven(format!("pid {pid} could not be inspected"));

    let (result, queries, _) = inspect(vec![missed(1), missed(1)]);
    assert_eq!(
        result.unwrap_err().to_string(),
        "pid 1 could not be inspected"
    );
    assert_eq!(queries, 2);

    // Neither endless churn nor an unexplained gap is ever taken for absence.
    let limit = i32::try_from(INSPECTION_RETRIES).unwrap() + 1;
    for answers in [
        (0..limit).map(missed).collect::<Vec<_>>(),
        (0..limit)
            .map(|_| Inspection::Incomplete("unexplained".into()))
            .collect(),
    ] {
        let (result, queries, spent) = inspect(answers);
        assert!(result.is_err());
        assert_eq!(
            (queries, spent),
            (INSPECTION_RETRIES + 1, INSPECTION_RETRIES)
        );
    }
}

#[test]
fn newly_mapped_files_are_refused_even_when_cached_evidence_is_empty() {
    use crate::core::errors::Result;
    use crate::platform::pal::{FsStats, MemoryInfo, MountPoint, PlatformPaths, ServiceManager};
    use crate::platform::types::{ExecutablesResult, MappedRegion, OpenFilesResult};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct NewMapping {
        fresh_queries: AtomicUsize,
    }

    impl Platform for NewMapping {
        fn fs_stats(&self, path: &Path) -> Result<FsStats> {
            MockPlatform::healthy().fs_stats(path)
        }
        fn mount_points(&self) -> Result<Vec<MountPoint>> {
            Ok(Vec::new())
        }
        fn is_ram_backed(&self, _: &Path) -> Result<bool> {
            Ok(false)
        }
        fn default_paths(&self) -> PlatformPaths {
            PlatformPaths::default()
        }
        fn memory_info(&self) -> Result<MemoryInfo> {
            MockPlatform::healthy().memory_info()
        }
        fn service_manager(&self) -> Box<dyn ServiceManager> {
            panic!("activity checks must not control services")
        }
        fn open_files_under(&self, _: &Path) -> Result<OpenFilesResult> {
            Ok(OpenFilesResult::complete(Vec::new()))
        }
        fn executables_under(&self, _: &Path) -> Result<ExecutablesResult> {
            Ok(ExecutablesResult::complete(Vec::new()))
        }
        fn build_directories_in_use_checked(&self) -> (Vec<(i32, PathBuf)>, bool) {
            (Vec::new(), true)
        }
        fn mmap_regions_under(&self, _: &Path) -> Result<Vec<MappedRegion>> {
            // The reader mapped the file after this cached empty observation.
            Ok(Vec::new())
        }
        fn mmap_regions_under_fresh(&self, path: &Path) -> Result<Vec<MappedRegion>> {
            if self.fresh_queries.fetch_add(1, Ordering::Relaxed) == 0 {
                return Ok(Vec::new());
            }
            Ok(vec![MappedRegion {
                pid: 424_242,
                path: path.to_path_buf(),
                start_address: Some(0x1000),
                end_address: Some(0x2000),
                protection: Some("r--".into()),
            }])
        }
    }

    let platform = NewMapping::default();
    let path = Path::new("/tmp/newly-mapped-input");
    let check = || check_processes(path, -1, &mut { INSPECTION_RETRIES }, &platform);
    assert!(check().is_ok());
    assert!(platform.mmap_regions_under(path).unwrap().is_empty());
    let error = check().unwrap_err();
    assert!(error.to_string().contains("active memory mappings"));
    assert_eq!(platform.fresh_queries.load(Ordering::Relaxed), 2);
}

#[test]
fn fresh_marker_checks_do_not_reuse_negative_preflight_caches() {
    let temp = crate::tempdir_outside_git();
    let file = temp.path().join("cold.bin");
    fs::write(&file, b"unchanged contents").unwrap();
    let config = Config::default();
    let platform = MockPlatform::healthy();
    assert!(check_protection(&file, &config, &platform).is_ok());
    fs::write(temp.path().join(".sbh-protect"), b"").unwrap();
    assert!(check_protection(&file, &config, &platform).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"unchanged contents");
}

#[test]
fn configured_parent_protection_is_a_hard_veto_for_explicit_files() {
    let temp = crate::tempdir_outside_git();
    let file = temp.path().join("cold.bin");
    fs::write(&file, b"protected").unwrap();
    let mut config = Config::default();
    config
        .scanner
        .protected_paths
        .push(temp.path().to_string_lossy().into_owned());
    assert!(check_protection(&file, &config, &MockPlatform::healthy()).is_err());
}

#[test]
fn pinned_descriptor_refuses_replaced_or_symlinked_paths() {
    let temp = crate::tempdir_outside_git();
    let path = temp.path().join("cold.bin");
    fs::write(&path, b"original").unwrap();
    let file = File::open(&path).unwrap();
    let stamp = FileStamp::read(&file).unwrap();
    assert!(verify_path(&path, &file, stamp).is_ok());
    let retained = temp.path().join("retained.bin");
    fs::rename(&path, &retained).unwrap();
    std::os::unix::fs::symlink(&retained, &path).unwrap();
    assert!(verify_path(&path, &file, stamp).is_err());
    assert_eq!(fs::read(&retained).unwrap(), b"original");
}

#[test]
fn preflight_hash_is_exact_and_short_reads_or_deadlines_are_not_success() {
    let temp = crate::tempdir_outside_git();
    let path = temp.path().join("cold.bin");
    fs::write(&path, b"abc").unwrap();
    let file = File::open(path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    assert_eq!(
        digest(&file, 3, deadline).unwrap(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert!(digest(&file, 4, deadline).is_err());
    assert_eq!(
        digest(&file, 3, Instant::now()).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
fn insufficient_headroom_never_overflows_into_admission() {
    let temp = crate::tempdir_outside_git();
    let path = temp.path().join("cold.bin");
    fs::write(&path, b"abc").unwrap();
    let file = File::open(path).unwrap();
    assert!(check_headroom(&file, u64::MAX).is_err());
}

#[test]
fn only_the_exact_inspection_descriptor_is_exempt_from_open_file_vetoes() {
    let pid = i32::try_from(std::process::id()).unwrap();
    assert!(!foreign_reference(pid, Some(42), 42));
    assert!(foreign_reference(pid, Some(1), 42));
    assert!(foreign_reference(pid, None, 42));
    assert!(foreign_reference(-1, Some(42), 42));
    assert!(foreign_reference(pid.saturating_add(1), Some(42), 42));
}

#[test]
fn git_packfile_preview_and_apply_stop_before_hashing_or_journaling() {
    use crate::platform::pal::{FsStats, MountPoint, PlatformPaths};
    use std::collections::HashMap;

    let temp = crate::tempdir_outside_git();
    let root = temp.path().canonicalize().unwrap();
    let path = root.join("repo/.git/objects/pack/old.pack");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"repository payload must stay untouched").unwrap();
    filetime::set_file_mtime(&path, filetime::FileTime::from_unix_time(1, 0)).unwrap();
    let stats = FsStats {
        total_bytes: 16 * 1024 * 1024 * 1024,
        free_bytes: 8 * 1024 * 1024 * 1024,
        available_bytes: 8 * 1024 * 1024 * 1024,
        fs_type: "btrfs".into(),
        mount_point: root.clone(),
        is_readonly: false,
    };
    // Advertise Btrfs to reach real application admission on any test FS.
    // The expected Git refusal precedes all Btrfs ioctls, not a mock mutation.
    let platform = MockPlatform::new(
        vec![MountPoint {
            path: root.clone(),
            device: "fixture".into(),
            fs_type: "btrfs".into(),
            is_ram_backed: false,
        }],
        HashMap::from([(root.clone(), stats)]),
        MockPlatform::healthy().memory_info().unwrap(),
        PlatformPaths::default(),
    );
    let policy = CompressionPolicy {
        min_size_bytes: 1,
        min_age_secs: 3600,
        max_bytes: 1024,
        ..Default::default()
    };
    for apply in [false, true] {
        let mut item = CompressionFileReport::new(&path);
        let mut audit = AuditSession::new(root.join("journal"), 1, &policy);
        let mut bytes = 0;
        let mut identities = BTreeSet::new();
        let error = process_file(
            &path,
            None,
            &mut item,
            &policy,
            CompressionMode {
                apply,
                allow_zstd_feature: true,
                acknowledgement: crate::scanner::compression::ConcurrencyAcknowledgement::Quiescent,
            },
            &Config::default(),
            &platform,
            &PassControl {
                deadline: Instant::now() + Duration::from_secs(30),
                stop: None,
            },
            &mut bytes,
            &mut identities,
            &mut BuildDirectories::default(),
            &mut audit,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("Git repository"));
        assert!(!item.mutation_attempted);
        assert!(item.sha256_before.is_none());
        assert!(item.operation_id.is_none());
        assert!(audit.path().is_none());
        assert_eq!(bytes, 0);
        assert!(identities.is_empty());
        assert!(!root.join("journal").exists());
        assert_eq!(
            fs::read(&path).unwrap(),
            b"repository payload must stay untouched"
        );
    }
}

#[test]
fn per_chunk_protection_detects_a_new_gitfile_without_reusing_admission() {
    let temp = crate::tempdir_outside_git();
    let root = temp.path().canonicalize().unwrap();
    let path = root.join("cold.bin");
    fs::write(&path, b"not rewritten").unwrap();
    let config = Config::default();
    let platform = MockPlatform::healthy();
    assert!(check_protection(&path, &config, &platform).is_ok());
    fs::write(root.join(".git"), b"gitdir: /not-followed\n").unwrap();
    let error = check_protection(&path, &config, &platform).unwrap_err();
    assert!(error.to_string().contains("Git repository"));
    assert_eq!(fs::read(&path).unwrap(), b"not rewritten");
}

#[test]
fn a_stop_ends_a_started_file_between_chunks_but_the_deadline_does_not() {
    let stop = AtomicBool::new(false);
    let control = PassControl {
        deadline: Instant::now().checked_sub(Duration::from_secs(1)).unwrap(),
        stop: Some(&stop),
    };
    // Past the pass deadline no file starts, but a started one goes on.
    assert_eq!(control.admit().unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert!(control.check_stop().is_ok());
    stop.store(true, Ordering::Release);
    assert_eq!(
        control.check_stop().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(
        control.admit().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let unstoppable = PassControl {
        deadline: Instant::now() + Duration::from_secs(30),
        stop: None,
    };
    assert!(unstoppable.admit().is_ok());
}

#[test]
fn a_revocation_or_expiry_during_chunk_preparation_prevents_the_first_rewrite() {
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::AtomicU64;
    use std::sync::mpsc;

    for (case, expected) in [
        ("revoked", Some(io::ErrorKind::Interrupted)),
        ("expired", Some(io::ErrorKind::TimedOut)),
        ("unchanged", None),
    ] {
        let temp = crate::tempdir_outside_git();
        let path = temp.path().canonicalize().unwrap().join("cold.bin");
        fs::write(&path, b"original contents").unwrap();
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        wait_until_alone(&file);
        let stop = AtomicBool::new(false);
        let elapsed = AtomicU64::new(0);
        let started = Instant::now();
        let control = PassControl {
            // A started file owns its file allowance; an expired pass clock
            // must not stop the unchanged positive control.
            deadline: started,
            stop: Some(&stop),
        };
        let (entered, probe_started) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (result, mutations) = std::thread::scope(|scope| {
            let file = &file;
            let path = &path;
            let elapsed = &elapsed;
            let worker = scope.spawn(move || {
                let mut mutations = 0;
                let result = apply_chunk(
                    &control,
                    started + Duration::from_secs(10),
                    || {
                        // This is the same preparation/mutation boundary used
                        // by process_file. Real descriptor checks surround a
                        // controlled preparation pause; the test
                        // does not require a writable Btrfs filesystem.
                        let stamp = FileStamp::read(file)?;
                        let builds = &mut BuildDirectories::default();
                        check_active(path, file, builds, &MockPlatform::healthy())?;
                        entered.send(()).unwrap();
                        resume.recv_timeout(Duration::from_secs(5)).unwrap();
                        verify_path(path, file, stamp)?;
                        Ok(vec![(0, 4), (4, 4)])
                    },
                    |offset, length| {
                        assert_eq!(length, 4);
                        mutations += 1;
                        file.write_all_at(b"DONE", offset)
                    },
                    || started + Duration::from_secs(elapsed.load(Ordering::Acquire)),
                );
                (result, mutations)
            });
            probe_started.recv_timeout(Duration::from_secs(5)).unwrap();
            match case {
                "revoked" => stop.store(true, Ordering::Release),
                "expired" => elapsed.store(10, Ordering::Release),
                _ => {}
            }
            release.send(()).unwrap();
            worker.join().unwrap()
        });
        if let Some(kind) = expected {
            assert_eq!(result.unwrap_err().kind(), kind, "{case}");
            assert_eq!(mutations, 0, "{case}");
            assert_eq!(fs::read(&path).unwrap(), b"original contents", "{case}");
        } else {
            result.unwrap();
            assert_eq!(mutations, 2);
            assert_eq!(fs::read(&path).unwrap(), b"DONEDONE contents");
        }
    }
}

#[test]
fn each_native_range_renews_revocation_and_the_started_files_deadline() {
    use std::cell::Cell;
    use std::os::unix::fs::FileExt;

    for (case, expected) in [
        ("revoked", Some(io::ErrorKind::Interrupted)),
        ("expired", Some(io::ErrorKind::TimedOut)),
        ("unchanged", None),
    ] {
        let temp = crate::tempdir_outside_git();
        let path = temp.path().join("cold.bin");
        fs::write(&path, b"original contents").unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let elapsed = Cell::new(0);
        let control = PassControl {
            deadline: started,
            stop: Some(&stop),
        };
        let mut mutations = 0;
        let result = apply_chunk(
            &control,
            started + Duration::from_secs(10),
            || Ok(vec![(0, 4), (4, 4)]),
            |offset, length| {
                assert_eq!(length, 4);
                file.write_all_at(b"DONE", offset)?;
                mutations += 1;
                // A single logical chunk can contain several raw extents.
                // Finishing the first one grants no permission for the next.
                match case {
                    "revoked" => stop.store(true, Ordering::Release),
                    "expired" => elapsed.set(10),
                    _ => {}
                }
                Ok(())
            },
            || started + Duration::from_secs(elapsed.get()),
        );
        if let Some(kind) = expected {
            assert_eq!(result.unwrap_err().kind(), kind, "{case}");
            assert_eq!(mutations, 1, "{case}");
            assert_eq!(fs::read(&path).unwrap(), b"DONEinal contents", "{case}");
        } else {
            result.unwrap();
            assert_eq!(mutations, 2);
            assert_eq!(fs::read(&path).unwrap(), b"DONEDONE contents");
        }
    }
}

#[test]
fn a_refused_or_failed_chunk_never_reaches_a_later_range() {
    let stop = AtomicBool::new(true);
    let control = PassControl {
        deadline: Instant::now() + Duration::from_secs(30),
        stop: Some(&stop),
    };
    let error = apply_chunk(
        &control,
        control.deadline,
        || panic!("revoked work must not start native preparation"),
        |_, _| panic!("revoked work must not reach the rewrite"),
        Instant::now,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);

    stop.store(false, Ordering::Release);
    let error = apply_chunk(
        &control,
        control.deadline,
        || {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "probe refused",
            ))
        },
        |_, _| panic!("a failed preparation must not reach the rewrite"),
        Instant::now,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let mut mutations = 0;
    let error = apply_chunk(
        &control,
        control.deadline,
        || Ok(vec![(0, 4), (4, 4)]),
        |_, _| {
            mutations += 1;
            Err(io::Error::new(io::ErrorKind::StorageFull, "rewrite failed"))
        },
        Instant::now,
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    assert_eq!(mutations, 1, "native errors stop the remaining ranges");
}

#[test]
fn a_raised_stop_ends_the_pass_before_any_file_is_opened() {
    let temp = crate::tempdir_outside_git();
    let path = temp.path().join("cold.bin");
    fs::write(&path, b"untouched").unwrap();
    let stop = AtomicBool::new(true);
    let mut observed = 0;
    let report = run(
        std::slice::from_ref(&path),
        None,
        &CompressionPolicy::default(),
        CompressionMode::default(),
        &Config::default(),
        &MockPlatform::healthy(),
        CompressionControl {
            stop: Some(&stop),
            recovery_observer: None,
            journal_admission: None,
        },
        &mut |_| observed += 1,
    )
    .unwrap();
    assert!(report.files.is_empty());
    assert_eq!(observed, 0);
    assert_eq!(report.unvisited_files, 1);
    assert_eq!(report.exit_code, 4, "unvisited files are not a clean pass");
    assert!(
        report
            .stop_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("no longer allows changes")),
        "{:?}",
        report.stop_reason
    );
    assert!(report.journal_path.is_none());
    assert_eq!(fs::read(&path).unwrap(), b"untouched");
}

#[test]
fn native_refusal_is_published_before_the_file_result_and_stops_later_inputs() {
    use std::sync::Mutex;

    use crate::scanner::compression::native_recovery::faults;
    use crate::scanner::compression::{CompressionRecoveryIncident, ConcurrencyAcknowledgement};

    for (apply, errno) in [
        (true, libc::ENOSPC),
        (true, libc::EROFS),
        (false, libc::ENOSPC),
        (true, libc::EACCES),
        (true, libc::EPERM),
    ] {
        let temp = crate::tempdir_outside_git();
        let first = temp.path().join("first.bin");
        let second = temp.path().join("second.bin");
        fs::write(&first, b"first unchanged").unwrap();
        fs::write(&second, b"second unchanged").unwrap();
        let mut config = Config::default();
        config.paths.state_file = temp.path().join("state.json");
        let incidents = Arc::new(Mutex::new(Vec::<CompressionRecoveryIncident>::new()));
        let published = Arc::clone(&incidents);
        let native_refusal = matches!(errno, libc::ENOSPC | libc::EROFS);
        let expected_incidents = usize::from(apply && native_refusal);
        let started = Instant::now();
        let mut completed = 0;
        let report = faults::with_error("input_metadata", &first, errno, || {
            run(
                &[first.clone(), second.clone()],
                None,
                &CompressionPolicy::default(),
                CompressionMode {
                    apply,
                    allow_zstd_feature: true,
                    acknowledgement: ConcurrencyAcknowledgement::Quiescent,
                },
                &config,
                &MockPlatform::healthy(),
                CompressionControl {
                    stop: None,
                    recovery_observer: Some(Arc::new(move |incident| {
                        published.lock().unwrap().push(incident.clone());
                    })),
                    journal_admission: None,
                },
                &mut |observation| {
                    assert_eq!(incidents.lock().unwrap().len(), expected_incidents);
                    assert!(!observation.file.mutation_attempted);
                    assert!(!observation.journal_outcome_recorded);
                    completed += 1;
                },
            )
        })
        .unwrap();
        let incidents = incidents.lock().unwrap();
        assert_eq!(incidents.len(), expected_incidents);
        if let Some(incident) = incidents.first() {
            assert_eq!(incident.path, first);
            assert_eq!(incident.device_id, None, "no descriptor existed at failure");
            assert_eq!(incident.errno, errno);
            assert!(incident.failed_at >= started && incident.failed_at <= Instant::now());
        }
        drop(incidents);
        let visited = if native_refusal { 1 } else { 2 };
        assert_eq!(completed, visited);
        assert_eq!(report.files.len(), visited);
        assert_eq!(report.unvisited_files, 2 - visited);
        assert_eq!(report.files[0].outcome, "failed");
        assert!(report.journal_path.is_none());
        assert!(!temp.path().join("compression-journal").exists());
        assert_eq!(fs::read(&first).unwrap(), b"first unchanged");
        assert_eq!(fs::read(&second).unwrap(), b"second unchanged");
    }
}

#[test]
fn a_native_range_refusal_revokes_the_pass_before_postflight_but_keeps_audit_truthful() {
    use crate::scanner::compression::native_recovery::NativeRecovery;

    let temp = crate::tempdir_outside_git();
    let path = temp.path().canonicalize().unwrap().join("cold.bin");
    fs::write(&path, b"abc").unwrap();
    let file = File::open(&path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let revoked = Arc::clone(&stop);
    let recovery = NativeRecovery::new(Some(Arc::new(move |_| {
        revoked.store(true, Ordering::Release);
    })));
    let surface = recovery.pinned(&path, &file, file.metadata().unwrap().dev());
    let policy = CompressionPolicy {
        min_size_bytes: 1,
        max_bytes: 64,
        ..Default::default()
    };
    let mut audit = AuditSession::new(temp.path().join("journal"), 1, &policy);
    let mut item = CompressionFileReport::new(&path);
    item.logical_bytes = 3;
    item.physical_data_bytes_before = Some(4096);
    let deadline = Instant::now() + Duration::from_secs(30);
    item.sha256_before = Some(digest(&file, 3, deadline).unwrap());
    audit.prepare(&mut item, &file).unwrap();
    let mut ranges = 0;
    let error = apply_chunk(
        &PassControl {
            deadline,
            stop: Some(&stop),
        },
        deadline,
        || Ok(vec![(0, 1), (1, 2)]),
        |_, _| {
            ranges += 1;
            item.mutation_attempted = true;
            recovery.observe(&surface, "compress_range", || {
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })
        },
        Instant::now,
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    assert!(stop.load(Ordering::Acquire));
    assert_eq!(ranges, 1, "later ranges lost authority immediately");
    // An already-started rewrite still has to verify and record its outcome.
    // The test range failed without changing bytes; verification reads the
    // actual pinned file and the outcome uses the real durable journal.
    item.sha256_after = Some(digest(&file, 3, deadline).unwrap());
    item.content_verified = item.sha256_after == item.sha256_before;
    item.outcome = "partial".into();
    item.detail = error.to_string();
    audit.complete(&item).unwrap();
    audit.finish(4, 0).unwrap();
    let journal = audit.path().unwrap().to_path_buf();
    drop(audit);
    let result = super::super::journal::recover(&journal, 64, 30).unwrap();
    assert!(result.run_finished);
    assert_eq!(result.recorded_exit_code, Some(4));
    let recorded = result.operations[0].recorded_result.as_ref().unwrap();
    assert_eq!(recorded.outcome, "partial");
    assert!(recorded.mutation_attempted && recorded.content_verified);
    assert_eq!(fs::read(&path).unwrap(), b"abc");
}
