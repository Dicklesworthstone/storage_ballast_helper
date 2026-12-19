use super::*;
use std::os::unix::fs::symlink;
use std::time::Duration;

fn mount(root: &Path) -> ScratchMount {
    ScratchMount {
        path: root.to_str().unwrap().to_owned(),
        filesystem_id: fs::metadata(root).unwrap().dev(),
        total_bytes: 1_048_576,
        used_bytes: 8192,
        available_bytes: 1_040_384,
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[test]
fn attributes_blocks_owner_and_newest_change_without_reading_payload() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let child = root.join("old-agent");
    fs::create_dir(&child).unwrap();
    let file = child.join("output");
    fs::write(&file, vec![7_u8; 8192]).unwrap();
    let old = filetime::FileTime::from_unix_time(1, 0);
    filetime::set_file_mtime(&file, old).unwrap();
    filetime::set_file_mtime(&child, old).unwrap();
    let expected =
        fs::metadata(&child).unwrap().blocks() * 512 + fs::metadata(&file).unwrap().blocks() * 512;
    let report = inspect(&mount(&root), AttributionLimits::default(), 100, deadline());
    assert!(report.complete, "{report:?}");
    assert_eq!(report.entries.len(), 1);
    let entry = &report.entries[0];
    assert_eq!(entry.observed_allocated_bytes, expected);
    assert_eq!(entry.owner_uid, fs::metadata(&child).unwrap().uid());
    // Restoring an old mtime does not hide the recent ctime.
    assert_eq!(entry.idle_hours, Some(0));
    assert_eq!(fs::read(file).unwrap(), vec![7_u8; 8192]);
}

#[test]
fn symlink_targets_are_never_traversed_or_counted() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::write(outside.path().join("private"), vec![9_u8; 32_768]).unwrap();
    symlink(outside.path(), root.join("alias")).unwrap();
    let report = inspect(&mount(&root), AttributionLimits::default(), 100, deadline());
    assert_eq!(report.symlinks_skipped, 1);
    assert_eq!(report.entries[0].observed_allocated_bytes, 0);
    assert!(report.entries[0].idle_hours.is_none());
    assert!(!report.complete);
    assert_eq!(
        fs::read(outside.path().join("private")).unwrap().len(),
        32_768
    );
}

#[test]
fn unavailable_openat2_keeps_attribution_metadata_only_and_confined() {
    use crate::platform::linux::no_symlinks::with_openat2_error;
    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;
    use rustix::io::Errno;

    for errno in [Errno::NOSYS, Errno::PERM] {
        let temp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let child = root.join("agent/build");
        fs::create_dir_all(&child).unwrap();
        let payload = child.join("output");
        fs::write(&payload, vec![7_u8; 8192]).unwrap();
        let expected = [&root.join("agent"), &child, &payload]
            .into_iter()
            .map(|path| fs::metadata(path).unwrap().blocks() * 512)
            .sum::<u64>();

        // No syscall support must not make a normal nested tree disappear.
        let report = with_openat2_error(errno, || {
            inspect(&mount(&root), AttributionLimits::default(), 100, deadline())
        });
        assert!(report.complete, "{errno}: {report:?}");
        assert_eq!(report.entries.len(), 1);
        assert_eq!(report.entries[0].observed_allocated_bytes, expected);

        fs::write(outside.path().join("private"), vec![9_u8; 32_768]).unwrap();
        symlink(outside.path(), root.join("alias")).unwrap();
        // Opening a FIFO for reading would block forever without a writer.
        // O_PATH must stay a metadata-only probe under the fallback as well.
        mkfifo(&root.join("fifo"), Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        let report = with_openat2_error(errno, || {
            inspect(&mount(&root), AttributionLimits::default(), 100, deadline())
        });
        assert!(
            !report.complete,
            "a skipped alias leaves incomplete history"
        );
        assert_eq!(report.symlinks_skipped, 1, "{errno}: {report:?}");
        assert!(report.issues.is_empty(), "{errno}: {report:?}");
        let alias = report
            .entries
            .iter()
            .find(|entry| entry.path.ends_with("/alias"))
            .unwrap();
        assert_eq!(alias.observed_allocated_bytes, 0);
        assert!(alias.idle_hours.is_none());
        assert!(
            report
                .entries
                .iter()
                .any(|entry| entry.path.ends_with("/fifo"))
        );
        assert_eq!(fs::read(&payload).unwrap(), vec![7_u8; 8192]);
        assert_eq!(
            fs::read(outside.path().join("private")).unwrap(),
            vec![9_u8; 32_768],
        );
    }
}

#[test]
fn budgets_leave_age_unknown_and_never_claim_complete_coverage() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::create_dir(root.join("agent")).unwrap();
    fs::write(root.join("agent/output"), b"keep").unwrap();
    let limits = AttributionLimits {
        max_depth: 0,
        ..Default::default()
    };
    let report = inspect(&mount(&root), limits, 100, deadline());
    assert!(!report.complete);
    assert!(report.entries[0].idle_hours.is_none());
    let report = inspect(&mount(&root), AttributionLimits::default(), 1, deadline());
    assert!(!report.complete);
    assert_eq!(report.entries_examined, 1);
    assert!(report.entries[0].idle_hours.is_none());
    let report = inspect(
        &mount(&root),
        AttributionLimits::default(),
        100,
        Instant::now(),
    );
    assert!(!report.complete);
    assert!(report.entries.is_empty());
}

#[test]
fn hard_links_are_not_double_counted_and_wrong_roots_are_refused() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    fs::write(root.join("one"), vec![1_u8; 8192]).unwrap();
    fs::hard_link(root.join("one"), root.join("two")).unwrap();
    let report = inspect(&mount(&root), AttributionLimits::default(), 100, deadline());
    assert_eq!(
        report
            .entries
            .iter()
            .map(|entry| entry.observed_allocated_bytes)
            .sum::<u64>(),
        fs::metadata(root.join("one")).unwrap().blocks() * 512
    );
    let mut wrong = mount(&root);
    wrong.filesystem_id = wrong.filesystem_id.wrapping_add(1);
    let report = inspect(&wrong, AttributionLimits::default(), 100, deadline());
    assert!(!report.complete);
    assert!(report.entries.is_empty());
}

#[test]
fn output_is_top_bounded_and_preserves_native_names() {
    use std::os::unix::ffi::OsStringExt;
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let unusual = root.join(OsString::from_vec(b"large-\xff".to_vec()));
    fs::write(root.join("small"), vec![1_u8; 4096]).unwrap();
    fs::write(&unusual, vec![2_u8; 32_768]).unwrap();
    let report = inspect(
        &mount(&root),
        AttributionLimits {
            top: 1,
            ..Default::default()
        },
        100,
        deadline(),
    );
    assert!(report.complete, "{report:?}");
    assert_eq!(report.entries.len(), 1);
    assert_eq!(
        report.entries[0].native_path_hex,
        crate::core::hex_lower(unusual.as_os_str().as_encoded_bytes())
    );
}

#[test]
fn pending_entries_reuse_path_storage_across_depth_changes() {
    use std::os::unix::ffi::OsStringExt;

    let mut pending = PendingEntries::new(Path::new("root"));
    let mut path = PathBuf::new();
    assert_eq!(pending.pop_next(&mut path), Some(0));
    assert_eq!(path, Path::new("root"));
    path.reserve(256);
    let capacity = path.capacity();
    pending.descend(&path, 0, vec!["nested".into(), "z".into()]);
    assert_eq!(pending.pop_next(&mut path), Some(1));
    assert_eq!(path, Path::new("root/nested"));
    pending.descend(&path, 1, vec![OsString::from_vec(b"child-\xff".to_vec())]);
    assert_eq!(pending.pop_next(&mut path), Some(2));
    assert_eq!(
        path.as_os_str().as_encoded_bytes(),
        b"root/nested/child-\xff"
    );
    assert_eq!(path.capacity(), capacity);
    assert_eq!(pending.pop_next(&mut path), Some(1));
    assert_eq!(path, Path::new("root/z"));
    assert_eq!(path.capacity(), capacity);
    assert_eq!(pending.pop_next(&mut path), None);
}

#[test]
fn wide_nested_trees_preserve_byte_totals_depth_and_native_tie_order() {
    use std::os::unix::ffi::OsStringExt;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut expected = Vec::new();
    // The first two spellings collide under lossy display, so output ranking
    // must compare native bytes. Each tree has both pending siblings and a
    // second directory level; breadth must not consume the depth allowance.
    for name in [b"agent-\xff".as_slice(), b"agent-\xfe", b"agent-z"] {
        let tree = root.join(OsString::from_vec(name.to_vec()));
        let descendants = tree.join("nested/outputs");
        fs::create_dir_all(&descendants).unwrap();
        let mut files = 0;
        for index in 0..128 {
            let file = descendants.join(format!("result-{index:03}"));
            fs::write(&file, [7_u8; 4096]).unwrap();
            files += fs::metadata(file).unwrap().blocks() * 512;
        }
        // Directory allocation may grow while children are added.
        let directories = [&tree, &tree.join("nested"), &descendants]
            .into_iter()
            .map(|path| fs::metadata(path).unwrap().blocks() * 512)
            .sum::<u64>();
        expected.push((tree, directories + files));
    }
    expected.sort_by(|(left, left_bytes), (right, right_bytes)| {
        right_bytes.cmp(left_bytes).then_with(|| left.cmp(right))
    });
    let report = inspect(
        &mount(&root),
        AttributionLimits {
            max_depth: 3,
            top: 2,
            ..Default::default()
        },
        1000,
        deadline(),
    );
    assert!(report.complete, "{report:?}");
    assert_eq!(report.entries_examined, 3 * (3 + 128));
    assert_eq!(report.entries.len(), 2);
    for (entry, (path, bytes)) in report.entries.iter().zip(expected) {
        assert_eq!(entry.observed_allocated_bytes, bytes);
        assert_eq!(
            entry.native_path_hex,
            crate::core::hex_lower(path.as_os_str().as_encoded_bytes())
        );
        assert!(entry.complete);
        assert_eq!(entry.idle_hours, Some(0));
    }
}

#[test]
fn a_future_mtime_never_becomes_a_zero_hour_idle_claim() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let file = root.join("future");
    fs::write(&file, b"future").unwrap();
    let future = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    filetime::set_file_mtime(
        file,
        filetime::FileTime::from_unix_time(i64::try_from(future).unwrap(), 0),
    )
    .unwrap();
    let report = inspect(&mount(&root), AttributionLimits::default(), 100, deadline());
    assert!(report.complete);
    assert!(report.entries[0].idle_hours.is_none());
}

#[test]
fn the_fullest_mount_is_probed_last_and_gets_what_small_mounts_leave() {
    let small = tempfile::tempdir().unwrap();
    let large = tempfile::tempdir().unwrap();
    let small_root = small.path().canonicalize().unwrap();
    let large_root = large.path().canonicalize().unwrap();
    fs::write(small_root.join("runtime"), b"pid").unwrap();
    let tree = large_root.join("repacked");
    fs::create_dir(&tree).unwrap();
    for index in 0..300 {
        fs::write(tree.join(format!("lib{index}.rlib")), b"rlib").unwrap();
    }
    let mut fullest = mount(&large_root);
    fullest.used_bytes = 1 << 30;
    let mut runtime = mount(&small_root);
    runtime.used_bytes = 4096;
    // Callers pass mounts largest first. An even split of 310 entries would
    // give the 301-entry mount 155 and an incomplete, understated tree.
    let limits = AttributionLimits {
        max_entries: 310,
        ..Default::default()
    };
    let reports =
        crate::monitor::ram_scratch::attribution::inspect(&[fullest, runtime], limits, deadline())
            .unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0].mount_path, large_root.to_str().unwrap());
    assert!(reports[0].complete, "{:?}", reports[0]);
    assert_eq!(reports[0].entries_examined, 301);
    assert_eq!(reports[1].mount_path, small_root.to_str().unwrap());
    assert!(reports[1].complete, "{:?}", reports[1]);
}

#[test]
fn an_exhausted_entry_budget_is_reported_once() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for name in ["a", "b", "c"] {
        fs::create_dir(root.join(name)).unwrap();
        fs::write(root.join(name).join("output"), b"keep").unwrap();
    }
    // The root's three names use the whole budget; each child then hits it.
    let report = inspect(&mount(&root), AttributionLimits::default(), 3, deadline());
    assert!(!report.complete);
    let exhausted = report
        .issues
        .iter()
        .filter(|issue| issue.contains("budget exhausted"))
        .count();
    assert_eq!(exhausted, 1, "{:?}", report.issues);
}

fn fallback_probe(root: &Path) -> Probe {
    use crate::platform::linux::no_symlinks::with_openat2_error;

    let root = BeneathDirectory::new(File::from(
        open_without_symlinks(root, OFlags::RDONLY | OFlags::DIRECTORY).unwrap(),
    ));
    // Learn actual unavailability through the common resolver rather than
    // setting private capability state. The retained root remembers it.
    with_openat2_error(rustix::io::Errno::NOSYS, || {
        root.open_checked(Path::new("."), OFlags::PATH, || Ok(()))
            .unwrap()
    });
    let device = root.file().metadata().unwrap().dev();
    Probe {
        root,
        device,
        maximum: 100,
        examined: 0,
        deadline: deadline(),
        max_depth: AttributionLimits::default().max_depth,
        seen: BTreeSet::new(),
        mount_boundaries: 0,
        symlinks: 0,
        issues: Vec::new(),
    }
}

#[test]
fn fallback_attributes_nested_files_and_fifos_without_reading_payloads() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let child = root.join("agent");
    fs::create_dir(&child).unwrap();
    let file = child.join("output");
    fs::write(&file, vec![7_u8; 8192]).unwrap();
    let fifo = child.join("pipe");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).unwrap();
    let expected = [&child, &file, &fifo]
        .into_iter()
        .map(|path| fs::metadata(path).unwrap().blocks() * 512)
        .sum::<u64>();

    let mut probe = fallback_probe(&root);
    let relative = Path::new("agent");
    let metadata = probe.open(relative, false).unwrap().metadata().unwrap();
    let (bytes, complete, idle) = probe.entry(relative, &metadata);
    assert!(complete, "{:?}", probe.issues);
    assert_eq!(bytes, expected);
    assert_eq!(idle, Some(0));
    assert_eq!(probe.examined, 2);
    assert_eq!(fs::read(file).unwrap(), vec![7_u8; 8192]);
}

#[test]
fn fallback_observes_symlinks_but_never_follows_them() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let child = root.join("agent");
    fs::create_dir(&child).unwrap();
    fs::write(outside.path().join("private"), vec![9_u8; 32_768]).unwrap();
    symlink(outside.path(), child.join("alias")).unwrap();

    let mut probe = fallback_probe(&root);
    let relative = Path::new("agent");
    let metadata = probe.open(relative, false).unwrap().metadata().unwrap();
    let (bytes, complete, idle) = probe.entry(relative, &metadata);
    assert!(!complete);
    assert!(idle.is_none());
    assert_eq!(bytes, fs::metadata(&child).unwrap().blocks() * 512);
    assert_eq!(probe.symlinks, 1);
    assert!(probe.open(Path::new("agent/alias"), true).is_err());
    let error = probe
        .open(Path::new("agent/alias/private"), false)
        .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
    assert_eq!(
        fs::read(outside.path().join("private")).unwrap(),
        vec![9_u8; 32_768]
    );
}

#[test]
fn fallback_refuses_mount_crossings_and_noncanonical_relative_paths() {
    use std::os::fd::AsFd;

    use crate::scanner::quarantine::descriptor_mount_id;

    // /proc is a real mount boundary, available without mounting a fixture.
    // Its inode must never enter the root filesystem's attribution report.
    let probe = fallback_probe(Path::new("/"));
    let proc = File::open("/proc").unwrap();
    assert_ne!(
        descriptor_mount_id(probe.root.file().as_fd()).unwrap(),
        descriptor_mount_id(proc.as_fd()).unwrap()
    );
    for directory in [false, true] {
        let error = probe.open(Path::new("proc"), directory).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EXDEV));
    }
    for path in [
        "",
        ".",
        "..",
        "/proc",
        "tmp/../proc",
        "tmp/./x",
        "tmp//x",
        "tmp/x\0y",
        "tmp/",
    ] {
        let error = probe.open(Path::new(path), false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path}");
    }
}
