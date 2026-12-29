use super::*;
use std::time::Duration;

fn regular_item(bytenr: u64, disk_bytes: u64, logical_bytes: u64, compression: u8) -> Vec<u8> {
    let mut item = vec![0; 53];
    item[8..16].copy_from_slice(&logical_bytes.to_le_bytes());
    item[16] = compression;
    item[20] = 1;
    item[21..29].copy_from_slice(&bytenr.to_le_bytes());
    item[29..37].copy_from_slice(&disk_bytes.to_le_bytes());
    item[45..53].copy_from_slice(&logical_bytes.to_le_bytes());
    item
}

fn eligible_map() -> ExtentMap {
    ExtentMap {
        stamp: FileStamp {
            device: 1,
            inode: 256,
            size: 131_072,
            mtime: 1,
            mtime_nsec: 2,
            ctime: 3,
            ctime_nsec: 4,
            links: 1,
        },
        extents: vec![DataExtent {
            bytenr: 1_048_576,
            disk_num_bytes: 131_072,
        }],
        physical_data_bytes: 131_072,
        inline_bytes: 0,
        fiemap_flags: ioctl::FIEMAP_EXTENT_LAST,
        inode_flags: 0,
        encoded: false,
        raw: true,
        foreign_encoding: false,
        preallocated: false,
    }
}

#[test]
fn compressed_disk_length_is_not_the_logical_or_ram_length() {
    let parsed = parse_file_extent(&regular_item(1_048_576, 4096, 131_072, 3)).unwrap();
    assert_eq!(
        parsed.extent,
        Some(DataExtent {
            bytenr: 1_048_576,
            disk_num_bytes: 4096
        })
    );
    assert!(parsed.encoded);
    assert_eq!(parsed.inline_bytes, 0);
}

#[test]
fn holes_and_inline_items_are_distinct_from_data_allocations() {
    assert_eq!(
        parse_file_extent(&regular_item(0, 0, 131_072, 0))
            .unwrap()
            .extent,
        None
    );
    let mut inline = vec![0; 21 + 37];
    inline[16] = 3;
    let parsed = parse_file_extent(&inline).unwrap();
    assert_eq!(parsed.inline_bytes, 37);
    assert_eq!(parsed.extent, None);
    assert!(parsed.encoded);
}

#[test]
fn truncated_unknown_and_overflowing_extent_items_are_rejected() {
    let item = regular_item(1_048_576, 4096, 131_072, 0);
    for length in 0..item.len() {
        assert!(
            parse_file_extent(&item[..length]).is_err(),
            "length={length}"
        );
    }
    let mut unknown = item.clone();
    unknown[20] = 9;
    assert!(parse_file_extent(&unknown).is_err());
    assert!(parse_file_extent(&regular_item(1, 0, 131_072, 0)).is_err());
    assert!(parse_file_extent(&regular_item(0, 4096, 131_072, 0)).is_err());
    assert!(parse_file_extent(&regular_item(u64::MAX, 4096, 131_072, 0)).is_err());
}

#[test]
fn all_unknown_or_unsafe_fiemap_bits_fail_closed() {
    assert_eq!(eligible_map().exclusion(), None);
    // ENCODED is the one bit with a rule of its own, below.
    for bit in (1..32).filter(|&bit| 1 << bit != ioctl::FIEMAP_EXTENT_ENCODED) {
        let mut map = eligible_map();
        map.fiemap_flags |= 1 << bit;
        assert!(map.exclusion().is_some(), "bit {bit} was accepted");
    }
    let mut shared = eligible_map();
    shared.fiemap_flags |= ioctl::FIEMAP_EXTENT_SHARED;
    assert_eq!(shared.exclusion(), Some("shared_or_reflinked_extents"));
}

/// A file compressed in full is done. One a pass stopped inside still holds
/// raw data next to compressed ranges, and stays eligible so a later pass
/// finishes it: left alone, it uses more space than before (bd-rxq5).
#[test]
fn a_part_compressed_file_stays_eligible_and_a_compressed_one_does_not() {
    let mut partial = eligible_map();
    partial.encoded = true;
    partial.fiemap_flags |= ioctl::FIEMAP_EXTENT_ENCODED;
    assert_eq!(partial.exclusion(), None);

    let mut done = partial.clone();
    done.raw = false;
    assert_eq!(done.exclusion(), Some("already_encoded_or_compressed"));
    // FIEMAP alone saying ENCODED, with no raw extent, is done too.
    let mut flagged = eligible_map();
    flagged.raw = false;
    flagged.fiemap_flags |= ioctl::FIEMAP_EXTENT_ENCODED;
    assert_eq!(flagged.exclusion(), Some("already_encoded_or_compressed"));

    // Encryption or another encoding is never touched, raw data or not.
    let mut foreign = partial;
    foreign.foreign_encoding = true;
    assert_eq!(foreign.exclusion(), Some("encrypted_or_foreign_encoding"));
}

/// Nothing in it was ever compressed, but nothing in it can shrink either.
#[test]
fn a_file_of_single_blocks_only_is_not_a_candidate() {
    let mut scattered = eligible_map();
    scattered.raw = false;
    assert_eq!(scattered.exclusion(), Some("only_single_block_extents"));
}

#[test]
fn discovery_excludes_incompressible_and_shared_files_before_work_admission() {
    let raw = ioctl::MappedExtent {
        logical: 0,
        physical: 1_048_576,
        length: 131_072,
        flags: 0,
    };
    assert_eq!(cheap_exclusion(0, &[raw]), None);
    for flag in [0x10, 0x20, ioctl::FS_NOCOMP_FL, 0x0080_0000] {
        assert_eq!(
            cheap_exclusion(flag, &[]),
            Some("nocow_nocompress_immutable_or_append_only"),
            "an inode veto does not need a mapping sweep"
        );
    }
    let shared = ioctl::MappedExtent {
        logical: raw.length,
        physical: raw.physical + raw.length,
        flags: ioctl::FIEMAP_EXTENT_LAST | ioctl::FIEMAP_EXTENT_SHARED,
        ..raw
    };
    assert_eq!(
        cheap_exclusion(0, &[raw, shared]),
        Some("shared_or_reflinked_extents")
    );
}

#[test]
fn discovery_keeps_raw_remainders_but_never_claims_full_eligibility() {
    let raw = ioctl::MappedExtent {
        logical: 0,
        physical: 1_048_576,
        length: 131_072,
        flags: 0,
    };
    let encoded = ioctl::MappedExtent {
        logical: raw.length,
        physical: raw.physical + raw.length,
        flags: ioctl::FIEMAP_EXTENT_LAST | ioctl::FIEMAP_EXTENT_ENCODED,
        ..raw
    };
    assert_eq!(cheap_exclusion(0, &[raw, encoded]), None);
    assert_eq!(
        cheap_exclusion(0, &[encoded]),
        Some("nothing_left_to_compress")
    );
    assert_eq!(cheap_exclusion(0, &[]), Some("nothing_left_to_compress"));
    // The cheap probe is not an admission check. Unsupported layout details
    // still reach, and must be refused by, the executor's full inspection.
    let unknown = ioctl::MappedExtent {
        flags: raw.flags | 0x8000_0000,
        ..raw
    };
    assert_eq!(cheap_exclusion(0, &[unknown]), None);
    let mut full = eligible_map();
    full.fiemap_flags = unknown.flags;
    assert_eq!(
        full.exclusion(),
        Some("unknown_delayed_or_unsupported_extent_layout")
    );
}

#[test]
fn encryption_and_other_encodings_are_told_apart_from_compression() {
    let compressed = parse_file_extent(&regular_item(1_048_576, 4096, 131_072, 3)).unwrap();
    assert!(compressed.encoded && !compressed.foreign_encoding);
    let mut encrypted = regular_item(1_048_576, 131_072, 131_072, 0);
    encrypted[17] = 1;
    let encrypted = parse_file_extent(&encrypted).unwrap();
    assert!(encrypted.encoded && encrypted.foreign_encoding);
    let raw = parse_file_extent(&regular_item(1_048_576, 131_072, 131_072, 0)).unwrap();
    assert!(!raw.encoded && !raw.foreign_encoding);
}

fn test_file(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("sbh-btrfs-{}-{name}", std::process::id()));
    std::fs::copy("/bin/sh", &path).unwrap();
    path
}

#[test]
fn every_use_of_a_file_by_somebody_else_shows_until_it_ends() {
    use std::process::{Command, Stdio};

    let path = test_file("users");
    let file = File::open(&path).unwrap();
    assert!(is_only_user(&file).unwrap(), "only this descriptor");
    let same_description = file.try_clone().unwrap();
    assert!(is_only_user(&file).unwrap(), "a copy of it");
    drop(same_description);

    let reader = File::open(&path).unwrap();
    assert!(!is_only_user(&file).unwrap(), "a reader");
    drop(reader);
    let writer = File::options().append(true).open(&path).unwrap();
    assert!(!is_only_user(&file).unwrap(), "a writer");
    drop(writer);
    assert!(is_only_user(&file).unwrap(), "both gone");

    // A program holds no descriptor of its file, only mappings.
    let mut program = Command::new(&path)
        .args(["-c", "read line"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(!is_only_user(&file).unwrap(), "a running program");
    drop(program.stdin.take());
    program.wait().unwrap();
    // Whoever is reading its memory map in /proc keeps it a little longer.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !is_only_user(&file).unwrap() {
        assert!(Instant::now() < deadline, "the program has ended");
    }
    std::fs::remove_file(path).unwrap();
}

/// Opening the file while the check holds its lease signals this process. The
/// default signal would end the test, and later the daemon.
#[test]
fn someone_opening_the_file_during_the_check_does_no_harm() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let path = test_file("opened");
    let file = File::open(&path).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let opener = scope.spawn(|| {
            let mut longest = Duration::ZERO;
            while !done.load(Ordering::Relaxed) {
                let start = Instant::now();
                drop(File::open(&path).unwrap());
                longest = longest.max(start.elapsed());
            }
            longest
        });
        // At least half a second of it, and until both answers have come.
        let start = Instant::now();
        let (mut alone, mut in_use) = (0, 0);
        while start.elapsed() < Duration::from_millis(500)
            || (alone == 0 || in_use == 0) && start.elapsed() < Duration::from_secs(30)
        {
            if is_only_user(&file).unwrap() {
                alone += 1;
            } else {
                in_use += 1;
            }
        }
        done.store(true, Ordering::Relaxed);
        // The kernel would take a lease that is kept away after 45 seconds.
        assert!(opener.join().unwrap() < Duration::from_secs(40));
        assert!(alone > 0 && in_use > 0, "alone {alone}, in use {in_use}");
    });
    std::fs::remove_file(path).unwrap();
}

#[test]
fn policy_never_overrides_nocow_hardlinks_or_preallocation() {
    for flag in [0x10, 0x20, 0x400, 0x0080_0000] {
        let mut map = eligible_map();
        map.inode_flags = flag;
        assert!(map.exclusion().is_some());
    }
    for links in [0, 2, 10] {
        let mut map = eligible_map();
        map.stamp.links = links;
        assert!(map.exclusion().is_some());
    }
    let mut map = eligible_map();
    map.preallocated = true;
    assert_eq!(map.exclusion(), Some("preallocated_extents"));
}

#[test]
fn only_a_nocompress_flag_acquired_during_the_rewrite_is_tolerated() {
    let nocomp = ioctl::FS_NOCOMP_FL;
    // btrfs set it after an incompressible range of this file: keep going.
    assert_eq!(forbidden_flags(nocomp, 0), 0);
    // The file had it before the rewrite: the user's (or btrfs's) choice.
    assert_eq!(forbidden_flags(nocomp, nocomp), nocomp);
    // Every other excluded flag forbids compression however it appeared.
    for flag in [0x10, 0x20, 0x0080_0000] {
        assert_eq!(forbidden_flags(flag | nocomp, 0), flag);
        assert_eq!(forbidden_flags(flag, flag), flag);
    }
    // Flags outside the excluded set (here FS_COMPR_FL) never forbid it.
    assert_eq!(forbidden_flags(0x4, 0), 0);
}

#[test]
fn compression_requests_are_finite_aligned_and_inside_the_file() {
    assert!(validate_range(0, MAX_CHUNK_BYTES, MAX_CHUNK_BYTES).is_ok());
    assert!(validate_range(4096, 123, 4219).is_ok());
    for (start, length, size) in [
        (0, 0, 1),
        (0, MAX_CHUNK_BYTES + 1, u64::MAX),
        (1, 4096, 8192),
        (4096, 4096, 5000),
        (u64::MAX - 4095, 4096, u64::MAX),
    ] {
        assert!(validate_range(start, length, size).is_err());
    }
}

#[test]
fn size_and_mtime_changes_invalidate_reclaim_attribution() {
    let before = eligible_map().stamp;
    let mut after = before;
    after.ctime += 1;
    assert!(before.same_contents_and_identity(after));
    after.size += 1;
    assert!(!before.same_contents_and_identity(after));
    after = before;
    after.mtime_nsec += 1;
    assert!(!before.same_contents_and_identity(after));
    after = before;
    after.inode += 1;
    assert!(!before.same_contents_and_identity(after));
}

#[test]
fn budgets_and_byte_sums_cannot_wrap() {
    assert!(check_deadline(Instant::now()).is_err());
    assert!(check_deadline(Instant::now() + Duration::from_secs(10)).is_ok());
    assert_eq!(checked_sum([4096, 8192].into_iter()).unwrap(), 12_288);
    assert!(checked_sum([u64::MAX, 1].into_iter()).is_err());
}

#[test]
fn a_raw_allocation_of_one_sector_cannot_shrink_but_a_bookend_into_a_larger_one_can() {
    let sector = 4096;
    let raw = |disk_num_bytes| ParsedExtent {
        extent: Some(DataExtent {
            bytenr: 1_048_576,
            disk_num_bytes,
        }),
        ..ParsedExtent::default()
    };
    // The lone tail block btrfs wrote raw because one sector cannot shrink.
    assert!(!raw(4096).shrinkable_raw(sector));
    // Two sectors can still compress into one.
    assert!(raw(8192).shrinkable_raw(sector));
    // A one-block reference into a large original allocation keeps all of it.
    let bookend = parse_file_extent(&regular_item(1_048_576, 4 * 1_048_576, 4096, 0)).unwrap();
    assert!(bookend.shrinkable_raw(sector));
    let compressed = parse_file_extent(&regular_item(1_048_576, 131_072, 131_072, 3)).unwrap();
    assert!(!compressed.shrinkable_raw(sector));
    let preallocated = ParsedExtent {
        preallocated: true,
        ..raw(1_048_576)
    };
    assert!(!preallocated.shrinkable_raw(sector));
    assert!(!ParsedExtent::default().shrinkable_raw(sector), "a hole");
}
