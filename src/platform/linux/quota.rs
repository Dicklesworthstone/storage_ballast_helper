//! Reporting-only tmpfs user quotas. No pathname contents, NSS lookup, process
//! command lines, quota changes or deletion decisions are part of collection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::core::errors::{Result, SbhError};
use crate::platform::quota::{TmpfsQuotaMount, TmpfsQuotaReport, UserQuotaUsage};

use super::disk;

const MAX_INVENTORY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROCESS_ENTRIES: usize = 65_536;
const MAX_QUOTA_USERS: usize = 4_096;
const MAX_QUOTA_MOUNTS: usize = 256;
const MAX_QUOTA_QUERIES: usize = 16_384;
const MAX_USER_NAME_BYTES: usize = 256;
const CAP_SYS_ADMIN_BIT: u32 = 21;

/// Read quota-enabled tmpfs mounts and relevant users visible in this namespace.
///
/// Calls may wait in the kernel. The daemon invokes this from its bounded
/// observation worker, never its monitoring loop. Each native failure remains
/// an explicit gap; it is not converted into zero usage or an unlimited quota.
pub fn read_tmpfs_user_quotas() -> Result<TmpfsQuotaReport> {
    let mut mounts: Vec<_> = mounted_tmpfs_quota_states()?
        .into_iter()
        .filter_map(|(path, enabled)| enabled.then_some(path))
        .collect();
    // Avoid passwd/proc work and coverage warnings on hosts without usrquota.
    if mounts.is_empty() {
        return Ok(TmpfsQuotaReport::default());
    }

    let mut report = TmpfsQuotaReport::default();
    if mounts.len() > MAX_QUOTA_MOUNTS {
        report.issues.push(format!(
            "quota mount inventory has {} mounts; only the first {MAX_QUOTA_MOUNTS} \
             are observed and coverage is partial",
            mounts.len()
        ));
        mounts.truncate(MAX_QUOTA_MOUNTS);
    }
    let users = quota_users(&mut report.issues);
    let mount_count = mounts.len();
    let mut query_budget = MAX_QUOTA_QUERIES;
    let mut query_limited = false;

    for (mount_index, mount_point) in mounts.into_iter().enumerate() {
        let mut mount = TmpfsQuotaMount {
            mount_point,
            ..TmpfsQuotaMount::default()
        };
        match sbh_quota::TmpfsQuotaReader::open(&mount.mount_point) {
            Ok(reader) => {
                let (selected, omitted) =
                    budgeted_users(&users, &mut query_budget, mount_count - mount_index);
                if omitted != 0 {
                    query_limited = true;
                    mount.issues.push(format!(
                        "quota query budget left {omitted} selected users unobserved; \
                         coverage is partial"
                    ));
                }
                collect_mount_users(
                    &mut mount,
                    reader.device_id(),
                    selected,
                    |uid| reader.read_user_quota(uid),
                    |path| fs::metadata(path).map(|metadata| metadata.dev()),
                );
            }
            Err(error) => mount.issues.push(format!(
                "quota mount could not be opened and verified: {error}"
            )),
        }
        report.mounts.push(mount);
    }
    if query_limited {
        report.issues.push(format!(
            "quota observation has a {MAX_QUOTA_QUERIES}-query budget shared across mounts; \
             user coverage is partial"
        ));
    }
    Ok(report)
}

/// Sample one pinned filesystem, then verify that its public name still points
/// to it. The caller retains the native reader throughout this function so the
/// sampled device cannot be retired and reused before the identity check.
fn collect_mount_users(
    mount: &mut TmpfsQuotaMount,
    device_id: u64,
    users: &[(u32, String)],
    mut read_user: impl FnMut(u32) -> io::Result<sbh_quota::UserQuota>,
    current_device: impl FnOnce(&Path) -> io::Result<u64>,
) {
    mount.device_id = Some(device_id);
    for (uid, user) in users {
        match read_user(*uid) {
            Ok(usage) => {
                // Successful unlimited rows neither warn nor prove recovery
                // of a previously finite quota boundary.
                if usage.bytes.effective_limit().is_some()
                    || usage.inodes.effective_limit().is_some()
                {
                    mount.users.push(user_usage(usage, user.clone()));
                }
            }
            Err(error) => mount
                .issues
                .push(format!("uid {uid} quota could not be read: {error}")),
        }
    }

    let issue = match current_device(&mount.mount_point) {
        Ok(current) if current == device_id => return,
        Ok(_) => "quota mount filesystem changed during user enumeration".to_owned(),
        Err(error) => {
            format!("quota mount identity could not be verified after user enumeration: {error}")
        }
    };
    // Neither a pressured nor a healthy row from the retired filesystem says
    // anything about the replacement. Keep the gap explicit, not zero-filled:
    // the notification tracker must not infer recovery from missing counters.
    mount.users.clear();
    mount.issues.push(issue);
}

fn mounted_tmpfs_quota_states() -> Result<BTreeMap<PathBuf, bool>> {
    let path = Path::new("/proc/self/mounts");
    let raw = read_bounded(path).map_err(|source| SbhError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    tmpfs_quota_states(&raw)
}

fn user_usage(usage: sbh_quota::UserQuota, user: String) -> UserQuotaUsage {
    UserQuotaUsage {
        uid: usage.uid,
        user,
        used_bytes: usage.bytes.used,
        block_soft_limit_bytes: usage.bytes.soft_limit.unwrap_or(0),
        block_hard_limit_bytes: usage.bytes.hard_limit.unwrap_or(0),
        used_inodes: usage.inodes.used,
        inode_soft_limit: usage.inodes.soft_limit.unwrap_or(0),
        inode_hard_limit: usage.inodes.hard_limit.unwrap_or(0),
    }
}

/// Probe only the requested UID and mount; no process or account inventory.
pub fn read_tmpfs_quota_for_user(
    path: &Path,
    mount: &Path,
    uid: u32,
) -> Result<Option<UserQuotaUsage>> {
    // Pin the superblock before sampling mount options. A replacement at the
    // same pathname must not inherit the previous mount's quota-disabled state.
    let reader = sbh_quota::TmpfsQuotaReader::open(mount).map_err(|source| SbhError::Io {
        path: mount.to_path_buf(),
        source,
    })?;
    let states = mounted_tmpfs_quota_states()?;
    let enabled = states.get(mount).ok_or_else(|| SbhError::FsStats {
        path: mount.to_path_buf(),
        details: "expected writable tmpfs mount is absent during user quota check".to_owned(),
    })?;
    let usage = if *enabled {
        let usage = reader.read_user_quota(uid).map_err(|source| SbhError::Io {
            path: mount.to_path_buf(),
            source,
        })?;
        Some(user_usage(usage, uid.to_string()))
    } else {
        None
    };
    // Check both names even when quotas are disabled. A new child mount can
    // cover the target while the previously selected mount still exists.
    for current in [mount, path] {
        let metadata = fs::metadata(current).map_err(|source| SbhError::Io {
            path: current.to_path_buf(),
            source,
        })?;
        if metadata.dev() != reader.device_id() {
            return Err(SbhError::FsStats {
                path: current.to_path_buf(),
                details: "target filesystem changed during user quota check".to_owned(),
            });
        }
    }
    Ok(usage)
}

fn quota_users(issues: &mut Vec<String>) -> Vec<(u32, String)> {
    let effective_uid = nix::unistd::geteuid().as_raw();
    let can_query_others = match read_bounded(Path::new("/proc/self/status")) {
        Ok(raw) => has_admin_capability(&raw).unwrap_or_else(|| {
            issues.push("could not determine quota-query capabilities".to_string());
            false
        }),
        Err(error) => {
            issues.push(format!(
                "could not determine quota-query capabilities: {error}"
            ));
            false
        }
    };
    let local_users = match read_bounded(Path::new("/etc/passwd")) {
        Ok(raw) => {
            let (users, invalid) = local_users(&raw);
            if invalid != 0 {
                issues.push(format!(
                    "local user inventory contains {invalid} unreadable account records"
                ));
            }
            users
        }
        Err(error) => {
            issues.push(format!("could not read local user inventory: {error}"));
            BTreeMap::new()
        }
    };
    let process_users = if can_query_others {
        process_users(Path::new("/proc"), issues)
    } else {
        issues.push(format!(
            "quota visibility is limited to effective uid {effective_uid}; \
             inspecting other users requires CAP_SYS_ADMIN"
        ));
        BTreeSet::new()
    };
    let (users, truncated) = selected_users(
        &local_users,
        &process_users,
        effective_uid,
        can_query_others,
    );
    if truncated {
        issues.push(format!(
            "user quota inventory exceeded {MAX_QUOTA_USERS} users; coverage is partial"
        ));
    }
    users
}

/// Share the global syscall/result budget across remaining mounts without
/// changing the effective-user/active-user/local-user ordering on any mount.
fn budgeted_users<'a>(
    users: &'a [(u32, String)],
    budget: &mut usize,
    mounts_remaining: usize,
) -> (&'a [(u32, String)], usize) {
    let fair_share = budget.checked_div(mounts_remaining).unwrap_or(0);
    let count = users.len().min(fair_share);
    *budget -= count;
    (&users[..count], users.len() - count)
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_INVENTORY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INVENTORY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "quota inventory exceeds its read bound",
        ));
    }
    Ok(bytes)
}

fn tmpfs_quota_states(raw: &[u8]) -> Result<BTreeMap<PathBuf, bool>> {
    // Reuse the byte-safe procfs grammar and its fail-closed validation before
    // inspecting options. Never echo options: they may contain credentials.
    disk::parse_proc_mounts(raw)?;
    let mut mounts = BTreeMap::new();
    for line in raw.split(|byte| *byte == b'\n') {
        let fields: Vec<_> = line
            .split(|byte| matches!(byte, b' ' | b'\t'))
            .filter(|field| !field.is_empty())
            .collect();
        if fields.is_empty() || fields[2] != b"tmpfs" {
            continue;
        }
        let options: Vec<_> = fields[3].split(|byte| *byte == b',').collect();
        if options.contains(&b"ro".as_slice()) {
            continue;
        }
        let enabled = options
            .iter()
            .any(|option| matches!(*option, b"usrquota" | b"quota"));
        // Stacked mounts can share a pathname. If any row shows quotas,
        // probe the pinned live filesystem before admitting the write.
        let path = disk::unescape_mount_path(fields[1]);
        *mounts.entry(path).or_insert(false) |= enabled;
    }
    Ok(mounts)
}

fn has_admin_capability(raw: &[u8]) -> Option<bool> {
    let value = raw
        .split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"CapEff:"))?;
    let value = std::str::from_utf8(value).ok()?.trim();
    let capabilities = u64::from_str_radix(value, 16).ok()?;
    Some(capabilities & (1_u64 << CAP_SYS_ADMIN_BIT) != 0)
}

fn local_users(raw: &[u8]) -> (BTreeMap<u32, String>, usize) {
    let mut users = BTreeMap::new();
    let mut invalid = 0;
    for line in raw.split(|byte| *byte == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let mut fields = line.split(|byte| *byte == b':');
        let name = fields
            .next()
            .and_then(|name| std::str::from_utf8(name).ok());
        let _password = fields.next();
        let uid = fields
            .next()
            .and_then(|uid| std::str::from_utf8(uid).ok())
            .and_then(|uid| uid.parse::<u32>().ok());
        let Some(uid) = uid else {
            invalid += 1;
            continue;
        };
        let name = name
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= MAX_USER_NAME_BYTES
                    && !name.chars().any(char::is_control)
            })
            .map_or_else(
                || {
                    // The numeric identity still names a quota even when a local
                    // account label cannot be represented safely in the report.
                    invalid += 1;
                    uid.to_string()
                },
                str::to_string,
            );
        users.entry(uid).or_insert(name);
    }
    (users, invalid)
}

fn process_users(proc_root: &Path, issues: &mut Vec<String>) -> BTreeSet<u32> {
    let mut users = BTreeSet::new();
    let entries = match fs::read_dir(proc_root) {
        Ok(entries) => entries,
        Err(error) => {
            issues.push(format!("could not inspect active process owners: {error}"));
            return users;
        }
    };
    let mut failures = 0;
    for (count, entry) in entries.enumerate() {
        if count >= MAX_PROCESS_ENTRIES {
            issues.push("active process owner inventory exceeded its entry bound".to_string());
            break;
        }
        let Ok(entry) = entry else {
            failures += 1;
            continue;
        };
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        match fs::symlink_metadata(entry.path()) {
            Ok(metadata) if metadata.is_dir() && metadata.uid() != 0 => {
                users.insert(metadata.uid());
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => failures += 1,
        }
    }
    if failures != 0 {
        issues.push(format!(
            "could not read ownership of {failures} process entries; coverage is partial"
        ));
    }
    users
}

fn selected_users(
    local: &BTreeMap<u32, String>,
    active: &BTreeSet<u32>,
    effective_uid: u32,
    can_query_others: bool,
) -> (Vec<(u32, String)>, bool) {
    let mut ids = vec![effective_uid];
    let mut seen = BTreeSet::from([effective_uid]);
    if can_query_others {
        // Keep the current and active users ahead of inactive local accounts
        // when a pathological inventory exceeds the explicit coverage bound.
        for uid in active.iter().chain(local.keys()).copied() {
            if uid != 0 && seen.insert(uid) {
                ids.push(uid);
            }
        }
    }
    let truncated = ids.len() > MAX_QUOTA_USERS;
    ids.truncate(MAX_QUOTA_USERS);
    let users = ids
        .into_iter()
        .map(|uid| {
            let user = local.get(&uid).cloned().unwrap_or_else(|| uid.to_string());
            (uid, user)
        })
        .collect();
    (users, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finite_quota(uid: u32, device_id: u64, bytes: u64, inodes: u64) -> sbh_quota::UserQuota {
        sbh_quota::UserQuota {
            uid,
            device_id,
            bytes: sbh_quota::QuotaUsage {
                used: bytes,
                soft_limit: None,
                hard_limit: Some(1000),
            },
            inodes: sbh_quota::QuotaUsage {
                used: inodes,
                soft_limit: None,
                hard_limit: Some(100),
            },
        }
    }

    #[test]
    fn quota_enumeration_verifies_identity_after_all_users_and_preserves_finite_evidence() {
        let mut mount = TmpfsQuotaMount {
            mount_point: "/tmp".into(),
            issues: vec!["selected user coverage is partial".into()],
            ..TmpfsQuotaMount::default()
        };
        let users = [
            (1000, "byte-user".into()),
            (1001, "inode-user".into()),
            (1002, "unlimited".into()),
            (1003, "unreadable".into()),
        ];
        let reads = std::cell::Cell::new(0);
        collect_mount_users(
            &mut mount,
            7,
            &users,
            |uid| {
                reads.set(reads.get() + 1);
                match uid {
                    1000 => Ok(finite_quota(uid, 7, 970, 1)),
                    1001 => Ok(finite_quota(uid, 7, 100, 100)),
                    1002 => {
                        let mut usage = finite_quota(uid, 7, 1000, 100);
                        usage.bytes.hard_limit = None;
                        usage.inodes.hard_limit = None;
                        Ok(usage)
                    }
                    _ => Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
                }
            },
            |path| {
                assert_eq!(path, Path::new("/tmp"));
                assert_eq!(reads.get(), users.len());
                Ok(7)
            },
        );
        assert_eq!(mount.device_id, Some(7));
        assert_eq!(mount.users.len(), 2);
        assert_eq!(mount.users[0].user, "byte-user");
        assert_eq!(mount.users[0].used_bytes, 970);
        assert_eq!(mount.users[0].block_limit_bytes(), Some(1000));
        assert_eq!(mount.users[0].level(), "red");
        assert_eq!(mount.users[1].user, "inode-user");
        assert_eq!(mount.users[1].used_inodes, 100);
        assert_eq!(mount.users[1].inode_limit(), Some(100));
        assert_eq!(mount.users[1].level(), "critical");
        assert_eq!(mount.issues.len(), 2);
        assert!(mount.issues[0].contains("coverage is partial"));
        assert!(mount.issues[1].contains("uid 1003"));
    }

    #[test]
    fn replaced_quota_mount_withholds_pressure_and_recovery_counters() {
        for (bytes, inodes) in [(970, 100), (10, 1)] {
            let mut mount = TmpfsQuotaMount {
                mount_point: "/dev/shm".into(),
                ..TmpfsQuotaMount::default()
            };
            let users = [(1000, "first".into()), (1001, "second".into())];
            let live_device = std::cell::Cell::new(7);
            let reads = std::cell::Cell::new(0);
            collect_mount_users(
                &mut mount,
                7,
                &users,
                |uid| {
                    reads.set(reads.get() + 1);
                    if uid == 1001 {
                        // The descriptor still reads device 7 while its old
                        // pathname is covered by a new filesystem.
                        live_device.set(9);
                    }
                    Ok(finite_quota(uid, 7, bytes, inodes))
                },
                |path| {
                    assert_eq!(path, Path::new("/dev/shm"));
                    assert_eq!(reads.get(), 2);
                    Ok(live_device.get())
                },
            );
            assert_eq!(mount.device_id, Some(7));
            assert!(mount.users.is_empty());
            assert_eq!(mount.level(), "unknown", "missing evidence is not Green");
            assert!(!mount.pressured());
            assert_eq!(mount.issues.len(), 1);
            assert!(mount.issues[0].contains("filesystem changed"));
        }
    }

    #[test]
    fn unverifiable_quota_mount_withholds_all_sampled_user_counters() {
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::PermissionDenied] {
            let mut mount = TmpfsQuotaMount {
                mount_point: "/tmp".into(),
                issues: vec!["selected user coverage is partial".into()],
                ..TmpfsQuotaMount::default()
            };
            let users = [(1000, "healthy".into()), (1001, "pressured".into())];
            let reads = std::cell::Cell::new(0);
            collect_mount_users(
                &mut mount,
                7,
                &users,
                |uid| {
                    reads.set(reads.get() + 1);
                    Ok(if uid == 1000 {
                        finite_quota(uid, 7, 10, 1)
                    } else {
                        finite_quota(uid, 7, 970, 100)
                    })
                },
                |path| {
                    assert_eq!(path, Path::new("/tmp"));
                    assert_eq!(reads.get(), 2);
                    Err(io::Error::new(kind, "mount is unavailable"))
                },
            );
            assert!(mount.users.is_empty());
            assert_eq!(mount.level(), "unknown");
            assert_eq!(mount.issues.len(), 2);
            assert!(mount.issues[0].contains("coverage is partial"));
            assert!(mount.issues[1].contains("identity could not be verified"));
        }
    }

    #[test]
    fn writable_tmpfs_quota_states_distinguish_disabled_from_absent() {
        let mounts = tmpfs_quota_states(
            b"tmpfs /tmp tmpfs rw,usrquota,uid=1000 0 0\n\
              tmpfs /both tmpfs rw,quota 0 0\n\
              tmpfs /group tmpfs rw,grpquota 0 0\n\
              tmpfs /readonly tmpfs ro,usrquota 0 0\n\
              tmpfs /value tmpfs rw,usrquota=1 0 0\n\
              tmpfs /other tmpfs rw,nousrquota 0 0\n\
              device /disk ext4 rw,usrquota 0 0\n\
              tmpfs /tmp tmpfs rw 0 0\n",
        )
        .unwrap();
        for path in ["/both", "/tmp"] {
            assert_eq!(mounts.get(Path::new(path)), Some(&true));
        }
        for path in ["/group", "/value", "/other"] {
            assert_eq!(mounts.get(Path::new(path)), Some(&false));
        }
        for path in ["/readonly", "/disk", "/absent"] {
            assert!(!mounts.contains_key(Path::new(path)));
        }
    }

    #[test]
    fn quota_disabled_parent_cannot_cover_a_different_device() {
        let mount = Path::new("/dev/shm");
        if mounted_tmpfs_quota_states().unwrap().get(mount) != Some(&false) {
            return;
        }
        let Ok(directory) = tempfile::tempdir_in(mount) else {
            return;
        };
        assert!(
            read_tmpfs_quota_for_user(directory.path(), mount, 0)
                .unwrap()
                .is_none()
        );

        // The target is lexically on this mount but now resolves to procfs.
        let target = directory.path().join("job");
        std::os::unix::fs::symlink("/proc/self", &target).unwrap();
        let error = read_tmpfs_quota_for_user(&target, mount, 0).unwrap_err();
        assert!(matches!(error, SbhError::FsStats { .. }));
    }

    #[test]
    fn a_directory_on_tmpfs_is_not_evidence_that_mount_quotas_are_disabled() {
        let mount = Path::new("/dev/shm");
        if sbh_quota::TmpfsQuotaReader::open(mount).is_err() {
            return;
        }
        let Ok(directory) = tempfile::tempdir_in(mount) else {
            return;
        };
        let error = read_tmpfs_quota_for_user(directory.path(), directory.path(), 0).unwrap_err();
        assert!(matches!(error, SbhError::FsStats { .. }));
    }

    #[test]
    fn quota_mount_paths_keep_non_utf8_bytes_and_escaped_separators() {
        let raw = b"tmpfs /a\\040b\\134\xff tmpfs rw,usrquota 0 0\n";
        let mounts = tmpfs_quota_states(raw).unwrap();
        let path = mounts.keys().next().unwrap();
        assert_eq!(path.as_os_str().as_encoded_bytes(), b"/a b\\\xff");
    }

    #[test]
    fn malformed_mount_inventory_is_unknown_without_echoing_options() {
        let error = tmpfs_quota_states(b"tmpfs /tmp tmpfs secret=token,usrquota bad 0\n")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("secret"));
        assert!(!error.contains("token"));
        assert!(tmpfs_quota_states(b"").is_err());
    }

    #[test]
    fn capability_detection_does_not_assume_root_or_other_capabilities() {
        assert_eq!(
            has_admin_capability(b"CapEff:\t0000000000200000\n"),
            Some(true)
        );
        assert_eq!(
            has_admin_capability(b"CapEff:\t0000000000000001\n"),
            Some(false)
        );
        assert_eq!(has_admin_capability(b"Uid:\t0 0 0 0\n"), None);
        assert_eq!(has_admin_capability(b"CapEff:\tinvalid\n"), None);
    }

    #[test]
    fn relevant_users_include_active_unknown_accounts_and_deduplicate_ids() {
        let (local, invalid) = local_users(
            b"root:x:0:0::/:/bin/sh\n\
              dev:x:1000:1000::/:/bin/sh\n\
              duplicate:x:1000:1000::/:/bin/sh\n\
              service:x:25:25::/:/bin/false\n\
              broken:x:not-a-uid:1000::/:/bin/sh\n",
        );
        assert_eq!(invalid, 1);
        let active = BTreeSet::from([0, 1000, 2345]);
        let (selected, truncated) = selected_users(&local, &active, 1000, true);
        assert_eq!(
            selected,
            [
                (1000, "dev".into()),
                (2345, "2345".into()),
                (25, "service".into())
            ]
        );
        assert!(!truncated);
        assert_eq!(
            selected_users(&local, &active, 1000, false).0,
            [(1000, "dev".into())]
        );
        assert_eq!(
            selected_users(&local, &active, 0, false).0,
            [(0, "root".into())]
        );
    }

    #[test]
    fn bounded_user_inventory_keeps_effective_and_active_users_first() {
        let local = (1..=5_000).map(|uid| (uid, uid.to_string())).collect();
        let active = BTreeSet::from([90_000]);
        let (selected, truncated) = selected_users(&local, &active, 80_000, true);
        assert!(truncated);
        assert_eq!(selected.len(), MAX_QUOTA_USERS);
        assert_eq!(selected[0].0, 80_000);
        assert_eq!(selected[1].0, 90_000);
    }

    #[test]
    fn global_query_budget_preserves_active_prefixes_across_mounts() {
        let local = (1..=5).map(|uid| (uid, uid.to_string())).collect();
        let (users, _) = selected_users(&local, &BTreeSet::from([90_000]), 80_000, true);
        let mut budget = 6;
        for remaining_mounts in (1..=3).rev() {
            let (selected, omitted) = budgeted_users(&users, &mut budget, remaining_mounts);
            assert_eq!(selected, &users[..2]);
            assert_eq!(selected[0].0, 80_000);
            assert_eq!(selected[1].0, 90_000);
            assert_eq!(omitted, users.len() - 2);
        }
        assert_eq!(budget, 0);
        let (selected, omitted) = budgeted_users(&users, &mut budget, 1);
        assert!(selected.is_empty());
        assert_eq!(omitted, users.len());

        let many_users: Vec<_> = (0..MAX_QUOTA_USERS)
            .map(|uid| (u32::try_from(uid).unwrap(), uid.to_string()))
            .collect();
        let mut full_budget = MAX_QUOTA_QUERIES;
        let mut queried = 0;
        for remaining_mounts in (1..=MAX_QUOTA_MOUNTS).rev() {
            let (selected, omitted) =
                budgeted_users(&many_users, &mut full_budget, remaining_mounts);
            assert!(!selected.is_empty());
            assert!(omitted > 0);
            queried += selected.len();
        }
        assert_eq!(queried, MAX_QUOTA_QUERIES);
        assert_eq!(full_budget, 0);
    }

    #[test]
    fn malformed_account_names_keep_numeric_quota_identity() {
        let (local, invalid) = local_users(
            b"\xff:x:1234:1234::/:/bin/sh\n\
              bad\x1bname:x:1235:1235::/:/bin/sh\n\
              bad-uid:x:no-uid:1236::/:/bin/sh\n",
        );
        assert_eq!(invalid, 3);
        assert_eq!(local.get(&1234).map(String::as_str), Some("1234"));
        assert_eq!(local.get(&1235).map(String::as_str), Some("1235"));
        let (selected, _) = selected_users(&local, &BTreeSet::new(), 1000, true);
        assert_eq!(selected.len(), 3);
        let oversized = format!(
            "{}:x:1236:1236::/:/bin/sh\n",
            "a".repeat(MAX_USER_NAME_BYTES + 1)
        );
        let (local, invalid) = local_users(oversized.as_bytes());
        assert_eq!(invalid, 1);
        assert_eq!(local.get(&1236).map(String::as_str), Some("1236"));
    }

    #[test]
    fn process_owner_inventory_does_not_follow_numeric_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("target")).unwrap();
        fs::write(directory.path().join("456"), b"not a process directory").unwrap();
        std::os::unix::fs::symlink("target", directory.path().join("789")).unwrap();
        let mut issues = Vec::new();
        assert!(process_users(directory.path(), &mut issues).is_empty());
        fs::create_dir(directory.path().join("123")).unwrap();
        let users = process_users(directory.path(), &mut issues);
        let uid = directory.path().metadata().unwrap().uid();
        assert_eq!(
            users,
            if uid == 0 {
                BTreeSet::new()
            } else {
                BTreeSet::from([uid])
            }
        );
        assert!(issues.is_empty());
    }
}
