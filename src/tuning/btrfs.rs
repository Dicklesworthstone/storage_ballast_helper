//! Btrfs volumes whose automatic chunk reclaim can stall every writer.
//!
//! With `dynamic_reclaim` on, the kernel relocates data chunks to win back
//! unallocated space once less than ten chunks of 1 GiB are left, and the
//! closer that gets to zero the fuller the chunks it moves (up to 99%). A
//! commit waits for the chunk being moved. On ts2 (2026-12-21) saves and
//! `sudo` hung that way, one commit for 280 s, while `df` showed hundreds of
//! GiB free.

use std::fs;
use std::path::Path;

/// Where Linux publishes the state of mounted btrfs volumes.
pub const SYSFS_ROOT: &str = "/sys/fs/btrfs";

/// Unallocated bytes under which the kernel raises its reclaim threshold
/// (`BTRFS_UNALLOC_BLOCK_GROUP_TARGET` chunks of 1 GiB).
pub const RECLAIM_TARGET_BYTES: u64 = 10 << 30;

/// Allocation and commit times of one mounted btrfs volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtrfsVolume {
    /// Its directory name under [`SYSFS_ROOT`].
    pub uuid: String,
    /// Device space that belongs to no chunk.
    pub unallocated_bytes: u64,
    /// Whether the kernel raises its reclaim threshold as space runs out.
    pub dynamic_reclaim: bool,
    /// Transactions committed since the statistics were reset.
    pub commits: u64,
    /// Time spent in those commits.
    pub total_commit_ms: u64,
    /// The longest of them.
    pub max_commit_ms: u64,
}

impl BtrfsVolume {
    /// Whether the kernel is moving ever fuller chunks to find space.
    #[must_use]
    pub const fn reclaim_can_stall(&self) -> bool {
        self.dynamic_reclaim && self.unallocated_bytes < RECLAIM_TARGET_BYTES
    }

    /// Mean commit time, 0 before the first commit.
    #[must_use]
    pub const fn average_commit_ms(&self) -> u64 {
        match self.total_commit_ms.checked_div(self.commits) {
            Some(average) => average,
            None => 0,
        }
    }
}

/// The volumes under `sysfs` (see [`SYSFS_ROOT`]), by UUID. Reads need no
/// privilege. A volume whose allocation cannot be read is left out.
#[must_use]
pub fn volumes(sysfs: &Path) -> Vec<BtrfsVolume> {
    let mut found: Vec<BtrfsVolume> = children(sysfs)
        .iter()
        .filter_map(|dir| read_volume(dir))
        .collect();
    found.sort_by(|a, b| a.uuid.cmp(&b.uuid));
    found
}

fn read_volume(dir: &Path) -> Option<BtrfsVolume> {
    let mut allocated = None;
    let mut dynamic_reclaim = false;
    // data, metadata and system, or mixed; plain files here have no children.
    for kind in children(&dir.join("allocation")) {
        if let Some(bytes) = number(&kind.join("disk_total")) {
            allocated = Some(bytes.saturating_add(allocated.unwrap_or(0)));
            // Kernels before 6.11 have no such file.
            dynamic_reclaim |= number(&kind.join("dynamic_reclaim")) == Some(1);
        }
    }
    let device_bytes = children(&dir.join("devices"))
        .iter()
        .map(|device| number(&device.join("size")).map(|sectors| sectors.saturating_mul(512)))
        .sum::<Option<u64>>()
        .filter(|bytes| *bytes > 0)?;
    let stats = fs::read_to_string(dir.join("commit_stats")).unwrap_or_default();
    let stat = |name: &str| {
        stats
            .lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse().ok())
            .unwrap_or(0)
    };
    Some(BtrfsVolume {
        uuid: dir.file_name()?.to_string_lossy().into_owned(),
        unallocated_bytes: device_bytes.saturating_sub(allocated?),
        dynamic_reclaim,
        commits: stat("commits "),
        total_commit_ms: stat("total_commit_ms "),
        max_commit_ms: stat("max_commit_ms "),
    })
}

fn children(dir: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default()
}

fn number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn volume(sysfs: &Path, uuid: &str, device_gib: &[u64], data_gib: u64, dynamic: Option<u8>) {
        let dir = sysfs.join(uuid);
        for (kind, gib) in [("data", data_gib), ("metadata", 4), ("system", 0)] {
            let kind = dir.join("allocation").join(kind);
            fs::create_dir_all(&kind).unwrap();
            fs::write(kind.join("disk_total"), format!("{}\n", gib * GIB)).unwrap();
            if let Some(dynamic) = dynamic {
                fs::write(kind.join("dynamic_reclaim"), format!("{dynamic}\n")).unwrap();
            }
        }
        fs::write(dir.join("allocation/global_rsv_size"), "536870912\n").unwrap();
        for (index, gib) in device_gib.iter().enumerate() {
            let device = dir.join(format!("devices/sd{index}"));
            fs::create_dir_all(&device).unwrap();
            fs::write(device.join("size"), format!("{}\n", gib * GIB / 512)).unwrap();
        }
        fs::write(
            dir.join("commit_stats"),
            "commits 4\ncur_commit_ms 0\nlast_commit_ms 9\nmax_commit_ms 279742\ntotal_commit_ms 8000\n",
        )
        .unwrap();
    }

    #[test]
    fn a_volume_can_stall_only_with_dynamic_reclaim_and_under_ten_chunks_left() {
        let sysfs = tempfile::tempdir().unwrap();
        // `features` sits beside the volumes and is not one.
        fs::create_dir(sysfs.path().join("features")).unwrap();
        volume(sysfs.path(), "a-exhausted", &[60, 40], 95, Some(1));
        volume(sysfs.path(), "b-reclaim-off", &[100], 96, Some(0));
        volume(sysfs.path(), "c-roomy", &[100], 86, Some(1));
        volume(sysfs.path(), "d-old-kernel", &[100], 96, None);

        let found = volumes(sysfs.path());
        let seen: Vec<_> = found
            .iter()
            .map(|v| {
                (
                    v.uuid.as_str(),
                    v.unallocated_bytes / GIB,
                    v.reclaim_can_stall(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                ("a-exhausted", 1, true),
                ("b-reclaim-off", 0, false),
                ("c-roomy", 10, false),
                ("d-old-kernel", 0, false),
            ]
        );
        assert_eq!(found[0].average_commit_ms(), 2000);
        assert_eq!(found[0].max_commit_ms, 279_742);
        assert!(volumes(&sysfs.path().join("absent")).is_empty());
    }

    #[test]
    fn a_volume_with_an_unreadable_device_size_is_not_reported() {
        let sysfs = tempfile::tempdir().unwrap();
        volume(sysfs.path(), "degraded", &[100], 96, Some(1));
        fs::create_dir(sysfs.path().join("degraded/devices/missing")).unwrap();
        assert!(volumes(sysfs.path()).is_empty());
    }
}
