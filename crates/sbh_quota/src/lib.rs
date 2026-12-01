//! Read-only Linux tmpfs user quota inspection.
//!
//! The application stays unsafe-free. This boundary uses libc's Linux quota
//! layout, constants and architecture-specific syscall number. It never enables,
//! changes or disables quotas. Kernel errors remain errors, not unlimited space.
//!
//! See `quotactl_fd(2)`, `Q_GETQUOTA(2const)` and `dqblk(2type)` in Linux man-pages.
//! The Linux UAPI `linux/quota.h` specifies 1024-byte quota limit blocks; current
//! space is already measured in bytes. Soft limits may have an unexpired grace
//! period, so reaching one is reporting evidence, not proof of a failed write.

#![cfg(target_os = "linux")]
#![deny(unsafe_op_in_unsafe_fn)]

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

const QUOTA_BLOCK_BYTES: u64 = 1024;
const REQUIRED_FIELDS: u32 =
    libc::QIF_BLIMITS | libc::QIF_SPACE | libc::QIF_ILIMITS | libc::QIF_INODES;

/// Usage and optional finite boundaries, in bytes or inodes as documented by
/// the containing field. A missing boundary means a successful zero-limit read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaUsage {
    /// Current amount charged to the user; this may exceed either limit.
    pub used: u64,
    /// Preferred boundary, which may allow a grace period.
    pub soft_limit: Option<u64>,
    /// Absolute boundary.
    pub hard_limit: Option<u64>,
}

impl QuotaUsage {
    /// Smallest finite reporting boundary, preserving a soft limit's warning.
    #[must_use]
    pub fn effective_limit(&self) -> Option<u64> {
        match (self.soft_limit, self.hard_limit) {
            (Some(soft), Some(hard)) => Some(soft.min(hard)),
            (Some(limit), None) | (None, Some(limit)) => Some(limit),
            (None, None) => None,
        }
    }
}

/// One complete user quota observation bound to the queried filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserQuota {
    /// User ID in the caller's user namespace.
    pub uid: u32,
    /// Device identity captured from the same open descriptor as the counters.
    pub device_id: u64,
    /// Charged bytes and byte limits (not filesystem blocks).
    pub bytes: QuotaUsage,
    /// Charged inode count and inode limits.
    pub inodes: QuotaUsage,
}

/// A confirmed tmpfs descriptor, retained across all user queries for a mount.
///
/// Retention prevents a path replacement from mixing users from different
/// filesystems in one report. Opening and querying are synchronous kernel calls;
/// callers that must keep a monitor responsive should use a bounded worker.
#[derive(Debug)]
pub struct TmpfsQuotaReader {
    directory: File,
    device_id: u64,
}

impl TmpfsQuotaReader {
    /// Open a directory without following its final symlink and confirm tmpfs.
    ///
    /// Linux `quotactl_fd` accepts `O_PATH` descriptors, so this does not require
    /// directory read permission or enumerate any directory contents.
    pub fn open(mount_path: &Path) -> io::Result<Self> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(mount_path)?;
        let stats = rustix::fs::fstatfs(&directory)?;
        if stats.f_type != libc::TMPFS_MAGIC as _ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "quota mount is no longer tmpfs",
            ));
        }
        let device_id = directory.metadata()?.dev();
        Ok(Self {
            directory,
            device_id,
        })
    }

    /// Device identity of the retained tmpfs descriptor.
    #[must_use]
    pub fn device_id(&self) -> u64 {
        self.device_id
    }

    /// Read one user's block and inode quotas without changing them.
    ///
    /// Unprivileged callers can inspect only their own user ID. Native failures
    /// preserve errno (including missing syscall/support or insufficient access).
    /// Incomplete fields and unrepresentable byte limits return `InvalidData`.
    pub fn read_user_quota(&self, uid: u32) -> io::Result<UserQuota> {
        let mut raw = empty_quota();
        // SAFETY: the owned descriptor stays open during this synchronous call.
        // Q_GETQUOTA is read-only. libc::dqblk is the Linux UAPI layout; `raw`
        // is initialized, properly aligned, exclusively borrowed and sized for
        // the kernel's result. The kernel does not retain its pointer. libc
        // supplies each target's syscall number and the QCMD command encoding.
        let result = unsafe {
            libc::syscall(
                libc::SYS_quotactl_fd,
                self.directory.as_raw_fd(),
                libc::QCMD(libc::Q_GETQUOTA, libc::USRQUOTA),
                uid as libc::c_uint,
                std::ptr::from_mut(&mut raw),
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        if result != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected quotactl_fd result",
            ));
        }
        decode_quota(uid, self.device_id, &raw)
    }
}

/// Open a tmpfs directory and read one user's quotas from that descriptor.
pub fn read_user_quota(mount_path: &Path, uid: u32) -> io::Result<UserQuota> {
    TmpfsQuotaReader::open(mount_path)?.read_user_quota(uid)
}

fn empty_quota() -> libc::dqblk {
    libc::dqblk {
        dqb_bhardlimit: 0,
        dqb_bsoftlimit: 0,
        dqb_curspace: 0,
        dqb_ihardlimit: 0,
        dqb_isoftlimit: 0,
        dqb_curinodes: 0,
        dqb_btime: 0,
        dqb_itime: 0,
        dqb_valid: 0,
    }
}

fn finite_limit(value: u64) -> Option<u64> {
    (value != 0).then_some(value)
}

fn byte_limit(blocks: u64) -> io::Result<Option<u64>> {
    blocks
        .checked_mul(QUOTA_BLOCK_BYTES)
        .map(finite_limit)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "quota byte limit overflows u64"))
}

fn decode_quota(uid: u32, device_id: u64, raw: &libc::dqblk) -> io::Result<UserQuota> {
    if raw.dqb_valid & REQUIRED_FIELDS != REQUIRED_FIELDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel did not return complete block and inode quota counters",
        ));
    }
    Ok(UserQuota {
        uid,
        device_id,
        bytes: QuotaUsage {
            used: raw.dqb_curspace,
            soft_limit: byte_limit(raw.dqb_bsoftlimit)?,
            hard_limit: byte_limit(raw.dqb_bhardlimit)?,
        },
        inodes: QuotaUsage {
            used: raw.dqb_curinodes,
            soft_limit: finite_limit(raw.dqb_isoftlimit),
            hard_limit: finite_limit(raw.dqb_ihardlimit),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_byte_and_inode_units_without_clamping_exhausted_usage() {
        let mut raw = empty_quota();
        raw.dqb_valid = libc::QIF_ALL;
        raw.dqb_curspace = 4_097;
        raw.dqb_bsoftlimit = 2;
        raw.dqb_bhardlimit = 4;
        raw.dqb_curinodes = 31;
        raw.dqb_isoftlimit = 20;
        raw.dqb_ihardlimit = 30;
        let quota = decode_quota(u32::MAX - 1, 42, &raw).unwrap();
        assert_eq!(quota.uid, u32::MAX - 1);
        assert_eq!(quota.device_id, 42);
        assert_eq!(quota.bytes.used, 4_097);
        assert_eq!(quota.bytes.soft_limit, Some(2_048));
        assert_eq!(quota.bytes.hard_limit, Some(4_096));
        assert_eq!(quota.inodes.used, 31);
        assert_eq!(quota.inodes.soft_limit, Some(20));
        assert_eq!(quota.inodes.hard_limit, Some(30));
    }

    #[test]
    fn unlimited_and_one_sided_limits_remain_distinct() {
        let mut raw = empty_quota();
        raw.dqb_valid = REQUIRED_FIELDS;
        for (soft, hard, expected) in [
            (0, 0, None),
            (2, 0, Some(2)),
            (0, 3, Some(3)),
            (4, 3, Some(3)),
            (2, 3, Some(2)),
        ] {
            raw.dqb_bsoftlimit = soft;
            raw.dqb_bhardlimit = hard;
            raw.dqb_isoftlimit = soft;
            raw.dqb_ihardlimit = hard;
            let quota = decode_quota(1000, 1, &raw).unwrap();
            assert_eq!(quota.inodes.effective_limit(), expected);
            assert_eq!(quota.bytes.effective_limit(), expected.map(|n| n * 1024));
        }
    }

    #[test]
    fn incomplete_kernel_fields_are_unknown_instead_of_unlimited() {
        for absent in [
            libc::QIF_BLIMITS,
            libc::QIF_SPACE,
            libc::QIF_ILIMITS,
            libc::QIF_INODES,
        ] {
            let mut raw = empty_quota();
            raw.dqb_valid = libc::QIF_ALL & !absent;
            assert_eq!(
                decode_quota(1000, 1, &raw).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn byte_limit_overflow_is_unknown_instead_of_wrapping() {
        let largest = u64::MAX / QUOTA_BLOCK_BYTES;
        assert_eq!(byte_limit(largest).unwrap(), Some(largest * 1024));
        assert_eq!(
            byte_limit(largest + 1).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_symlinks_files_and_non_tmpfs() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("file");
        std::fs::write(&file, b"").unwrap();
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(directory.path(), &link).unwrap();
        assert!(TmpfsQuotaReader::open(&file).is_err());
        assert!(TmpfsQuotaReader::open(&link).is_err());
        assert_eq!(
            TmpfsQuotaReader::open(Path::new("/proc"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn native_opath_quota_query_preserves_support_or_access_failures() {
        let reader = ["/dev/shm", "/tmp", "/run"]
            .into_iter()
            .find_map(|path| TmpfsQuotaReader::open(Path::new(path)).ok());
        let Some(reader) = reader else {
            eprintln!("no accessible tmpfs: native quota smoke unavailable on this host");
            return;
        };
        let uid = std::fs::metadata("/proc/self").unwrap().uid();
        match reader.read_user_quota(uid) {
            Ok(quota) => {
                assert_eq!(quota.uid, uid);
                assert_eq!(quota.device_id, reader.device_id());
                eprintln!("native O_PATH quota observation: {quota:?}");
            }
            Err(error) => {
                // These are explicit environment limitations, never fabricated
                // quota counters. EBADF/EFAULT/EINVAL would signal an ABI bug.
                assert!(
                    matches!(
                        error.raw_os_error(),
                        Some(
                            libc::EPERM
                                | libc::EACCES
                                | libc::ESRCH
                                | libc::ENOSYS
                                | libc::EOPNOTSUPP
                        )
                    ),
                    "unexpected native quota failure: {error}"
                );
                eprintln!(
                    "native O_PATH quota observation unavailable: errno={:?}: {error}",
                    error.raw_os_error()
                );
            }
        }
    }
}
