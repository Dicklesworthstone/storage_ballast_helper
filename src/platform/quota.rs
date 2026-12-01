//! Per-user tmpfs quota observations for status and notifications.
//!
//! Filesystem free space and a user's allocation limit are different facts.
//! These observations never authorize reclamation or replace `statvfs` data.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Native user quota counters. Block limits have already been converted to bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserQuotaUsage {
    /// Numeric user identity; names are display information only.
    pub uid: u32,
    /// Local account name, or a numeric fallback when no name is known.
    pub user: String,
    /// Bytes currently charged to this user.
    #[serde(default)]
    pub used_bytes: u64,
    /// Preferred byte limit; zero means no soft limit.
    #[serde(default)]
    pub block_soft_limit_bytes: u64,
    /// Absolute byte limit; zero means no hard limit.
    #[serde(default)]
    pub block_hard_limit_bytes: u64,
    /// Inodes currently charged to this user.
    #[serde(default)]
    pub used_inodes: u64,
    /// Preferred inode limit; zero means no soft limit.
    #[serde(default)]
    pub inode_soft_limit: u64,
    /// Absolute inode limit; zero means no hard limit.
    #[serde(default)]
    pub inode_hard_limit: u64,
}

impl UserQuotaUsage {
    /// First finite byte boundary. A soft limit can warn before its grace expires.
    #[must_use]
    pub fn block_limit_bytes(&self) -> Option<u64> {
        finite_limit(self.block_soft_limit_bytes, self.block_hard_limit_bytes)
    }

    /// First finite inode boundary.
    #[must_use]
    pub fn inode_limit(&self) -> Option<u64> {
        finite_limit(self.inode_soft_limit, self.inode_hard_limit)
    }

    /// Percentage of the finite byte boundary, if one exists.
    #[must_use]
    pub fn block_used_pct(&self) -> Option<f64> {
        self.block_limit_bytes()
            .map(|limit| used_pct(self.used_bytes, limit))
    }

    /// Percentage of the finite inode boundary, if one exists.
    #[must_use]
    pub fn inode_used_pct(&self) -> Option<f64> {
        self.inode_limit()
            .map(|limit| used_pct(self.used_inodes, limit))
    }

    /// Most severe measured quota boundary, independent of filesystem free space.
    #[must_use]
    pub fn level(&self) -> &'static str {
        [
            quota_level(self.used_bytes, self.block_limit_bytes().unwrap_or(0)),
            quota_level(self.used_inodes, self.inode_limit().unwrap_or(0)),
        ]
        .into_iter()
        .max_by_key(|level| level_rank(level))
        .unwrap_or("unknown")
    }

    /// Whether either finite quota is at least 97 percent used.
    #[must_use]
    pub fn pressured(&self) -> bool {
        matches!(self.level(), "red" | "critical")
    }
}

/// Observed user quotas on one quota-enabled tmpfs mount.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmpfsQuotaMount {
    /// Mount spelling used for the native observation.
    pub mount_point: PathBuf,
    /// Device identity captured from the opened mount, when available.
    pub device_id: Option<u64>,
    /// Healthy finite rows are retained so a later reading can prove recovery.
    pub users: Vec<UserQuotaUsage>,
    /// Reads that could not be completed; missing counters never mean no limit.
    pub issues: Vec<String>,
}

impl TmpfsQuotaMount {
    /// Most severe known user quota on this mount.
    #[must_use]
    pub fn level(&self) -> &'static str {
        self.users
            .iter()
            .map(UserQuotaUsage::level)
            .max_by_key(|level| level_rank(level))
            .unwrap_or("unknown")
    }

    /// Whether a measured user quota is near or beyond its finite boundary.
    #[must_use]
    pub fn pressured(&self) -> bool {
        matches!(self.level(), "red" | "critical")
    }
}

/// Read-only, reporting-only inventory of tmpfs user quota observations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TmpfsQuotaReport {
    /// Only mounts with user quota accounting enabled are included.
    pub mounts: Vec<TmpfsQuotaMount>,
    /// Inventory/visibility gaps that are not specific to a single mount.
    pub issues: Vec<String>,
}

/// Classify the boundary with exact arithmetic, including very large counters.
/// A zero limit is unknown/unlimited evidence, never a recovery observation.
#[must_use]
pub fn quota_level(used: u64, limit: u64) -> &'static str {
    if limit == 0 {
        "unknown"
    } else if used >= limit {
        "critical"
    } else if u128::from(used) * 100 >= u128::from(limit) * 97 {
        "red"
    } else {
        "green"
    }
}

fn finite_limit(soft: u64, hard: u64) -> Option<u64> {
    match (soft, hard) {
        (0, 0) => None,
        (0, limit) | (limit, 0) => Some(limit),
        _ => Some(soft.min(hard)),
    }
}

#[allow(clippy::cast_precision_loss)]
fn used_pct(used: u64, limit: u64) -> f64 {
    100.0 * (used as f64 / limit as f64)
}

fn level_rank(level: &str) -> u8 {
    match level {
        "critical" => 3,
        "red" => 2,
        "green" => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_boundaries_do_not_round_up_or_overflow() {
        assert_eq!(quota_level(969, 1000), "green");
        assert_eq!(quota_level(970, 1000), "red");
        assert_eq!(quota_level(999, 1000), "red");
        assert_eq!(quota_level(1000, 1000), "critical");
        assert_eq!(quota_level(u64::MAX, 0), "unknown");
        let limit = u64::MAX;
        let edge = u64::try_from((u128::from(limit) * 97).div_ceil(100)).unwrap();
        assert_eq!(quota_level(edge - 1, limit), "green");
        assert_eq!(quota_level(edge, limit), "red");
        assert_eq!(quota_level(limit, limit), "critical");
    }

    #[test]
    fn finite_limits_and_independent_inode_pressure_are_preserved() {
        let mut user = UserQuotaUsage {
            used_bytes: 980,
            block_soft_limit_bytes: 2000,
            block_hard_limit_bytes: 1000,
            ..UserQuotaUsage::default()
        };
        assert_eq!(user.block_limit_bytes(), Some(1000));
        assert_eq!(user.level(), "red");
        user.block_hard_limit_bytes = 0;
        assert_eq!(user.block_limit_bytes(), Some(2000));
        assert_eq!(user.level(), "green");
        user.block_soft_limit_bytes = 0;
        assert_eq!(user.block_used_pct(), None);
        assert_eq!(user.level(), "unknown");
        user.used_inodes = 97;
        user.inode_hard_limit = 100;
        assert_eq!(user.inode_used_pct(), Some(97.0));
        assert!(user.pressured());
        user.used_inodes = 100;
        assert_eq!(user.level(), "critical");
    }
}
