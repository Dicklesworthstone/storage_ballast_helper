//! Per-user tmpfs quota observations for status and notifications.
//!
//! Filesystem free space and a user's allocation limit are different facts.
//! These observations never authorize reclamation or replace `statvfs` data.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Maximum age of quota evidence, measured from the start of native collection.
pub const TMPFS_QUOTA_FRESHNESS_SECS: u64 = 30;

/// Availability of the independent quota observation, not a controller mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmpfsQuotaStatus {
    /// Collection completed without a recorded visibility gap.
    Known,
    /// Collection completed but some mounts or users could not be observed.
    Partial,
    /// A bounded worker has not completed its current observation.
    Pending,
    /// No usable observation is available, including a blocked or failed read.
    #[default]
    Unavailable,
    /// The original observation is too old to establish current quota pressure.
    Stale,
}

impl TmpfsQuotaStatus {
    /// Stable text used by status and metrics renderers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Partial => "partial",
            Self::Pending => "pending",
            Self::Unavailable => "unavailable",
            Self::Stale => "stale",
        }
    }
}

/// Reporting-only quota evidence carried independently of filesystem pressure.
///
/// Publishing state or completing a slow worker never renews sampled_at.
/// Readers must use fresh_report_at instead of treating report as current.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TmpfsQuotaState {
    /// Producer lifecycle status; readers additionally apply the freshness cap.
    pub status: TmpfsQuotaStatus,
    /// UTC time when the native probe began, not when state.json was written.
    pub sampled_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Completed counters and their coverage issues. Stale rows are historical.
    pub report: TmpfsQuotaReport,
    /// Worker-level failure, distinct from per-mount or per-user coverage gaps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_issue: Option<String>,
}

impl TmpfsQuotaState {
    /// Evaluate availability at a caller-supplied clock without renewing data.
    #[must_use]
    pub fn effective_status_at(&self, now: chrono::DateTime<chrono::Utc>) -> TmpfsQuotaStatus {
        let fresh = self
            .sampled_at
            .and_then(|sampled| now.signed_duration_since(sampled).to_std().ok())
            .is_some_and(|age| age < std::time::Duration::from_secs(TMPFS_QUOTA_FRESHNESS_SECS));
        match self.status {
            TmpfsQuotaStatus::Known | TmpfsQuotaStatus::Partial if !fresh => {
                TmpfsQuotaStatus::Stale
            }
            TmpfsQuotaStatus::Known
                if self.observation_issue.is_some()
                    || !self.report.issues.is_empty()
                    || self
                        .report
                        .mounts
                        .iter()
                        .any(|mount| !mount.issues.is_empty()) =>
            {
                TmpfsQuotaStatus::Partial
            }
            TmpfsQuotaStatus::Pending if !fresh => TmpfsQuotaStatus::Unavailable,
            status => status,
        }
    }

    /// Borrow only current measured evidence. Partial coverage can still contain
    /// real alarms; missing users never imply recovery or unlimited capacity.
    #[must_use]
    pub fn fresh_report_at(&self, now: chrono::DateTime<chrono::Utc>) -> Option<&TmpfsQuotaReport> {
        matches!(
            self.effective_status_at(now),
            TmpfsQuotaStatus::Known | TmpfsQuotaStatus::Partial
        )
        .then_some(&self.report)
    }
}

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
    /// JSON uses display-safe text; the in-memory collector retains native bytes.
    #[serde(serialize_with = "serialize_mount_point")]
    pub mount_point: PathBuf,
    /// Device identity captured from the opened mount, when available.
    pub device_id: Option<u64>,
    /// Successful native reads, including unlimited users. Explicit successes
    /// distinguish current counters from users missing through partial coverage.
    /// Unlimited rows do not prove recovery of a previously finite boundary.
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
    /// Native enumeration was restricted to this UID by the reader's privileges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restricted_to_uid: Option<u32>,
    /// Only mounts with user quota accounting enabled are included.
    pub mounts: Vec<TmpfsQuotaMount>,
    /// Inventory/visibility gaps that are not specific to a single mount.
    pub issues: Vec<String>,
}

fn serialize_mount_point<S: serde::Serializer>(
    path: &std::path::Path,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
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
    fn quota_state_freshness_uses_probe_start_and_preserves_partial_coverage() {
        let sampled = chrono::DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut state = TmpfsQuotaState {
            status: TmpfsQuotaStatus::Known,
            sampled_at: Some(sampled),
            ..TmpfsQuotaState::default()
        };
        assert!(state.fresh_report_at(sampled).is_some());
        assert!(
            state
                .fresh_report_at(sampled + chrono::Duration::milliseconds(29_999))
                .is_some()
        );
        for now in [
            sampled + chrono::Duration::seconds(30),
            sampled + chrono::Duration::hours(1),
            sampled - chrono::Duration::milliseconds(1),
        ] {
            assert!(state.fresh_report_at(now).is_none());
            assert_eq!(state.effective_status_at(now), TmpfsQuotaStatus::Stale);
        }
        state
            .report
            .issues
            .push("another user's quota is unreadable".into());
        assert_eq!(
            state.effective_status_at(sampled),
            TmpfsQuotaStatus::Partial
        );
        assert_eq!(state.fresh_report_at(sampled).unwrap().issues.len(), 1);
        state.sampled_at = None;
        assert!(state.fresh_report_at(sampled).is_none());
        assert_eq!(state.effective_status_at(sampled), TmpfsQuotaStatus::Stale);
    }

    #[test]
    fn pending_failed_and_expired_quota_states_never_supply_live_counters() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        for status in [
            TmpfsQuotaStatus::Pending,
            TmpfsQuotaStatus::Unavailable,
            TmpfsQuotaStatus::Stale,
        ] {
            let state = TmpfsQuotaState {
                status,
                sampled_at: Some(now),
                ..TmpfsQuotaState::default()
            };
            assert!(state.fresh_report_at(now).is_none());
            assert_eq!(state.effective_status_at(now), status);
            if status == TmpfsQuotaStatus::Pending {
                assert_eq!(
                    state.effective_status_at(now + chrono::Duration::seconds(30)),
                    TmpfsQuotaStatus::Unavailable
                );
            }
        }
        let old: TmpfsQuotaState = serde_json::from_str("{}").unwrap();
        assert_eq!(old.status, TmpfsQuotaStatus::Unavailable);
        assert!(old.fresh_report_at(now).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn quota_state_serializes_non_utf8_mounts_without_losing_counters() {
        use std::os::unix::ffi::OsStringExt as _;
        let mount = PathBuf::from(std::ffi::OsString::from_vec(b"/tmp/quota-\xff".to_vec()));
        let state = TmpfsQuotaState {
            status: TmpfsQuotaStatus::Partial,
            report: TmpfsQuotaReport {
                restricted_to_uid: None,
                mounts: vec![TmpfsQuotaMount {
                    mount_point: mount.clone(),
                    device_id: Some(7),
                    users: vec![UserQuotaUsage {
                        uid: 1000,
                        user: "dev".into(),
                        used_bytes: 1000,
                        block_hard_limit_bytes: 1000,
                        ..UserQuotaUsage::default()
                    }],
                    issues: vec!["another user is unavailable".into()],
                }],
                issues: Vec::new(),
            },
            ..TmpfsQuotaState::default()
        };
        let json = serde_json::to_value(&state).unwrap();
        assert_eq!(
            json["report"]["mounts"][0]["mount_point"],
            "/tmp/quota-\u{fffd}"
        );
        assert_eq!(json["report"]["mounts"][0]["users"][0]["used_bytes"], 1000);
        assert_eq!(state.report.mounts[0].mount_point, mount);
        let read: TmpfsQuotaState = serde_json::from_value(json).unwrap();
        assert_eq!(read.report.mounts[0].users[0].level(), "critical");
        assert_eq!(read.report.mounts[0].issues.len(), 1);
    }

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
