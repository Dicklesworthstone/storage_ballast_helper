//! Multi-channel notification system: desktop, file, journal, and webhook channels.
//!
//! Dispatches structured notifications through configured channels with min-level
//! filtering. Each channel has one retained worker and a bounded queue, so
//! notification enqueue, reload and drop never wait for a stalled sink. Other
//! callers' synchronous service-log writes are outside this dispatch boundary.

#![allow(missing_docs)]
#![allow(clippy::cast_precision_loss)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossbeam_channel::{Sender, bounded};
use serde::{Deserialize, Serialize};

use crate::ballast::coordinator::{BallastReserveSnapshot, BallastReserveState};
use crate::monitor::pid::PressureLevel;
use crate::scanner::deletion::FreedBasis;

mod journal;

const DEFAULT_NOTIFY_INTERVAL_SECS: u64 = 60;
const DEFAULT_URGENT_NOTIFY_INTERVAL_SECS: u64 = 300;
/// Pace unchanged reserve retries when every accepting channel is backlogged.
const RESERVE_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const HISTORY_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Pending notifications per channel; an occupied worker is never replaced.
const CHANNEL_QUEUE_CAPACITY: usize = 64;
/// Desktop/webhook children get one bounded attempt on their channel's worker.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// Special-location horizons and ordinary disk pressure can cover one mount
/// but have different transitions, retry receipts and episode lifetimes.
pub(super) const SPECIAL_LOCATION_ALERT_SCOPE: &str = "special_location_pressure";
/// Filesystem recovery is an ongoing condition on one mount. Its shared
/// error code must not combine partial receipts from unrelated filesystems.
const MOUNT_RECOVERY_ALERT_SCOPE: &str = "mount_recovery";

// ──────────────────── notification level ────────────────────

/// Severity level for notification filtering. Maps 1:1 with pressure levels
/// but is a separate type since notifications can originate from non-pressure events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationLevel {
    Info,
    Warning,
    Orange,
    Red,
    Critical,
}

impl NotificationLevel {
    /// Convert from a pressure level.
    #[must_use]
    pub const fn from_pressure(level: PressureLevel) -> Self {
        match level {
            PressureLevel::Green => Self::Info,
            PressureLevel::Yellow => Self::Warning,
            PressureLevel::Orange => Self::Orange,
            PressureLevel::Red => Self::Red,
            PressureLevel::Critical => Self::Critical,
        }
    }
}

impl fmt::Display for NotificationLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => write!(f, "info"),
            Self::Warning => write!(f, "warning"),
            Self::Orange => write!(f, "orange"),
            Self::Red => write!(f, "red"),
            Self::Critical => write!(f, "critical"),
        }
    }
}

// ──────────────────── notification events ────────────────────

/// The finite per-user tmpfs quota resource described by an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserQuotaResource {
    Bytes,
    Inodes,
}

impl UserQuotaResource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Inodes => "inodes",
        }
    }
}

/// A structured notification event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NotificationEvent {
    PressureChanged {
        from: String,
        to: String,
        mount: String,
        free_pct: f64,
    },
    /// `/tmp`, `/data/tmp` or `/dev/shm` is short of room or filling up fast.
    /// `severity` says how loud the alert is. It is no pressure level: a RAM
    /// disk with 87 % free can be full in a few minutes.
    SpecialLocationAlert {
        severity: NotificationLevel,
        mount: String,
        free_pct: f64,
        reason: String,
    },
    /// Finite filesystem inode capacity, independently of free bytes.
    InodePressureChanged {
        from: String,
        to: String,
        mount: String,
        total_inodes: u64,
        available_inodes: u64,
        free_pct: f64,
    },
    /// Host swap backing capacity, independently of every tmpfs mount's size.
    SwapPressureChanged {
        from: String,
        to: String,
        swap_total_bytes: u64,
        swap_free_bytes: u64,
        free_pct: f64,
    },
    /// Per-user tmpfs limits are reported independently of mount-wide free
    /// capacity. This event supplies no deletion or pressure-control authority.
    UserQuotaPressureChanged {
        from: String,
        to: String,
        mount: String,
        uid: u32,
        user: String,
        resource: UserQuotaResource,
        used: u64,
        limit: u64,
        used_pct: f64,
    },
    PredictiveWarning {
        mount: String,
        minutes_remaining: f64,
        confidence: f64,
        /// Tier selected by the configured predictive policy that admitted
        /// this warning. Delivery may cap it for low confidence.
        action_level: NotificationLevel,
    },
    CleanupCompleted {
        items_deleted: usize,
        bytes_freed: u64,
        /// How `bytes_freed` is known; an estimate is labelled as one.
        #[serde(default)]
        freed_basis: FreedBasis,
        mount: String,
    },
    BallastReleased {
        mount: String,
        files_released: usize,
        bytes_freed: u64,
    },
    BallastReplenished {
        mount: String,
        files_replenished: usize,
    },
    /// Reserve availability changed materially on this physical pool. This
    /// describes remaining protection independently of filesystem pressure.
    BallastReserveChanged {
        mount: String,
        previous: Option<BallastReserveState>,
        reserve: BallastReserveSnapshot,
    },
    BehaviorEmergency {
        source: String,
        memory_level: String,
        disk_level: String,
        action: String,
    },
    DaemonStarted {
        version: String,
        volumes_monitored: usize,
    },
    DaemonStopped {
        reason: String,
        uptime_secs: u64,
    },
    Error {
        code: String,
        message: String,
    },
    /// The daemon used clearly more CPU than its budget
    /// (`telemetry.cpu_budget_pct`) over the last `minutes`. Both percentages
    /// are averages over them.
    CpuBudgetExceeded {
        budget_pct: f64,
        used_pct: f64,
        minutes: u32,
    },
    /// A mount is under pressure and sbh has nothing to reclaim on it: no
    /// configured root, no catalog root, no cross-device fallback and no
    /// releasable ballast. Sent once per pressure epoch.
    ///
    /// Not `level`: the record around the event has that key already.
    ReclaimUnavailable {
        mount: String,
        pressure: String,
        reason: String,
    },
    /// The system does not let sbh read a configured folder, so nothing in it
    /// is ever cleaned. Sent once, at any pressure level.
    RootUnreadable {
        path: String,
        error: String,
        next: String,
    },
    /// The policy engine changed mode (promotion, demotion, fallback,
    /// recovery, emergency escalation).
    PolicyTransition {
        transition: String,
        from: String,
        to: String,
        reason: Option<String>,
    },
}

impl NotificationEvent {
    /// The severity level of this event (for min-level filtering).
    #[must_use]
    pub fn level(&self) -> NotificationLevel {
        match self {
            Self::DaemonStarted { .. }
            | Self::DaemonStopped { .. }
            | Self::BallastReplenished { .. } => NotificationLevel::Info,

            Self::SpecialLocationAlert { severity, .. } => *severity,

            Self::PressureChanged { to, .. }
            | Self::InodePressureChanged { to, .. }
            | Self::SwapPressureChanged { to, .. }
            | Self::UserQuotaPressureChanged { to, .. } => match to.as_str() {
                "Critical" | "critical" => NotificationLevel::Critical,
                "Red" | "red" => NotificationLevel::Red,
                "Orange" | "orange" => NotificationLevel::Orange,
                "Yellow" | "yellow" => NotificationLevel::Warning,
                _ => NotificationLevel::Info,
            },

            Self::PredictiveWarning {
                action_level,
                confidence,
                ..
            } => {
                // The admitted action already reflects configured horizons and
                // their inclusive boundaries. Reclassifying its runway against
                // defaults could hide a Critical action from urgent channels.
                // Keep confidence caps independent of that time-pressure tier.
                let confidence_cap = if *confidence < 0.3 {
                    NotificationLevel::Info
                } else if *confidence < 0.5 {
                    NotificationLevel::Warning
                } else if *confidence < 0.7 {
                    NotificationLevel::Orange
                } else {
                    NotificationLevel::Critical // no cap
                };

                (*action_level).min(confidence_cap)
            }

            Self::CleanupCompleted {
                items_deleted,
                bytes_freed,
                ..
            } => {
                let ten_gb = 10 * 1_073_741_824;
                if *items_deleted > 10 || *bytes_freed > ten_gb {
                    NotificationLevel::Warning
                } else {
                    NotificationLevel::Info
                }
            }

            Self::BallastReleased { .. } => NotificationLevel::Orange,

            Self::BallastReserveChanged { reserve, .. } => match reserve.state {
                BallastReserveState::Unconfigured | BallastReserveState::Healthy => {
                    NotificationLevel::Info
                }
                BallastReserveState::Depleted | BallastReserveState::Unknown => {
                    NotificationLevel::Warning
                }
                BallastReserveState::Critical => NotificationLevel::Orange,
                BallastReserveState::Exhausted => NotificationLevel::Red,
            },

            Self::BehaviorEmergency { .. } => NotificationLevel::Critical,

            Self::Error { .. } => NotificationLevel::Red,

            Self::CpuBudgetExceeded { .. }
            | Self::RootUnreadable { .. }
            | Self::PolicyTransition { .. } => NotificationLevel::Warning,

            // The pressure level itself: Orange on an unprotected mount is
            // as loud as Orange anywhere.
            Self::ReclaimUnavailable { pressure, .. } => match pressure.as_str() {
                "critical" => NotificationLevel::Critical,
                "red" => NotificationLevel::Red,
                "orange" => NotificationLevel::Orange,
                _ => NotificationLevel::Warning,
            },
        }
    }

    /// Discriminant key for per-event-type throttling.
    #[must_use]
    pub fn type_key(&self) -> &'static str {
        match self {
            Self::PressureChanged { .. } => "pressure_changed",
            Self::SpecialLocationAlert { .. } => "special_location_alert",
            Self::InodePressureChanged { .. } => "inode_pressure_changed",
            Self::SwapPressureChanged { .. } => "swap_pressure_changed",
            Self::UserQuotaPressureChanged { .. } => "user_quota_pressure_changed",
            Self::PredictiveWarning { .. } => "predictive_warning",
            Self::CleanupCompleted { .. } => "cleanup_completed",
            Self::BallastReleased { .. } => "ballast_released",
            Self::BallastReplenished { .. } => "ballast_replenished",
            Self::BallastReserveChanged { reserve, .. } => match reserve.state {
                BallastReserveState::Unconfigured => "ballast_reserve_unconfigured",
                BallastReserveState::Healthy => "ballast_reserve_healthy",
                BallastReserveState::Depleted => "ballast_reserve_depleted",
                BallastReserveState::Critical => "ballast_reserve_critical",
                BallastReserveState::Exhausted => "ballast_reserve_exhausted",
                BallastReserveState::Unknown => "ballast_reserve_unknown",
            },
            Self::BehaviorEmergency { .. } => "behavior_emergency",
            Self::DaemonStarted { .. } => "daemon_started",
            Self::DaemonStopped { .. } => "daemon_stopped",
            Self::Error { .. } => "error",
            Self::CpuBudgetExceeded { .. } => "cpu_budget_exceeded",
            Self::ReclaimUnavailable { .. } => "reclaim_unavailable",
            Self::RootUnreadable { .. } => "root_unreadable",
            Self::PolicyTransition { .. } => "policy_transition",
        }
    }

    /// Distinct affected mounts and error codes need independent alerts.
    /// Host-wide events retain a single scope regardless of message text.
    fn throttle_scope(&self) -> &str {
        match self {
            Self::PressureChanged { mount, .. }
            | Self::SpecialLocationAlert { mount, .. }
            | Self::InodePressureChanged { mount, .. }
            | Self::UserQuotaPressureChanged { mount, .. }
            | Self::PredictiveWarning { mount, .. }
            | Self::CleanupCompleted { mount, .. }
            | Self::BallastReleased { mount, .. }
            | Self::BallastReplenished { mount, .. }
            | Self::BallastReserveChanged { mount, .. }
            | Self::ReclaimUnavailable { mount, .. } => mount,
            Self::RootUnreadable { path, .. } => path,
            Self::Error { code, .. } => code,
            Self::SwapPressureChanged { .. }
            | Self::BehaviorEmergency { .. }
            | Self::DaemonStarted { .. }
            | Self::DaemonStopped { .. }
            | Self::CpuBudgetExceeded { .. }
            | Self::PolicyTransition { .. } => "",
        }
    }

    fn delivery_scope(&self, device: Option<u64>) -> NotificationScope {
        let subject = match self {
            Self::UserQuotaPressureChanged {
                mount,
                uid,
                resource,
                ..
            } => NotificationSubject::UserQuota {
                device,
                mount: if device.is_some() {
                    String::new()
                } else {
                    mount.clone()
                },
                uid: *uid,
                resource: *resource,
            },
            _ => NotificationSubject::on_device(device, self.throttle_scope()),
        };
        (self.type_key(), subject)
    }

    /// Short human-readable summary line.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn summary(&self) -> String {
        match self {
            Self::PressureChanged {
                from,
                to,
                mount,
                free_pct,
            } => format!("Pressure {from} -> {to} on {mount} ({free_pct:.1}% free)"),
            Self::SpecialLocationAlert {
                mount,
                free_pct,
                reason,
                ..
            } => format!("Space in {mount}: {free_pct:.1}% free, {reason}"),
            Self::InodePressureChanged {
                from,
                to,
                mount,
                total_inodes,
                available_inodes,
                free_pct,
            } => format!(
                "Inode pressure {from} -> {to} on {mount} ({available_inodes}/{total_inodes} inodes available, {free_pct:.1}% free)"
            ),
            Self::SwapPressureChanged {
                from,
                to,
                swap_total_bytes,
                swap_free_bytes,
                free_pct,
            } => format!(
                "Host swap pressure {from} -> {to} ({swap_free_bytes}/{swap_total_bytes} bytes free, {free_pct:.1}% free)"
            ),
            Self::UserQuotaPressureChanged {
                from,
                to,
                mount,
                uid,
                user,
                resource,
                used,
                limit,
                used_pct,
            } => format!(
                "Tmpfs user quota pressure {from} -> {to} on {mount}: {user} (uid {uid}) uses {used}/{limit} {} ({used_pct:.1}% of quota)",
                resource.as_str()
            ),
            Self::PredictiveWarning {
                mount,
                minutes_remaining,
                confidence,
                ..
            } => {
                let pct = confidence * 100.0;
                let when = if *minutes_remaining == 0.0 {
                    "now".to_owned()
                } else if *minutes_remaining < 1.0 / 60.0 {
                    "in under 1s".to_owned()
                } else if *minutes_remaining < 1.0 {
                    format!("in {:.0}s", minutes_remaining * 60.0)
                } else {
                    format!("in {minutes_remaining:.0}m")
                };
                format!("Predicted disk full on {mount} {when} (confidence: {pct:.0}%)")
            }
            Self::CleanupCompleted {
                items_deleted,
                bytes_freed,
                freed_basis,
                ..
            } => format!(
                "Cleaned {items_deleted} {} ({})",
                if *items_deleted == 1 { "item" } else { "items" },
                freed_basis.freed_phrase(*bytes_freed)
            ),
            Self::BallastReleased {
                mount,
                files_released,
                bytes_freed,
            } => {
                let gb = *bytes_freed as f64 / 1_073_741_824.0;
                format!("Released {files_released} ballast files on {mount} ({gb:.1} GB)")
            }
            Self::BallastReplenished {
                mount,
                files_replenished,
            } => format!("Replenished {files_replenished} ballast files on {mount}"),
            Self::BallastReserveChanged { reserve, .. } => reserve.summary(),
            Self::BehaviorEmergency {
                source,
                memory_level,
                disk_level,
                action,
            } => {
                format!(
                    "Emergency pressure response from {source}: memory={memory_level} disk or swap={disk_level} ({action})"
                )
            }
            Self::DaemonStarted {
                version,
                volumes_monitored,
            } => format!("sbh v{version} started, monitoring {volumes_monitored} volumes"),
            Self::DaemonStopped {
                reason,
                uptime_secs,
            } => {
                let hours = uptime_secs / 3600;
                let minutes = (uptime_secs % 3600) / 60;
                format!("sbh stopped ({reason}) after {hours}h {minutes}m")
            }
            Self::Error { code, message } => format!("[{code}] {message}"),
            Self::CpuBudgetExceeded {
                budget_pct,
                used_pct,
                minutes,
            } => format!(
                "sbh daemon used {used_pct:.1}% of a core over the last {minutes} min, more than its CPU budget of {budget_pct:.1}%"
            ),
            Self::ReclaimUnavailable {
                mount,
                pressure,
                reason,
            } => {
                format!(
                    "Pressure {pressure} on {mount} and nothing sbh can reclaim there ({reason})"
                )
            }
            Self::RootUnreadable { path, error, next } => {
                format!("sbh cannot read {path} ({error}) and cleans nothing there. Next: {next}")
            }
            Self::PolicyTransition {
                transition,
                from,
                to,
                reason,
            } => reason.as_ref().map_or_else(
                || format!("Policy {transition}: {from} -> {to}"),
                |reason| format!("Policy {transition}: {from} -> {to} ({reason})"),
            ),
        }
    }
}

// ──────────────────── configuration ────────────────────

/// Top-level notification configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct NotificationConfig {
    /// Master switch for all notifications.
    pub enabled: bool,
    /// Which channel names to activate.
    pub channels: Vec<String>,
    /// Minimum seconds between notifications (0 = no throttle).
    /// Red/Critical events use `urgent_notify_interval_secs` instead.
    pub min_notify_interval_secs: u64,
    /// Minimum seconds between Red/Critical notifications of the same category.
    /// The default is five minutes so emergency desktop alerts remain useful.
    pub urgent_notify_interval_secs: u64,
    /// Also send notices that rest on a forecast alone: a disk or a special
    /// folder that still has room but is expected to be full soon. Off by
    /// default: on eight servers 648 of them in a day stood against three disks
    /// that filled up (bd-hosd). The daemon acts on its forecasts either way.
    pub forecasts: bool,
    pub desktop: DesktopConfig,
    pub webhook: WebhookConfig,
    pub file: FileConfig,
    pub journal: JournalConfig,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            channels: default_channels(),
            min_notify_interval_secs: DEFAULT_NOTIFY_INTERVAL_SECS,
            urgent_notify_interval_secs: DEFAULT_URGENT_NOTIFY_INTERVAL_SECS,
            forecasts: false,
            desktop: DesktopConfig::default(),
            webhook: WebhookConfig::default(),
            file: FileConfig::default(),
            journal: JournalConfig::default(),
        }
    }
}

/// Desktop notification settings (notify-send on Linux, osascript on macOS).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DesktopConfig {
    pub enabled: bool,
    pub min_level: NotificationLevel,
}

/// On macOS the desktop channel is on by default, at Critical only. There the
/// daemon is a root LaunchDaemon: its journal and file channels land in
/// `/var/log/sbh/sbh.err` and `/private/var/sbh`, where nobody looks, and a
/// Critical swap or disk event once preceded a kernel panic by 40 minutes
/// unseen (bd-z1nm). The channel reaches the console user's Notification
/// Center and does nothing when nobody is logged in. Elsewhere it stays
/// opt-in: Linux hosts are mostly headless.
fn default_channels() -> Vec<String> {
    let mut channels = vec!["journal".to_string(), "file".to_string()];
    if cfg!(target_os = "macos") {
        channels.push("desktop".to_string());
    }
    channels
}

impl Default for DesktopConfig {
    fn default() -> Self {
        if cfg!(target_os = "macos") {
            Self {
                enabled: true,
                min_level: NotificationLevel::Critical,
            }
        } else {
            Self {
                enabled: false,
                min_level: NotificationLevel::Orange,
            }
        }
    }
}

/// Webhook notification settings (HTTP POST via curl).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub url: String,
    pub min_level: NotificationLevel,
    /// Template string with `${MOUNT}`, `${FREE_PCT}`, `${LEVEL}`, `${SUMMARY}` placeholders.
    pub template: String,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            min_level: NotificationLevel::Red,
            template: r#"{"text": "sbh: ${SUMMARY}"}"#.to_string(),
        }
    }
}

/// File notification settings (append-only JSONL).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct FileConfig {
    pub path: PathBuf,
}

impl Default for FileConfig {
    fn default() -> Self {
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
        Self {
            path: home
                .join(".local")
                .join("share")
                .join("sbh")
                .join("notifications.jsonl"),
        }
    }
}

/// Service-log notification settings.
///
/// The channel writes structured stderr lines so systemd journals and launchd
/// stdout/stderr capture both receive the same operator-visible events, and on
/// macOS also submits structured records to unified logging under the
/// daemon's identity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct JournalConfig {
    pub min_level: NotificationLevel,
}

impl Default for JournalConfig {
    fn default() -> Self {
        Self {
            min_level: NotificationLevel::Warning,
        }
    }
}

// ──────────────────── JSONL record ────────────────────

/// A single notification record written to the JSONL file.
#[derive(Debug, Serialize)]
struct NotificationRecord {
    ts: String,
    level: NotificationLevel,
    summary: String,
    #[serde(flatten)]
    event: NotificationEvent,
}

// ──────────────────── notification channels ────────────────────

/// A notification channel that can dispatch events.
trait Channel: Send + Sync {
    fn name(&self) -> &'static str;
    fn send(&self, event: &NotificationEvent);
}

/// Wait only on a channel worker. A child that outlives its allowance is
/// killed and reaped before another delivery may start. A native spawn/wait
/// that itself stalls retains this worker rather than leaking replacements.
fn run_notification_command(command: &mut Command, timeout: Duration) -> bool {
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(
                    Duration::from_millis(20)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

// ──── Desktop (notify-send / osascript) ────

struct DesktopChannel {
    min_level: NotificationLevel,
}

impl DesktopChannel {
    const fn new(config: &DesktopConfig) -> Self {
        Self {
            min_level: config.min_level,
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn macos_display_notification_script(summary: &str) -> String {
    // Escape backslashes first, then double quotes, to prevent AppleScript injection.
    let escaped = summary.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "display notification \"{escaped}\" with title \"sbh\" subtitle \"Storage Ballast Helper\""
    )
}

/// The command that shows a macOS notification to the person at the console.
///
/// The daemon runs as a root LaunchDaemon in the system bootstrap context,
/// where a bare `osascript display notification` reaches no one's
/// Notification Center (bd-z1nm: on 2026-10-22 a Mac's daemon logged a memory
/// and disk emergency 40 minutes before a kernel panic, and nobody saw it).
/// As root it runs in the console user's GUI session (`launchctl asuser`) as
/// that user (`sudo -u #uid`). With nobody at the console (no owner, or uid 0
/// at the login window) there is no one to show it to: `None`.
#[cfg(any(target_os = "macos", test))]
fn macos_notification_argv(
    script: &str,
    euid: u32,
    console_uid: Option<u32>,
) -> Option<Vec<String>> {
    let osascript = [
        "/usr/bin/osascript".to_string(),
        "-e".to_string(),
        script.to_string(),
    ];
    if euid != 0 {
        return Some(osascript.to_vec());
    }
    let uid = console_uid.filter(|uid| *uid != 0)?;
    let mut argv = vec![
        "/bin/launchctl".to_string(),
        "asuser".to_string(),
        uid.to_string(),
        "/usr/bin/sudo".to_string(),
        "-u".to_string(),
        format!("#{uid}"),
    ];
    argv.extend(osascript);
    Some(argv)
}

/// Owner of `/dev/console`: the user at the Mac's screen (root at the login
/// window).
#[cfg(target_os = "macos")]
fn macos_console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/dev/console").ok().map(|meta| meta.uid())
}

impl Channel for DesktopChannel {
    fn name(&self) -> &'static str {
        "desktop"
    }

    fn send(&self, event: &NotificationEvent) {
        if event.level() < self.min_level {
            return;
        }

        let summary = event.summary();
        let urgency = match event.level() {
            NotificationLevel::Critical | NotificationLevel::Red => "critical",
            NotificationLevel::Orange | NotificationLevel::Warning => "normal",
            NotificationLevel::Info => "low",
        };

        #[cfg(target_os = "linux")]
        {
            run_notification_command(
                Command::new("notify-send")
                    .arg("--urgency")
                    .arg(urgency)
                    .arg("--app-name=sbh")
                    .arg("Storage Ballast Helper")
                    .arg(&summary),
                COMMAND_TIMEOUT,
            );
        }

        #[cfg(target_os = "macos")]
        {
            let script = macos_display_notification_script(&summary);
            let euid = nix::unistd::geteuid().as_raw();
            if let Some(argv) = macos_notification_argv(&script, euid, macos_console_uid()) {
                run_notification_command(Command::new(&argv[0]).args(&argv[1..]), COMMAND_TIMEOUT);
            }
        }

        // Suppress unused-variable warnings on platforms that don't use all locals.
        #[cfg(not(target_os = "linux"))]
        {
            let _ = urgency;
        }
    }
}

// ──── File (append-only JSONL) ────

struct FileChannel {
    path: PathBuf,
}

impl FileChannel {
    fn new(config: &FileConfig) -> Self {
        Self {
            path: config.path.clone(),
        }
    }
}

impl Channel for FileChannel {
    fn name(&self) -> &'static str {
        "file"
    }

    fn send(&self, event: &NotificationEvent) {
        let record = NotificationRecord {
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            level: event.level(),
            summary: event.summary(),
            event: event.clone(),
        };

        let Ok(json) = serde_json::to_string(&record) else {
            return;
        };

        // Ensure parent directory exists.
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let file = {
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            opts.open(&self.path)
        };

        if let Ok(mut f) = file {
            let _ = writeln!(f, "{json}");
        }
    }
}

// ──── Journal/service log (structured stderr) and macOS unified logging ────

struct JournalChannel {
    min_level: NotificationLevel,
}

impl JournalChannel {
    const fn new(config: &JournalConfig) -> Self {
        Self {
            min_level: config.min_level,
        }
    }

    fn send_to(
        &self,
        event: &NotificationEvent,
        sink: impl FnOnce(journal::JournalLevel, &str, &str),
    ) {
        let level = event.level();
        if level < self.min_level {
            return;
        }

        let journal_level = match level {
            NotificationLevel::Info => journal::JournalLevel::Info,
            NotificationLevel::Warning => journal::JournalLevel::Warning,
            NotificationLevel::Orange => journal::JournalLevel::Orange,
            NotificationLevel::Red => journal::JournalLevel::Red,
            NotificationLevel::Critical => journal::JournalLevel::Critical,
        };
        sink(journal_level, event.type_key(), &event.summary());
    }
}

impl Channel for JournalChannel {
    fn name(&self) -> &'static str {
        "journal"
    }

    fn send(&self, event: &NotificationEvent) {
        // systemd captures stderr in the journal, while launchd captures it in
        // the configured StandardErrorPath; macOS also gets a unified-logging
        // record with SBH_EVENT=... and SBH_LEVEL=... fields.
        self.send_to(event, journal::send);
    }
}

// ──── Webhook (HTTP POST via curl) ────

struct WebhookChannel {
    url: String,
    min_level: NotificationLevel,
    template: String,
}

impl WebhookChannel {
    fn new(config: &WebhookConfig) -> Self {
        Self {
            url: config.url.clone(),
            min_level: config.min_level,
            template: config.template.clone(),
        }
    }

    fn render_body(&self, event: &NotificationEvent) -> String {
        // JSON-escape values to prevent injection in webhook payloads.
        fn json_escape(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            for ch in s.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    c if c.is_control() => {
                        // \u00XX for control characters
                        for unit in c.encode_utf16(&mut [0; 2]) {
                            use std::fmt::Write;
                            let _ = write!(out, "\\u{unit:04x}");
                        }
                    }
                    c => out.push(c),
                }
            }
            out
        }

        let summary = event.summary();
        let level = event.level().to_string();

        // Extract mount and free_pct from relevant events, or use defaults.
        let (mount, free_pct) = match event {
            NotificationEvent::PressureChanged {
                mount, free_pct, ..
            }
            | NotificationEvent::SpecialLocationAlert {
                mount, free_pct, ..
            }
            | NotificationEvent::InodePressureChanged {
                mount, free_pct, ..
            } => (mount.clone(), format!("{free_pct:.1}")),
            NotificationEvent::SwapPressureChanged { free_pct, .. } => {
                ("host swap".into(), format!("{free_pct:.1}"))
            }
            NotificationEvent::UserQuotaPressureChanged { mount, .. } => {
                // Per-user limits do not measure filesystem headroom. The
                // summary carries the explicit user/resource quota counters.
                (mount.clone(), "N/A".to_owned())
            }
            NotificationEvent::BallastReserveChanged { mount, reserve, .. } => (
                mount.clone(),
                reserve.headroom.as_ref().map_or_else(
                    || "N/A".to_string(),
                    |headroom| {
                        if headroom.total_bytes == 0 {
                            "N/A".to_string()
                        } else {
                            format!(
                                "{:.1}",
                                headroom.available_bytes as f64 / headroom.total_bytes as f64
                                    * 100.0
                            )
                        }
                    },
                ),
            ),
            NotificationEvent::PredictiveWarning { mount, .. }
            | NotificationEvent::CleanupCompleted { mount, .. }
            | NotificationEvent::BallastReleased { mount, .. }
            | NotificationEvent::BallastReplenished { mount, .. } => {
                (mount.clone(), "N/A".to_string())
            }
            _ => ("N/A".to_string(), "N/A".to_string()),
        };

        let summary_esc = json_escape(&summary);
        let level_esc = json_escape(&level);
        let mount_esc = json_escape(&mount);
        let free_pct_esc = json_escape(&free_pct);

        let mut result = String::with_capacity(self.template.len() * 2);
        let mut remainder = self.template.as_str();

        while let Some(start) = remainder.find("${") {
            result.push_str(&remainder[..start]);
            let rest = &remainder[start + 2..];
            if let Some(end) = rest.find('}') {
                let key = &rest[..end];
                match key {
                    "SUMMARY" => result.push_str(&summary_esc),
                    "LEVEL" => result.push_str(&level_esc),
                    "MOUNT" => result.push_str(&mount_esc),
                    "FREE_PCT" => result.push_str(&free_pct_esc),
                    _ => {
                        // Unknown key, keep literal
                        result.push_str("${");
                        result.push_str(key);
                        result.push('}');
                    }
                }
                remainder = &rest[end + 1..];
            } else {
                // Unclosed ${
                result.push_str(&remainder[start..]);
                remainder = "";
            }
        }
        result.push_str(remainder);
        result
    }
}

impl Channel for WebhookChannel {
    fn name(&self) -> &'static str {
        "webhook"
    }

    fn send(&self, event: &NotificationEvent) {
        if event.level() < self.min_level {
            return;
        }

        if self.url.is_empty() {
            return;
        }

        let body = self.render_body(event);

        // The retained worker owns this child, including its timeout and reap.
        // Use "--" to prevent URL from being interpreted as a curl option.
        run_notification_command(
            Command::new("curl")
                .arg("--silent")
                .arg("--max-time")
                .arg("5")
                .arg("--user-agent")
                .arg(crate::core::HTTP_USER_AGENT)
                .arg("--header")
                .arg("Content-Type: application/json")
                .arg("--data-raw")
                .arg(&body)
                .arg("--")
                .arg(&self.url),
            COMMAND_TIMEOUT,
        );
    }
}

// ──────────────────── notification manager ────────────────────

#[derive(Clone, PartialEq, Eq)]
enum ChannelSettings {
    Desktop(DesktopConfig),
    File(FileConfig),
    Journal(JournalConfig),
    Webhook(WebhookConfig),
}

impl ChannelSettings {
    const fn name(&self) -> &'static str {
        match self {
            Self::Desktop(_) => "desktop",
            Self::File(_) => "file",
            Self::Journal(_) => "journal",
            Self::Webhook(_) => "webhook",
        }
    }

    fn channel(&self) -> Arc<dyn Channel> {
        match self {
            Self::Desktop(config) => Arc::new(DesktopChannel::new(config)),
            Self::File(config) => Arc::new(FileChannel::new(config)),
            Self::Journal(config) => Arc::new(JournalChannel::new(config)),
            Self::Webhook(config) => Arc::new(WebhookChannel::new(config)),
        }
    }

    /// Apply filters before taking queue space. A flood below a channel's
    /// threshold must not crowd out the alerts that channel is meant to show.
    fn accepts(&self, level: NotificationLevel) -> bool {
        match self {
            Self::Desktop(config) => config.enabled && level >= config.min_level,
            Self::File(_) => true,
            Self::Journal(config) => level >= config.min_level,
            Self::Webhook(config) => {
                config.enabled && !config.url.is_empty() && level >= config.min_level
            }
        }
    }

    fn configured(config: &NotificationConfig) -> Vec<Self> {
        if !config.enabled {
            return Vec::new();
        }
        let mut configured: Vec<Self> = Vec::new();
        for name in &config.channels {
            let setting = match name.as_str() {
                "desktop" if config.desktop.enabled => Self::Desktop(config.desktop.clone()),
                "file" => Self::File(config.file.clone()),
                "journal" => Self::Journal(config.journal.clone()),
                "webhook" if config.webhook.enabled => Self::Webhook(config.webhook.clone()),
                _ => continue,
            };
            if !configured.iter().any(|old| old.name() == setting.name()) {
                configured.push(setting);
            }
        }
        configured
    }
}

struct ChannelTarget {
    settings: ChannelSettings,
    channel: Arc<dyn Channel>,
    revoked: Arc<AtomicBool>,
}

impl ChannelTarget {
    fn new(settings: ChannelSettings) -> Self {
        Self {
            channel: settings.channel(),
            settings,
            revoked: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct Delivery {
    event: Arc<NotificationEvent>,
    channel: Arc<dyn Channel>,
    revoked: Arc<AtomicBool>,
}

enum Dispatch {
    Event(Delivery),
    /// A FIFO barrier used only by an explicit bounded shutdown drain.
    Drain(Sender<()>),
}

/// The slot survives channel disable/re-enable and destination changes. If a
/// delivery blocks in native I/O, reload can revoke queued work but cannot
/// start another worker in its place. Dropping a sender never joins a worker.
struct ChannelWorker {
    name: &'static str,
    send: Sender<Dispatch>,
    target: Option<ChannelTarget>,
}

impl ChannelWorker {
    fn new(settings: ChannelSettings) -> Self {
        let name = settings.name();
        let (send, receive) = bounded::<Dispatch>(CHANNEL_QUEUE_CAPACITY);
        // A failed spawn drops the receiver. Later attempts to enqueue are
        // counted as dropped, with no synchronous diagnostic I/O on the monitor.
        let _ = std::thread::Builder::new()
            .name(format!("sbh-notify-{name}"))
            .spawn(move || {
                for dispatch in receive {
                    match dispatch {
                        Dispatch::Event(delivery) => {
                            if !delivery.revoked.load(Ordering::Acquire) {
                                delivery.channel.send(&delivery.event);
                            }
                        }
                        Dispatch::Drain(acknowledge) => {
                            let _ = acknowledge.try_send(());
                        }
                    }
                }
            });
        Self {
            name,
            send,
            target: Some(ChannelTarget::new(settings)),
        }
    }

    fn update(&mut self, settings: Option<&ChannelSettings>) {
        if self.target.as_ref().map(|target| &target.settings) == settings {
            return;
        }
        if let Some(old) = self.target.take() {
            old.revoked.store(true, Ordering::Release);
        }
        self.target = settings.cloned().map(ChannelTarget::new);
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum NotificationSubject {
    Device(u64),
    Named(String),
    UserQuota {
        device: Option<u64>,
        mount: String,
        uid: u32,
        resource: UserQuotaResource,
    },
}

impl From<&str> for NotificationSubject {
    fn from(name: &str) -> Self {
        Self::Named(name.to_owned())
    }
}

impl NotificationSubject {
    fn on_device(device: Option<u64>, fallback: &str) -> Self {
        device.map_or_else(|| fallback.into(), Self::Device)
    }
}

type NotificationScope = (&'static str, NotificationSubject);
type ChannelCooldowns = HashMap<&'static str, BTreeMap<NotificationLevel, Instant>>;

/// A currently retried condition, independent of its changing measurements.
struct PendingNotification {
    level: NotificationLevel,
    accepted_channels: HashSet<&'static str>,
    last_attempt: Instant,
}

/// Keep the latest observed state even before every destination accepts it:
/// a partial recovery must still rearm the next exhaustion.
struct ReserveNotification {
    state: BallastReserveState,
    accepted_channels: HashSet<&'static str>,
    completed: bool,
    last_attempt: Option<Instant>,
}

/// The synchronous result of trying to enqueue an alert, not its eventual
/// delivery by a channel worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotificationDispatchOutcome {
    /// Every eligible channel accepted this notification, including earlier
    /// successful enqueues during the same retry.
    Accepted,
    /// A completed condition, a destination's successful history, or a
    /// reserve retry interval suppressed further dispatch.
    Throttled,
    /// Disabled, filtered by every channel, or rejected by at least one queue.
    Unavailable,
}

/// Coordinates dispatching notification events to all enabled channels.
///
/// Calls enqueue without waiting for channel I/O. At most one worker per
/// supported channel is retained, including across reloads. Full queues drop
/// new deliveries and increment [`Self::dropped_count`]. Call [`Self::drain`]
/// explicitly at shutdown to give the final event a bounded delivery window.
pub struct NotificationManager {
    channels: Vec<ChannelWorker>,
    enabled: bool,
    dropped: AtomicU64,
    /// Each destination has its own successful cooldown history. Acceptance
    /// by a log channel cannot suppress an unseen alert for the operator.
    last_send_by_scope: HashMap<NotificationScope, ChannelCooldowns>,
    /// Full-table garbage collection is shared by bursts of distinct alerts.
    last_history_sweep: Option<Instant>,
    /// Partial state-alert enqueues. Successful destinations are skipped on
    /// retries, even with zero cooldown. Inactive entries expire; at most one
    /// queue's worth of scopes is retained. Expiry/eviction may resend an
    /// accepted alert, but never acknowledges a rejected destination.
    pending_notifications: HashMap<NotificationScope, PendingNotification>,
    /// Reserve observations and per-destination enqueue acknowledgments.
    /// Completed states stay silent; changed states start a new episode.
    reserve_notifications: HashMap<(String, PathBuf), ReserveNotification>,
    min_interval: Duration,
    urgent_min_interval: Duration,
}

impl NotificationManager {
    /// Build a manager from configuration.
    #[must_use]
    pub fn from_config(config: &NotificationConfig) -> Self {
        let mut manager = Self::disabled();
        manager.update_config(config);
        manager
    }

    /// Replace this manager's configuration (e.g., after SIGHUP config reload).
    ///
    /// Preserves occupied worker slots and, for unchanged destinations, scoped
    /// throttle history. Queued deliveries using a changed or disabled channel
    /// are revoked; an executing native operation may finish under old settings.
    ///
    /// Returns whether delivery destinations or their eligibility changed.
    /// Callers must rearm ongoing conditions when true: an old destination's
    /// acceptance cannot acknowledge an alert for its replacement. Cooldown-only
    /// changes preserve delivery history and return false.
    pub fn update_config(&mut self, config: &NotificationConfig) -> bool {
        let configured = ChannelSettings::configured(config);
        let destinations_changed = self.enabled != config.enabled
            || self
                .channels
                .iter()
                .filter(|worker| worker.target.is_some())
                .count()
                != configured.len()
            || configured.iter().any(|setting| {
                !self.channels.iter().any(|worker| {
                    worker
                        .target
                        .as_ref()
                        .is_some_and(|target| &target.settings == setting)
                })
            });
        if destinations_changed {
            // Accepted deliveries for the old destinations may now be revoked.
            // They cannot suppress a current alert for the replacement.
            self.last_send_by_scope.clear();
            // The daemon retries its latest reserve transition. A newly
            // enabled or replaced destination needs that current condition,
            // even if an older destination already accepted the same state.
            self.pending_notifications.clear();
            self.reserve_notifications.clear();
        }
        for worker in &mut self.channels {
            worker.update(
                configured
                    .iter()
                    .find(|setting| setting.name() == worker.name),
            );
        }
        for setting in configured {
            if !self
                .channels
                .iter()
                .any(|worker| worker.name == setting.name())
            {
                self.channels.push(ChannelWorker::new(setting));
            }
        }
        self.enabled = config.enabled;
        let min_interval = Duration::from_secs(config.min_notify_interval_secs);
        let urgent_min_interval = Duration::from_secs(config.urgent_notify_interval_secs);
        if self.min_interval != min_interval || self.urgent_min_interval != urgent_min_interval {
            // An interval increase must not resurrect already expired entries
            // that the periodic sweep hasn't removed yet.
            self.sweep_history(Instant::now());
            self.min_interval = min_interval;
            self.urgent_min_interval = urgent_min_interval;
            self.last_history_sweep = None;
        }
        destinations_changed
    }

    /// Create a disabled (no-op) manager.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            channels: Vec::new(),
            enabled: false,
            dropped: AtomicU64::new(0),
            last_send_by_scope: HashMap::new(),
            last_history_sweep: None,
            pending_notifications: HashMap::new(),
            reserve_notifications: HashMap::new(),
            min_interval: Duration::ZERO,
            urgent_min_interval: Duration::ZERO,
        }
    }

    /// Forget reserve cursors when their physical pools leave monitoring.
    /// A later pool at the same path starts a new notification episode.
    pub(super) fn retain_reserve_pools<'a>(
        &mut self,
        pools: impl Iterator<Item = (&'a Path, &'a Path)>,
    ) {
        let retained: HashSet<_> = pools
            .map(|(mount, directory)| {
                (
                    mount.to_string_lossy().into_owned(),
                    directory.to_path_buf(),
                )
            })
            .collect();
        self.reserve_notifications
            .retain(|scope, _| retained.contains(scope));
    }

    /// Dispatch a notification event to all enabled channels.
    ///
    /// Events are throttled by category and affected mount or error code.
    /// Escalations are immediate; a lower-level event does not reset the
    /// history that throttles repeated urgent alerts. Orange-and-below use
    /// `min_notify_interval_secs`; Red and Critical events use
    /// `urgent_notify_interval_secs` (default five minutes).
    /// Reserve availability uses state transitions instead: unchanged states
    /// are silent indefinitely, and a recovery or renewed depletion is immediate.
    pub fn notify(&mut self, event: &NotificationEvent) {
        // Independent one-shot events do not inherit a partial state-alert
        // cursor. Reserve observations always retain their transition cursor.
        self.dispatch_at(event, Instant::now(), false, event.delivery_scope(None));
    }

    /// Report acceptance by every eligible queue. Callers can retry an ongoing
    /// condition without duplicating successful enqueues, even at zero cooldown.
    /// Same-category, same-scope, same-severity retries use current measurements;
    /// a severity change supersedes the unfinished condition.
    #[must_use]
    pub(crate) fn notify_with_outcome(
        &mut self,
        event: &NotificationEvent,
    ) -> NotificationDispatchOutcome {
        self.notify_at(event, Instant::now())
    }

    /// Keep the existing recovery error on the wire while retaining delivery
    /// receipts and ordinary cooldowns independently for each affected mount.
    pub(super) fn notify_mount_recovery(
        &mut self,
        mount: &Path,
        event: &NotificationEvent,
    ) -> NotificationDispatchOutcome {
        self.dispatch_at(
            event,
            Instant::now(),
            true,
            (
                MOUNT_RECOVERY_ALERT_SCOPE,
                NotificationSubject::Named(mount.to_string_lossy().into_owned()),
            ),
        )
    }

    /// End one recovery episode without bypassing destination cooldowns.
    pub(super) fn forget_mount_recovery(&mut self, mount: &Path) {
        self.forget_pending(MOUNT_RECOVERY_ALERT_SCOPE, &mount.to_string_lossy());
    }

    /// Keep the display mount on the event while tracking delivery for its
    /// physical device. Aliases share receipts, replacement volumes do not.
    pub(super) fn notify_on_device(
        &mut self,
        event: &NotificationEvent,
        device: Option<u64>,
    ) -> NotificationDispatchOutcome {
        self.dispatch_at(event, Instant::now(), true, event.delivery_scope(device))
    }

    /// The horizon monitor needs its own delivery identity even when its
    /// location is also an ordinary mount with exactly the same pressure level.
    pub(super) fn notify_special_pressure(
        &mut self,
        path: &Path,
        level: PressureLevel,
        free_pct: f64,
        reason: &str,
    ) -> NotificationDispatchOutcome {
        let event = NotificationEvent::SpecialLocationAlert {
            severity: NotificationLevel::from_pressure(level),
            mount: path.to_string_lossy().into_owned(),
            free_pct,
            reason: reason.to_string(),
        };
        let key = (SPECIAL_LOCATION_ALERT_SCOPE, event.throttle_scope().into());
        self.dispatch_at(&event, Instant::now(), true, key)
    }

    /// End a caller's condition without erasing destination cooldowns. A new
    /// episode must not inherit partial acknowledgments from the old one.
    pub(crate) fn forget_pending(&mut self, category: &'static str, scope: &str) {
        self.forget_pending_on_device(category, scope, None);
    }

    /// A new filesystem mounted at the same special path has its own
    /// incident, including fresh eligibility for every configured channel.
    pub(super) fn forget_special_pressure(&mut self, path: &Path) {
        let key = (
            SPECIAL_LOCATION_ALERT_SCOPE,
            NotificationSubject::Named(path.to_string_lossy().into_owned()),
        );
        self.pending_notifications.remove(&key);
        self.last_send_by_scope.remove(&key);
    }

    pub(super) fn forget_pending_on_device(
        &mut self,
        category: &'static str,
        scope: &str,
        device: Option<u64>,
    ) {
        self.pending_notifications
            .remove(&(category, NotificationSubject::on_device(device, scope)));
    }

    #[cfg(all(test, unix))]
    pub(super) fn disconnect_channel_for_test(&mut self, name: &str) {
        let worker = self
            .channels
            .iter_mut()
            .find(|worker| worker.name == name)
            .expect("test channel must be configured");
        let (send, receive) = bounded(1);
        drop(receive);
        worker.send = send;
    }

    #[cfg(all(test, unix))]
    pub(super) fn drain_channel_for_test(&self, name: &str, timeout: Duration) -> bool {
        let worker = self
            .channels
            .iter()
            .find(|worker| worker.name == name)
            .expect("test channel must be configured");
        let deadline = Instant::now() + timeout;
        let (acknowledge, completed) = bounded(1);
        worker
            .send
            .send_timeout(
                Dispatch::Drain(acknowledge),
                deadline.saturating_duration_since(Instant::now()),
            )
            .is_ok()
            && completed
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .is_ok()
    }

    fn notify_at(
        &mut self,
        event: &NotificationEvent,
        now: Instant,
    ) -> NotificationDispatchOutcome {
        self.dispatch_at(event, now, true, event.delivery_scope(None))
    }

    fn dispatch_at(
        &mut self,
        event: &NotificationEvent,
        now: Instant,
        retain_partial: bool,
        key: NotificationScope,
    ) -> NotificationDispatchOutcome {
        if !self.enabled {
            return NotificationDispatchOutcome::Unavailable;
        }

        // A single quota snapshot can name thousands of users. Scanning all
        // previous scopes on each dispatch would block the monitoring loop.
        // Cooldown and partial-receipt lookups enforce exact expiry below.
        if self
            .last_history_sweep
            .is_none_or(|at| now.saturating_duration_since(at) >= HISTORY_SWEEP_INTERVAL)
        {
            self.sweep_history(now);
        }

        if let NotificationEvent::BallastReserveChanged { mount, reserve, .. } = event {
            return self.notify_reserve_at(
                event,
                (mount.clone(), reserve.ballast_dir.clone()),
                reserve.state,
                now,
            );
        }
        self.notify_ordinary_at(event, key, now, retain_partial)
    }

    fn retry_retention(&self) -> Duration {
        self.min_interval
            .max(self.urgent_min_interval)
            .max(Duration::from_secs(DEFAULT_URGENT_NOTIFY_INTERVAL_SECS))
    }

    fn sweep_history(&mut self, now: Instant) {
        let retention = self.min_interval.max(self.urgent_min_interval);
        self.last_send_by_scope.retain(|_, channels| {
            channels.retain(|_, levels| {
                levels.retain(|_, sent| now.saturating_duration_since(*sent) < retention);
                !levels.is_empty()
            });
            !channels.is_empty()
        });
        let retry_retention = self.retry_retention();
        self.pending_notifications.retain(|_, pending| {
            now.saturating_duration_since(pending.last_attempt) < retry_retention
        });
        self.last_history_sweep = Some(now);
    }

    fn notify_ordinary_at(
        &mut self,
        event: &NotificationEvent,
        key: NotificationScope,
        now: Instant,
        retain_partial: bool,
    ) -> NotificationDispatchOutcome {
        let level = event.level();
        let interval = if level >= NotificationLevel::Red {
            self.urgent_min_interval
        } else {
            self.min_interval
        };
        let retry_retention = self.retry_retention();
        let mut pending = self
            .pending_notifications
            .remove(&key)
            .filter(|pending| {
                retain_partial
                    && pending.level == level
                    && now.saturating_duration_since(pending.last_attempt) < retry_retention
            })
            .unwrap_or_else(|| PendingNotification {
                level,
                accepted_channels: HashSet::new(),
                last_attempt: now,
            });
        pending.last_attempt = now;

        let event = Arc::new(event.clone());
        let mut eligible = 0;
        let mut accepted = 0;
        let mut rejected = false;
        for worker in &self.channels {
            let Some(target) = &worker.target else {
                continue;
            };
            if !target.settings.accepts(level) {
                continue;
            }
            eligible += 1;
            if pending.accepted_channels.contains(worker.name) {
                accepted += 1;
                continue;
            }
            if !interval.is_zero()
                && self
                    .last_send_by_scope
                    .get(&key)
                    .and_then(|channels| channels.get(worker.name))
                    .is_some_and(|history| {
                        history
                            .range(level..)
                            .any(|(_, sent)| now.saturating_duration_since(*sent) < interval)
                    })
            {
                // A prior, different alert's cooldown is not acknowledgment
                // of this condition. Keep the caller eligible to retry later.
                continue;
            }
            // Quota reports arrive before ordinary filesystem pressure in the
            // monitor tick. Leave a slot for an independent pressure event
            // even when one report contains thousands of distinct users.
            let reserve_slot = matches!(
                event.as_ref(),
                NotificationEvent::UserQuotaPressureChanged { .. }
            ) && worker.send.len() >= CHANNEL_QUEUE_CAPACITY - 1;
            if !reserve_slot
                && worker
                    .send
                    .try_send(Dispatch::Event(Delivery {
                        event: Arc::clone(&event),
                        channel: Arc::clone(&target.channel),
                        revoked: Arc::clone(&target.revoked),
                    }))
                    .is_ok()
            {
                accepted += 1;
                pending.accepted_channels.insert(worker.name);
                if !self.min_interval.is_zero() || !self.urgent_min_interval.is_zero() {
                    self.last_send_by_scope
                        .entry(key.clone())
                        .or_default()
                        .entry(worker.name)
                        .or_default()
                        .insert(level, now);
                }
            } else {
                rejected = true;
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        if eligible > 0 && accepted == eligible {
            return NotificationDispatchOutcome::Accepted;
        }
        if retain_partial && !pending.accepted_channels.is_empty() {
            self.remember_partial(key, pending);
        }
        if rejected || eligible == 0 {
            NotificationDispatchOutcome::Unavailable
        } else {
            NotificationDispatchOutcome::Throttled
        }
    }

    fn remember_partial(&mut self, key: NotificationScope, pending: PendingNotification) {
        if self.pending_notifications.len() >= CHANNEL_QUEUE_CAPACITY {
            let oldest = self
                .pending_notifications
                .iter()
                .min_by(|(left_key, left), (right_key, right)| {
                    left.last_attempt
                        .cmp(&right.last_attempt)
                        .then_with(|| left_key.cmp(right_key))
                })
                .map(|(scope, _)| scope.clone());
            if let Some(oldest) = oldest {
                self.pending_notifications.remove(&oldest);
            }
        }
        self.pending_notifications.insert(key, pending);
    }

    fn notify_reserve_at(
        &mut self,
        event: &NotificationEvent,
        key: (String, PathBuf),
        state: BallastReserveState,
        now: Instant,
    ) -> NotificationDispatchOutcome {
        let pending =
            self.reserve_notifications
                .entry(key)
                .or_insert_with(|| ReserveNotification {
                    state,
                    accepted_channels: HashSet::new(),
                    completed: false,
                    last_attempt: None,
                });
        if pending.state != state {
            pending.state = state;
            pending.accepted_channels.clear();
            pending.completed = false;
            pending.last_attempt = None;
        }
        if pending.completed
            || pending.last_attempt.is_some_and(|attempted| {
                now.saturating_duration_since(attempted) < RESERVE_RETRY_INTERVAL
            })
        {
            return NotificationDispatchOutcome::Throttled;
        }

        let event = Arc::new(event.clone());
        let mut eligible = 0;
        let mut accepted = 0;
        for worker in &self.channels {
            let Some(target) = &worker.target else {
                continue;
            };
            if !target.settings.accepts(event.level()) {
                continue;
            }
            eligible += 1;
            if pending.accepted_channels.contains(worker.name) {
                accepted += 1;
            } else if worker
                .send
                .try_send(Dispatch::Event(Delivery {
                    event: Arc::clone(&event),
                    channel: Arc::clone(&target.channel),
                    revoked: Arc::clone(&target.revoked),
                }))
                .is_ok()
            {
                accepted += 1;
                pending.accepted_channels.insert(worker.name);
            } else {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        // A deliberately filtered recovery still advances the observed state,
        // so a later exhaustion is a new episode.
        pending.completed = accepted == eligible;
        pending.last_attempt = (!pending.completed).then_some(now);
        if eligible > 0 && pending.completed {
            NotificationDispatchOutcome::Accepted
        } else {
            NotificationDispatchOutcome::Unavailable
        }
    }

    /// Deliveries lost to a full queue or an unavailable worker. Filtering,
    /// throttling and deliberate reload revocation are not counted as losses.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Give already queued events a delivery window, typically at shutdown.
    /// All channels share one deadline, even when one is blocked. This is
    /// never called implicitly by notify, reload, or Drop.
    #[must_use]
    pub fn drain(&self, timeout: Duration) -> bool {
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            return false;
        };
        let (acknowledge, completed) = bounded(self.channels.len().max(1));
        for worker in &self.channels {
            if worker
                .send
                .send_timeout(
                    Dispatch::Drain(acknowledge.clone()),
                    deadline.saturating_duration_since(Instant::now()),
                )
                .is_err()
            {
                return false;
            }
        }
        for _ in &self.channels {
            if completed
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .is_err()
            {
                return false;
            }
        }
        true
    }

    /// Number of active channels.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.channels
            .iter()
            .filter(|worker| worker.target.is_some())
            .count()
    }

    /// Whether the manager is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// List the names of active channels.
    #[must_use]
    pub fn channel_names(&self) -> Vec<&str> {
        self.channels
            .iter()
            .filter_map(|worker| worker.target.as_ref().map(|target| target.channel.name()))
            .collect()
    }
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_level_ordering() {
        assert!(NotificationLevel::Info < NotificationLevel::Warning);
        assert!(NotificationLevel::Warning < NotificationLevel::Orange);
        assert!(NotificationLevel::Orange < NotificationLevel::Red);
        assert!(NotificationLevel::Red < NotificationLevel::Critical);
    }

    #[test]
    fn notification_level_from_pressure() {
        assert_eq!(
            NotificationLevel::from_pressure(PressureLevel::Green),
            NotificationLevel::Info
        );
        assert_eq!(
            NotificationLevel::from_pressure(PressureLevel::Red),
            NotificationLevel::Red
        );
        assert_eq!(
            NotificationLevel::from_pressure(PressureLevel::Critical),
            NotificationLevel::Critical
        );
    }

    #[test]
    fn event_level_pressure_changed() {
        let event = NotificationEvent::PressureChanged {
            from: "green".to_string(),
            to: "red".to_string(),
            mount: "/data".to_string(),
            free_pct: 5.2,
        };
        assert_eq!(event.level(), NotificationLevel::Red);
    }

    #[test]
    fn predictive_warning_distinguishes_positive_seconds_from_now() {
        for (minutes_remaining, when) in [
            (0.0, "now"),
            (0.001, "in under 1s"),
            (0.05, "in 3s"),
            (0.5, "in 30s"),
            (1.0, "in 1m"),
        ] {
            let event = NotificationEvent::PredictiveWarning {
                mount: "/data".to_owned(),
                minutes_remaining,
                confidence: 0.92,
                action_level: NotificationLevel::Critical,
            };
            assert_eq!(
                event.summary(),
                format!("Predicted disk full on /data {when} (confidence: 92%)")
            );
            assert_eq!(event.level(), NotificationLevel::Critical);
        }
    }

    #[test]
    fn event_level_predictive_warning_imminent() {
        let event = NotificationEvent::PredictiveWarning {
            mount: "/data".to_string(),
            minutes_remaining: 1.5,
            confidence: 0.92,
            action_level: NotificationLevel::Critical,
        };
        assert_eq!(event.level(), NotificationLevel::Critical);
    }

    #[test]
    fn event_level_predictive_warning_red_zone() {
        let event = NotificationEvent::PredictiveWarning {
            mount: "/data".to_string(),
            minutes_remaining: 3.0,
            confidence: 0.92,
            action_level: NotificationLevel::Red,
        };
        assert_eq!(event.level(), NotificationLevel::Red);
    }

    #[test]
    fn event_level_predictive_warning_moderate() {
        let event = NotificationEvent::PredictiveWarning {
            mount: "/data".to_string(),
            minutes_remaining: 25.0,
            confidence: 0.85,
            action_level: NotificationLevel::Orange,
        };
        assert_eq!(event.level(), NotificationLevel::Orange);
    }

    #[test]
    fn event_level_predictive_warning_low_confidence_caps_to_info() {
        // Confidence 0.10 caps the admitted Critical tier at Info.
        let event = NotificationEvent::PredictiveWarning {
            mount: "/".to_string(),
            minutes_remaining: 0.5,
            confidence: 0.10,
            action_level: NotificationLevel::Critical,
        };
        assert_eq!(event.level(), NotificationLevel::Info);
    }

    #[test]
    fn event_level_predictive_warning_medium_confidence_caps_to_warning() {
        // Confidence 0.40 caps the admitted Critical tier at Warning.
        let event = NotificationEvent::PredictiveWarning {
            mount: "/".to_string(),
            minutes_remaining: 1.0,
            confidence: 0.40,
            action_level: NotificationLevel::Critical,
        };
        assert_eq!(event.level(), NotificationLevel::Warning);
    }

    #[test]
    fn event_level_predictive_warning_elevated_confidence_caps_to_orange() {
        let event = NotificationEvent::PredictiveWarning {
            mount: "/".to_string(),
            minutes_remaining: 8.0,
            confidence: 0.60,
            action_level: NotificationLevel::Critical,
        };
        assert_eq!(event.level(), NotificationLevel::Orange);
    }

    #[test]
    fn event_level_predictive_warning_high_confidence_no_cap() {
        let event = NotificationEvent::PredictiveWarning {
            mount: "/".to_string(),
            minutes_remaining: 1.0,
            confidence: 0.92,
            action_level: NotificationLevel::Critical,
        };
        assert_eq!(event.level(), NotificationLevel::Critical);
    }

    #[test]
    fn predictive_warning_summary_shows_confidence_as_percentage() {
        let event = NotificationEvent::PredictiveWarning {
            mount: "/data".to_string(),
            minutes_remaining: 3.0,
            confidence: 0.92,
            action_level: NotificationLevel::Red,
        };
        let summary = event.summary();
        // 0.92 * 100 = 92.0 → "92%"
        assert!(
            summary.contains("92%"),
            "expected '92%' in summary: {summary}"
        );
    }

    #[test]
    fn predictive_warning_record_preserves_action_tier_and_confidence_cap() {
        let event = NotificationEvent::PredictiveWarning {
            mount: "/filling".into(),
            minutes_remaining: 8.0,
            confidence: 0.60,
            action_level: NotificationLevel::Critical,
        };
        let record = NotificationRecord {
            ts: "2026-11-26T00:00:00Z".into(),
            level: event.level(),
            summary: event.summary(),
            event,
        };
        let value = serde_json::to_value(&record).unwrap();
        assert_eq!(value["action_level"], "critical");
        assert_eq!(value["level"], "orange");
        let decoded: NotificationEvent = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.level(), NotificationLevel::Orange);
        assert!(matches!(
            decoded,
            NotificationEvent::PredictiveWarning {
                action_level: NotificationLevel::Critical,
                ..
            }
        ));
    }

    #[test]
    fn event_level_cleanup_large() {
        let event = NotificationEvent::CleanupCompleted {
            items_deleted: 15,
            bytes_freed: 20 * 1_073_741_824,
            freed_basis: FreedBasis::Observed,
            mount: "/data".to_string(),
        };
        assert_eq!(event.level(), NotificationLevel::Warning);
    }

    #[test]
    fn event_level_cleanup_small() {
        let event = NotificationEvent::CleanupCompleted {
            items_deleted: 2,
            bytes_freed: 100_000,
            freed_basis: FreedBasis::Observed,
            mount: "/data".to_string(),
        };
        assert_eq!(event.level(), NotificationLevel::Info);
    }

    #[test]
    fn event_level_behavior_emergency_is_critical() {
        let event = NotificationEvent::BehaviorEmergency {
            source: "memory_pressure".to_string(),
            memory_level: "Critical".to_string(),
            disk_level: "Critical".to_string(),
            action: "scan=DefiniteOnly cleanup=AnyDefiniteCandidate".to_string(),
        };
        assert_eq!(event.level(), NotificationLevel::Critical);
        assert_eq!(event.type_key(), "behavior_emergency");
    }

    #[test]
    fn event_summary_pressure_changed() {
        let event = NotificationEvent::PressureChanged {
            from: "green".to_string(),
            to: "orange".to_string(),
            mount: "/data".to_string(),
            free_pct: 9.2,
        };
        let summary = event.summary();
        assert!(summary.contains("green"));
        assert!(summary.contains("orange"));
        assert!(summary.contains("/data"));
        assert!(summary.contains("9.2%"));
    }

    #[test]
    fn event_summary_daemon_started() {
        let event = NotificationEvent::DaemonStarted {
            version: "0.1.0".to_string(),
            volumes_monitored: 4,
        };
        let summary = event.summary();
        assert!(summary.contains("0.1.0"));
        assert!(summary.contains("4 volumes"));
    }

    #[test]
    fn event_summary_cleanup_completed() {
        let event = NotificationEvent::CleanupCompleted {
            items_deleted: 5,
            bytes_freed: 5_368_709_120, // 5 GB
            freed_basis: FreedBasis::Observed,
            mount: "/data".to_string(),
        };
        assert_eq!(event.summary(), "Cleaned 5 items (5.0 GB freed)");
        // On ext4 the figure is the allocated-size estimate, and says so.
        let estimated = NotificationEvent::CleanupCompleted {
            items_deleted: 5,
            bytes_freed: 5_368_709_120,
            freed_basis: FreedBasis::Estimated,
            mount: "/data".to_string(),
        };
        assert!(
            estimated.summary().contains("(~5.0 GB freed, estimated)"),
            "{}",
            estimated.summary()
        );
    }

    #[test]
    fn event_summary_behavior_emergency_mentions_both_pressures() {
        let event = NotificationEvent::BehaviorEmergency {
            source: "startup".to_string(),
            memory_level: "Critical".to_string(),
            disk_level: "Critical".to_string(),
            action: "scan=DefiniteOnly cleanup=AnyDefiniteCandidate ballast=ReleaseFirst"
                .to_string(),
        };
        let summary = event.summary();
        assert!(summary.contains("startup"));
        assert!(summary.contains("memory=Critical"));
        assert!(summary.contains("disk or swap=Critical"));
        assert!(summary.contains("ReleaseFirst"));
    }

    #[test]
    fn default_config_has_journal_and_file() {
        let config = NotificationConfig::default();
        assert!(config.enabled);
        assert!(config.channels.contains(&"journal".to_string()));
        assert!(config.channels.contains(&"file".to_string()));
        // bd-z1nm: desktop is on by default only on macOS, and only at Critical.
        let desktop_default = cfg!(target_os = "macos");
        assert_eq!(
            config.channels.contains(&"desktop".to_string()),
            desktop_default
        );
        assert_eq!(config.desktop.enabled, desktop_default);
        if desktop_default {
            assert_eq!(config.desktop.min_level, NotificationLevel::Critical);
        }
        assert!(!config.webhook.enabled);
        assert_eq!(
            config.min_notify_interval_secs,
            DEFAULT_NOTIFY_INTERVAL_SECS
        );
        assert_eq!(
            config.urgent_notify_interval_secs,
            DEFAULT_URGENT_NOTIFY_INTERVAL_SECS
        );
    }

    #[test]
    fn disabled_manager_has_no_channels() {
        let manager = NotificationManager::disabled();
        assert!(!manager.is_enabled());
        assert_eq!(manager.channel_count(), 0);
    }

    #[test]
    fn manager_from_disabled_config() {
        let config = NotificationConfig {
            enabled: false,
            ..Default::default()
        };
        let manager = NotificationManager::from_config(&config);
        assert!(!manager.is_enabled());
        assert_eq!(manager.channel_count(), 0);
    }

    #[test]
    fn manager_from_default_config() {
        let config = NotificationConfig::default();
        let manager = NotificationManager::from_config(&config);
        assert!(manager.is_enabled());
        // Default channels: journal + file, plus desktop on macOS only (bd-z1nm).
        // Webhook is never on by default.
        let desktop_default = cfg!(target_os = "macos");
        assert_eq!(manager.channel_count(), 2 + usize::from(desktop_default));
        let names = manager.channel_names();
        assert!(names.contains(&"journal"));
        assert!(names.contains(&"file"));
        assert_eq!(names.contains(&"desktop"), desktop_default);
        assert!(!names.contains(&"webhook"));
    }

    #[test]
    fn manager_skips_disabled_desktop() {
        let config = NotificationConfig {
            channels: vec!["desktop".to_string(), "journal".to_string()],
            desktop: DesktopConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let manager = NotificationManager::from_config(&config);
        assert_eq!(manager.channel_count(), 1);
        assert_eq!(manager.channel_names(), vec!["journal"]);
    }

    #[test]
    fn manager_skips_disabled_webhook() {
        let config = NotificationConfig {
            channels: vec!["webhook".to_string(), "file".to_string()],
            webhook: WebhookConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let manager = NotificationManager::from_config(&config);
        assert_eq!(manager.channel_count(), 1);
        assert_eq!(manager.channel_names(), vec!["file"]);
    }

    #[test]
    fn file_channel_writes_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notifications.jsonl");

        let channel = FileChannel { path: path.clone() };

        let event = NotificationEvent::DaemonStarted {
            version: "0.1.0".to_string(),
            volumes_monitored: 2,
        };

        channel.send(&event);
        channel.send(&event);

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        // An event must not bring a key that the record around it has.
        let record = ["\"ts\":", "\"level\":", "\"summary\":", "\"type\":"];
        let no_surface = NotificationEvent::ReclaimUnavailable {
            mount: "/pool".into(),
            pressure: "red".into(),
            reason: "no root".into(),
        };
        channel.send(&no_surface);
        let content = fs::read_to_string(&path).unwrap();
        let last = content.lines().last().unwrap();
        for key in record {
            assert_eq!(last.matches(key).count(), 1, "{key} in {last}");
        }

        // Each line should be valid JSON.
        for line in &lines {
            let parsed: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(parsed.get("ts").is_some());
            assert!(parsed.get("level").is_some());
            assert!(parsed.get("summary").is_some());
            assert!(parsed.get("type").is_some());
        }
    }

    #[test]
    fn file_channel_creates_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("nested")
            .join("dir")
            .join("notifications.jsonl");

        let channel = FileChannel { path: path.clone() };

        let event = NotificationEvent::Error {
            code: "SBH-TEST".to_string(),
            message: "test error".to_string(),
        };

        channel.send(&event);
        assert!(path.exists());
    }

    #[test]
    fn journal_channel_respects_min_level() {
        let channel = JournalChannel {
            min_level: NotificationLevel::Orange,
        };

        let info_event = NotificationEvent::DaemonStarted {
            version: "0.1.0".to_string(),
            volumes_monitored: 1,
        };
        channel.send_to(&info_event, |_, _, _| {
            panic!("below-threshold event must not reach either journal sink");
        });

        let red_event = NotificationEvent::Error {
            code: "SBH-TEST".to_string(),
            message: "test".to_string(),
        };
        let mut delivered = None;
        channel.send_to(&red_event, |level, event_type, summary| {
            delivered = Some((level, event_type.to_owned(), summary.to_owned()));
        });
        assert_eq!(
            delivered,
            Some((
                journal::JournalLevel::Red,
                "error".to_owned(),
                red_event.summary()
            ))
        );
    }

    #[test]
    fn webhook_channel_renders_template() {
        let channel = WebhookChannel {
            url: "https://hooks.example.com/test".to_string(),
            min_level: NotificationLevel::Red,
            template: r#"{"text": "sbh: ${SUMMARY}", "level": "${LEVEL}", "mount": "${MOUNT}", "free": "${FREE_PCT}"}"#.to_string(),
        };

        let event = NotificationEvent::PressureChanged {
            from: "green".to_string(),
            to: "red".to_string(),
            mount: "/data".to_string(),
            free_pct: 4.5,
        };

        let body = channel.render_body(&event);
        assert!(body.contains("red"));
        assert!(body.contains("/data"));
        assert!(body.contains("4.5"));
        assert!(body.contains("sbh:"));
    }

    #[test]
    fn webhook_channel_prevents_recursive_injection() {
        let channel = WebhookChannel {
            url: "https://example.com".to_string(),
            min_level: NotificationLevel::Info,
            // Template uses LEVEL after SUMMARY
            template: r#"{"msg": "${SUMMARY}", "lvl": "${LEVEL}"}"#.to_string(),
        };

        let _event = NotificationEvent::PressureChanged {
            from: "green".to_string(),
            to: "red".to_string(),
            mount: "/data".to_string(),
            free_pct: 10.0,
        };

        // Let's create an event with a malicious mount path.
        let malicious_event = NotificationEvent::PressureChanged {
            from: "green".to_string(),
            to: "red".to_string(),
            mount: "/data/${LEVEL}".to_string(),
            free_pct: 10.0,
        };

        let body = channel.render_body(&malicious_event);
        // The summary will be: "Pressure green -> red on /data/${LEVEL} (10.0% free)"
        // In the body, we expect: "msg": "... /data/${LEVEL} ...", "lvl": "red"
        // We do NOT want: "msg": "... /data/red ...", "lvl": "red"

        // This test now passes with the new non-recursive parser!
        assert!(
            body.contains("/data/${LEVEL}"),
            "should not recursively replace placeholders"
        );
        assert!(body.contains(r#""lvl": "red""#));
    }

    #[test]
    fn webhook_channel_skips_empty_url() {
        let channel = WebhookChannel {
            url: String::new(),
            min_level: NotificationLevel::Info,
            template: r#"{"text": "${SUMMARY}"}"#.to_string(),
        };

        let event = NotificationEvent::Error {
            code: "SBH-TEST".to_string(),
            message: "test".to_string(),
        };

        // Should not panic or spawn curl.
        channel.send(&event);
    }

    #[test]
    fn macos_display_notification_script_escapes_summary() {
        let script = macos_display_notification_script(r#"quote " and backslash \"#);
        assert_eq!(
            script,
            r#"display notification "quote \" and backslash \\" with title "sbh" subtitle "Storage Ballast Helper""#
        );
    }

    #[test]
    fn manager_notify_dispatches_to_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notifications.jsonl");

        let config = NotificationConfig {
            enabled: true,
            channels: vec!["file".to_string()],
            file: FileConfig { path: path.clone() },
            ..Default::default()
        };

        let mut manager = NotificationManager::from_config(&config);
        assert_eq!(manager.channel_count(), 1);

        let event = NotificationEvent::PressureChanged {
            from: "green".to_string(),
            to: "yellow".to_string(),
            mount: "/data".to_string(),
            free_pct: 13.5,
        };

        manager.notify(&event);
        assert!(manager.drain(Duration::from_secs(5)));

        let content = fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 1);

        let parsed: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(parsed["type"], "pressure_changed");
        assert_eq!(parsed["mount"], "/data");
    }

    struct ProbeChannel {
        name: &'static str,
        delivered: Sender<String>,
        release: Option<crossbeam_channel::Receiver<()>>,
    }

    impl Channel for ProbeChannel {
        fn name(&self) -> &'static str {
            self.name
        }

        fn send(&self, event: &NotificationEvent) {
            let _ = self.delivered.try_send(event.throttle_scope().to_owned());
            if let Some(release) = &self.release {
                let _ = release.recv();
            }
        }
    }

    fn promptly<T: Send + 'static>(operation: impl FnOnce() -> T + Send + 'static) -> T {
        let (send, receive) = bounded(1);
        std::thread::spawn(move || {
            let _ = send.send(operation());
        });
        receive
            .recv_timeout(Duration::from_secs(2))
            .expect("monitor operation waited on a blocked notification channel")
    }

    fn install_probe(
        manager: &mut NotificationManager,
        name: &'static str,
        release: Option<crossbeam_channel::Receiver<()>>,
    ) -> crossbeam_channel::Receiver<String> {
        let (delivered, received) = bounded(CHANNEL_QUEUE_CAPACITY + 2);
        let worker = manager
            .channels
            .iter_mut()
            .find(|worker| worker.name == name)
            .unwrap();
        worker.target.as_mut().unwrap().channel = Arc::new(ProbeChannel {
            name,
            delivered,
            release,
        });
        received
    }

    #[test]
    fn predictive_action_tier_controls_channel_filtering_and_cooldown() {
        let config = NotificationConfig {
            channels: vec!["journal".into()],
            journal: JournalConfig {
                min_level: NotificationLevel::Critical,
            },
            ..NotificationConfig::default()
        };
        let mut manager = NotificationManager::from_config(&config);
        let delivered = install_probe(&mut manager, "journal", None);
        let now = Instant::now();
        let critical = NotificationEvent::PredictiveWarning {
            mount: "/filling".into(),
            minutes_remaining: 8.0,
            confidence: 0.95,
            action_level: NotificationLevel::Critical,
        };
        assert_eq!(
            manager.notify_at(&critical, now),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            manager.notify_at(&critical, now + Duration::from_secs(1)),
            NotificationDispatchOutcome::Throttled
        );

        // Narrower configured horizons may put a short runway in an early
        // warning tier. A channel must not promote it using default horizons.
        let warning = NotificationEvent::PredictiveWarning {
            mount: "/early".into(),
            minutes_remaining: 1.5,
            confidence: 0.95,
            action_level: NotificationLevel::Warning,
        };
        assert_eq!(
            manager.notify_at(&warning, now),
            NotificationDispatchOutcome::Unavailable
        );
        assert!(manager.drain(Duration::from_secs(5)));
        assert_eq!(delivered.try_iter().collect::<Vec<_>>(), vec!["/filling"]);
    }

    #[test]
    fn blocked_delivery_does_not_block_notify_reload_or_another_channel() {
        let (_directory, mut config, _) = notification_fixture();
        config.channels = vec!["file".into(), "journal".into()];
        config.min_notify_interval_secs = 0;
        config.urgent_notify_interval_secs = 0;
        let mut manager = NotificationManager::from_config(&config);
        let (release, wait) = bounded(1);
        let file_events = install_probe(&mut manager, "file", Some(wait));
        let journal_events = install_probe(&mut manager, "journal", None);
        let old_revoked = Arc::clone(&manager.channels[0].target.as_ref().unwrap().revoked);

        manager = promptly(move || {
            manager.notify(&pressure_event("/first", NotificationLevel::Critical));
            manager
        });
        assert_eq!(
            file_events.recv_timeout(Duration::from_secs(5)).unwrap(),
            "/first"
        );
        assert_eq!(
            journal_events.recv_timeout(Duration::from_secs(5)).unwrap(),
            "/first"
        );
        manager.notify(&pressure_event("/old-queued", NotificationLevel::Critical));
        assert_eq!(
            journal_events.recv_timeout(Duration::from_secs(5)).unwrap(),
            "/old-queued",
            "the independent channel still delivers while file I/O is blocked"
        );

        let old_path = config.file.path.clone();
        config.file.path = old_path.with_file_name("changed-notifications.jsonl");
        config.channels = vec!["file".into()];
        let next_config = config.clone();
        manager = promptly(move || {
            manager.update_config(&next_config);
            manager.notify(&pressure_event(
                "/changed-queued",
                NotificationLevel::Critical,
            ));
            let mut disabled = next_config.clone();
            disabled.enabled = false;
            manager.update_config(&disabled);
            manager.update_config(&next_config);
            manager.notify(&pressure_event("/new", NotificationLevel::Critical));
            manager
        });
        assert!(old_revoked.load(Ordering::Acquire));
        assert_eq!(
            manager.channels.len(),
            2,
            "reload retains existing worker slots"
        );
        assert_eq!(manager.channel_names(), ["file"]);
        assert!(
            !config.file.path.exists(),
            "a blocked slot cannot acquire a replacement worker"
        );

        release.send(()).unwrap();
        let records = recorded_notifications(&config, &manager);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["mount"], "/new");
        assert!(
            file_events.is_empty(),
            "revoked queued events were not delivered"
        );
        assert!(!old_path.exists());
        assert_eq!(manager.dropped_count(), 0);
    }

    #[test]
    fn destination_reload_retries_revoked_alerts_and_preserves_unchanged_pacing() {
        let (_directory, mut config, mut manager) = notification_fixture();
        let (release, wait) = bounded(1);
        let old_events = install_probe(&mut manager, "file", Some(wait));
        let now = Instant::now();
        let blocker = pressure_event("/blocker", NotificationLevel::Critical);
        let pressure = pressure_event("/data", NotificationLevel::Critical);
        assert_eq!(
            manager.notify_at(&blocker, now),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            old_events.recv_timeout(Duration::from_secs(5)).unwrap(),
            "/blocker"
        );
        assert_eq!(
            manager.notify_at(&pressure, now),
            NotificationDispatchOutcome::Accepted
        );
        assert!(!manager.update_config(&config));
        config.urgent_notify_interval_secs += 60;
        assert!(!manager.update_config(&config));
        assert_eq!(
            manager.notify_at(&pressure, now + Duration::from_secs(1)),
            NotificationDispatchOutcome::Throttled,
            "unchanged destinations retain their successful history"
        );

        let old_path = config.file.path.clone();
        let revoked = Arc::clone(&manager.channels[0].target.as_ref().unwrap().revoked);
        config.file.path = old_path.with_file_name("replacement-notifications.jsonl");
        assert!(manager.update_config(&config));
        assert!(revoked.load(Ordering::Acquire));
        assert_eq!(
            manager.channels.len(),
            1,
            "the blocked worker slot is retained"
        );
        assert_eq!(
            manager.notify_at(&pressure, now + Duration::from_secs(2)),
            NotificationDispatchOutcome::Accepted,
            "a revoked acceptance cannot silence the replacement destination"
        );
        assert!(!manager.update_config(&config));
        assert_eq!(
            manager.notify_at(&pressure, now + Duration::from_secs(3)),
            NotificationDispatchOutcome::Throttled
        );

        release.send(()).unwrap();
        let records = recorded_notifications(&config, &manager);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["mount"], "/data");
        assert!(old_events.is_empty(), "the old queued alert was revoked");
        assert!(!old_path.exists());
        assert_eq!(manager.dropped_count(), 0);

        config.enabled = false;
        assert!(manager.update_config(&config));
        assert_eq!(
            manager.notify_at(&pressure, now + Duration::from_secs(4)),
            NotificationDispatchOutcome::Unavailable
        );
        config.enabled = true;
        assert!(manager.update_config(&config));
        assert_eq!(
            manager.notify_at(&pressure, now + Duration::from_secs(5)),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(recorded_notifications(&config, &manager).len(), 2);
    }

    #[test]
    fn notification_backlog_is_bounded_and_shutdown_drain_has_a_deadline() {
        let (_directory, mut config, _) = notification_fixture();
        config.min_notify_interval_secs = 0;
        config.urgent_notify_interval_secs = 0;
        let mut manager = NotificationManager::from_config(&config);
        let (release, wait) = bounded(1);
        let entered = install_probe(&mut manager, "file", Some(wait));
        manager.notify(&pressure_event("/first", NotificationLevel::Critical));
        entered.recv_timeout(Duration::from_secs(5)).unwrap();

        manager = promptly(move || {
            for index in 0..CHANNEL_QUEUE_CAPACITY + 3 {
                manager.notify(&pressure_event(
                    &format!("/queued-{index}"),
                    NotificationLevel::Critical,
                ));
            }
            manager
        });
        assert_eq!(manager.channels[0].send.len(), CHANNEL_QUEUE_CAPACITY);
        assert_eq!(manager.dropped_count(), 3);
        manager = promptly(move || {
            assert!(!manager.drain(Duration::from_millis(20)));
            manager
        });

        // Disable revokes the queued work, without giving up the blocked slot.
        config.enabled = false;
        manager.update_config(&config);
        drop(release);
        assert!(manager.drain(Duration::from_secs(5)));
        assert!(entered.is_empty());
        assert_eq!(manager.dropped_count(), 3);
    }

    #[test]
    fn channel_filters_run_before_enqueue_and_drop_never_waits_for_delivery() {
        let mut config = NotificationConfig {
            channels: vec!["journal".into()],
            min_notify_interval_secs: 0,
            urgent_notify_interval_secs: 0,
            ..NotificationConfig::default()
        };
        config.journal.min_level = NotificationLevel::Critical;
        let mut manager = NotificationManager::from_config(&config);
        let (release, wait) = bounded(1);
        let entered = install_probe(&mut manager, "journal", Some(wait));
        manager.notify(&pressure_event("/first", NotificationLevel::Critical));
        entered.recv_timeout(Duration::from_secs(5)).unwrap();
        for index in 0..CHANNEL_QUEUE_CAPACITY * 2 {
            manager.notify(&pressure_event(
                &format!("/below-threshold-{index}"),
                NotificationLevel::Warning,
            ));
        }
        assert_eq!(manager.channels[0].send.len(), 0);
        assert_eq!(manager.dropped_count(), 0);
        promptly(move || drop(manager));
        drop(release);
    }

    #[test]
    fn duplicate_channel_names_deliver_each_event_once() {
        let (_directory, mut config, _) = notification_fixture();
        config.channels.push("file".into());
        let mut manager = NotificationManager::from_config(&config);
        assert_eq!(manager.channel_count(), 1);
        manager.notify(&pressure_event("/data", NotificationLevel::Critical));
        assert_eq!(recorded_notifications(&config, &manager).len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn notification_child_timeout_reaps_a_stalled_command() {
        // Check the same executable first so a missing tool cannot look
        // like a successfully interrupted child.
        assert!(run_notification_command(
            Command::new("sleep").arg("0"),
            Duration::from_secs(1),
        ));
        let started = Instant::now();
        assert!(!run_notification_command(
            Command::new("sleep").arg("30"),
            Duration::from_millis(50),
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn manager_throttles_urgent_events_per_category() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notifications.jsonl");

        let config = NotificationConfig {
            enabled: true,
            channels: vec!["file".to_string()],
            min_notify_interval_secs: 0,
            urgent_notify_interval_secs: 300,
            file: FileConfig { path: path.clone() },
            ..Default::default()
        };

        let mut manager = NotificationManager::from_config(&config);
        let pressure_event = NotificationEvent::BehaviorEmergency {
            source: "memory_pressure".to_string(),
            memory_level: "Critical".to_string(),
            disk_level: "Critical".to_string(),
            action: "scan=DefiniteOnly cleanup=AnyDefiniteCandidate".to_string(),
        };
        let error_event = NotificationEvent::Error {
            code: "SBH-TEST".to_string(),
            message: "different urgent category".to_string(),
        };

        manager.notify(&pressure_event);
        manager.notify(&pressure_event);
        manager.notify(&error_event);
        assert!(manager.drain(Duration::from_secs(5)));

        let content = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = content.lines().collect();
        assert_eq!(lines.len(), 2);

        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(first["type"], "behavior_emergency");
        assert_eq!(second["type"], "error");
    }

    fn notification_fixture() -> (tempfile::TempDir, NotificationConfig, NotificationManager) {
        let directory = tempfile::tempdir().unwrap();
        let config = NotificationConfig {
            channels: vec!["file".into()],
            file: FileConfig {
                path: directory.path().join("notifications.jsonl"),
            },
            ..NotificationConfig::default()
        };
        let manager = NotificationManager::from_config(&config);
        (directory, config, manager)
    }

    fn pressure_event(mount: &str, to: NotificationLevel) -> NotificationEvent {
        NotificationEvent::PressureChanged {
            from: "green".into(),
            to: match to {
                NotificationLevel::Info => "green".into(),
                NotificationLevel::Warning => "yellow".into(),
                other => other.to_string(),
            },
            mount: mount.into(),
            free_pct: 1.0,
        }
    }

    fn inode_event(mount: &str) -> NotificationEvent {
        NotificationEvent::InodePressureChanged {
            from: "Green".into(),
            to: "Critical".into(),
            mount: mount.into(),
            total_inodes: 10_000,
            available_inodes: 50,
            free_pct: 0.5,
        }
    }

    fn swap_event() -> NotificationEvent {
        NotificationEvent::SwapPressureChanged {
            from: "Green".into(),
            to: "Critical".into(),
            swap_total_bytes: 64 << 30,
            swap_free_bytes: 0,
            free_pct: 0.0,
        }
    }

    fn reserve_event(mount: &str, bytes: u64, authoritative: bool) -> NotificationEvent {
        use crate::ballast::coordinator::BallastRefillBlocker;

        NotificationEvent::BallastReserveChanged {
            mount: mount.into(),
            previous: None,
            reserve: BallastReserveSnapshot {
                observed_at: "2026-11-12T12:05:35Z".into(),
                mount_point: mount.into(),
                ballast_dir: PathBuf::from(mount).join(".sbh/ballast"),
                files_available: usize::try_from(bytes / 100).unwrap(),
                files_total: 10,
                releasable_bytes: bytes,
                configured_bytes: 1000,
                state: BallastReserveState::classify(1000, bytes, authoritative),
                inventory_authoritative: authoritative,
                unreadable_count: usize::from(!authoritative),
                headroom: None,
                headroom_error: None,
                refill_blockers: vec![BallastRefillBlocker::PressurePolicy],
                refill_in_progress: false,
            },
        }
    }

    fn recorded_notifications(
        config: &NotificationConfig,
        manager: &NotificationManager,
    ) -> Vec<serde_json::Value> {
        assert!(manager.drain(Duration::from_secs(5)));
        fs::read_to_string(&config.file.path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn pressure_escalation_bypasses_lower_level_cooldowns() {
        let (_directory, config, mut manager) = notification_fixture();
        let now = Instant::now();
        for (seconds, level) in [
            (0, NotificationLevel::Warning),
            (1, NotificationLevel::Red),
            (2, NotificationLevel::Critical),
            (3, NotificationLevel::Critical),
        ] {
            manager.notify_at(
                &pressure_event("/data", level),
                now + Duration::from_secs(seconds),
            );
        }
        let records = recorded_notifications(&config, &manager);
        let levels: Vec<_> = records
            .iter()
            .map(|record| record["level"].as_str().unwrap())
            .collect();
        assert_eq!(levels, ["warning", "red", "critical"]);
    }

    #[test]
    fn inode_pressure_rendering_preserves_inode_capacity_and_mount() {
        let (_directory, config, mut manager) = notification_fixture();
        let event = inode_event("/data");
        manager.notify(&pressure_event("/data", NotificationLevel::Critical));
        manager.notify(&event);
        let records = recorded_notifications(&config, &manager);
        assert_eq!(
            records.len(),
            2,
            "byte pressure cannot silence inode pressure"
        );
        let inode = &records[1];
        assert_eq!(inode["type"], "inode_pressure_changed");
        assert_eq!(inode["level"], "critical");
        assert_eq!(inode["mount"], "/data");
        assert_eq!(inode["total_inodes"], 10_000);
        assert_eq!(inode["available_inodes"], 50);
        assert_eq!(inode["free_pct"], 0.5);
        assert!(event.summary().contains("50/10000 inodes available"));

        let channel = WebhookChannel::new(&WebhookConfig {
            template:
                "{\"mount\":\"${MOUNT}\",\"free\":\"${FREE_PCT}\",\"message\":\"${SUMMARY}\"}"
                    .into(),
            ..WebhookConfig::default()
        });
        let body: serde_json::Value = serde_json::from_str(&channel.render_body(&event)).unwrap();
        assert_eq!(body["mount"], "/data");
        assert_eq!(body["free"], "0.5");
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains("inodes available")
        );
    }

    #[test]
    fn swap_pressure_rendering_identifies_host_backing_without_a_fake_mount() {
        let (_directory, config, mut manager) = notification_fixture();
        let event = swap_event();
        manager.notify(&event);
        let records = recorded_notifications(&config, &manager);
        assert_eq!(records.len(), 1);
        let swap = &records[0];
        assert_eq!(swap["type"], "swap_pressure_changed");
        assert_eq!(swap["level"], "critical");
        assert_eq!(swap["swap_total_bytes"], 64_u64 << 30);
        assert_eq!(swap["swap_free_bytes"], 0);
        assert_eq!(swap["free_pct"], 0.0);
        assert!(swap.get("mount").is_none());
        assert!(event.summary().contains("Host swap pressure"));
        assert!(event.summary().contains("0/68719476736 bytes free"));

        let channel = WebhookChannel::new(&WebhookConfig {
            template: "{\"mount\":\"${MOUNT}\",\"free\":\"${FREE_PCT}\"}".into(),
            ..WebhookConfig::default()
        });
        let body: serde_json::Value = serde_json::from_str(&channel.render_body(&event)).unwrap();
        assert_eq!(body["mount"], "host swap");
        assert_eq!(body["free"], "0.0");
    }

    /// No worker is spawned: each receiver is the destination's controlled
    /// queue, so rejection/recovery and enqueue counts are deterministic.
    fn queued_notification_manager(
        config: &NotificationConfig,
    ) -> (
        NotificationManager,
        Vec<crossbeam_channel::Receiver<Dispatch>>,
    ) {
        let mut manager = NotificationManager::disabled();
        manager.enabled = config.enabled;
        manager.min_interval = Duration::from_secs(config.min_notify_interval_secs);
        manager.urgent_min_interval = Duration::from_secs(config.urgent_notify_interval_secs);
        let mut queues = Vec::new();
        for settings in ChannelSettings::configured(config) {
            let (send, receive) = bounded(1);
            manager.channels.push(ChannelWorker {
                name: settings.name(),
                send,
                target: Some(ChannelTarget::new(settings)),
            });
            queues.push(receive);
        }
        (manager, queues)
    }

    fn partial_notification_config() -> NotificationConfig {
        NotificationConfig {
            channels: vec!["file".into(), "webhook".into()],
            min_notify_interval_secs: 0,
            urgent_notify_interval_secs: 0,
            webhook: WebhookConfig {
                enabled: true,
                url: "https://example.invalid/notify".into(),
                min_level: NotificationLevel::Info,
                ..WebhookConfig::default()
            },
            ..NotificationConfig::default()
        }
    }

    fn occupy_notification_queue(manager: &NotificationManager, index: usize) {
        let (acknowledge, _) = bounded(1);
        assert!(
            manager.channels[index]
                .send
                .try_send(Dispatch::Drain(acknowledge))
                .is_ok()
        );
    }

    fn take_notification(queue: &crossbeam_channel::Receiver<Dispatch>) -> Arc<NotificationEvent> {
        let Dispatch::Event(delivery) = queue.try_recv().unwrap() else {
            panic!("expected a queued notification");
        };
        assert!(!delivery.revoked.load(Ordering::Acquire));
        delivery.event
    }

    #[test]
    fn mount_recovery_retries_keep_each_mounts_channel_receipts() {
        for interval in [0, 300] {
            let mut config = partial_notification_config();
            config.urgent_notify_interval_secs = interval;
            let (mut manager, queues) = queued_notification_manager(&config);
            occupy_notification_queue(&manager, 1);
            let incidents = ["/first", "/second"].map(|mount| {
                (
                    Path::new(mount),
                    NotificationEvent::Error {
                        code: "SBH-2004".into(),
                        message: format!("mount {mount} refused writes"),
                    },
                )
            });

            for (mount, event) in &incidents {
                assert_eq!(
                    manager.notify_mount_recovery(mount, event),
                    NotificationDispatchOutcome::Unavailable
                );
                assert_eq!(take_notification(&queues[0]).summary(), event.summary());
                assert_eq!(
                    manager.notify_mount_recovery(mount, event),
                    NotificationDispatchOutcome::Unavailable
                );
                assert!(queues[0].is_empty(), "successful channels are not repeated");
            }
            assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
            for (mount, event) in &incidents {
                assert_eq!(
                    manager.notify_mount_recovery(mount, event),
                    NotificationDispatchOutcome::Accepted
                );
                assert_eq!(take_notification(&queues[1]).summary(), event.summary());
                assert!(queues[0].is_empty(), "each mount retains its own receipt");
            }

            let (mount, event) = &incidents[0];
            manager.forget_mount_recovery(mount);
            assert_eq!(
                manager.notify_mount_recovery(mount, event),
                if interval == 0 {
                    NotificationDispatchOutcome::Accepted
                } else {
                    NotificationDispatchOutcome::Throttled
                },
                "a new recovery episode retains the configured destination cooldown"
            );
            for queue in &queues {
                if interval == 0 {
                    assert_eq!(take_notification(queue).summary(), event.summary());
                } else {
                    assert!(queue.is_empty());
                }
            }
        }
    }

    #[test]
    fn mount_recovery_forgets_partial_receipts_when_an_episode_ends() {
        let (mut manager, queues) = queued_notification_manager(&partial_notification_config());
        occupy_notification_queue(&manager, 1);
        let mount = Path::new("/recovering");
        let event = NotificationEvent::Error {
            code: "SBH-2004".into(),
            message: "first incident".into(),
        };
        assert_eq!(
            manager.notify_mount_recovery(mount, &event),
            NotificationDispatchOutcome::Unavailable
        );
        assert_eq!(take_notification(&queues[0]).summary(), event.summary());
        manager.forget_mount_recovery(mount);
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
        let next = NotificationEvent::Error {
            code: "SBH-2004".into(),
            message: "new incident after recovery".into(),
        };
        assert_eq!(
            manager.notify_mount_recovery(mount, &next),
            NotificationDispatchOutcome::Accepted
        );
        for queue in &queues {
            assert_eq!(take_notification(queue).summary(), next.summary());
        }
    }

    #[test]
    fn special_and_filesystem_alerts_keep_independent_receipts_and_cooldowns() {
        for interval in [0, 300] {
            let mut config = partial_notification_config();
            config.urgent_notify_interval_secs = interval;
            let (mut manager, queues) = queued_notification_manager(&config);
            occupy_notification_queue(&manager, 1);
            let mount = Path::new("/dev/shm");
            let ordinary = pressure_event("/dev/shm", NotificationLevel::Red);
            assert_eq!(
                manager.notify_with_outcome(&ordinary),
                NotificationDispatchOutcome::Unavailable
            );
            take_notification(&queues[0]);

            // The ordinary alert reached the file queue only. A special
            // horizon at the same path and severity still owes both queues.
            assert_eq!(
                manager.notify_special_pressure(mount, PressureLevel::Red, 87.4, "full in 17 min"),
                NotificationDispatchOutcome::Unavailable
            );
            let special = take_notification(&queues[0]);
            assert_eq!(special.level(), ordinary.level());
            assert_eq!(
                special.summary(),
                "Space in /dev/shm: 87.4% free, full in 17 min"
            );
            manager.forget_pending(SPECIAL_LOCATION_ALERT_SCOPE, "/dev/shm");

            // Ending the special episode does not reset the file's ordinary
            // receipt. Recovery of the webhook completes the original alarm.
            assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
            assert_eq!(
                manager.notify_with_outcome(&ordinary),
                NotificationDispatchOutcome::Accepted
            );
            assert!(queues[0].is_empty());
            assert_eq!(take_notification(&queues[1]).summary(), ordinary.summary());
        }
    }

    #[test]
    fn filesystem_aliases_share_partial_receipts_and_replacement_devices_alert_immediately() {
        for interval in [0, 300] {
            let mut config = partial_notification_config();
            config.urgent_notify_interval_secs = interval;
            let (mut manager, queues) = queued_notification_manager(&config);
            occupy_notification_queue(&manager, 1);
            let original = pressure_event("/scratch", NotificationLevel::Critical);
            let alias = pressure_event("/scratch-bind", NotificationLevel::Critical);
            assert_eq!(
                manager.notify_on_device(&original, Some(7)),
                NotificationDispatchOutcome::Unavailable
            );
            assert_eq!(take_notification(&queues[0]).summary(), original.summary());
            assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
            assert_eq!(
                manager.notify_on_device(&alias, Some(7)),
                NotificationDispatchOutcome::Accepted
            );
            assert!(queues[0].is_empty(), "alias must retain the file receipt");
            assert_eq!(take_notification(&queues[1]).summary(), alias.summary());

            assert_eq!(
                manager.notify_on_device(&original, Some(22)),
                NotificationDispatchOutcome::Accepted,
                "another volume mounted at /scratch needs both alerts"
            );
            for queue in &queues {
                assert_eq!(take_notification(queue).summary(), original.summary());
            }
        }
    }

    #[test]
    fn partial_enqueue_retries_only_missing_destinations_even_without_cooldowns() {
        let config = partial_notification_config();
        let (mut manager, queues) = queued_notification_manager(&config);
        occupy_notification_queue(&manager, 1);
        let now = Instant::now();
        let mut event = pressure_event("/data", NotificationLevel::Critical);
        assert_eq!(
            manager.notify_at(&event, now),
            NotificationDispatchOutcome::Unavailable
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Critical
        );

        if let NotificationEvent::PressureChanged { free_pct, .. } = &mut event {
            *free_pct = 0.25;
        }
        for seconds in [1, 2] {
            assert_eq!(
                manager.notify_at(&event, now + Duration::from_secs(seconds)),
                NotificationDispatchOutcome::Unavailable
            );
            assert!(
                queues[0].is_empty(),
                "the healthy destination is not duplicated"
            );
        }
        assert_eq!(manager.dropped_count(), 3);
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(3)),
            NotificationDispatchOutcome::Accepted
        );
        let retried = take_notification(&queues[1]);
        let NotificationEvent::PressureChanged { free_pct, .. } = retried.as_ref() else {
            panic!("expected the current pressure measurement");
        };
        assert!((*free_pct - 0.25).abs() < f64::EPSILON);
        assert!(queues[0].is_empty());

        // A completed call ends the retry. Zero cooldown still allows an
        // intentional subsequent event, rather than suppressing it forever.
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(3)),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Critical
        );
        assert_eq!(
            take_notification(&queues[1]).level(),
            NotificationLevel::Critical
        );
    }

    #[test]
    fn escalation_and_recovery_supersede_partial_notifications() {
        let config = partial_notification_config();
        let (mut manager, queues) = queued_notification_manager(&config);
        occupy_notification_queue(&manager, 1);
        let now = Instant::now();
        for (seconds, level) in [
            (0, NotificationLevel::Warning),
            (1, NotificationLevel::Critical),
            (2, NotificationLevel::Info),
        ] {
            assert_eq!(
                manager.notify_at(
                    &pressure_event("/data", level),
                    now + Duration::from_secs(seconds),
                ),
                NotificationDispatchOutcome::Unavailable
            );
            assert_eq!(take_notification(&queues[0]).level(), level);
        }
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
        assert_eq!(
            manager.notify_at(
                &pressure_event("/data", NotificationLevel::Info),
                now + Duration::from_secs(3),
            ),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            take_notification(&queues[1]).level(),
            NotificationLevel::Info
        );
        assert!(
            queues[0].is_empty(),
            "the recovery already reached this queue"
        );
        assert_eq!(manager.dropped_count(), 3);
    }

    #[test]
    fn previous_channel_cooldown_does_not_acknowledge_a_new_condition() {
        let mut config = partial_notification_config();
        config.min_notify_interval_secs = 60;
        config.urgent_notify_interval_secs = 300;
        let (mut manager, queues) = queued_notification_manager(&config);
        occupy_notification_queue(&manager, 1);
        let now = Instant::now();
        assert_eq!(
            manager.notify_at(&pressure_event("/data", NotificationLevel::Critical), now,),
            NotificationDispatchOutcome::Unavailable
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Critical
        );
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));

        let recovery = pressure_event("/data", NotificationLevel::Orange);
        assert_eq!(
            manager.notify_at(&recovery, now + Duration::from_secs(1)),
            NotificationDispatchOutcome::Throttled,
            "the file channel has not acknowledged the new condition"
        );
        assert_eq!(
            take_notification(&queues[1]).level(),
            NotificationLevel::Orange
        );
        assert!(queues[0].is_empty());
        assert_eq!(
            manager.notify_at(&recovery, now + Duration::from_secs(2)),
            NotificationDispatchOutcome::Throttled
        );
        assert!(
            queues[1].is_empty(),
            "a partial acknowledgment survives throttling"
        );
        assert_eq!(
            manager.notify_at(&recovery, now + Duration::from_secs(60)),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Orange
        );
        assert!(queues[1].is_empty());
    }

    #[test]
    fn partial_reserve_notifications_retry_and_rearm_after_partial_recovery() {
        let config = partial_notification_config();
        let (mut manager, queues) = queued_notification_manager(&config);
        occupy_notification_queue(&manager, 1);
        let now = Instant::now();
        let exhausted = reserve_event("/data", 0, true);
        assert_eq!(
            manager.dispatch_at(&exhausted, now, false, exhausted.delivery_scope(None)),
            NotificationDispatchOutcome::Unavailable
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Red
        );
        assert_eq!(
            manager.notify_at(&exhausted, now + Duration::from_secs(4)),
            NotificationDispatchOutcome::Throttled
        );
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
        assert_eq!(
            manager.notify_at(&exhausted, now + RESERVE_RETRY_INTERVAL),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            take_notification(&queues[1]).level(),
            NotificationLevel::Red
        );
        assert!(queues[0].is_empty());

        occupy_notification_queue(&manager, 1);
        assert_eq!(
            manager.notify_at(
                &reserve_event("/data", 1000, true),
                now + Duration::from_secs(6),
            ),
            NotificationDispatchOutcome::Unavailable
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Info
        );
        assert_eq!(
            manager.notify_at(&exhausted, now + Duration::from_secs(7)),
            NotificationDispatchOutcome::Unavailable,
            "a partial recovery still rearms renewed exhaustion immediately"
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Red
        );
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
        assert_eq!(
            manager.notify_at(&exhausted, now + Duration::from_secs(11)),
            NotificationDispatchOutcome::Throttled
        );
        assert_eq!(
            manager.notify_at(&exhausted, now + Duration::from_secs(12)),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            take_notification(&queues[1]).level(),
            NotificationLevel::Red
        );
        assert_eq!(
            manager.notify_at(&exhausted, now + Duration::from_secs(3600)),
            NotificationDispatchOutcome::Throttled
        );
        assert!(queues.iter().all(crossbeam_channel::Receiver::is_empty));
        assert_eq!(manager.dropped_count(), 3);
    }

    #[test]
    fn destination_change_cannot_inherit_partial_acknowledgments() {
        let mut config = partial_notification_config();
        let (mut manager, queues) = queued_notification_manager(&config);
        occupy_notification_queue(&manager, 1);
        let now = Instant::now();
        let event = pressure_event("/data", NotificationLevel::Critical);
        assert_eq!(
            manager.notify_at(&event, now),
            NotificationDispatchOutcome::Unavailable
        );
        let Dispatch::Event(old) = queues[0].try_recv().unwrap() else {
            panic!("expected a queued notification");
        };
        config.file.path = config.file.path.with_file_name("replacement.jsonl");
        assert!(manager.update_config(&config));
        assert!(old.revoked.load(Ordering::Acquire));
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(1)),
            NotificationDispatchOutcome::Unavailable
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Critical
        );
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(2)),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            take_notification(&queues[1]).level(),
            NotificationLevel::Critical
        );
        assert!(queues[0].is_empty());
    }

    #[test]
    fn ended_episode_discards_partial_receipts_but_preserves_channel_cooldowns() {
        for interval in [0, 300] {
            let mut config = partial_notification_config();
            config.urgent_notify_interval_secs = interval;
            let (mut manager, queues) = queued_notification_manager(&config);
            occupy_notification_queue(&manager, 1);
            let now = Instant::now();
            let event = pressure_event("/data", NotificationLevel::Critical);
            assert_eq!(
                manager.notify_at(&event, now),
                NotificationDispatchOutcome::Unavailable
            );
            take_notification(&queues[0]);

            manager.forget_pending("pressure_changed", "/data");
            assert!(manager.pending_notifications.is_empty());
            assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
            let expected = if interval == 0 {
                NotificationDispatchOutcome::Accepted
            } else {
                NotificationDispatchOutcome::Throttled
            };
            assert_eq!(
                manager.notify_at(&event, now + Duration::from_secs(1)),
                expected
            );
            assert_eq!(
                take_notification(&queues[1]).level(),
                NotificationLevel::Critical
            );
            if interval > 0 {
                assert!(
                    queues[0].is_empty(),
                    "ending an episode preserves normal pacing"
                );
                assert_eq!(
                    manager.notify_at(&event, now + Duration::from_secs(interval)),
                    NotificationDispatchOutcome::Accepted
                );
                assert!(queues[1].is_empty());
            }
            assert_eq!(
                take_notification(&queues[0]).level(),
                NotificationLevel::Critical
            );
        }
    }

    #[test]
    fn partial_notification_cursors_are_bounded_and_inactive_scopes_expire() {
        let config = partial_notification_config();
        let (mut manager, queues) = queued_notification_manager(&config);
        occupy_notification_queue(&manager, 1);
        let now = Instant::now();
        for index in 0..=CHANNEL_QUEUE_CAPACITY {
            assert_eq!(
                manager.notify_at(
                    &pressure_event(&format!("/scope-{index}"), NotificationLevel::Critical),
                    now + Duration::from_secs(u64::try_from(index).unwrap()),
                ),
                NotificationDispatchOutcome::Unavailable
            );
            take_notification(&queues[0]);
        }
        assert_eq!(manager.pending_notifications.len(), CHANNEL_QUEUE_CAPACITY);
        assert!(
            !manager
                .pending_notifications
                .contains_key(&("pressure_changed", "/scope-0".into()))
        );

        let event = pressure_event("/still-active", NotificationLevel::Critical);
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(1000)),
            NotificationDispatchOutcome::Unavailable
        );
        take_notification(&queues[0]);
        assert_eq!(manager.pending_notifications.len(), 1);
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(1001)),
            NotificationDispatchOutcome::Unavailable
        );
        assert!(queues[0].is_empty());
        assert_eq!(manager.pending_notifications.len(), 1);

        // After inactivity the same scope can describe a new incident. Its
        // first notification must not inherit an expired acknowledgment,
        // even when no intervening dispatch ran the expiry sweep.
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(2000)),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            take_notification(&queues[0]).level(),
            NotificationLevel::Critical
        );
        assert_eq!(
            take_notification(&queues[1]).level(),
            NotificationLevel::Critical
        );
        assert!(manager.pending_notifications.is_empty());

        // Independent one-shot events keep their existing semantics, including
        // when both intervals are zero and another destination is unavailable.
        occupy_notification_queue(&manager, 1);
        for _ in 0..2 {
            assert_eq!(
                manager.dispatch_at(
                    &event,
                    now + Duration::from_secs(2001),
                    false,
                    event.delivery_scope(None)
                ),
                NotificationDispatchOutcome::Unavailable
            );
            assert_eq!(
                take_notification(&queues[0]).level(),
                NotificationLevel::Critical
            );
        }
        assert!(manager.pending_notifications.is_empty());
    }

    #[test]
    fn resource_pressure_retries_after_full_queue_without_consuming_cooldowns() {
        let (_directory, _config, mut manager) = notification_fixture();
        let (release, wait) = bounded(1);
        let delivered = install_probe(&mut manager, "file", Some(wait));
        manager.notify(&pressure_event("/data", NotificationLevel::Critical));
        assert_eq!(
            delivered.recv_timeout(Duration::from_secs(5)).unwrap(),
            "/data"
        );
        for index in 0..CHANNEL_QUEUE_CAPACITY {
            manager.notify(&pressure_event(
                &format!("/queued-{index}"),
                NotificationLevel::Critical,
            ));
        }
        let events = [
            inode_event("/data"),
            swap_event(),
            NotificationEvent::ReclaimUnavailable {
                mount: "/unprotected".into(),
                pressure: "critical".into(),
                reason: "no reclaim surface".into(),
            },
        ];
        let now = Instant::now();
        for event in &events {
            assert_eq!(
                manager.notify_at(event, now),
                NotificationDispatchOutcome::Unavailable
            );
            assert!(
                !manager
                    .last_send_by_scope
                    .contains_key(&(event.type_key(), event.throttle_scope().into(),))
            );
        }
        assert_eq!(manager.dropped_count(), 3);
        drop(release);
        assert!(manager.drain(Duration::from_secs(5)));
        assert_eq!(delivered.try_iter().count(), CHANNEL_QUEUE_CAPACITY);
        for event in &events {
            assert_eq!(
                manager.notify_at(event, now + Duration::from_secs(1)),
                NotificationDispatchOutcome::Accepted
            );
            assert_eq!(
                manager.notify_at(event, now + Duration::from_secs(2)),
                NotificationDispatchOutcome::Throttled
            );
        }
        assert!(manager.drain(Duration::from_secs(5)));
        assert_eq!(
            delivered.try_iter().collect::<Vec<_>>(),
            ["/data", "", "/unprotected"]
        );
        assert_eq!(manager.dropped_count(), 3);
    }

    #[test]
    fn reserve_notifications_deduplicate_prolonged_exhaustion_and_reload() {
        let (_directory, config, mut manager) = notification_fixture();
        let now = Instant::now();
        let event = reserve_event("/data", 0, true);
        manager.notify_at(&event, now);
        manager.update_config(&config);
        for seconds in [1, 60, 300, 3600, 42_120] {
            manager.notify_at(&event, now + Duration::from_secs(seconds));
        }
        let records = recorded_notifications(&config, &manager);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["type"], "ballast_reserve_changed");
        assert_eq!(records[0]["level"], "red");
        assert_eq!(records[0]["reserve"]["state"], "exhausted");
        assert_eq!(records[0]["reserve"]["releasable_bytes"], 0);
        assert!(
            event
                .summary()
                .contains("no ballast reserve remains to release")
        );
    }

    #[test]
    fn reserve_recovery_and_new_exhaustion_bypass_previous_cooldown() {
        let (_directory, config, mut manager) = notification_fixture();
        let now = Instant::now();
        for (seconds, mount, bytes) in [
            (0, "/data", 0),
            (0, "/backup", 0),
            (1, "/data", 100),
            (2, "/data", 200), // Same critical band: no notification.
            (3, "/data", 1000),
            (4, "/data", 0),
        ] {
            manager.notify_at(
                &reserve_event(mount, bytes, true),
                now + Duration::from_secs(seconds),
            );
        }
        let records = recorded_notifications(&config, &manager);
        let observed: Vec<_> = records
            .iter()
            .map(|record| {
                (
                    record["mount"].as_str().unwrap(),
                    record["reserve"]["state"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            observed,
            [
                ("/data", "exhausted"),
                ("/backup", "exhausted"),
                ("/data", "critical"),
                ("/data", "healthy"),
                ("/data", "exhausted"),
            ]
        );
    }

    #[test]
    fn reserve_condition_is_delivered_after_reenable_and_destination_change() {
        let (_directory, mut config, mut manager) = notification_fixture();
        let event = reserve_event("/data", 0, true);
        manager.notify(&event);
        assert_eq!(recorded_notifications(&config, &manager).len(), 1);
        config.enabled = false;
        manager.update_config(&config);
        manager.notify(&event);
        config.enabled = true;
        manager.update_config(&config);
        manager.notify(&event);
        manager.update_config(&config); // A no-op reload does not rearm it.
        manager.notify(&event);
        assert_eq!(recorded_notifications(&config, &manager).len(), 2);

        config.file.path = config.file.path.with_file_name("new-notifications.jsonl");
        manager.update_config(&config);
        manager.notify(&event);
        assert_eq!(recorded_notifications(&config, &manager).len(), 1);
    }

    #[test]
    fn removed_reserve_pool_can_alert_again_without_repeating_other_pools() {
        let (_directory, config, mut manager) = notification_fixture();
        let data = reserve_event("/data", 0, true);
        let backup = reserve_event("/backup", 100, true);
        manager.notify(&data);
        manager.notify(&backup);
        assert_eq!(recorded_notifications(&config, &manager).len(), 2);

        manager.retain_reserve_pools(std::iter::once((
            Path::new("/backup"),
            Path::new("/backup/.sbh/ballast"),
        )));
        manager.notify(&backup);
        assert_eq!(recorded_notifications(&config, &manager).len(), 2);

        // A re-added healthy pool has no initial notification. Its next
        // exhaustion must not inherit the removed pool's old cursor.
        manager.retain_reserve_pools(
            [
                (Path::new("/data"), Path::new("/data/.sbh/ballast")),
                (Path::new("/backup"), Path::new("/backup/.sbh/ballast")),
            ]
            .into_iter(),
        );
        manager.notify(&data);
        manager.notify(&data);
        manager.notify(&backup);
        let records = recorded_notifications(&config, &manager);
        let observed: Vec<_> = records
            .iter()
            .map(|record| {
                (
                    record["mount"].as_str().unwrap(),
                    record["reserve"]["state"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            observed,
            [
                ("/data", "exhausted"),
                ("/backup", "critical"),
                ("/data", "exhausted"),
            ]
        );
    }

    #[test]
    fn filtered_reserve_recovery_does_not_hide_next_exhaustion() {
        let config = NotificationConfig {
            channels: vec!["journal".into()],
            ..Default::default()
        };
        assert_eq!(config.journal.min_level, NotificationLevel::Warning);
        let mut manager = NotificationManager::from_config(&config);
        let delivered = install_probe(&mut manager, "journal", None);
        let now = Instant::now();
        for (seconds, bytes) in [(0, 0), (1, 1000), (2, 0), (3, 0)] {
            manager.notify_at(
                &reserve_event("/data", bytes, true),
                now + Duration::from_secs(seconds),
            );
        }
        assert!(manager.drain(Duration::from_secs(5)));
        assert_eq!(delivered.try_iter().collect::<Vec<_>>(), ["/data", "/data"]);
    }

    #[test]
    fn predictive_warning_retries_after_full_queue_without_consuming_cooldown() {
        let (_directory, config, mut manager) = notification_fixture();
        let (release, wait) = bounded(1);
        let delivered = install_probe(&mut manager, "file", Some(wait));
        manager.notify(&pressure_event("/first", NotificationLevel::Critical));
        assert_eq!(
            delivered.recv_timeout(Duration::from_secs(5)).unwrap(),
            "/first"
        );
        for index in 0..CHANNEL_QUEUE_CAPACITY {
            manager.notify(&pressure_event(
                &format!("/queued-{index}"),
                NotificationLevel::Critical,
            ));
        }
        let event = NotificationEvent::PredictiveWarning {
            mount: "/filling".into(),
            minutes_remaining: 1.0,
            confidence: 0.95,
            action_level: NotificationLevel::Critical,
        };
        let now = Instant::now();
        assert_eq!(
            manager.notify_at(&event, now),
            NotificationDispatchOutcome::Unavailable
        );
        assert_eq!(manager.dropped_count(), 1);
        assert!(
            !manager
                .last_send_by_scope
                .contains_key(&("predictive_warning", "/filling".into()))
        );

        // Release the blocked worker and drain its old backlog. Retry after
        // one second with the default five-minute urgent throttle intact.
        drop(release);
        assert!(manager.drain(Duration::from_secs(5)));
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(1)),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            manager.notify_at(&event, now + Duration::from_secs(2)),
            NotificationDispatchOutcome::Throttled
        );
        assert!(manager.drain(Duration::from_secs(5)));
        assert_eq!(manager.dropped_count(), 1);
        assert_eq!(
            delivered
                .try_iter()
                .filter(|mount| mount == "/filling")
                .count(),
            1,
        );
        assert!(
            !config.file.path.exists(),
            "the in-memory probe handled delivery"
        );
    }

    #[test]
    fn predictive_warning_default_throttle_is_independent_for_each_mount() {
        let (_directory, config, mut manager) = notification_fixture();
        let now = Instant::now();
        for (mount, expected) in [
            ("/first", NotificationDispatchOutcome::Accepted),
            ("/second", NotificationDispatchOutcome::Accepted),
            ("/first", NotificationDispatchOutcome::Throttled),
        ] {
            let event = NotificationEvent::PredictiveWarning {
                mount: mount.into(),
                minutes_remaining: 1.0,
                confidence: 0.95,
                action_level: NotificationLevel::Critical,
            };
            assert_eq!(manager.notify_at(&event, now), expected);
        }
        let records = recorded_notifications(&config, &manager);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["mount"], "/first");
        assert_eq!(records[1]["mount"], "/second");
    }

    #[test]
    fn full_notification_queue_does_not_consume_reserve_transition() {
        let (_directory, config, mut manager) = notification_fixture();
        let (release, wait) = bounded(1);
        let delivered = install_probe(&mut manager, "file", Some(wait));
        manager.notify(&pressure_event("/first", NotificationLevel::Critical));
        assert_eq!(
            delivered.recv_timeout(Duration::from_secs(5)).unwrap(),
            "/first"
        );
        for index in 0..CHANNEL_QUEUE_CAPACITY {
            manager.notify(&pressure_event(
                &format!("/queued-{index}"),
                NotificationLevel::Critical,
            ));
        }
        let event = reserve_event("/reserve", 0, true);
        let now = Instant::now();
        manager.notify_at(&event, now);
        manager.update_config(&config); // An unchanged destination keeps pacing.
        for millis in [1, 100, 1000, 4999] {
            manager.notify_at(&event, now + Duration::from_millis(millis));
        }
        assert_eq!(manager.dropped_count(), 1);
        let pending = &manager.reserve_notifications
            [&("/reserve".into(), PathBuf::from("/reserve/.sbh/ballast"))];
        assert!(!pending.completed);
        assert!(pending.accepted_channels.is_empty());

        // A different reserve band attempts immediately, before five seconds.
        let changed = reserve_event("/reserve", 100, true);
        let changed_at = now + Duration::from_millis(4999);
        manager.notify_at(&changed, changed_at);
        assert_eq!(manager.dropped_count(), 2);
        drop(release);
        assert!(manager.drain(Duration::from_secs(5)));
        manager.notify_at(&changed, changed_at + Duration::from_millis(4999));
        assert!(delivered.try_iter().all(|mount| mount != "/reserve"));
        manager.notify_at(&changed, changed_at + RESERVE_RETRY_INTERVAL);
        manager.notify_at(&changed, changed_at + RESERVE_RETRY_INTERVAL);
        assert!(manager.drain(Duration::from_secs(5)));
        assert_eq!(manager.dropped_count(), 2);
        assert!(
            manager
                .reserve_notifications
                .values()
                .all(|pending| pending.completed && pending.last_attempt.is_none())
        );
        assert_eq!(
            delivered
                .try_iter()
                .filter(|mount| mount == "/reserve")
                .count(),
            1,
        );
        assert!(
            !config.file.path.exists(),
            "the in-memory probe handled delivery"
        );
    }

    #[test]
    fn reserve_webhook_reports_actual_headroom_and_unknown_inventory_honestly() {
        use crate::ballast::coordinator::BallastRefillBlocker;
        use crate::ballast::manager::BallastHeadroom;

        let mut event = reserve_event("/data", 0, true);
        if let NotificationEvent::BallastReserveChanged { reserve, .. } = &mut event {
            reserve.headroom = Some(BallastHeadroom {
                total_bytes: 1_000_000,
                available_bytes: 151_000,
                file_size_bytes: 2000,
                floor_pct: 15.0,
                free_pct_after: 14.9,
                can_allocate: false,
            });
            reserve.refill_blockers = vec![BallastRefillBlocker::SafetyFloor];
        }
        let channel = WebhookChannel {
            url: "https://example.com".into(),
            min_level: NotificationLevel::Info,
            template: r#"{"mount":"${MOUNT}","free":"${FREE_PCT}","summary":"${SUMMARY}"}"#.into(),
        };
        let body: serde_json::Value = serde_json::from_str(&channel.render_body(&event)).unwrap();
        assert_eq!(body["mount"], "/data");
        assert_eq!(body["free"], "15.1");
        assert!(body["summary"].as_str().unwrap().contains("14.900%"));
        assert!(body["summary"].as_str().unwrap().contains("15.000%"));

        let unknown = reserve_event("/data", 0, false);
        assert_eq!(unknown.level(), NotificationLevel::Warning);
        assert!(unknown.summary().contains("unknown"));
        assert!(!unknown.summary().contains("no ballast reserve remains"));
    }

    #[test]
    fn different_mounts_and_error_codes_cannot_suppress_each_other() {
        let (_directory, config, mut manager) = notification_fixture();
        let now = Instant::now();
        for mount in ["/data", "/backup", "/data"] {
            manager.notify_at(&pressure_event(mount, NotificationLevel::Critical), now);
            manager.notify_at(
                &NotificationEvent::ReclaimUnavailable {
                    mount: mount.into(),
                    pressure: "critical".into(),
                    reason: "no reclaimable reserve".into(),
                },
                now,
            );
        }
        for code in ["SBH-FIRST", "SBH-SECOND", "SBH-FIRST"] {
            manager.notify_at(
                &NotificationEvent::Error {
                    code: code.into(),
                    message: "independent subsystem failure".into(),
                },
                now,
            );
        }
        let records = recorded_notifications(&config, &manager);
        assert_eq!(records.len(), 6);
        assert_eq!(records[0]["mount"], "/data");
        assert_eq!(records[1]["mount"], "/data");
        assert_eq!(records[2]["mount"], "/backup");
        assert_eq!(records[3]["mount"], "/backup");
        assert_eq!(records[4]["code"], "SBH-FIRST");
        assert_eq!(records[5]["code"], "SBH-SECOND");
    }

    #[test]
    fn urgent_repeat_limit_survives_deescalation_and_config_reload() {
        let (_directory, config, mut manager) = notification_fixture();
        let now = Instant::now();
        let critical = pressure_event("/data", NotificationLevel::Critical);
        manager.notify_at(&critical, now);
        manager.notify_at(
            &pressure_event("/data", NotificationLevel::Orange),
            now + Duration::from_secs(61),
        );
        manager.update_config(&config);
        for seconds in [62, 299, 300] {
            manager.notify_at(&critical, now + Duration::from_secs(seconds));
        }
        let records = recorded_notifications(&config, &manager);
        let levels: Vec<_> = records
            .iter()
            .map(|record| record["level"].as_str().unwrap())
            .collect();
        assert_eq!(levels, ["critical", "orange", "critical"]);
    }

    #[test]
    fn unthrottled_regular_events_do_not_reset_urgent_history() {
        let (_directory, mut config, mut manager) = notification_fixture();
        config.min_notify_interval_secs = 0;
        manager.update_config(&config);
        let now = Instant::now();
        let critical = pressure_event("/data", NotificationLevel::Critical);
        manager.notify_at(&critical, now);
        for seconds in [1, 2] {
            manager.notify_at(
                &pressure_event("/data", NotificationLevel::Warning),
                now + Duration::from_secs(seconds),
            );
        }
        manager.notify_at(&critical, now + Duration::from_secs(3));
        assert_eq!(recorded_notifications(&config, &manager).len(), 3);

        config.urgent_notify_interval_secs = 0;
        manager.update_config(&config);
        manager.notify_at(&critical, now + Duration::from_secs(4));
        manager.notify_at(&critical, now + Duration::from_secs(4));
        assert_eq!(recorded_notifications(&config, &manager).len(), 5);
    }

    #[test]
    fn manager_notify_noop_when_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notifications.jsonl");

        let config = NotificationConfig {
            enabled: false,
            channels: vec!["file".to_string()],
            file: FileConfig { path: path.clone() },
            ..Default::default()
        };

        let mut manager = NotificationManager::from_config(&config);
        let event = NotificationEvent::Error {
            code: "SBH-TEST".to_string(),
            message: "test".to_string(),
        };
        manager.notify(&event);

        assert!(!path.exists());
    }

    #[test]
    fn notification_config_roundtrip_toml() {
        let config = NotificationConfig::default();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: NotificationConfig = toml::from_str(&toml_str).unwrap();
        assert_eq!(config, parsed);
    }

    #[test]
    fn notification_event_roundtrip_json() {
        let event = NotificationEvent::PressureChanged {
            from: "green".to_string(),
            to: "critical".to_string(),
            mount: "/data".to_string(),
            free_pct: 2.1,
        };
        let json = serde_json::to_string(&event).unwrap();
        let parsed: NotificationEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.level(), NotificationLevel::Critical);
        assert!(parsed.summary().contains("critical"));
    }
    /// bd-z1nm: as root the notification goes through the console user's GUI
    /// session as that user; as a user it is a plain osascript; with nobody at
    /// the console nothing is spawned.
    #[test]
    fn macos_notifications_from_root_run_in_the_console_users_session() {
        let script = macos_display_notification_script("disk critical");
        assert_eq!(
            macos_notification_argv(&script, 501, Some(501)).unwrap(),
            ["/usr/bin/osascript", "-e", script.as_str()]
        );
        assert_eq!(
            macos_notification_argv(&script, 0, Some(501)).unwrap(),
            [
                "/bin/launchctl",
                "asuser",
                "501",
                "/usr/bin/sudo",
                "-u",
                "#501",
                "/usr/bin/osascript",
                "-e",
                script.as_str()
            ]
        );
        assert_eq!(macos_notification_argv(&script, 0, Some(0)), None);
        assert_eq!(macos_notification_argv(&script, 0, None), None);
    }
    fn quota_event(mount: &str, uid: u32, resource: UserQuotaResource) -> NotificationEvent {
        NotificationEvent::UserQuotaPressureChanged {
            from: "Green".into(),
            to: "Red".into(),
            mount: mount.into(),
            uid,
            user: format!("dev-{uid}"),
            resource,
            used: 970,
            limit: 1000,
            used_pct: 97.0,
        }
    }

    #[test]
    fn quota_burst_shares_one_sweep_and_honors_cooldowns_between_sweeps() {
        let mut config = partial_notification_config();
        config.urgent_notify_interval_secs = 2;
        let (mut manager, queues) = queued_notification_manager(&config);
        let start = Instant::now();
        for uid in 0..1024 {
            let event = quota_event("/dev/shm", uid, UserQuotaResource::Bytes);
            let at = start + Duration::from_micros(u64::from(uid));
            assert_eq!(
                manager.notify_at(&event, at),
                NotificationDispatchOutcome::Accepted
            );
            for queue in &queues {
                take_notification(queue);
            }
        }
        assert_eq!(manager.last_send_by_scope.len(), 1024);
        assert_eq!(manager.last_history_sweep, Some(start));

        let first = quota_event("/dev/shm", 0, UserQuotaResource::Bytes);
        assert_eq!(
            manager.notify_at(&first, start + Duration::from_secs(1)),
            NotificationDispatchOutcome::Throttled
        );
        assert_eq!(
            manager.notify_at(&first, start + Duration::from_secs(2)),
            NotificationDispatchOutcome::Accepted
        );
        for queue in &queues {
            take_notification(queue);
        }
        assert_eq!(
            manager.notify_at(&first, start + HISTORY_SWEEP_INTERVAL),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(manager.last_send_by_scope.len(), 1);
    }

    #[test]
    fn longer_reloaded_cooldown_keeps_live_history_without_reviving_expired_alerts() {
        let mut config = partial_notification_config();
        config.urgent_notify_interval_secs = 5;
        let (mut manager, queues) = queued_notification_manager(&config);
        let now = Instant::now();
        let expired = quota_event("/tmp", 1000, UserQuotaResource::Bytes);
        let live = quota_event("/tmp", 1001, UserQuotaResource::Bytes);
        for (event, at) in [
            (&expired, now.checked_sub(Duration::from_secs(6)).unwrap()),
            (&live, now),
        ] {
            assert_eq!(
                manager.notify_at(event, at),
                NotificationDispatchOutcome::Accepted
            );
            for queue in &queues {
                take_notification(queue);
            }
        }
        assert_eq!(manager.last_send_by_scope.len(), 2);
        config.urgent_notify_interval_secs = 300;
        assert!(!manager.update_config(&config));
        assert_eq!(
            manager.notify_at(&expired, now),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(
            manager.notify_at(&live, now),
            NotificationDispatchOutcome::Throttled
        );
    }

    #[test]
    fn expired_partial_receipt_requires_all_destinations_between_sweeps() {
        let (mut manager, queues) = queued_notification_manager(&partial_notification_config());
        let start = Instant::now();
        let event = quota_event("/tmp", 1000, UserQuotaResource::Bytes);
        occupy_notification_queue(&manager, 1);
        assert_eq!(
            manager.notify_at(&event, start),
            NotificationDispatchOutcome::Unavailable
        );
        take_notification(&queues[0]);
        assert!(matches!(queues[1].try_recv().unwrap(), Dispatch::Drain(_)));

        let expiry = start + Duration::from_secs(DEFAULT_URGENT_NOTIFY_INTERVAL_SECS);
        let other = quota_event("/tmp", 1001, UserQuotaResource::Bytes);
        let before_expiry = expiry.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(
            manager.notify_at(&other, before_expiry),
            NotificationDispatchOutcome::Accepted
        );
        for queue in &queues {
            take_notification(queue);
        }
        assert_eq!(manager.pending_notifications.len(), 1);
        assert_eq!(
            manager.notify_at(&event, expiry),
            NotificationDispatchOutcome::Accepted
        );
        assert_eq!(manager.last_history_sweep, Some(before_expiry));
        for queue in &queues {
            take_notification(queue);
        }
    }

    #[test]
    fn quota_burst_leaves_a_slot_for_filesystem_pressure_and_retries() {
        let (mut manager, mut queues) = queued_notification_manager(&partial_notification_config());
        for (worker, queue) in manager.channels.iter_mut().zip(&mut queues) {
            let (send, receive) = bounded(CHANNEL_QUEUE_CAPACITY);
            worker.send = send;
            *queue = receive;
        }
        let now = Instant::now();
        let quota = |uid| quota_event("/tmp", uid, UserQuotaResource::Bytes);
        for uid in 0..u32::try_from(CHANNEL_QUEUE_CAPACITY - 1).unwrap() {
            assert_eq!(
                manager.notify_at(&quota(uid), now),
                NotificationDispatchOutcome::Accepted
            );
        }
        // Only the slow destination is full up to its reserved slot.
        take_notification(&queues[0]);
        let delayed = quota(1000);
        assert_eq!(
            manager.notify_at(&delayed, now),
            NotificationDispatchOutcome::Unavailable
        );
        let disk = pressure_event("/tmp", NotificationLevel::Critical);
        assert_eq!(
            manager.notify_at(&disk, now),
            NotificationDispatchOutcome::Accepted
        );
        for queue in &queues {
            for _ in 1..queue.len() {
                assert!(matches!(
                    take_notification(queue).as_ref(),
                    NotificationEvent::UserQuotaPressureChanged { .. }
                ));
            }
            assert!(matches!(
                take_notification(queue).as_ref(),
                NotificationEvent::PressureChanged { .. }
            ));
            assert!(queue.is_empty());
        }
        assert_eq!(
            manager.notify_at(&delayed, now),
            NotificationDispatchOutcome::Accepted
        );
        assert!(
            queues[0].is_empty(),
            "quota retry duplicated an accepted alert"
        );
        assert!(matches!(
            take_notification(&queues[1]).as_ref(),
            NotificationEvent::UserQuotaPressureChanged { uid: 1000, .. }
        ));
    }

    #[test]
    fn quota_notifications_keep_user_resource_and_device_receipts_independent() {
        let (_directory, config, mut manager) = notification_fixture();
        let now = Instant::now();
        for (mount, device, uid, resource, expected) in [
            (
                "/dev/shm",
                Some(7),
                1000,
                UserQuotaResource::Bytes,
                NotificationDispatchOutcome::Accepted,
            ),
            (
                "/dev/shm",
                Some(7),
                1001,
                UserQuotaResource::Bytes,
                NotificationDispatchOutcome::Accepted,
            ),
            (
                "/dev/shm",
                Some(7),
                1000,
                UserQuotaResource::Inodes,
                NotificationDispatchOutcome::Accepted,
            ),
            (
                "/alias",
                Some(7),
                1000,
                UserQuotaResource::Bytes,
                NotificationDispatchOutcome::Throttled,
            ),
            (
                "/dev/shm",
                Some(8),
                1000,
                UserQuotaResource::Bytes,
                NotificationDispatchOutcome::Accepted,
            ),
            (
                "/dev/shm",
                None,
                1000,
                UserQuotaResource::Bytes,
                NotificationDispatchOutcome::Accepted,
            ),
            (
                "/tmp/unknown-device",
                None,
                1000,
                UserQuotaResource::Bytes,
                NotificationDispatchOutcome::Accepted,
            ),
            (
                "/dev/shm",
                None,
                1000,
                UserQuotaResource::Bytes,
                NotificationDispatchOutcome::Throttled,
            ),
        ] {
            let event = quota_event(mount, uid, resource);
            assert_eq!(
                manager.dispatch_at(&event, now, true, event.delivery_scope(device)),
                expected,
                "{event:?} on {device:?}"
            );
        }
        let records = recorded_notifications(&config, &manager);
        assert_eq!(
            records.len(),
            6,
            "each finite UID/resource has its own receipt"
        );
        assert_eq!(records[0]["uid"], 1000);
        assert_eq!(records[1]["uid"], 1001);
        assert_eq!(records[2]["resource"], "inodes");
    }

    #[test]
    fn quota_notification_rendering_names_user_usage_limit_and_mount() {
        let (_directory, config, mut manager) = notification_fixture();
        let event = quota_event("/dev/shm", 1000, UserQuotaResource::Bytes);
        manager.notify(&pressure_event("/dev/shm", NotificationLevel::Critical));
        manager.notify(&event);
        let records = recorded_notifications(&config, &manager);
        assert_eq!(
            records.len(),
            2,
            "filesystem pressure cannot silence user quota pressure"
        );
        let quota = &records[1];
        assert_eq!(quota["type"], "user_quota_pressure_changed");
        assert_eq!(quota["level"], "red");
        assert_eq!(quota["mount"], "/dev/shm");
        assert_eq!(quota["uid"], 1000);
        assert_eq!(quota["user"], "dev-1000");
        assert_eq!(quota["resource"], "bytes");
        assert_eq!(quota["used"], 970);
        assert_eq!(quota["limit"], 1000);
        assert_eq!(quota["used_pct"], 97.0);
        assert!(
            event
                .summary()
                .contains("dev-1000 (uid 1000) uses 970/1000 bytes")
        );
        assert!(event.summary().contains("97.0% of quota"));

        let parsed: NotificationEvent =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(parsed.level(), NotificationLevel::Red);
        let channel = WebhookChannel::new(&WebhookConfig {
            template: r#"{"mount":"${MOUNT}","free":"${FREE_PCT}","summary":"${SUMMARY}"}"#.into(),
            ..WebhookConfig::default()
        });
        let body: serde_json::Value = serde_json::from_str(&channel.render_body(&event)).unwrap();
        assert_eq!(body["mount"], "/dev/shm");
        assert_eq!(body["free"], "N/A");
        assert!(body["summary"].as_str().unwrap().contains("970/1000 bytes"));
    }
}
