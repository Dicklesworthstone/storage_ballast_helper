//! Read-only RAM and agent-session scratch diagnostics through `sbh check`.

use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use serde::Serialize;
use storage_ballast_helper::monitor::ram_scratch::attribution::{
    self, AttributionLimits, MountAttribution,
};
use storage_ballast_helper::monitor::ram_scratch::{self, ScratchLimits, ScratchReport};
#[cfg(any(target_os = "linux", test))]
use storage_ballast_helper::platform::pal::MemoryInfo;
use storage_ballast_helper::platform::pal::{MemoryBoundaryKind, MemoryHeadroom, Platform};

use storage_ballast_helper::platform::quota::UserQuotaUsage;
#[cfg(any(target_os = "linux", test))]
use storage_ballast_helper::platform::quota::quota_level;

/// Extend the existing check command with explicit scratch inventory modes.
pub fn augment(command: Command) -> Command {
    command
        .arg(Arg::new("ram_scratch").long("ram-scratch").action(ArgAction::SetTrue)
            .conflicts_with_all(["path", "target_free", "need", "predict", "allow_unprotected"])
            .help("Report occupied tmpfs against host RAM/swap, including runtime mounts; never clean"))
        .arg(Arg::new("ram_scratch_timeout_secs").long("ram-scratch-timeout-secs")
            .requires("ram_scratch").value_parser(value_parser!(u64).range(1..=60))
            .help("Shared cooperative collection/attribution deadline, default 10 seconds"))
        .arg(Arg::new("ram_scratch_top").long("ram-scratch-top")
            .requires("ram_scratch").value_parser(value_parser!(usize))
            .help("Largest observed top-level entries per occupied mount on warning, default 10 (1..50)"))
        .arg(Arg::new("ram_scratch_max_entries").long("ram-scratch-max-entries")
            .requires("ram_scratch").value_parser(value_parser!(usize))
            .help("Total metadata-attribution entry budget, default 2000000 (1..5000000)"))
        .arg(Arg::new("ram_scratch_depth").long("ram-scratch-depth")
            .requires("ram_scratch").value_parser(value_parser!(usize))
            .help("Attribution directory depth below each top-level child, default 8 (0..32)"))
        .arg(Arg::new("agent_scratch").long("agent-scratch").action(ArgAction::SetTrue)
            .conflicts_with_all(["ram_scratch", "target_free", "need", "predict", "allow_unprotected"])
            .help("Report Claude session scratch and its inactivity evidence; PATH is a temp or claude-UID root; never clean"))
        .arg(Arg::new("agent_scratch_min_idle_days").long("min-idle-days")
            .requires("agent_scratch").value_parser(value_parser!(u32).range(1..=3650))
            .help("Required inactivity of both session tree and transcript, default 7 days"))
        .arg(Arg::new("agent_scratch_transcripts").long("transcript-root")
            .requires("agent_scratch").value_parser(value_parser!(std::path::PathBuf))
            .help("Explicit .claude/projects directory; otherwise resolve each session owner's home"))
        .arg(Arg::new("agent_scratch_timeout_secs").long("agent-scratch-timeout-secs")
            .requires("agent_scratch").value_parser(value_parser!(u64).range(1..=120))
            .help("Shared session inventory deadline, default 30 seconds"))
        .arg(Arg::new("agent_scratch_top").long("agent-scratch-top")
            .requires("agent_scratch").value_parser(value_parser!(usize))
            .help("Largest observed sessions to show, default 25 (1..2048)"))
        .arg(Arg::new("agent_scratch_max_entries").long("agent-scratch-max-entries")
            .requires("agent_scratch").value_parser(value_parser!(usize))
            .help("Total discovery and traversal entry budget, default 2000000 (1..5000000)"))
}

#[derive(Debug, Serialize)]
struct Report {
    #[serde(flatten)]
    host: ScratchReport,
    attribution_requested: bool,
    attribution: Vec<MountAttribution>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum HeadroomSource {
    // Only the Linux write admission compares host RAM with the boundary.
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    HostAvailable,
    ProcessBoundary,
    UserQuota,
}

/// One bounded observation of the caller's tmpfs quotas, shared by ordinary
/// pressure checks and explicit byte admission. This never authorizes cleanup.
#[derive(Debug, Serialize)]
pub struct TmpfsQuotaPreflight {
    schema: &'static str,
    read_only: bool,
    uid: u32,
    status: &'static str,
    quota: Option<UserQuotaUsage>,
    reason: Option<&'static str>,
    issue: Option<String>,
    exit_code: i32,
}

impl TmpfsQuotaPreflight {
    #[cfg(any(target_os = "linux", test))]
    fn from_observation(
        uid: u32,
        requested: Option<u64>,
        observation: Result<Option<UserQuotaUsage>, String>,
    ) -> Self {
        let (status, quota, reason, issue, exit_code) = match observation {
            Ok(Some(quota)) => {
                // --need is an exact byte request, so its byte boundary is
                // checked by RamWriteAdmission without adding a percentage.
                // Inode quota pressure remains independent of byte headroom.
                let inode_pressure = matches!(
                    quota_level(quota.used_inodes, quota.inode_limit().unwrap_or(0)),
                    "red" | "critical"
                );
                let block_pressure = requested.is_none_or(|bytes| bytes == 0)
                    && matches!(
                        quota_level(quota.used_bytes, quota.block_limit_bytes().unwrap_or(0)),
                        "red" | "critical"
                    );
                let reason = if inode_pressure {
                    Some("tmpfs_user_inode_quota_pressure")
                } else if block_pressure {
                    Some("tmpfs_user_block_quota_pressure")
                } else {
                    None
                };
                (
                    "known",
                    Some(quota),
                    reason,
                    None,
                    i32::from(reason.is_some()),
                )
            }
            Ok(None) => ("not_enabled", None, None, None, 0),
            Err(error) => (
                "unavailable",
                None,
                Some("tmpfs_user_quota_unavailable"),
                Some(error),
                4,
            ),
        };
        Self {
            schema: "sbh.tmpfs_user_quota_preflight.v1",
            read_only: true,
            uid,
            status,
            quota,
            reason,
            issue,
            exit_code,
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn observation(&self) -> Result<Option<UserQuotaUsage>, String> {
        self.issue
            .as_ref()
            .map_or_else(|| Ok(self.quota.clone()), |issue| Err(issue.clone()))
    }

    /// Describe the caller's independent byte and inode boundaries.
    pub fn summary(&self) -> String {
        if let Some(issue) = &self.issue {
            return format!("tmpfs quota for uid {} is unavailable: {issue}", self.uid);
        }
        let Some(quota) = &self.quota else {
            return format!("tmpfs user quotas are not enabled for uid {}", self.uid);
        };
        let mut counters = Vec::new();
        if let Some(limit) = quota.block_limit_bytes() {
            counters.push(format!("bytes {} / {limit}", quota.used_bytes));
        }
        if let Some(limit) = quota.inode_limit() {
            counters.push(format!("inodes {} / {limit}", quota.used_inodes));
        }
        if counters.is_empty() {
            counters.push("no finite byte or inode limit".to_owned());
        }
        format!("tmpfs quota for uid {}: {}", self.uid, counters.join(", "))
    }
}

/// Observe the checked tmpfs and effective UID once, including when --need was
/// omitted. Other filesystem types do not issue a quota query.
pub fn caller_quota_preflight(
    platform: &std::sync::Arc<dyn Platform>,
    fs_type: &str,
    path: &Path,
    mount: &Path,
    requested: Option<u64>,
) -> Option<TmpfsQuotaPreflight> {
    #[cfg(target_os = "linux")]
    {
        if !fs_type.eq_ignore_ascii_case("tmpfs") {
            return None;
        }
        let platform = std::sync::Arc::clone(platform);
        let mount = mount.to_owned();
        let path = path.to_owned();
        let uid = nix::unistd::geteuid().as_raw();
        let observation = bounded_write_quota(Duration::from_millis(500), move || {
            platform
                .tmpfs_quota_for_user(&path, &mount, uid)
                .map_err(|error| error.to_string())
        });
        Some(TmpfsQuotaPreflight::from_observation(
            uid,
            requested,
            observation,
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (platform, fs_type, path, mount, requested);
        None
    }
}

/// Read-only byte admission for an explicitly requested RAM-backed write.
/// Kept separate from the host-wide scratch inventory and its schema.
#[derive(Debug, Serialize)]
pub struct RamWriteAdmission {
    schema: &'static str,
    read_only: bool,
    scope: &'static str,
    requested_bytes: u64,
    host_available_bytes: Option<u64>,
    process_boundary: Option<MemoryHeadroom>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_quota: Option<UserQuotaUsage>,
    observed_headroom_bytes: Option<u64>,
    limiting_factor: Option<HeadroomSource>,
    complete: bool,
    /// Missing evidence cannot certify a requested allocation.
    pub issues: Vec<String>,
    /// Zero fits observed headroom, one is a known shortfall, four is unknown.
    pub exit_code: i32,
}

impl RamWriteAdmission {
    /// Quantities and the limiting boundary for human check output.
    pub fn summary(&self) -> String {
        let Some(available) = self.observed_headroom_bytes else {
            return format!(
                "RAM-backed --need {} bytes: write headroom evidence is incomplete",
                self.requested_bytes
            );
        };
        let boundary = if self.limiting_factor == Some(HeadroomSource::UserQuota) {
            self.user_quota.as_ref().map_or_else(
                || "user quota".into(),
                |quota| {
                    format!(
                        "tmpfs user quota for uid {} (used={} bytes, soft={} bytes, hard={} bytes)",
                        quota.uid,
                        quota.used_bytes,
                        quota.block_soft_limit_bytes,
                        quota.block_hard_limit_bytes
                    )
                },
            )
        } else if self.limiting_factor == Some(HeadroomSource::ProcessBoundary) {
            self.process_boundary.as_ref().map_or_else(
                || "process memory boundary".into(),
                |limit| {
                    let kind = match limit.boundary_kind {
                        MemoryBoundaryKind::Throttle => "throttle boundary",
                        MemoryBoundaryKind::HardLimit => "hard limit",
                    };
                    format!(
                        "{} {kind} at {} (current={} bytes, limit={} bytes)",
                        limit.boundary,
                        limit.scope.display(),
                        limit.current_bytes,
                        limit.limit_bytes,
                    )
                },
            )
        } else {
            "host MemAvailable".into()
        };
        format!(
            "RAM-backed --need {} bytes: observed headroom {available} bytes, limited by {boundary}; observation only, not a reservation",
            self.requested_bytes,
        )
    }

    #[cfg(any(target_os = "linux", test))]
    fn apply_user_quota(&mut self, result: Result<Option<UserQuotaUsage>, String>) {
        match result {
            Ok(Some(quota)) => {
                if let Some(limit) = quota.block_limit_bytes() {
                    let remaining = limit.saturating_sub(quota.used_bytes);
                    if self
                        .observed_headroom_bytes
                        .is_some_and(|bytes| remaining <= bytes)
                    {
                        self.observed_headroom_bytes = Some(remaining);
                        self.limiting_factor = Some(HeadroomSource::UserQuota);
                        self.exit_code = i32::from(self.requested_bytes > remaining);
                    }
                }
                self.user_quota = Some(quota);
            }
            Ok(None) => {}
            Err(error) => {
                self.complete = false;
                self.observed_headroom_bytes = None;
                self.limiting_factor = None;
                self.exit_code = 4;
                self.issues
                    .push(format!("tmpfs user quota is unknown: {error}"));
            }
        }
    }
}

/// Check a positive explicit byte request without adding a reserve percentage.
/// Disk paths, omitted requests, and zero requests issue no memory-limit I/O.
/// Reuse the caller-quota preflight instead of performing another native query.
pub fn write_admission(
    platform: &std::sync::Arc<dyn Platform>,
    fs_type: &str,
    requested: Option<u64>,
    quota: Option<&TmpfsQuotaPreflight>,
) -> Option<RamWriteAdmission> {
    #[cfg(target_os = "linux")]
    {
        let mut report = write_admission_with(
            fs_type,
            requested,
            || platform.memory_info().map_err(|error| error.to_string()),
            || {
                platform
                    .ram_write_headroom()
                    .map_err(|error| error.to_string())
            },
        )?;
        if fs_type.eq_ignore_ascii_case("tmpfs") {
            report.apply_user_quota(quota.map_or_else(
                || Err("caller quota observation is unavailable".to_owned()),
                TmpfsQuotaPreflight::observation,
            ));
        }
        Some(report)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (platform, fs_type, requested, quota);
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn bounded_write_quota(
    wait: Duration,
    read: impl FnOnce() -> Result<Option<UserQuotaUsage>, String> + Send + 'static,
) -> Result<Option<UserQuotaUsage>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("sbh-check-quota".into())
        .spawn(move || {
            let _ = tx.send(read());
        })
        .map_err(|e| e.to_string())?;
    rx.recv_timeout(wait).map_err(|e| e.to_string())?
}

#[cfg(any(target_os = "linux", test))]
fn write_admission_with(
    fs_type: &str,
    requested: Option<u64>,
    host: impl FnOnce() -> Result<MemoryInfo, String>,
    process: impl FnOnce() -> Result<Option<MemoryHeadroom>, String>,
) -> Option<RamWriteAdmission> {
    let requested_bytes = requested.filter(|bytes| *bytes > 0)?;
    if !fs_type.eq_ignore_ascii_case("tmpfs") && !fs_type.eq_ignore_ascii_case("ramfs") {
        return None;
    }
    let mut issues = Vec::new();
    let host_available_bytes = match host() {
        Ok(memory) if memory.total_bytes > 0 && memory.available_bytes <= memory.total_bytes => {
            Some(memory.available_bytes)
        }
        Ok(_) => {
            issues.push("host RAM counters are inconsistent".into());
            None
        }
        Err(error) => {
            issues.push(format!("host RAM is unreadable: {error}"));
            None
        }
    };
    let process_boundary = match process() {
        Ok(boundary) => boundary,
        Err(error) => {
            issues.push(format!("process memory headroom is unknown: {error}"));
            None
        }
    };
    let complete = issues.is_empty();
    let (observed_headroom_bytes, limiting_factor) = if complete {
        host_available_bytes.map_or((None, None), |available| {
            process_boundary.as_ref().map_or(
                (Some(available), Some(HeadroomSource::HostAvailable)),
                |boundary| {
                    let process_available = boundary.available_bytes();
                    if process_available <= available {
                        (
                            Some(process_available),
                            Some(HeadroomSource::ProcessBoundary),
                        )
                    } else {
                        (Some(available), Some(HeadroomSource::HostAvailable))
                    }
                },
            )
        })
    } else {
        (None, None)
    };
    let exit_code = if complete {
        i32::from(observed_headroom_bytes.is_none_or(|available| available < requested_bytes))
    } else {
        4
    };
    Some(RamWriteAdmission {
        schema: "sbh.ram_write_admission.v1",
        read_only: true,
        scope: "host MemAvailable, visible process memory boundaries, and applicable tmpfs user byte quotas; swap excluded; observation, not a reservation",
        requested_bytes,
        host_available_bytes,
        process_boundary,
        user_quota: None,
        observed_headroom_bytes,
        limiting_factor,
        complete,
        issues,
        exit_code,
    })
}

/// Combine host-scratch, caller-quota and explicit-byte observations without
/// letting a partial observation claim a fully assessed admission.
pub fn preflight_failure(
    scratch: Option<&ScratchReport>,
    admission: Option<&RamWriteAdmission>,
    quota: Option<&TmpfsQuotaPreflight>,
) -> Option<(i32, &'static str)> {
    for exit_code in [4, 1] {
        if admission.is_some_and(|report| report.exit_code == exit_code) {
            return Some((
                exit_code,
                if exit_code == 4 {
                    "ram_write_admission_incomplete"
                } else if admission
                    .is_some_and(|report| report.limiting_factor == Some(HeadroomSource::UserQuota))
                {
                    "tmpfs_user_quota_headroom"
                } else {
                    "ram_write_headroom"
                },
            ));
        }
        if let Some(quota) = quota.filter(|report| report.exit_code == exit_code)
            && let Some(reason) = quota.reason
        {
            return Some((exit_code, reason));
        }
        if scratch.is_some_and(|report| report.exit_code == exit_code) {
            return Some((
                exit_code,
                if exit_code == 4 {
                    "ram_scratch_incomplete"
                } else {
                    "ram_scratch_pressure"
                },
            ));
        }
    }
    None
}

/// Fresh, bounded host evidence for an ordinary check of a RAM-backed target.
/// Disk-backed targets do not enumerate mounts or processes. This never walks
/// scratch trees, changes daemon policy, or treats tmpfs capacity as RAM.
pub fn preflight(
    platform: &dyn Platform,
    fs_type: &str,
    mount_point: &Path,
) -> Option<ScratchReport> {
    #[cfg(target_os = "linux")]
    {
        preflight_with(fs_type, mount_point, || {
            ram_scratch::inspect(platform, ScratchLimits::default())
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (platform, fs_type, mount_point);
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn preflight_with(
    fs_type: &str,
    mount_point: &Path,
    collect: impl FnOnce() -> io::Result<ScratchReport>,
) -> Option<ScratchReport> {
    if !fs_type.eq_ignore_ascii_case("tmpfs") && !fs_type.eq_ignore_ascii_case("ramfs") {
        return None;
    }
    let mut report = collect().unwrap_or_else(|error| {
        let mut report = ScratchReport {
            schema: "sbh.ram_scratch.v1",
            read_only: true,
            supported: true,
            complete: false,
            scope: "visible mount and process namespaces; host meminfo; not cgroup headroom or swap attribution",
            assessment: None,
            issues: Vec::new(),
            issue_details: Vec::new(),
            exit_code: 4,
        };
        report.push_issue(ram_scratch::ScratchIssue {
            os_error: error.raw_os_error(),
            ..ram_scratch::ScratchIssue::new(
                "collection_failed",
                format!("RAM scratch collection failed: {error}"),
            )
        });
        report
    });
    // A disappearing/changed mount must not turn an empty inventory into a
    // healthy verdict for the path the caller actually asked about.
    let target_observed = report.assessment.as_ref().is_some_and(|assessment| {
        assessment
            .mounts
            .iter()
            .any(|mount| Path::new(&mount.path) == mount_point)
    });
    if !target_observed {
        report.push_issue(ram_scratch::ScratchIssue {
            path: Some(mount_point.to_string_lossy().into_owned()),
            ..ram_scratch::ScratchIssue::new(
                "target_not_observed",
                format!(
                    "checked RAM-backed mount {} was not observed in the host assessment",
                    mount_point.display()
                ),
            )
        });
    }
    report.complete &= report.supported && target_observed && report.issues.is_empty();
    report.exit_code = if report.complete {
        i32::from(
            report
                .assessment
                .as_ref()
                .is_some_and(ram_scratch::ScratchAssessment::warning),
        )
    } else {
        4
    };
    Some(report)
}

/// Dispatch only the explicit read-only scratch-report modes.
pub fn run(matches: &ArgMatches) -> io::Result<Option<i32>> {
    let Some(("check", command)) = matches.subcommand() else {
        return Ok(None);
    };
    if command.get_flag("agent_scratch") {
        return run_agent_scratch(matches, command).map(Some);
    }
    if !command.get_flag("ram_scratch") {
        return Ok(None);
    }
    let limits = ScratchLimits {
        timeout_secs: command
            .get_one::<u64>("ram_scratch_timeout_secs")
            .copied()
            .unwrap_or(10),
        ..Default::default()
    };
    let defaults = AttributionLimits::default();
    let attribution = AttributionLimits {
        top: command
            .get_one::<usize>("ram_scratch_top")
            .copied()
            .unwrap_or(defaults.top),
        max_entries: command
            .get_one::<usize>("ram_scratch_max_entries")
            .copied()
            .unwrap_or(defaults.max_entries),
        max_depth: command
            .get_one::<usize>("ram_scratch_depth")
            .copied()
            .unwrap_or(defaults.max_depth),
    };
    // Do not load config or initialize log/state backends for a host diagnostic.
    let result = execute(
        &storage_ballast_helper::platform::current(),
        limits,
        attribution,
    );
    let mut out = io::stdout().lock();
    let code = match result {
        Ok(report) => {
            if matches.get_flag("json") {
                serde_json::to_writer_pretty(&mut out, &report)?;
                writeln!(out)?;
            } else if !matches.get_flag("quiet") {
                write_human(&mut out, &report)?;
            }
            report.host.exit_code
        }
        Err(error) => {
            let code = if error.kind() == io::ErrorKind::InvalidInput {
                1
            } else {
                2
            };
            if matches.get_flag("json") {
                serde_json::to_writer(
                    &mut out,
                    &serde_json::json!({
                        "schema": "sbh.ram_scratch.v1", "read_only": true, "complete": false,
                        "error": error.to_string(), "exit_code": code,
                    }),
                )?;
                writeln!(out)?;
            } else {
                eprintln!("sbh: RAM scratch inspection failed: {error}");
            }
            code
        }
    };
    out.flush()?;
    Ok(Some(code))
}

#[cfg(unix)]
fn run_agent_scratch(matches: &ArgMatches, command: &ArgMatches) -> io::Result<i32> {
    use std::path::PathBuf;
    use storage_ballast_helper::core::config::Config;
    use storage_ballast_helper::monitor::agent_scratch::{self, Limits};

    let result = (|| {
        let config = Config::load(matches.get_one::<PathBuf>("config").map(PathBuf::as_path))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.to_string()))?;
        let platform = storage_ballast_helper::platform::pal::detect_platform()
            .map_err(|error| io::Error::other(error.to_string()))?;
        let roots = if let Some(path) = command.get_one::<PathBuf>("path") {
            vec![path.clone()]
        } else {
            let mut roots = config.scanner.root_paths.clone();
            roots.extend(platform.temp_dirs());
            for path in ["/tmp", "/data/tmp"] {
                roots.push(PathBuf::from(path));
            }
            // Missing default scanner roots are common on other platforms;
            // inaccessible roots must remain visible as incomplete evidence.
            // Explicit PATH is always inspected and diagnosed.
            roots.retain(|path| include_default_agent_root(path));
            roots.sort();
            roots.dedup();
            roots
        };
        let defaults = Limits::default();
        let limits = Limits {
            min_idle_days: command
                .get_one::<u32>("agent_scratch_min_idle_days")
                .copied()
                .unwrap_or(defaults.min_idle_days),
            timeout: Duration::from_secs(
                command
                    .get_one::<u64>("agent_scratch_timeout_secs")
                    .copied()
                    .unwrap_or(30),
            ),
            top: command
                .get_one::<usize>("agent_scratch_top")
                .copied()
                .unwrap_or(defaults.top),
            max_entries: command
                .get_one::<usize>("agent_scratch_max_entries")
                .copied()
                .unwrap_or(defaults.max_entries),
            ..defaults
        };
        agent_scratch::inspect(
            platform,
            &roots,
            command
                .get_one::<PathBuf>("agent_scratch_transcripts")
                .map(PathBuf::as_path),
            &config.scanner.protected_paths,
            limits,
        )
    })();
    let mut out = io::stdout().lock();
    let code = match result {
        Ok(report) => {
            if matches.get_flag("json") {
                serde_json::to_writer_pretty(&mut out, &report)?;
                writeln!(out)?;
            } else if !matches.get_flag("quiet") {
                write_agent_scratch(&mut out, &report)?;
            }
            report.exit_code
        }
        Err(error) => {
            let code = if error.kind() == io::ErrorKind::InvalidInput {
                1
            } else {
                2
            };
            if matches.get_flag("json") {
                serde_json::to_writer(
                    &mut out,
                    &serde_json::json!({
                        "schema": "sbh.agent_scratch.v1", "read_only": true,
                        "complete": false, "error": error.to_string(), "exit_code": code,
                    }),
                )?;
                writeln!(out)?;
            } else {
                eprintln!("sbh: agent scratch inspection failed: {error}");
            }
            code
        }
    };
    out.flush()?;
    Ok(code)
}

#[cfg(unix)]
fn include_default_agent_root(path: &std::path::Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_dir(),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

#[cfg(not(unix))]
fn run_agent_scratch(_matches: &ArgMatches, _command: &ArgMatches) -> io::Result<i32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "agent scratch inspection requires Unix",
    ))
}

#[cfg(unix)]
fn write_agent_scratch(
    out: &mut impl Write,
    report: &storage_ballast_helper::monitor::agent_scratch::Report,
) -> io::Result<()> {
    writeln!(
        out,
        "Agent scratch: {} sessions, {} idle for at least {} days; {} entries examined{}",
        report.sessions_found,
        report.idle_sessions,
        report.min_idle_days,
        report.entries_examined,
        if report.complete {
            ""
        } else {
            " (partial observations)"
        }
    )?;
    for session in &report.sessions {
        writeln!(
            out,
            "  {:?} \"{}\": logical={} bytes, allocated={} bytes; tree={} h, transcript={} h",
            session.state,
            session.path.to_string_lossy().escape_debug(),
            session.observed_logical_bytes,
            session.observed_allocated_bytes,
            session
                .tree_idle_hours
                .map_or_else(|| "unknown".into(), |age| age.to_string()),
            session
                .transcript_idle_hours
                .map_or_else(|| "unknown".into(), |age| age.to_string())
        )?;
        for reason in session.reasons.iter().chain(&session.protections) {
            writeln!(out, "    {reason}")?;
        }
    }
    for issue in &report.issues {
        writeln!(out, "  Incomplete: {issue}")?;
    }
    if report.omitted_sessions > 0 {
        writeln!(
            out,
            "  {} smaller sessions omitted by --agent-scratch-top",
            report.omitted_sessions
        )?;
    }
    writeln!(
        out,
        "Report only: idle sessions need manual review. Shared/reflinked blocks are included in allocation; reclaimable bytes are unknown. No files are changed."
    )
}

fn execute(
    platform: &dyn Platform,
    limits: ScratchLimits,
    attribution_limits: AttributionLimits,
) -> io::Result<Report> {
    limits.validate()?;
    attribution_limits.validate()?;
    let deadline = Instant::now() + Duration::from_secs(limits.timeout_secs);
    let mut host = ram_scratch::inspect(platform, limits)?;
    let attribution_requested = host
        .assessment
        .as_ref()
        .is_some_and(ram_scratch::ScratchAssessment::warning);
    let attribution = if attribution_requested {
        let mounts = host
            .assessment
            .as_ref()
            .map(|report| {
                report
                    .mounts
                    .iter()
                    .filter(|mount| mount.used_bytes > 0)
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        // Unused mounts require no expensive child walk. Every occupied mount
        // gets a report, including explicit unknowns after the shared deadline.
        attribution::inspect(&mounts, attribution_limits, deadline)?
    } else {
        Vec::new()
    };
    if attribution.iter().any(|report| !report.complete) {
        host.complete = false;
        host.exit_code = 4;
        host.push_issue(ram_scratch::ScratchIssue::new(
            "attribution_incomplete",
            "top-entry attribution is incomplete; sampled sizes are not full totals and missing ages are unknown".into(),
        ));
    }
    Ok(Report {
        host,
        attribution_requested,
        attribution,
    })
}

fn write_human(out: &mut impl Write, report: &Report) -> io::Result<()> {
    if let Some(assessment) = &report.host.assessment {
        let label = if assessment.warning() {
            "WARNING"
        } else {
            "RAM-SCRATCH"
        };
        writeln!(out, "[{label}] {}", assessment.summary())?;
    } else if report.host.supported {
        writeln!(
            out,
            "RAM scratch inspection incomplete: resource accounting is unknown."
        )?;
    } else {
        writeln!(
            out,
            "RAM scratch collector unsupported: {}",
            report.host.scope
        )?;
    }
    for mount in &report.attribution {
        writeln!(
            out,
            "  {:?}: complete={}, examined={}, omitted mount boundaries={}, symlinks={}",
            mount.mount_path,
            mount.complete,
            mount.entries_examined,
            mount.mount_boundaries_skipped,
            mount.symlinks_skipped
        )?;
        for entry in &mount.entries {
            let age = entry
                .idle_hours
                .map_or_else(|| "unknown".to_owned(), |hours| format!("{hours} h"));
            writeln!(
                out,
                "    {:?}: uid={}, observed allocated={} bytes, newest-change age={}, complete={}",
                entry.path, entry.owner_uid, entry.observed_allocated_bytes, age, entry.complete
            )?;
        }
        for issue in &mount.issues {
            writeln!(out, "    Incomplete: {issue}")?;
        }
    }
    for issue in &report.host.issues {
        writeln!(out, "  Incomplete: {issue}")?;
    }
    writeln!(
        out,
        "Read-only diagnostic. RAM + swap is nominal capacity, not a safe allocation allowance. File ages and sampled blocks are not deletion approval. Scope: {}.",
        report.host.scope
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use storage_ballast_helper::monitor::ram_scratch::{ProcessSwap, ScratchMount, assess};
    use storage_ballast_helper::platform::pal::MemoryInfo;

    fn preflight_fixture(swap_free: u64) -> ScratchReport {
        let assessment = assess(
            MemoryInfo {
                total_bytes: 128 << 30,
                available_bytes: 64 << 30,
                swap_total_bytes: 64 << 30,
                swap_free_bytes: swap_free,
            },
            vec![ScratchMount {
                path: "/tmp".into(),
                filesystem_id: 1,
                total_bytes: 64 << 30,
                used_bytes: 8 << 30,
                available_bytes: 56 << 30,
            }],
            ProcessSwap {
                bytes: 1 << 30,
                inspected: 10,
                unreadable: 0,
                complete: true,
            },
        )
        .unwrap();
        ScratchReport {
            schema: "sbh.ram_scratch.v1",
            read_only: true,
            supported: true,
            complete: true,
            scope: "fixture",
            exit_code: i32::from(assessment.warning()),
            assessment: Some(assessment),
            issues: Vec::new(),
            issue_details: Vec::new(),
        }
    }

    #[test]
    fn disk_preflight_never_collects_ram_or_process_evidence() {
        for fs_type in ["ext4", "btrfs", "apfs", "overlay", "unknown"] {
            assert!(
                preflight_with(fs_type, Path::new("/tmp"), || {
                    panic!("disk check must not enumerate host processes")
                })
                .is_none()
            );
        }
    }

    #[test]
    fn spacious_tmpfs_with_exhausted_swap_fails_preflight() {
        let report =
            preflight_with("tmpfs", Path::new("/tmp"), || Ok(preflight_fixture(0))).unwrap();
        assert_eq!(report.exit_code, 1);
        assert!(report.complete);
        let assessment = report.assessment.as_ref().unwrap();
        assert_eq!(assessment.mounts[0].available_bytes, 56 << 30);
        assert_eq!(assessment.reasons, ["low_swap_tmpfs_exceeds_process_swap"]);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["exit_code"], 1);
        assert_eq!(json["read_only"], true);
        assert_eq!(json["assessment"]["memory"]["swap_free_bytes"], 0);
    }

    #[test]
    fn healthy_tmpfs_preflight_uses_a_fresh_collector_result() {
        let calls = std::cell::Cell::new(0);
        for fs_type in ["tmpfs", "TMPFS"] {
            let report = preflight_with(fs_type, Path::new("/tmp"), || {
                calls.set(calls.get() + 1);
                Ok(preflight_fixture(64 << 30))
            })
            .unwrap();
            assert_eq!(report.exit_code, 0);
            assert!(report.complete);
            assert!(!report.assessment.unwrap().warning());
        }
        assert_eq!(calls.get(), 2, "preflight does not cache old observations");
    }

    #[test]
    fn partial_ram_preflight_keeps_warning_and_never_reports_success() {
        for swap_free in [0, 64 << 30] {
            let report = preflight_with("tmpfs", Path::new("/tmp"), || {
                let mut report = preflight_fixture(swap_free);
                report.complete = false;
                report
                    .issues
                    .push("process enumeration budget exhausted".into());
                Ok(report)
            })
            .unwrap();
            assert_eq!(report.exit_code, 4);
            assert!(!report.complete);
            assert_eq!(report.assessment.unwrap().warning(), swap_free == 0);
        }
    }

    #[test]
    fn failed_ram_collection_is_unknown_instead_of_a_healthy_check() {
        let report = preflight_with("tmpfs", Path::new("/tmp"), || {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "meminfo denied",
            ))
        })
        .unwrap();
        assert_eq!(report.exit_code, 4);
        assert!(report.assessment.is_none());
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.contains("meminfo denied"))
        );
        assert!(!report.complete);
    }

    #[test]
    fn absent_checked_mount_and_unmeasurable_ramfs_cannot_pass() {
        for fs_type in ["tmpfs", "ramfs"] {
            let report = preflight_with(fs_type, Path::new("/scratch"), || {
                Ok(preflight_fixture(64 << 30))
            })
            .unwrap();
            assert_eq!(report.exit_code, 4);
            assert!(!report.complete);
            assert!(report.issues.iter().any(|issue| issue.contains("/scratch")));
        }
    }

    fn memory_boundary(kind: MemoryBoundaryKind, used: u64, limit: u64) -> MemoryHeadroom {
        MemoryHeadroom {
            scope: "/sys/fs/cgroup/workload".into(),
            boundary: match kind {
                MemoryBoundaryKind::Throttle => "memory.high",
                MemoryBoundaryKind::HardLimit => "memory.max",
            },
            boundary_kind: kind,
            current_bytes: used,
            limit_bytes: limit,
        }
    }

    fn byte_admission(
        required: u64,
        host_available: u64,
        boundary: Option<MemoryHeadroom>,
    ) -> RamWriteAdmission {
        write_admission_with(
            "tmpfs",
            Some(required),
            || {
                Ok(MemoryInfo {
                    total_bytes: 128 << 30,
                    available_bytes: host_available,
                    swap_total_bytes: 0,
                    swap_free_bytes: 0,
                })
            },
            || Ok(boundary),
        )
        .unwrap()
    }

    #[test]
    fn explicit_ram_bytes_are_the_only_route_to_memory_limit_collection() {
        for (fs_type, need) in [
            ("ext4", Some(1)),
            ("btrfs", Some(1)),
            ("apfs", Some(1)),
            ("unknown", Some(1)),
            ("tmpfs", None),
            ("tmpfs", Some(0)),
            ("ramfs", None),
            ("ramfs", Some(0)),
        ] {
            assert!(
                write_admission_with(
                    fs_type,
                    need,
                    || panic!("no byte request must read no host memory"),
                    || panic!("disk or zero/no byte request must read no cgroup limits"),
                )
                .is_none(),
                "{fs_type}, {need:?}"
            );
        }
    }

    #[test]
    fn explicit_bytes_fit_exact_observed_ram_without_swap_or_a_percentage_reserve() {
        for (required, expected) in [(64 << 30, 0), ((64 << 30) + 1, 1)] {
            let admission = byte_admission(required, 64 << 30, None);
            assert_eq!(admission.exit_code, expected);
            assert_eq!(admission.observed_headroom_bytes, Some(64 << 30));
            assert_eq!(
                admission.limiting_factor,
                Some(HeadroomSource::HostAvailable)
            );
            assert!(admission.complete);
        }
        let boundary = memory_boundary(MemoryBoundaryKind::HardLimit, 999, 1000);
        assert_eq!(
            byte_admission(1, 64 << 30, Some(boundary.clone())).exit_code,
            0
        );
        assert_eq!(byte_admission(2, 64 << 30, Some(boundary)).exit_code, 1);
    }

    #[test]
    fn healthy_host_cannot_admit_a_write_beyond_the_process_boundary() {
        for kind in [MemoryBoundaryKind::Throttle, MemoryBoundaryKind::HardLimit] {
            let boundary = memory_boundary(kind, (1 << 30) - (64 << 20), 1 << 30);
            let admission = byte_admission(1 << 30, 64 << 30, Some(boundary.clone()));
            assert_eq!(admission.exit_code, 1);
            assert_eq!(admission.observed_headroom_bytes, Some(64 << 20));
            assert_eq!(
                admission.limiting_factor,
                Some(HeadroomSource::ProcessBoundary)
            );
            let json = serde_json::to_value(&admission).unwrap();
            assert_eq!(json["schema"], "sbh.ram_write_admission.v1");
            assert_eq!(json["requested_bytes"], 1_u64 << 30);
            assert_eq!(json["host_available_bytes"], 64_u64 << 30);
            assert_eq!(json["process_boundary"]["scope"], "/sys/fs/cgroup/workload");
            assert_eq!(json["process_boundary"]["boundary"], boundary.boundary);
            assert_eq!(json["read_only"], true);
            assert!(admission.summary().contains(boundary.boundary));
            assert!(admission.summary().contains("not a reservation"));
            if kind == MemoryBoundaryKind::Throttle {
                assert_eq!(json["process_boundary"]["boundary_kind"], "throttle");
                assert!(admission.summary().contains("throttle boundary"));
            } else {
                assert_eq!(json["process_boundary"]["boundary_kind"], "hard_limit");
            }
        }
    }

    #[test]
    fn host_headroom_still_limits_a_process_with_a_larger_local_allowance() {
        let boundary = memory_boundary(MemoryBoundaryKind::HardLimit, 0, 1000);
        let admission = byte_admission(11, 10, Some(boundary));
        assert_eq!(admission.exit_code, 1);
        assert_eq!(admission.observed_headroom_bytes, Some(10));
        assert_eq!(
            admission.limiting_factor,
            Some(HeadroomSource::HostAvailable)
        );
        assert!(
            admission.process_boundary.is_some(),
            "retain separately scoped evidence"
        );
        assert!(admission.summary().contains("host MemAvailable"));
    }

    #[test]
    fn caller_quota_preflight_detects_byte_and_inode_pressure_without_a_write_size() {
        for requested in [None, Some(0)] {
            for (used_bytes, used_inodes, expected) in [
                (969, 96, None),
                (970, 96, Some("tmpfs_user_block_quota_pressure")),
                (969, 97, Some("tmpfs_user_inode_quota_pressure")),
                (1000, 100, Some("tmpfs_user_inode_quota_pressure")),
            ] {
                let quota = TmpfsQuotaPreflight::from_observation(
                    1234,
                    requested,
                    Ok(Some(UserQuotaUsage {
                        uid: 1234,
                        user: "dev".to_owned(),
                        used_bytes,
                        block_hard_limit_bytes: 1000,
                        used_inodes,
                        inode_hard_limit: 100,
                        ..UserQuotaUsage::default()
                    })),
                );
                assert_eq!(quota.status, "known");
                assert_eq!(quota.exit_code, i32::from(expected.is_some()));
                assert_eq!(
                    preflight_failure(None, None, Some(&quota)),
                    expected.map(|reason| (1, reason)),
                );
                let json = serde_json::to_value(&quota).unwrap();
                assert_eq!(json["uid"], 1234);
                assert_eq!(json["read_only"], true);
                assert_eq!(json["quota"]["used_bytes"], used_bytes);
                assert_eq!(json["quota"]["used_inodes"], used_inodes);
                assert!(quota.summary().contains("uid 1234"));
                assert!(quota.summary().contains("inodes"));
            }
        }
    }

    #[test]
    fn caller_quota_preflight_keeps_exact_byte_admission_and_independent_inode_limits() {
        for (requested, used_inodes, expected) in [
            (20, 0, None),
            (21, 0, Some("tmpfs_user_quota_headroom")),
            (1, 97, Some("tmpfs_user_inode_quota_pressure")),
        ] {
            let quota = TmpfsQuotaPreflight::from_observation(
                1234,
                Some(requested),
                Ok(Some(UserQuotaUsage {
                    uid: 1234,
                    used_bytes: 980,
                    block_hard_limit_bytes: 1000,
                    used_inodes,
                    inode_hard_limit: 100,
                    ..UserQuotaUsage::default()
                })),
            );
            let mut admission = byte_admission(requested, 1000, None);
            admission.apply_user_quota(quota.observation());
            assert_eq!(admission.observed_headroom_bytes, Some(20));
            assert_eq!(
                preflight_failure(None, Some(&admission), Some(&quota)),
                expected.map(|reason| (1, reason)),
            );
        }
    }

    #[test]
    fn caller_quota_preflight_preserves_unlimited_disabled_and_unknown_observations() {
        for observation in [
            Ok(None),
            Ok(Some(UserQuotaUsage {
                uid: 1234,
                used_bytes: u64::MAX,
                used_inodes: u64::MAX,
                ..UserQuotaUsage::default()
            })),
        ] {
            let quota = TmpfsQuotaPreflight::from_observation(1234, None, observation);
            assert_eq!(preflight_failure(None, None, Some(&quota)), None);
            assert!(quota.issue.is_none());
        }
        let unknown = TmpfsQuotaPreflight::from_observation(
            1234,
            None,
            Err("quota support could not be verified".to_owned()),
        );
        assert_eq!(
            preflight_failure(None, None, Some(&unknown)),
            Some((4, "tmpfs_user_quota_unavailable")),
        );
        assert_eq!(unknown.status, "unavailable");
        assert!(unknown.quota.is_none());
        assert!(unknown.observation().is_err());
        assert!(unknown.summary().contains("could not be verified"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn caller_quota_preflight_is_reused_without_requerying_the_platform() {
        use storage_ballast_helper::platform::pal::MockPlatform;
        use storage_ballast_helper::platform::test_overlay::{
            InjectedFsTable, TestOverlayPlatform,
        };

        let uid = nix::unistd::geteuid().as_raw();
        let mount = Path::new("/scratch");
        let path = mount.join("build");
        let table = serde_json::json!({"mounts": [{
            "path": mount, "fs_type": "tmpfs", "options": ["rw", "usrquota"],
            "total": 1_000_000, "free": 900_000, "user_quotas": [
                {"uid": uid, "user": "self", "used_bytes": 980, "block_hard_limit_bytes": 1000}
            ]
        }]});
        let observed: std::sync::Arc<dyn Platform> = std::sync::Arc::new(TestOverlayPlatform::new(
            std::sync::Arc::new(MockPlatform::healthy()),
            InjectedFsTable::parse(&table.to_string()).unwrap(),
        ));
        let quota = caller_quota_preflight(&observed, "tmpfs", &path, mount, Some(21)).unwrap();
        // The memory provider has no quota fixture. Admission must retain the
        // bounded observation rather than querying another version of it.
        let memory: std::sync::Arc<dyn Platform> = std::sync::Arc::new(MockPlatform::healthy());
        let admission = write_admission(&memory, "tmpfs", Some(21), Some(&quota)).unwrap();
        assert_eq!(admission.exit_code, 1);
        assert_eq!(admission.observed_headroom_bytes, Some(20));
        assert_eq!(admission.user_quota.as_ref().unwrap().uid, uid);
        assert!(caller_quota_preflight(&observed, "ext4", &path, mount, None).is_none());
    }

    #[test]
    fn tmpfs_user_budget_checks_the_exact_remaining_bytes() {
        for (used, soft, hard, need, expected, remaining) in [
            (90, 0, 100, 10, 0, 10),
            (90, 0, 100, 11, 1, 10),
            (90, 96, 100, 7, 1, 6),
            (110, 0, 100, 1, 1, 0),
            (0, 0, 0, 7, 0, 1000),
            (1, 0, u64::MAX, 7, 0, 1000),
        ] {
            let mut report = byte_admission(need, 1000, None);
            report.apply_user_quota(Ok(Some(UserQuotaUsage {
                uid: 1234,
                used_bytes: used,
                block_soft_limit_bytes: soft,
                block_hard_limit_bytes: hard,
                ..UserQuotaUsage::default()
            })));
            assert_eq!(report.exit_code, expected);
            assert_eq!(report.observed_headroom_bytes, Some(remaining));
            if expected != 0 {
                assert_eq!(
                    preflight_failure(None, Some(&report), None),
                    Some((1, "tmpfs_user_quota_headroom"))
                );
                assert!(report.summary().contains("uid 1234"));
            }
        }
    }

    #[test]
    fn stalled_quota_reads_leave_the_write_budget_unverified() {
        let (release, blocked) = std::sync::mpsc::channel();
        let result = bounded_write_quota(Duration::ZERO, move || {
            blocked.recv().unwrap();
            Ok(None)
        });
        release.send(()).unwrap();
        let mut report = byte_admission(1, 1000, None);
        report.apply_user_quota(result);
        assert_eq!(report.exit_code, 4);
        assert!(!report.complete);
        assert!(report.observed_headroom_bytes.is_none());
        assert!(report.issues[0].contains("tmpfs user quota"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tmpfs_write_checks_only_the_callers_own_quota_on_the_target_mount() {
        use storage_ballast_helper::platform::pal::MockPlatform;
        use storage_ballast_helper::platform::test_overlay::{
            InjectedFsTable, TestOverlayPlatform,
        };

        let uid = nix::unistd::geteuid().as_raw();
        let mount = Path::new("/scratch");
        let path = mount.join("build");
        let table = serde_json::json!({"mounts": [{
            "path": mount, "fs_type": "tmpfs", "options": ["rw", "usrquota"],
            "total": 1_000_000, "free": 900_000, "user_quotas": [
                {"uid": uid.wrapping_add(1), "user": "other", "used_bytes": 100, "block_hard_limit_bytes": 100},
                {"uid": uid, "user": "self", "used_bytes": 90, "block_hard_limit_bytes": 100}
            ]
        }]});
        let platform: std::sync::Arc<dyn Platform> = std::sync::Arc::new(TestOverlayPlatform::new(
            std::sync::Arc::new(MockPlatform::healthy()),
            InjectedFsTable::parse(&table.to_string()).unwrap(),
        ));
        for (need, expected) in [(10, 0), (11, 1)] {
            let quota = caller_quota_preflight(&platform, "tmpfs", &path, mount, Some(need));
            let report = write_admission(&platform, "tmpfs", Some(need), quota.as_ref()).unwrap();
            assert_eq!(report.exit_code, expected);
            assert_eq!(report.user_quota.unwrap().uid, uid);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn nested_tmpfs_target_rejects_a_stale_quota_disabled_parent() {
        use storage_ballast_helper::platform::pal::MockPlatform;
        use storage_ballast_helper::platform::test_overlay::{
            InjectedFsTable, TestOverlayPlatform,
        };

        let table = serde_json::json!({"mounts": [
            {"path": "/scratch", "fs_type": "tmpfs", "total": 1000, "free": 900},
            {"path": "/scratch/jobs", "fs_type": "tmpfs", "options": ["rw", "usrquota"],
             "total": 1000, "free": 900}
        ]});
        let platform: std::sync::Arc<dyn Platform> = std::sync::Arc::new(TestOverlayPlatform::new(
            std::sync::Arc::new(MockPlatform::healthy()),
            InjectedFsTable::parse(&table.to_string()).unwrap(),
        ));
        let path = Path::new("/scratch/jobs/build");
        for stale in ["/scratch", "/", "/scratch/jobs/subdir"] {
            let stale = Path::new(stale);
            let quota = caller_quota_preflight(&platform, "tmpfs", path, stale, Some(1));
            let report = write_admission(&platform, "tmpfs", Some(1), quota.as_ref()).unwrap();
            assert!(!report.complete);
            assert!(report.observed_headroom_bytes.is_none());
            assert_eq!(
                preflight_failure(None, Some(&report), None),
                Some((4, "ram_write_admission_incomplete"))
            );
        }
    }

    #[test]
    fn missing_or_inconsistent_memory_evidence_is_unknown_not_unlimited() {
        for host in [
            Err("meminfo denied".to_owned()),
            Ok(MemoryInfo {
                total_bytes: 0,
                available_bytes: 0,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            }),
            Ok(MemoryInfo {
                total_bytes: 100,
                available_bytes: 101,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            }),
        ] {
            let admission = write_admission_with("tmpfs", Some(1), || host, || Ok(None)).unwrap();
            assert_eq!(admission.exit_code, 4);
            assert!(!admission.complete);
            assert_eq!(admission.observed_headroom_bytes, None);
        }
        let admission = write_admission_with(
            "ramfs",
            Some(1 << 30),
            || {
                Ok(MemoryInfo {
                    total_bytes: 128 << 30,
                    available_bytes: 64 << 30,
                    swap_total_bytes: 0,
                    swap_free_bytes: 0,
                })
            },
            || Err("cgroup limits changed during observation".into()),
        )
        .unwrap();
        assert_eq!(admission.exit_code, 4);
        assert_eq!(admission.host_available_bytes, Some(64 << 30));
        assert_eq!(admission.observed_headroom_bytes, None);
        assert_eq!(admission.limiting_factor, None);
        assert!(admission.issues[0].contains("changed during observation"));
        assert!(admission.summary().contains("incomplete"));
    }

    #[test]
    fn complete_and_partial_admission_preserve_the_checks_failure_precedence() {
        let healthy = preflight_fixture(64 << 30);
        let warning = preflight_fixture(0);
        let fit = byte_admission(1, 100, None);
        let short = byte_admission(101, 100, None);
        assert_eq!(preflight_failure(Some(&healthy), Some(&fit), None), None);
        assert_eq!(
            preflight_failure(Some(&warning), None, None),
            Some((1, "ram_scratch_pressure"))
        );
        assert_eq!(
            preflight_failure(Some(&warning), Some(&fit), None),
            Some((1, "ram_scratch_pressure"))
        );
        assert_eq!(
            preflight_failure(Some(&healthy), Some(&short), None),
            Some((1, "ram_write_headroom"))
        );

        let mut partial_admission = byte_admission(1, 100, None);
        partial_admission.exit_code = 4;
        assert_eq!(
            preflight_failure(Some(&warning), Some(&partial_admission), None),
            Some((4, "ram_write_admission_incomplete"))
        );
        let mut partial_scratch = preflight_fixture(64 << 30);
        partial_scratch.exit_code = 4;
        assert_eq!(
            preflight_failure(Some(&partial_scratch), Some(&short), None),
            Some((4, "ram_scratch_incomplete"))
        );
    }

    #[test]
    fn byte_admission_recovers_from_new_evidence_instead_of_caching_a_refusal() {
        let calls = std::cell::Cell::new(0);
        for (used, expected) in [(99, 1), (0, 0)] {
            let admission = write_admission_with(
                "TMPFS",
                Some(50),
                || {
                    Ok(MemoryInfo {
                        total_bytes: 1000,
                        available_bytes: 500,
                        swap_total_bytes: 0,
                        swap_free_bytes: 0,
                    })
                },
                || {
                    calls.set(calls.get() + 1);
                    Ok(Some(memory_boundary(
                        MemoryBoundaryKind::HardLimit,
                        used,
                        100,
                    )))
                },
            )
            .unwrap();
            assert_eq!(admission.exit_code, expected);
        }
        assert_eq!(calls.get(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn default_agent_roots_keep_metadata_errors_for_partial_reporting() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("ordinary-file");
        let looped = directory.path().join("looped-root");
        std::fs::write(&file, b"not a scratch directory").unwrap();
        symlink(&looped, &looped).unwrap();

        assert!(include_default_agent_root(directory.path()));
        assert!(!include_default_agent_root(&file));
        assert!(!include_default_agent_root(
            &directory.path().join("missing")
        ));
        assert!(std::fs::metadata(&looped).is_err());
        assert!(
            include_default_agent_root(&looped),
            "metadata failures must reach inspection, not look like absent storage"
        );
    }

    #[test]
    fn agent_session_check_accepts_explicit_roots_and_rejects_mixed_check_modes() {
        let matches = crate::cli_command()
            .try_get_matches_from([
                "sbh",
                "check",
                "--agent-scratch",
                "/data/tmp",
                "--min-idle-days",
                "9",
                "--transcript-root",
                "/home/agent/.claude/projects",
                "--json",
            ])
            .unwrap();
        let check = matches.subcommand().unwrap().1;
        assert!(check.get_flag("agent_scratch"));
        assert_eq!(
            check.get_one::<std::path::PathBuf>("path"),
            Some(&std::path::PathBuf::from("/data/tmp"))
        );
        assert_eq!(
            check.get_one::<u32>("agent_scratch_min_idle_days"),
            Some(&9)
        );
        assert!(matches.get_flag("json"));
        let automatic = crate::cli_command()
            .try_get_matches_from(["sbh", "check", "--agent-scratch"])
            .unwrap();
        assert!(
            automatic
                .subcommand()
                .unwrap()
                .1
                .get_one::<std::path::PathBuf>("path")
                .is_none()
        );
        for extra in [
            vec!["--ram-scratch"],
            vec!["--need", "1G"],
            vec!["--predict", "5"],
            vec!["--min-idle-days", "0"],
        ] {
            assert!(
                crate::cli_command()
                    .try_get_matches_from([vec!["sbh", "check", "--agent-scratch"], extra].concat())
                    .is_err()
            );
        }
        assert!(
            crate::cli_command()
                .try_get_matches_from(["sbh", "check", "--min-idle-days", "7"])
                .is_err()
        );
    }

    #[test]
    fn ordinary_checks_and_other_commands_fall_through_without_io() {
        for arguments in [
            vec!["sbh", "check", "/tmp"],
            vec!["sbh", "status"],
            vec!["sbh", "check", "--need", "5G"],
        ] {
            let matches = crate::cli_command()
                .try_get_matches_from(arguments)
                .unwrap();
            assert_eq!(run(&matches).unwrap(), None);
        }
    }

    #[test]
    fn host_scope_cannot_silently_override_a_disk_scope() {
        for tail in [
            vec!["/tmp"],
            vec!["--need", "5G"],
            vec!["--predict", "10"],
            vec!["--target-free", "20"],
            vec!["--allow-unprotected"],
        ] {
            let arguments = [vec!["sbh", "check", "--ram-scratch"], tail].concat();
            assert!(
                crate::cli_command()
                    .try_get_matches_from(arguments)
                    .is_err()
            );
        }
        assert!(
            crate::cli_command()
                .try_get_matches_from(["sbh", "check", "--ram-scratch-top", "5"])
                .is_err()
        );
        assert!(
            crate::cli_command()
                .try_get_matches_from([
                    "sbh",
                    "check",
                    "--ram-scratch",
                    "--ram-scratch-timeout-secs",
                    "0"
                ])
                .is_err()
        );
    }

    #[test]
    fn global_json_and_config_are_preserved_but_config_is_not_used_by_host_check() {
        let matches = crate::cli_command()
            .try_get_matches_from([
                "sbh",
                "check",
                "--ram-scratch",
                "--json",
                "--config",
                "/missing/config.toml",
            ])
            .unwrap();
        assert!(matches.get_flag("json"));
        assert!(matches.subcommand().unwrap().1.get_flag("ram_scratch"));
        assert!(!crate::update_mutates_binary(&matches));
    }

    #[test]
    fn failed_collection_without_assessment_is_incomplete_in_human_output() {
        let mut host = preflight_fixture(64 << 30);
        host.assessment = None;
        host.push_issue(ram_scratch::ScratchIssue::new(
            "collection_failed",
            "host memory is unreadable: meminfo denied".into(),
        ));
        let report = Report {
            host,
            attribution_requested: false,
            attribution: Vec::new(),
        };
        let mut output = Vec::new();
        write_human(&mut output, &report).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text.lines().next(),
            Some("RAM scratch inspection incomplete: resource accounting is unknown.")
        );
        assert!(text.contains("Incomplete: host memory is unreadable: meminfo denied"));
        assert!(!text.contains("unsupported"));
        assert!(!text.contains("occupied tmpfs bytes"));
    }

    #[test]
    fn unsupported_collector_keeps_its_distinct_human_output() {
        let mut host = preflight_fixture(64 << 30);
        host.supported = false;
        host.complete = false;
        host.assessment = None;
        host.exit_code = 0;
        host.scope = "Linux tmpfs collector unavailable on this platform";
        let report = Report {
            host,
            attribution_requested: false,
            attribution: Vec::new(),
        };
        let mut output = Vec::new();
        write_human(&mut output, &report).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text.lines().next(),
            Some(
                "RAM scratch collector unsupported: Linux tmpfs collector unavailable on this platform"
            )
        );
        assert!(!text.contains("inspection incomplete"));
        assert!(!text.contains("occupied tmpfs bytes"));
    }

    #[test]
    fn one_warning_retains_runtime_names_and_partial_evidence() {
        let memory = MemoryInfo {
            total_bytes: 62 << 30,
            available_bytes: 10 << 30,
            swap_total_bytes: 64 << 30,
            swap_free_bytes: 0,
        };
        let mounts = ["/tmp", "/dev/shm", "/run", "/run/user/1000"]
            .iter()
            .enumerate()
            .map(|(id, path)| ScratchMount {
                path: (*path).into(),
                filesystem_id: u64::try_from(id).unwrap(),
                total_bytes: 32 << 30,
                used_bytes: 16 << 30,
                available_bytes: 16 << 30,
            })
            .collect();
        let assessment = assess(
            memory,
            mounts,
            ProcessSwap {
                bytes: 4 << 30,
                inspected: 10,
                unreadable: 0,
                complete: true,
            },
        )
        .unwrap();
        let report = Report {
            host: ScratchReport {
                schema: "sbh.ram_scratch.v1",
                read_only: true,
                supported: true,
                complete: false,
                scope: "fixture",
                assessment: Some(assessment),
                issues: vec!["bounded attribution".into()],
                issue_details: Vec::new(),
                exit_code: 4,
            },
            attribution_requested: true,
            attribution: Vec::new(),
        };
        let mut output = Vec::new();
        write_human(&mut output, &report).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.matches("[WARNING]").count(), 1);
        for path in ["/tmp", "/dev/shm", "/run", "/run/user/1000"] {
            assert!(text.contains(path));
        }
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["complete"], false);
        assert_eq!(json["exit_code"], 4);
        assert_eq!(json["read_only"], true);
    }
}
