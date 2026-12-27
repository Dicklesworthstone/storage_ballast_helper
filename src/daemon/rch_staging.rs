//! Daemon tier: rch staging trees.
//!
//! An rch worker keeps a copy of every project it builds under its staging
//! base (`transfer.remote_base`, `/data/tmp/rch` on this fleet), one tree per
//! `<base>/<project>/<tree>`. Those trees are project source, so the scanner
//! rightly keeps them, and nothing in sbh released them. On 2026-11-02 the
//! fleet's workers sat at 96-99% full with their ballast spent while about
//! 140 GB of these trees, idle for days, waited for an operator to run
//! `rch cache clean` by hand; they refilled within hours.
//!
//! rch owns the trees and has its own reaper: `rch cache clean` keeps any tree
//! modified within `--older` (its in-flight guard) and validates each path
//! before removing it. It knows nothing of `.sbh-protect` markers, protected
//! paths or the processes sbh can see, so this tier never hands it a whole
//! base. While a base's mount is at Orange or worse, a pass on its own
//! `sbh-rch-staging` thread:
//!
//! 1. asks rch, in a dry run, which trees it would prune at the level's age
//!    (Orange 72 h, Red 48 h, Critical 24 h);
//! 2. for each project directory holding one, largest first, runs a fresh
//!    dry run for that project alone and checks every tree rch would prune,
//!    or could by the time it runs: a real directory, not at or below an
//!    `excluded_paths` entry or a source tree, no `.sbh-protect` at it, above
//!    it or anywhere inside it (a walk that runs out of budget counts as a
//!    marker), no overlap with `protected_paths`, and no process holding a
//!    file open in it or working inside it;
//! 3. only when every such tree passes, has rch prune that project
//!    (`--project=<name> --execute`).
//!
//! The pass runs only in Enforce mode and never under `scanner.dry_run`. A
//! policy transition, configuration change or pressure recovery revokes an
//! in-flight pass; cancellation is checked again before any rch command starts.
//! Filesystem recovery cancels work on the same native device immediately,
//! including an rch child already running between pressure observations.
//! The `rch` it runs must be owned, together with every directory above it, by
//! root or the daemon's user and be writable by no one else.

mod process;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::core::config::{Config, PressureConfig, ScannerConfig};
use crate::daemon::policy::{ActiveMode, BehaviorConfig, PolicyConfig, PolicyEngine};
use crate::daemon::recovery_probe::RecoveryHolds;
use crate::logger::dual::{ActivityEvent, ActivityLoggerHandle};
use crate::monitor::pid::PressureLevel;
use crate::platform::pal::Platform;
use crate::scanner::protection::{
    self, MARKER_FILENAME, StowawayScanConfig, TRUNCATED_OVERLAP_PATTERN,
};
use crate::scanner::walker::{
    FsEntryKind, FsIdentity, collect_active_reference_index, entry_metadata, identity_for_path,
};
use crate::tuning::writeback::human_bytes;

/// Shortest gap between two passes over one base.
pub const BASE_INTERVAL: Duration = Duration::from_mins(30);
/// Shortest gap between two checks of whether a base is due.
const PROBE_INTERVAL: Duration = Duration::from_mins(1);
/// Admission evidence may cover at most this much time, including blocked
/// filesystem calls and the wait for the monitor to consume the result.
pub const ADMISSION_MAX_AGE: Duration = Duration::from_secs(60);
/// Longest one rch invocation may run before it is killed.
const RCH_TIMEOUT: Duration = Duration::from_mins(10);
/// Wall time of one pass; the projects it did not reach wait for the next.
const PASS_BUDGET: Duration = Duration::from_mins(30);
/// Projects one pass over one base may prune.
const MAX_PROJECTS: usize = 128;
/// Output kept from one rch invocation; more is a failed run.
const MAX_OUTPUT_BYTES: usize = 16 << 20;
/// Bound each pipe's work before polling its peer and command cancellation.
const PIPE_READS_PER_POLL: usize = 16;
/// Bound both the number of names and the escaped text in a pass summary.
const MAX_AUDIT_PATHS: usize = 32;
const MAX_AUDIT_BYTES: usize = 6 * 1024;
/// A tree rch keeps as recent is checked too when it is this close to the
/// age at which rch would prune it, so a tree that ages past the line between
/// the check and the prune was still checked.
const RECHECK_MARGIN: Duration = Duration::from_hours(1);
/// Depth of the marker walk inside a tree; its directory budget bounds it.
const MARKER_SCAN_DEPTH: usize = 64;
/// Shortest gap between two notes that no usable rch was found.
const UNAVAILABLE_NOTE_INTERVAL: Duration = Duration::from_hours(24);
/// Where rch is looked for when `scanner.rch_binary` is unset.
const SYSTEM_BINARIES: [&str; 4] = [
    "/usr/local/bin/rch",
    "/usr/bin/rch",
    "/root/.local/bin/rch",
    "/root/.cargo/bin/rch",
];
/// The child's whole `PATH`.
const CHILD_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
/// Activity-log code of a failed rch run.
const WARNING_CODE: &str = "SBH-RCH-STAGING";
/// The first rch whose `cache clean` keeps source custody (rch b147b14c,
/// released in 2.1.38). Older releases plan source-content containers and
/// retention-held trees as ordinary staging and remove them on `--execute`
/// (bd-ttxc).
const MIN_CUSTODY_RCH: (u32, u32, u32) = (2, 1, 38);
/// Bound on `rch --version` during admission.
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a tree must have been idle before the tier prunes it at `level`;
/// `None` below Orange, where the tier does not run.
#[must_use]
pub const fn min_idle_for(level: PressureLevel) -> Option<Duration> {
    match level {
        PressureLevel::Critical => Some(Duration::from_hours(24)),
        PressureLevel::Red => Some(Duration::from_hours(48)),
        PressureLevel::Orange => Some(Duration::from_hours(72)),
        PressureLevel::Green | PressureLevel::Yellow => None,
    }
}

/// Whether a file or directory with this owner and mode may be trusted by a
/// daemon running as `euid`: owned by root or by `euid`, and writable by
/// neither its group nor others.
#[must_use]
const fn trusted_owner_and_mode(owner: u32, mode: u32, euid: u32) -> bool {
    (owner == 0 || owner == euid) && mode & 0o022 == 0
}

/// The owner and mode of a file; `None` off Unix, where nothing is trusted.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)]
fn owner_and_mode(meta: &fs::Metadata) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.uid(), meta.mode()))
}

#[cfg(not(unix))]
fn owner_and_mode(_meta: &fs::Metadata) -> Option<(u32, u32)> {
    None
}

fn effective_uid() -> u32 {
    #[cfg(unix)]
    {
        nix::unistd::geteuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        u32::MAX
    }
}

/// `path` resolved, when it is an executable regular file that it and every
/// directory above it pass [`trusted_owner_and_mode`]; otherwise why not.
fn trusted_binary(path: &Path, euid: u32) -> Result<(PathBuf, fs::Metadata), String> {
    let resolved =
        fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let meta =
        fs::metadata(&resolved).map_err(|error| format!("{}: {error}", resolved.display()))?;
    let Some((_, mode)) = owner_and_mode(&meta) else {
        return Err("ownership cannot be checked on this platform".to_string());
    };
    if !meta.is_file() || mode & 0o111 == 0 {
        return Err(format!("{} is not an executable file", resolved.display()));
    }
    for item in resolved.ancestors() {
        let meta = fs::metadata(item).map_err(|error| format!("{}: {error}", item.display()))?;
        let (owner, mode) = owner_and_mode(&meta)
            .ok_or_else(|| "ownership cannot be checked on this platform".to_string())?;
        if !trusted_owner_and_mode(owner, mode, euid) {
            return Err(format!(
                "{} belongs to uid {owner} with mode {:o}",
                item.display(),
                mode & 0o7777
            ));
        }
    }
    Ok((resolved, meta))
}

/// How the tier runs rch: a trusted binary with a cleared environment.
#[derive(Debug, Clone)]
struct RchRunner {
    binary: PathBuf,
    admitted: fs::Metadata,
    /// The child's `HOME`, where rch reads its configuration.
    home: PathBuf,
    timeout: Duration,
}

impl RchRunner {
    /// The configured binary, or the first system one that exists; it must be
    /// trusted ([`trusted_binary`]) and keep source custody
    /// ([`Self::keeps_source_custody`]). A refused candidate leaves later
    /// candidates eligible.
    fn resolve(config: &Config, stop: &AtomicBool) -> Result<Self, String> {
        let euid = effective_uid();
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .unwrap_or_else(|| PathBuf::from(if euid == 0 { "/root" } else { "/" }));
        let candidates: Vec<PathBuf> = config.scanner.rch_binary.as_ref().map_or_else(
            || {
                let mut candidates: Vec<PathBuf> =
                    SYSTEM_BINARIES.iter().map(PathBuf::from).collect();
                if euid != 0 {
                    candidates.push(home.join(".local/bin/rch"));
                    candidates.push(home.join(".cargo/bin/rch"));
                }
                candidates
            },
            |binary| vec![binary.clone()],
        );
        let mut refused = Vec::new();
        for candidate in &candidates {
            if fs::symlink_metadata(candidate).is_err() {
                continue;
            }
            match trusted_binary(candidate, euid) {
                Ok((binary, admitted)) => {
                    let runner = Self {
                        binary,
                        admitted,
                        home: home.clone(),
                        timeout: RCH_TIMEOUT,
                    };
                    match runner.keeps_source_custody(stop) {
                        Ok(()) => return Ok(runner),
                        Err(why) => refused.push(why),
                    }
                }
                Err(why) => refused.push(why),
            }
        }
        Err(if refused.is_empty() {
            let looked = candidates
                .iter()
                .map(|candidate| candidate.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            format!("no rch binary at {looked}")
        } else {
            format!("no usable rch binary: {}", refused.join("; "))
        })
    }

    /// Whether this rch keeps source custody in `cache clean`; otherwise why
    /// not. Its `--execute` follows its own plan, so an rch that predates
    /// custody would remove retained source content (bd-ttxc).
    fn keeps_source_custody(&self, stop: &AtomicBool) -> Result<(), String> {
        let probe = Self {
            timeout: VERSION_TIMEOUT,
            ..self.clone()
        };
        let stdout = probe
            .run(&[OsString::from("--version")], stop)
            .map_err(|why| format!("{} --version: {why}", self.binary.display()))?;
        let text = String::from_utf8_lossy(&stdout);
        let version = rch_version(&text).ok_or_else(|| {
            format!(
                "{} --version printed {:?}, not an rch version",
                self.binary.display(),
                text.lines()
                    .next()
                    .unwrap_or("")
                    .chars()
                    .take(80)
                    .collect::<String>()
            )
        })?;
        if version < MIN_CUSTODY_RCH {
            let (major, minor, patch) = version;
            let (min_major, min_minor, min_patch) = MIN_CUSTODY_RCH;
            return Err(format!(
                "{} is rch {major}.{minor}.{patch}; rch before \
                 {min_major}.{min_minor}.{min_patch} prunes source-custody trees",
                self.binary.display()
            ));
        }
        Ok(())
    }

    /// An installer can replace rch between the version probe and a later
    /// project. Never carry the earlier source-custody verdict across that
    /// change. This is a last pre-spawn check, not an atomic exec by fd.
    fn checked_program(&self) -> Result<&Path, String> {
        if fs::canonicalize(&self.binary).as_ref().ok() != Some(&self.binary)
            || fs::symlink_metadata(&self.binary)
                .ok()
                .is_none_or(|current| {
                    !current.is_file()
                        || current.len() != self.admitted.len()
                        || !same_entry(&self.admitted, &current)
                })
        {
            return Err(format!(
                "rch changed after admission: {}",
                self.binary.display()
            ));
        }
        Ok(&self.binary)
    }

    /// Run rch with `args`; its stdout, or why the run failed. A set `stop`
    /// refuses a new invocation and kills an invocation already in flight.
    fn run(&self, args: &[OsString], stop: &AtomicBool) -> Result<Vec<u8>, String> {
        if stop.load(Ordering::Acquire) {
            return Err("rch stopped with the pass".to_string());
        }
        let mut command = Command::new(&self.binary);
        if stop.load(Ordering::Acquire) {
            return Err("rch stopped with the pass".to_string());
        }
        command
            .args(args)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .env("HOME", &self.home)
            .env("LC_ALL", "C")
            .env("RCH_NO_SELF_HEALING", "1")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let deadline = Instant::now() + self.timeout;
        let mut child = process::ChildGroup::spawn(&mut command, deadline, stop, || {
            self.checked_program().map(|_| ())
        })?;
        // Capture owns both pipes. The guard owns the unreaped leader and its
        // private process group, including RCH's mutating shell/worker helpers.
        capture_output(&mut child, deadline, self.timeout, stop)
    }
}

fn capture_output(
    child: &mut process::ChildGroup,
    deadline: Instant,
    timeout: Duration,
    stop: &AtomicBool,
) -> Result<Vec<u8>, String> {
    let mut stdout = child
        .take_stdout()
        .ok_or_else(|| "rch stdout pipe is missing".to_string())?;
    let mut stderr = child
        .take_stderr()
        .ok_or_else(|| "rch stderr pipe is missing".to_string())?;
    nonblocking_pipes(&stdout, &stderr)?;
    let mut out = PipeCapture::default();
    let mut err = PipeCapture::default();
    let mut exited = false;
    loop {
        if stop.load(Ordering::Acquire) {
            return Err("rch stopped with the pass".to_string());
        }
        if Instant::now() >= deadline {
            return Err(format!("rch timed out after {} s", timeout.as_secs()));
        }
        let out_progress = out
            .drain_ready(&mut stdout)
            .map_err(|error| format!("reading rch stdout failed: {error}"))?;
        let err_progress = err
            .drain_ready(&mut stderr)
            .map_err(|error| format!("reading rch stderr failed: {error}"))?;
        if out.truncated {
            return Err(format!("rch wrote over {MAX_OUTPUT_BYTES} bytes"));
        }
        if !exited {
            match child.has_exited() {
                Ok(observed) => exited = observed,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("waiting for rch failed: {error}")),
            }
        }
        // A descendant can retain a pipe after rch itself exits. Keep the same
        // stop and deadline checks until both EOFs; an unfinished or failed
        // read is never an empty success.
        if stop.load(Ordering::Acquire) {
            return Err("rch stopped with the pass".to_string());
        }
        if Instant::now() >= deadline {
            return Err(format!("rch timed out after {} s", timeout.as_secs()));
        }
        if exited && out.eof && err.eof {
            let status = child
                .finish()
                .map_err(|error| format!("finishing rch failed: {error}"))?;
            if !status.success() {
                return Err(format!("rch exited with {status}: {}", tail(&err.kept)));
            }
            return Ok(out.kept);
        }
        if !out_progress && !err_progress {
            let pause =
                Duration::from_millis(20).min(deadline.saturating_duration_since(Instant::now()));
            wait_for_output(
                (!out.eof).then_some(&stdout),
                (!err.eof).then_some(&stderr),
                pause,
            );
        }
    }
}

/// Wait until an open pipe has something to read, for at most `pause`.
///
/// macOS gives a new pipe only 512 bytes once its pipe memory is used up. A
/// fixed 20 ms after every emptied pipe then held rch to 25 KB a second.
#[cfg(unix)]
fn wait_for_output(
    stdout: Option<&impl std::os::fd::AsFd>,
    stderr: Option<&impl std::os::fd::AsFd>,
    pause: Duration,
) {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

    let mut open: Vec<PollFd<'_>> = stdout
        .map(std::os::fd::AsFd::as_fd)
        .into_iter()
        .chain(stderr.map(std::os::fd::AsFd::as_fd))
        .map(|pipe| PollFd::new(pipe, PollFlags::POLLIN))
        .collect();
    let timeout = PollTimeout::try_from(pause).unwrap_or(PollTimeout::ZERO);
    // With no pipe left this is a plain pause between two looks at the child.
    if poll(&mut open, timeout).is_err() {
        std::thread::sleep(pause);
    }
}

/// Unreachable: `nonblocking_pipes` has already refused this platform.
#[cfg(not(unix))]
fn wait_for_output<O, E>(_stdout: Option<&O>, _stderr: Option<&E>, pause: Duration) {
    std::thread::sleep(pause);
}

/// Keep both pipes on the already-retained pass worker. The same safe fcntl
/// pattern is used by the executor's bounded Git queries.
fn nonblocking_pipes(
    stdout: &std::process::ChildStdout,
    stderr: &std::process::ChildStderr,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};

        for pipe in [
            std::os::fd::AsFd::as_fd(stdout),
            std::os::fd::AsFd::as_fd(stderr),
        ] {
            let flags = OFlag::from_bits_retain(
                fcntl(pipe, FcntlArg::F_GETFL)
                    .map_err(|error| format!("reading rch pipe flags failed: {error}"))?,
            );
            fcntl(pipe, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))
                .map_err(|error| format!("setting rch nonblocking output failed: {error}"))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (stdout, stderr);
        Err("nonblocking rch output is not supported on this platform".to_string())
    }
}

#[derive(Debug, Default)]
struct PipeCapture {
    kept: Vec<u8>,
    truncated: bool,
    eof: bool,
}

impl PipeCapture {
    /// Drain a bounded slice of currently readable data. A continuously
    /// writing stream or repeated EINTR cannot starve its peer or cancellation.
    /// WouldBlock keeps the pipe pending; only a zero-byte read establishes EOF.
    fn drain_ready(&mut self, pipe: &mut impl Read) -> std::io::Result<bool> {
        if self.eof {
            return Ok(false);
        }
        let mut progress = false;
        let mut buffer = [0u8; 8192];
        for _ in 0..PIPE_READS_PER_POLL {
            match pipe.read(&mut buffer) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(count) => {
                    progress = true;
                    let room = MAX_OUTPUT_BYTES.saturating_sub(self.kept.len());
                    self.truncated |= count > room;
                    self.kept.extend_from_slice(&buffer[..count.min(room)]);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        Ok(progress)
    }
}

/// The version in `rch --version` output (`rch 2.1.40 (commit ...)`). A
/// pre-release suffix on the patch number is ignored.
fn rch_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut words = text.lines().next()?.split_whitespace();
    if words.next()? != "rch" {
        return None;
    }
    let mut parts = words.next()?.split('.');
    let mut number = || -> Option<u32> {
        let part = parts.next()?;
        let digits = part.len() - part.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        part[..digits].parse().ok()
    };
    Some((number()?, number()?, number()?))
}

/// The last line of rch's stderr, for a log line.
fn tail(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().rev().find(|line| !line.trim().is_empty());
    line.map_or_else(
        || "(no stderr)".to_string(),
        |line| line.trim().chars().take(300).collect(),
    )
}

/// rch's JSON envelope.
#[derive(Debug, Deserialize)]
struct Envelope<T> {
    success: bool,
    data: Option<T>,
    #[serde(default)]
    error: Option<serde_json::Value>,
}

/// One tree of an `rch cache clean` dry run.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct PlanEntry {
    path: PathBuf,
    size_bytes: u64,
    age_secs: u64,
    /// `prune`, `keep_recent` or `keep_unsafe_path`.
    action: String,
}

impl PlanEntry {
    fn prunes(&self) -> bool {
        self.action == "prune"
    }

    /// Whether rch prunes the tree now or could by the time it runs.
    fn at_risk(&self, min_idle: Duration) -> bool {
        self.prunes()
            || (self.action == "keep_recent"
                && Duration::from_secs(self.age_secs) + RECHECK_MARGIN >= min_idle)
    }

    /// The project directory's name (`<base>/<project>/<tree>`).
    fn project(&self) -> Option<&OsStr> {
        self.path.parent()?.file_name()
    }
}

/// An `rch cache clean` dry run.
#[derive(Debug, Deserialize)]
struct Plan {
    entries: Vec<PlanEntry>,
}

impl Plan {
    /// A split command may only prune direct children of the selected tree.
    fn prunes_only_children_of(&self, path: &Path, resolved: &Path) -> bool {
        !self.entries.is_empty()
            && self.entries.iter().all(|child| {
                child.prunes()
                    && child
                        .path
                        .parent()
                        .is_some_and(|parent| parent == path || parent == resolved)
            })
    }
}

/// An `rch cache clean --execute` run.
#[derive(Debug, Default, Deserialize, PartialEq, Eq)]
struct Outcome {
    removed_count: u64,
    removed_bytes: u64,
    #[serde(default)]
    failed: Vec<String>,
    /// Optional execute evidence. Older rch versions send only the totals
    /// and failures. An unfamiliar detail format must not lose those totals.
    #[serde(default, alias = "removed_paths", alias = "removed_trees")]
    removed: Option<serde_json::Value>,
}

impl Outcome {
    /// Accept paths or `{path, size_bytes}` records only from `--execute`.
    /// Even a plausible-looking list is unusable if it contradicts the
    /// counts or names the same tree as both failed and removed.
    fn confirmed_paths(&self) -> Option<Vec<(&Path, Option<u64>)>> {
        let records = self.removed.as_ref()?.as_array()?;
        if records.len() as u64 != self.removed_count {
            return None;
        }
        let mut seen: HashSet<&Path> = self.failed.iter().map(Path::new).collect();
        let mut total = Some(0_u64);
        let mut paths = Vec::new();
        for record in records {
            let path = Path::new(record.as_str().or_else(|| record.get("path")?.as_str())?);
            if !path.is_absolute() || !seen.insert(path) {
                return None;
            }
            let bytes = match record.get("size_bytes") {
                Some(size) => Some(size.as_u64()?),
                None => None,
            };
            total = total.zip(bytes).map(|(sum, n)| sum.saturating_add(n));
            paths.push((path, bytes));
        }
        if total.is_some_and(|sum| sum != self.removed_bytes) {
            return None;
        }
        Some(paths)
    }
}

/// rch plans again during execution. Keep the fresh dry run explicitly
/// separate from actual removals, including when their counts match.
#[derive(Debug, Default)]
struct TreeAudit {
    detail: String,
    names: usize,
    omitted_planned: usize,
    omitted_removed: usize,
    unnamed_removals: u64,
}

impl TreeAudit {
    fn record(&mut self, project: &OsStr, plan: &Plan, outcome: &Outcome) {
        if outcome.removed_count == 0 {
            return;
        }
        let mut header = format!(
            "; project=\"{}\" removed_count={}",
            project.to_string_lossy().escape_debug(),
            outcome.removed_count
        );
        if let Some(paths) = outcome.confirmed_paths() {
            for (path, bytes) in paths {
                if !self.append(&mut header, "removed_path", path, bytes) {
                    self.omitted_removed += 1;
                }
            }
        } else {
            self.unnamed_removals = self.unnamed_removals.saturating_add(outcome.removed_count);
            for entry in plan.entries.iter().filter(|entry| entry.prunes()) {
                if !self.append(
                    &mut header,
                    "plan_path",
                    &entry.path,
                    Some(entry.size_bytes),
                ) {
                    self.omitted_planned += 1;
                }
            }
        }
    }

    /// Quote paths (including embedded newlines and terminal controls) and
    /// omit a name in full rather than logging a misleading prefix.
    fn append(
        &mut self,
        header: &mut String,
        label: &str,
        path: &Path,
        bytes: Option<u64>,
    ) -> bool {
        let room = MAX_AUDIT_BYTES - self.detail.len();
        if self.names >= MAX_AUDIT_PATHS || header.len() + path.as_os_str().len() > room {
            return false;
        }
        let mut field = format!(" {label}=\"{}\"", path.to_string_lossy().escape_debug());
        if let Some(size) = bytes {
            let _ = write!(field, " size_bytes={size}");
        }
        if header.len() + field.len() > room {
            return false;
        }
        self.detail.push_str(header);
        header.clear();
        self.detail.push_str(&field);
        self.names += 1;
        true
    }

    fn append_summary(&self, line: &mut String) {
        if self.unnamed_removals > 0 {
            let _ = write!(line, "; removals_without_paths={}", self.unnamed_removals);
        }
        line.push_str(&self.detail);
        if self.omitted_planned > 0 || self.omitted_removed > 0 {
            let _ = write!(
                line,
                "; omitted_plan_paths={} omitted_removed_paths={}",
                self.omitted_planned, self.omitted_removed
            );
        }
    }
}

/// The `data` of a successful rch JSON envelope.
fn parse<T: DeserializeOwned>(stdout: &[u8]) -> Result<T, String> {
    let envelope: Envelope<T> = serde_json::from_slice(stdout)
        .map_err(|error| format!("rch output is not its JSON envelope: {error}"))?;
    if !envelope.success {
        return Err(format!(
            "rch reported failure: {}",
            envelope
                .error
                .map_or_else(|| "no detail".to_string(), |error| error.to_string())
        ));
    }
    envelope
        .data
        .ok_or_else(|| "rch output carries no data".to_string())
}

/// `rch --json cache clean --older=<h>h --base=<base>`, plus `extra`.
fn clean_args(base: &Path, min_idle: Duration, extra: &[OsString]) -> Vec<OsString> {
    let mut base_arg = OsString::from("--base=");
    base_arg.push(base.as_os_str());
    let mut args: Vec<OsString> = ["--json", "cache", "clean"]
        .into_iter()
        .map(OsString::from)
        .collect();
    args.push(format!("--older={}h", min_idle.as_secs() / 3600).into());
    args.push(base_arg);
    args.extend_from_slice(extra);
    args
}

/// Why sbh leaves the trees rch would prune, or `Ok` when nothing keeps any
/// of them.
fn check_trees<'a>(
    paths: impl IntoIterator<Item = &'a Path>,
    config: &Config,
    platform: &dyn Platform,
) -> Result<(), &'static str> {
    let catalog = protection::sacred_paths_from_protected_patterns(&config.scanner.protected_paths);
    let checked = paths
        .into_iter()
        .map(|path| check_on_disk(path, config, &catalog))
        .collect::<Result<Vec<_>, _>>()?;
    if checked.is_empty() {
        return Ok(());
    }
    let resolved: Vec<_> = checked.iter().map(|tree| tree.resolved.clone()).collect();
    // One process scan for the project; it keys what it finds by the
    // resolved paths.
    let references = collect_active_reference_index(platform, &resolved);
    for tree in &checked {
        tree.check_current()?;
    }
    if resolved
        .iter()
        .any(|path| !references.summary_for(path).is_empty())
    {
        return Err("in_use");
    }
    // A native process query may block while a project is replaced or a
    // protection marker is installed. Its old snapshot cannot approve the
    // replacement, and rch does not perform sbh's marker checks itself.
    for tree in &checked {
        tree.recheck(config, &catalog)?;
    }
    Ok(())
}

/// File and directory observations both expire on replacement or mutation.
fn same_entry(before: &fs::Metadata, current: &fs::Metadata) -> bool {
    if entry_metadata(before).identity() != entry_metadata(current).identity()
        || before
            .modified()
            .ok()
            .zip(current.modified().ok())
            .is_none_or(|(before, after)| before != after)
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.ctime() != current.ctime() || before.ctime_nsec() != current.ctime_nsec() {
            return false;
        }
    }
    true
}

/// The exact directory whose entries a dry run or protection check observed.
/// A changed directory timestamp invalidates that listing too: an old tree
/// moved into it may be prunable without ever having appeared in the plan.
/// Keep both spellings: a parent symlink can be retargeted without changing the leaf's
/// inode, and its new ancestors can have different protections.
#[derive(Debug)]
struct DirectoryWitness {
    path: PathBuf,
    resolved: PathBuf,
    metadata: fs::Metadata,
}

impl DirectoryWitness {
    fn capture(path: &Path) -> Result<Self, &'static str> {
        let metadata = fs::symlink_metadata(path).map_err(|_| "unreadable")?;
        if !metadata.is_dir() {
            return Err("not_a_directory");
        }
        let resolved = fs::canonicalize(path).map_err(|_| "unreadable")?;
        let witness = Self {
            path: path.to_path_buf(),
            resolved,
            metadata,
        };
        witness.check_current()?;
        Ok(witness)
    }

    fn check_current(&self) -> Result<(), &'static str> {
        if fs::symlink_metadata(&self.path)
            .ok()
            .is_none_or(|metadata| !same_entry(&self.metadata, &metadata))
            || fs::canonicalize(&self.path).ok().as_ref() != Some(&self.resolved)
            || fs::symlink_metadata(&self.resolved)
                .ok()
                .is_none_or(|metadata| !same_entry(&self.metadata, &metadata))
        {
            return Err("tree_changed");
        }
        Ok(())
    }

    /// Recheck protection even when the inode is unchanged: a marker added
    /// while rch or a process query ran also withdraws permission to prune.
    fn recheck(
        &self,
        config: &Config,
        catalog: &[crate::platform::types::SacredPath],
    ) -> Result<(), &'static str> {
        self.check_current()?;
        check_on_disk(&self.path, config, catalog)?;
        self.check_current()?;
        Ok(())
    }
}

/// The checks that read only the tree and the paths above it; the tree's
/// identity and resolved path when it passes them.
fn check_on_disk(
    path: &Path,
    config: &Config,
    catalog: &[crate::platform::types::SacredPath],
) -> Result<DirectoryWitness, &'static str> {
    let checked = DirectoryWitness::capture(path)?;
    let resolved = &checked.resolved;
    if super::target_tier::is_excluded(resolved, &config.scanner.excluded_paths) {
        return Err("excluded");
    }
    if crate::scanner::deletion::is_hardcoded_source_tree(resolved) {
        return Err("source_tree");
    }
    // Any marker entry protects, even a dangling symlink or one that cannot
    // be read.
    for ancestor in resolved.ancestors() {
        match fs::symlink_metadata(ancestor.join(MARKER_FILENAME)) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            _ => return Err("protected"),
        }
    }
    let overlaps = protection::find_sacred_overlaps_with_config(
        resolved,
        catalog,
        StowawayScanConfig {
            max_depth: MARKER_SCAN_DEPTH,
            ..StowawayScanConfig::default()
        },
    )
    .map_err(|_| "unreadable")?;
    if overlaps
        .iter()
        .any(|overlap| overlap.pattern == TRUNCATED_OVERLAP_PATTERN)
    {
        return Err("scan_budget");
    }
    if !overlaps.is_empty() {
        return Err("protected");
    }
    checked.check_current()?;
    Ok(checked)
}

/// What one pass over one base found and did.
#[derive(Debug, Default)]
struct BaseReport {
    /// Trees rch listed.
    trees: usize,
    /// Trees rch would prune, and their bytes.
    prunable: usize,
    prunable_bytes: u64,
    /// Projects rch pruned, and what it removed.
    projects: usize,
    removed_count: u64,
    removed_bytes: u64,
    /// Trees rch failed to remove.
    failed_trees: usize,
    audit: TreeAudit,
    /// Projects left, by reason.
    left: BTreeMap<&'static str, usize>,
    /// Projects that could not be pruned whole but were pruned tree by tree.
    split_projects: usize,
    /// Trees left inside those projects, by reason.
    trees_kept: BTreeMap<&'static str, usize>,
    /// The first rch run that failed.
    error: Option<String>,
}

impl BaseReport {
    fn record_execution(&mut self, project: &OsStr, plan: &Plan, outcome: &Outcome) {
        self.removed_count = self.removed_count.saturating_add(outcome.removed_count);
        self.removed_bytes = self.removed_bytes.saturating_add(outcome.removed_bytes);
        self.failed_trees += outcome.failed.len();
        self.audit.record(project, plan, outcome);
    }

    fn leave(&mut self, reason: &'static str) {
        *self.left.entry(reason).or_default() += 1;
    }

    fn keep_tree(&mut self, reason: &'static str) {
        *self.trees_kept.entry(reason).or_default() += 1;
    }

    /// One log line for the pass.
    #[must_use]
    fn summary(&self, base: &Path, level: PressureLevel, min_idle: Duration) -> String {
        let left = self
            .left
            .iter()
            .map(|(reason, count)| format!("{reason}={count}"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut line = format!(
            "base={} level={level:?} older={}h: rch listed {} trees, {} prunable ({}); \
             pruned {} trees in {} projects, reclaimed {}{}; projects left: {}",
            base.to_string_lossy().escape_debug(),
            min_idle.as_secs() / 3600,
            self.trees,
            self.prunable,
            human_bytes(self.prunable_bytes),
            self.removed_count,
            self.projects,
            human_bytes(self.removed_bytes),
            if self.failed_trees == 0 {
                String::new()
            } else {
                format!(" ({} failed)", self.failed_trees)
            },
            if left.is_empty() { "none" } else { &left },
        );
        if self.split_projects > 0 || !self.trees_kept.is_empty() {
            let kept = self
                .trees_kept
                .iter()
                .map(|(reason, count)| format!("{reason}={count}"))
                .collect::<Vec<_>>()
                .join(" ");
            let _ = write!(
                line,
                "; pruned tree by tree in {} project(s), trees kept: {}",
                self.split_projects,
                if kept.is_empty() { "none" } else { &kept },
            );
        }
        self.audit.append_summary(&mut line);
        line
    }
}

/// A stop the tier did not record: a policy demotion or a recovery hold set
/// the shared flag directly.
const EXTERNAL_STOP: &str = "policy_or_recovery_hold";

/// The log line for one base: its report, how long the base took, and why
/// the pass was stopped, when it was (bd-ayby).
fn pass_line(
    mut summary: String,
    elapsed: Duration,
    stopped: bool,
    reason: Option<&'static str>,
) -> String {
    let _ = write!(summary, "; ran {}s", elapsed.as_secs());
    if stopped {
        let _ = write!(summary, "; stopped: {}", reason.unwrap_or(EXTERNAL_STOP));
    }
    summary
}

/// One pass over one base. `stop` ends it between projects.
#[allow(clippy::too_many_lines)]
fn run_base(
    base: &Path,
    identity: FsIdentity,
    min_idle: Duration,
    config: &Config,
    platform: &dyn Platform,
    runner: &RchRunner,
    stop: &AtomicBool,
) -> BaseReport {
    let deadline = Instant::now() + PASS_BUDGET;
    let mut report = BaseReport::default();
    if identity_for_path(base, true).ok() != Some(identity) {
        report.leave("base_changed");
        return report;
    }
    let plan = match runner
        .run(&clean_args(base, min_idle, &[]), stop)
        .and_then(|stdout| parse::<Plan>(&stdout))
    {
        Ok(plan) => plan,
        Err(error) => {
            report.error = Some(error);
            return report;
        }
    };
    report.trees = plan.entries.len();
    let mut projects: HashMap<OsString, u64> = HashMap::new();
    for entry in plan.entries.iter().filter(|entry| entry.prunes()) {
        report.prunable += 1;
        report.prunable_bytes = report.prunable_bytes.saturating_add(entry.size_bytes);
        match entry.project() {
            Some(project) => {
                let bytes = projects.entry(project.to_os_string()).or_default();
                *bytes = bytes.saturating_add(entry.size_bytes);
            }
            None => report.leave("no_project"),
        }
    }
    let mut projects: Vec<(OsString, u64)> = projects.into_iter().collect();
    projects.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    for (index, (project, _)) in projects.iter().enumerate() {
        if index >= MAX_PROJECTS || stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            report.leave("next_pass");
            continue;
        }
        let mut project_arg = OsString::from("--project=");
        project_arg.push(project);
        let project_dir = base.join(project);
        let project_witness = match DirectoryWitness::capture(&project_dir) {
            Ok(witness) => witness,
            Err(reason) => {
                report.leave(reason);
                continue;
            }
        };
        let fresh = match runner
            .run(
                &clean_args(base, min_idle, std::slice::from_ref(&project_arg)),
                stop,
            )
            .and_then(|stdout| parse::<Plan>(&stdout))
        {
            Ok(plan) => plan,
            Err(error) => {
                report.leave("rch_failed");
                report.error.get_or_insert(error);
                continue;
            }
        };
        if !fresh.entries.iter().any(PlanEntry::prunes) {
            report.leave("now_recent");
            continue;
        }
        let at_risk = fresh
            .entries
            .iter()
            .filter(|entry| entry.at_risk(min_idle))
            .map(|entry| entry.path.as_path());
        // An explicit --base augments rch's configured default base. A
        // project-wide execute must not inherit permission to prune another
        // filesystem just because its project has the same name.
        let checked = if fresh.entries.iter().any(|entry| {
            entry
                .path
                .parent()
                .is_none_or(|parent| parent != project_dir && parent != project_witness.resolved)
        }) {
            Err("other_base")
        } else {
            check_trees(at_risk, config, platform)
        };
        if project_witness.check_current().is_err() {
            report.leave("project_changed");
            continue;
        }
        if let Err(reason) = checked {
            report.leave(reason);
            // A substituted tree has no approval from this project's plan.
            // Do not turn a stale identity into a fresh per-tree permission.
            if reason == "tree_changed" {
                continue;
            }
            // One refused tree no longer keeps its siblings (bd-rizv).
            prune_trees_individually(
                base,
                identity,
                project,
                &fresh,
                min_idle,
                config,
                platform,
                runner,
                stop,
                deadline,
                &mut report,
            );
            continue;
        }
        // Recovery permission belongs to the device observed by admission.
        // A replaced base must not borrow that old subscription, even when
        // the replacement's pressure and project names happen to match.
        if identity_for_path(base, true).ok() != Some(identity) {
            report.leave("base_changed");
            break;
        }
        // The process/marker checks may have blocked across a reload or a
        // pressure recovery. Their old snapshot does not retain permission
        // to launch a destructive command after the pass was revoked.
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            report.leave("next_pass");
            continue;
        }
        let outcome = runner
            .run(
                &clean_args(base, min_idle, &[project_arg, OsString::from("--execute")]),
                stop,
            )
            .and_then(|stdout| parse::<Outcome>(&stdout));
        match outcome {
            Ok(outcome) => {
                report.projects += 1;
                report.record_execution(project, &fresh, &outcome);
            }
            Err(error) => {
                report.leave("rch_failed");
                report.error.get_or_insert(error);
            }
        }
    }
    report
}

/// Trees one pass may prune one at a time.
const MAX_SPLIT_TREES: usize = 256;

/// Prune, one by one, the trees of a project that could not be pruned whole.
///
/// rch has no per-tree selector, but it reads any extra `--base` as
/// `<base>/<project>/<tree>`. With the project directory as the base and the
/// tree's name as the project, the "trees" rch lists are this tree's own
/// subdirectories. A tree is pruned only when that dry run lists nothing but
/// its direct subdirectories and would prune every one of them (the whole
/// tree is idle), after the same marker, path and process checks as a whole
/// project. rch recomputes ages when it executes, so a tree a build touches
/// in between is still kept.
#[allow(clippy::too_many_arguments)]
fn prune_trees_individually(
    base: &Path,
    identity: FsIdentity,
    project: &OsStr,
    plan: &Plan,
    min_idle: Duration,
    config: &Config,
    platform: &dyn Platform,
    runner: &RchRunner,
    stop: &AtomicBool,
    deadline: Instant,
    report: &mut BaseReport,
) {
    let catalog = protection::sacred_paths_from_protected_patterns(&config.scanner.protected_paths);
    let project_dir = base.join(project);
    let Ok(resolved_project) = fs::canonicalize(&project_dir) else {
        report.leave("unreadable");
        return;
    };
    let mut pruned_any = false;
    let mut attempted = 0usize;
    for entry in plan.entries.iter().filter(|entry| entry.prunes()) {
        let tree = entry.path.as_path();
        let (Some(parent), Some(name)) = (tree.parent(), tree.file_name()) else {
            report.keep_tree("no_project");
            continue;
        };
        // Only trees of this project under this base: the configured base rch
        // always sweeps too may spell another directory.
        if parent != project_dir && parent != resolved_project {
            report.keep_tree("other_base");
            continue;
        }
        if attempted >= MAX_SPLIT_TREES
            || stop.load(Ordering::Acquire)
            || Instant::now() >= deadline
        {
            report.keep_tree("next_pass");
            continue;
        }
        attempted += 1;
        // The plan can use a canonical spelling while --execute follows the
        // configured alias. Bind the witness to the exact tree RCH will name:
        // a bind-mount alias can change ancestry without changing dev/inode.
        let execution_tree = project_dir.join(name);
        let checked = match check_on_disk(&execution_tree, config, &catalog) {
            Ok(checked) => checked,
            Err(reason) => {
                report.keep_tree(reason);
                continue;
            }
        };
        if tree != execution_tree && tree != checked.resolved {
            report.keep_tree("tree_changed");
            continue;
        }
        let mut tree_arg = OsString::from("--project=");
        tree_arg.push(name);
        let dry_run = clean_args(&project_dir, min_idle, std::slice::from_ref(&tree_arg));
        let inner = match runner
            .run(&dry_run, stop)
            .and_then(|stdout| parse::<Plan>(&stdout))
        {
            Ok(inner) => inner,
            Err(error) => {
                report.keep_tree("rch_failed");
                report.error.get_or_insert(error);
                continue;
            }
        };
        if !inner.prunes_only_children_of(tree, &checked.resolved) {
            report.keep_tree("tree_not_idle");
            continue;
        }
        // Collect references, then renew the directory and its protection
        // before the destructive run. Neither old snapshot grants permission
        // to prune a substituted object.
        if !collect_active_reference_index(platform, std::slice::from_ref(&checked.resolved))
            .summary_for(&checked.resolved)
            .is_empty()
        {
            report.keep_tree("in_use");
            continue;
        }
        if let Err(reason) = checked.recheck(config, &catalog) {
            report.keep_tree(reason);
            continue;
        }
        if identity_for_path(base, true).ok() != Some(identity) {
            report.leave("base_changed");
            return;
        }
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            report.keep_tree("next_pass");
            continue;
        }
        let mut execute = dry_run;
        execute.push(OsString::from("--execute"));
        match runner
            .run(&execute, stop)
            .and_then(|stdout| parse::<Outcome>(&stdout))
        {
            Ok(outcome) => {
                pruned_any |= outcome.removed_count > 0;
                report.record_execution(project, &inner, &outcome);
            }
            Err(error) => {
                report.keep_tree("rch_failed");
                report.error.get_or_insert(error);
            }
        }
    }
    if pruned_any {
        report.split_projects += 1;
    }
}

/// Configuration that authorizes a pass. Keep the complete scanner settings
/// so a newly added safety or idle-age setting cannot silently escape reload
/// revocation. Pressure thresholds, behavior cells, and policy settings also
/// affect admission.
#[derive(Debug)]
struct PassScope {
    scanner: ScannerConfig,
    pressure: PressureConfig,
    behavior: BehaviorConfig,
    policy: PolicyConfig,
}

impl PassScope {
    fn matches(&self, config: &Config) -> bool {
        self.scanner == config.scanner
            && self.pressure == config.pressure
            && self.behavior == config.behavior
            && self.policy == config.policy
    }
}

/// One base admitted under a particular mount's observed pressure. Remember
/// that mount so later ticks can withdraw permission without filesystem I/O.
#[derive(Debug)]
struct DueBase {
    base: PathBuf,
    mount: PathBuf,
    identity: FsIdentity,
    level: PressureLevel,
    min_idle: Duration,
}

/// Read-only evidence from the worker. Pressure and the age cutoff are
/// deliberately absent: the monitor must authorize them from its current tick.
#[derive(Debug)]
struct Admission {
    bases: Vec<(PathBuf, PathBuf, FsIdentity)>,
    runner: Result<RchRunner, String>,
}

/// Retain even a cancelled native probe until it exits. A timeout withdraws
/// its evidence; it never frees a slot for another thread on the same stall.
#[derive(Debug)]
struct AdmissionProbe {
    receive: mpsc::Receiver<Option<Admission>>,
    stop: Arc<AtomicBool>,
    started: Instant,
    worker: std::thread::JoinHandle<()>,
}

/// Every filesystem call involved in admission runs on the probe worker,
/// including the trusted binary's canonicalization and ancestor checks.
fn probe_admission(
    bases: Vec<PathBuf>,
    config: &Config,
    platform: &dyn Platform,
    stop: &AtomicBool,
) -> Option<Admission> {
    let mut probed = Vec::new();
    for base in bases {
        if stop.load(Ordering::Acquire) {
            return None;
        }
        let Ok(identity) = identity_for_path(&base, true) else {
            continue;
        };
        if identity.kind != FsEntryKind::Directory {
            continue;
        }
        if stop.load(Ordering::Acquire) {
            return None;
        }
        let Ok(stats) = platform.fs_stats(&base) else {
            continue;
        };
        if identity_for_path(&base, true).ok() != Some(identity) {
            continue;
        }
        probed.push((base, stats.mount_point, identity));
    }
    if probed.is_empty() || stop.load(Ordering::Acquire) {
        return None;
    }
    let runner = RchRunner::resolve(config, stop);
    (!stop.load(Ordering::Acquire)).then_some(Admission {
        bases: probed,
        runner,
    })
}

/// Only eligible samples authorize pruning. Remember the first failed gate
/// for other observations so a stop can distinguish a hold from a lost sample.
#[derive(Debug, Default)]
pub(super) struct TierMounts {
    pub(super) eligible: HashMap<PathBuf, (PressureLevel, f64)>,
    pub(super) withheld: HashMap<PathBuf, &'static str>,
}

/// Scheduling state of the tier: at most one pass in flight.
#[derive(Debug, Default)]
pub struct RchStagingTier {
    running: Arc<AtomicBool>,
    /// Shared with every cleanup executor. Native device subscriptions stop
    /// a running child without waiting for another monitor observation.
    recovery_holds: Arc<RecoveryHolds>,
    /// Retain a pass that starts and finishes between native observations.
    forecast_intervention_started: bool,
    /// Cover a native sample collected just before the worker finishes.
    forecast_intervention_was_running: bool,
    /// Stable policy cancellation boundary for the retained probe or pass.
    /// Reset only after the previous worker exits, under the policy lock.
    stop: Arc<AtomicBool>,
    /// Why this tier stopped the current pass; the first reason wins. A stop
    /// set through `stop` by a policy demotion or recovery hold has none.
    /// Each pass gets a fresh cell (bd-ayby).
    stop_reason: Arc<OnceLock<&'static str>>,
    last_run: HashMap<PathBuf, Instant>,
    last_probe: Option<Instant>,
    last_unavailable_note: Option<Instant>,
    scope: Option<PassScope>,
    admitted_mounts: Vec<(PathBuf, Duration)>,
    probe: Option<AdmissionProbe>,
}

impl RchStagingTier {
    pub(super) fn with_recovery_holds(mut self, recovery_holds: Arc<RecoveryHolds>) -> Self {
        self.recovery_holds = recovery_holds;
        self
    }

    /// A pass started, remains active, or finished since its last observation.
    /// Read-only admission probes do not interrupt a filesystem forecast.
    pub(super) fn take_forecast_intervention(&mut self) -> bool {
        let started = std::mem::take(&mut self.forecast_intervention_started);
        let running = self.running.load(Ordering::Acquire);
        let was_running = std::mem::replace(&mut self.forecast_intervention_was_running, running);
        started || running || was_running
    }

    /// Revoke old authority before publishing a reloaded configuration. No
    /// filesystem work or waiting: a blocked worker keeps its slot until it
    /// exits, and its stop flag is never cleared even if the settings revert.
    pub fn update_config(&mut self, config: &Config) {
        if self
            .scope
            .as_ref()
            .is_none_or(|previous| !previous.matches(config))
        {
            self.stop_running_pass("config_changed");
            self.last_probe = None;
            self.scope = Some(PassScope {
                scanner: config.scanner.clone(),
                pressure: config.pressure.clone(),
                behavior: config.behavior.clone(),
                policy: config.policy.clone(),
            });
        }
        if config.policy.kill_switch
            || config.scanner.dry_run
            || config.scanner.rch_staging_bases.is_empty()
        {
            self.stop_running_pass("disabled");
        }
    }

    /// Consume only a finished probe; never wait on native I/O or join a
    /// running thread. A revoked or old result cannot authorize a pass.
    fn poll_probe(&mut self, now: Instant) -> Option<Admission> {
        let probe = self.probe.as_ref()?;
        // The monitor captures its tick time before other work. A delayed
        // caller must not make old evidence look fresh when it reaches us.
        let observed_now = now.max(Instant::now());
        if observed_now.saturating_duration_since(probe.started) > ADMISSION_MAX_AGE {
            probe.stop.store(true, Ordering::Release);
        }
        if !probe.worker.is_finished() {
            return None;
        }
        let probe = self.probe.take()?;
        let current = !probe.stop.load(Ordering::Acquire);
        let admission = probe.receive.try_recv().ok().flatten();
        if probe.worker.join().is_err() {
            eprintln!("[SBH-RCH] admission probe failed");
            return None;
        }
        current.then_some(admission).flatten()
    }

    /// Bind live policy revocation and schedule in the same policy lock. No
    /// filesystem or executable checks run here, so a blocked worker cannot
    /// prevent demotion from revoking its next destructive command.
    pub(super) fn tick_with_policy(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        mounts: &TierMounts,
        logger: &ActivityLoggerHandle,
        policy: &parking_lot::Mutex<PolicyEngine>,
    ) {
        let mut policy = policy.lock();
        if !policy.register_rch_staging_stop(&self.stop) {
            self.stop_running_pass("policy_revoked");
            return;
        }
        self.tick(now, config, platform, mounts, policy.mode(), logger);
    }

    /// Start a read-only probe or admit its result using this tick's pressure.
    /// Production callers retain the policy lock through either stop reset.
    /// Only this tick's eligible filesystem pressure can authorize work.
    fn tick(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        observations: &TierMounts,
        mode: ActiveMode,
        logger: &ActivityLoggerHandle,
    ) {
        let mounts = &observations.eligible;
        self.update_config(config);
        let had_probe = self.probe.is_some();
        let admission = self.poll_probe(now);
        let running = self.running.load(Ordering::Acquire);
        let off = if config.scanner.rch_staging_bases.is_empty()
            || config.scanner.dry_run
            || config.policy.kill_switch
        {
            Some("disabled")
        } else if mode != ActiveMode::Enforce {
            Some("not_enforcing")
        } else if !mounts
            .values()
            .any(|(level, _)| min_idle_for(*level).is_some())
        {
            // Prefer a known hold on an admitted mount. Otherwise let the
            // running pass check its own samples below, even if it was the
            // only pressured mount. A missing sample cannot prove recovery.
            if running && !self.admitted_mounts.is_empty() {
                self.admitted_mounts
                    .iter()
                    .find_map(|(mount, _)| observations.withheld.get(mount).copied())
            } else {
                Some("no_pressure")
            }
        } else {
            None
        };
        if let Some(reason) = off {
            self.stop_running_pass(reason);
            return;
        }
        if running {
            // A missing mount is missing authority. Partial recovery also
            // revokes a pass whose age cutoff is now too aggressive, e.g.
            // a Critical (24 h) pass after the mount returns to Red (48 h).
            let revoked =
                self.admitted_mounts
                    .iter()
                    .find_map(|(mount, admitted_idle)| {
                        match mounts.get(mount).map(|(level, _)| min_idle_for(*level)) {
                            None => Some(
                                observations
                                    .withheld
                                    .get(mount)
                                    .copied()
                                    .unwrap_or("mount_absent"),
                            ),
                            Some(current) if current.is_none_or(|idle| idle > *admitted_idle) => {
                                Some("level_eased")
                            }
                            Some(_) => None,
                        }
                    });
            if let Some(reason) = revoked {
                self.stop_running_pass(reason);
            }
            return;
        }
        if had_probe {
            if let Some(admission) = admission {
                self.admit_probe(now, config, platform, mounts, admission, logger);
            }
            return;
        }
        if self
            .last_probe
            .is_some_and(|last| now.saturating_duration_since(last) < PROBE_INTERVAL)
        {
            return;
        }
        let bases: Vec<PathBuf> = config
            .scanner
            .rch_staging_bases
            .iter()
            .filter(|base| {
                self.last_run
                    .get(*base)
                    .is_none_or(|last| now.saturating_duration_since(*last) >= BASE_INTERVAL)
            })
            .cloned()
            .collect();
        if !bases.is_empty() {
            self.start_probe(now, config, platform, bases);
        }
    }

    fn start_probe(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        bases: Vec<PathBuf>,
    ) {
        self.last_probe = Some(now);
        // No previous probe or pass remains. Keep the policy's registered
        // token when starting fresh work instead of replacing its boundary.
        self.stop.store(false, Ordering::Release);
        let stop = Arc::clone(&self.stop);
        let worker_stop = Arc::clone(&stop);
        let config = config.clone();
        let platform = Arc::clone(platform);
        let (send, receive) = mpsc::sync_channel(1);
        match std::thread::Builder::new()
            .name("sbh-rch-probe".to_string())
            .spawn(move || {
                let admission = probe_admission(bases, &config, platform.as_ref(), &worker_stop);
                let _ = send.send(admission);
            }) {
            Ok(worker) => {
                self.probe = Some(AdmissionProbe {
                    receive,
                    stop,
                    started: now,
                    worker,
                });
            }
            Err(error) => eprintln!("[SBH-RCH] admission probe thread failed to start: {error}"),
        }
    }

    /// The probe only identifies mounts. Missing or recovered pressure never
    /// inherits the level which happened to trigger that probe.
    fn admit_probe(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        mounts: &HashMap<PathBuf, (PressureLevel, f64)>,
        admission: Admission,
        logger: &ActivityLoggerHandle,
    ) {
        let due: Vec<DueBase> = admission
            .bases
            .into_iter()
            .filter_map(|(base, mount, identity)| {
                let &(level, _) = mounts.get(&mount)?;
                if self.recovery_holds.blocks(&base, Some(identity.device_id)) {
                    return None;
                }
                Some(DueBase {
                    base,
                    mount,
                    identity,
                    level,
                    min_idle: min_idle_for(level)?,
                })
            })
            .collect();
        if due.is_empty() {
            return;
        }
        let runner = match admission.runner {
            Ok(runner) => runner,
            Err(why) => {
                if self.last_unavailable_note.is_none_or(|last| {
                    now.saturating_duration_since(last) >= UNAVAILABLE_NOTE_INTERVAL
                }) {
                    self.last_unavailable_note = Some(now);
                    let message = format!(
                        "rch staging bases under pressure but {why}; set scanner.rch_binary \
                         or scanner.rch_staging_bases = []"
                    );
                    eprintln!("[SBH-RCH] {message}");
                    logger.send(ActivityEvent::Info { message });
                }
                return;
            }
        };
        self.start_pass(now, config, platform, due, runner, logger);
    }

    /// Launch only after the tick has admitted the bases and resolved a
    /// trusted runner. Kept separate so tests can exercise the real worker
    /// lifecycle with a stand-in binary outside the trusted system paths.
    fn start_pass(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        mut due: Vec<DueBase>,
        runner: RchRunner,
        logger: &ActivityLoggerHandle,
    ) {
        if self.running.load(Ordering::Acquire) || self.probe.is_some() {
            return;
        }
        // This is also checked here for callers with already completed
        // admission: a recovery hold may arrive after the probe was read.
        due.retain(|entry| {
            !self
                .recovery_holds
                .blocks(&entry.base, Some(entry.identity.device_id))
        });
        if due.is_empty() {
            return;
        }
        let surfaces: Vec<_> = due
            .iter()
            .map(|entry| (entry.base.clone(), Some(entry.identity.device_id)))
            .collect();
        // The admission probe has been joined and no pass is running. The
        // caller still holds the policy lock protecting this reset. Register
        // after resetting, so a failure published in either interval cannot
        // be cleared while the worker retains permission to prune.
        self.stop_reason = Arc::new(OnceLock::new());
        self.stop.store(false, Ordering::Release);
        if !self.recovery_holds.register_stop(&surfaces, &self.stop) {
            return;
        }
        self.admitted_mounts = due
            .iter()
            .map(|entry| (entry.mount.clone(), entry.min_idle))
            .collect();
        for entry in &due {
            self.last_run.insert(entry.base.clone(), now);
        }
        self.forecast_intervention_started = true;
        self.running.store(true, Ordering::Release);
        let guard = RunningGuard(Arc::clone(&self.running));
        let stop = Arc::clone(&self.stop);
        let stop_reason = Arc::clone(&self.stop_reason);
        let config = config.clone();
        let platform = Arc::clone(platform);
        let logger = logger.clone();
        let spawned = std::thread::Builder::new()
            .name("sbh-rch-staging".to_string())
            .spawn(move || {
                let _guard = guard;
                for entry in due {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let began = Instant::now();
                    let report = run_base(
                        &entry.base,
                        entry.identity,
                        entry.min_idle,
                        &config,
                        platform.as_ref(),
                        &runner,
                        &stop,
                    );
                    let mut message = pass_line(
                        report.summary(&entry.base, entry.level, entry.min_idle),
                        began.elapsed(),
                        stop.load(Ordering::Acquire),
                        stop_reason.get().copied(),
                    );
                    if let Some(error) = &report.error {
                        let _ = write!(message, "; rch run failed: {error}");
                    }
                    eprintln!("[SBH-RCH] {message}");
                    logger.send(if report.error.is_some() {
                        ActivityEvent::Warning {
                            code: WARNING_CODE.to_string(),
                            message,
                        }
                    } else {
                        ActivityEvent::Info { message }
                    });
                }
            });
        if let Err(error) = spawned {
            // The closure, and with it the guard, was dropped: running is clear.
            eprintln!("[SBH-RCH] pass thread failed to start: {error}");
        }
    }

    /// Stop the pass in flight: its rch run is killed and no further project
    /// is pruned. The first reason given is the one its summary names.
    pub fn stop_running_pass(&self, reason: &'static str) {
        let _ = self.stop_reason.set(reason);
        self.stop.store(true, Ordering::Release);
    }

    /// Why the current pass was stopped by this tier, if it was.
    #[cfg(test)]
    fn stop_reason(&self) -> Option<&'static str> {
        self.stop_reason.get().copied()
    }

    /// Whether a pass over `base` started at `now` or later.
    #[cfg(test)]
    fn started_since(&self, base: &Path, now: Instant) -> bool {
        self.last_run.get(base).is_some_and(|last| *last >= now)
    }
}

impl Drop for RchStagingTier {
    fn drop(&mut self) {
        // Do not join a probe or pass that may be stuck in a native syscall.
        self.stop_running_pass("shutdown");
    }
}

/// Clears `running` when the pass ends, however it ends.
#[derive(Debug)]
struct RunningGuard(Arc<AtomicBool>);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::*;
    use crate::core::errors::Result as SbhResult;
    use crate::platform::pal::{
        FsStats, MemoryInfo, MockPlatform, MountPoint, PlatformPaths, ServiceManager,
    };
    use crate::platform::types::{
        ExecutablesResult, MappedRegion, OpenFile, OpenFileKind, OpenFileMode, OpenFilesResult,
        ProcessInfo,
    };

    /// A scratch directory, resolved so the paths rch would print match the
    /// ones sbh resolves.
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        (temp, root)
    }

    /// A stand-in for rch: it logs its arguments to `calls.log` and prints
    /// `plan.json`, `plan-<project>.json` or `outcome-<project>.json` from its
    /// directory, as `rch --json cache clean` would. A per-tree run (base =
    /// a project directory) reads `plan-<base name>.<tree>.json` and
    /// `outcome-<base name>.<tree>.json` first.
    fn fake_rch(dir: &Path) -> RchRunner {
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$1\" = --version ]; then echo 'rch 2.1.40 (commit test)'; exit 0; fi\n\
             echo \"$*\" >> '{dir}/calls.log'\n\
             project=''; execute=0; base=''\n\
             for arg in \"$@\"; do\n\
               case \"$arg\" in --project=*) project=\"${{arg#--project=}}\";; --base=*) base=\"${{arg#--base=}}\";; --execute) execute=1;; esac\n\
             done\n\
             if [ \"$execute\" = 1 ] && [ -f '{dir}/block-execute' ]; then : > '{dir}/executing'; exec sleep 30; fi\n\
             nested=\"$(basename \"$base\").$project\"\n\
             if [ \"$execute\" = 1 ] && [ -f '{dir}/outcome-'\"$nested\"'.json' ]; then exec cat '{dir}/outcome-'\"$nested\"'.json'; fi\n\
             if [ \"$execute\" = 1 ]; then exec cat '{dir}/outcome-'\"$project\"'.json'; fi\n\
             if [ -n \"$project\" ] && [ -f '{dir}/plan-'\"$nested\"'.json' ]; then exec cat '{dir}/plan-'\"$nested\"'.json'; fi\n\
             if [ -n \"$project\" ]; then exec cat '{dir}/plan-'\"$project\"'.json'; fi\n\
             exec cat '{dir}/plan.json'\n",
            dir = dir.display()
        );
        script_runner(dir, &script)
    }

    fn script_runner(dir: &Path, script: &str) -> RchRunner {
        let binary = dir.join("fake-rch");
        fs::write(&binary, script).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        RchRunner {
            admitted: fs::symlink_metadata(&binary).unwrap(),
            binary: fs::canonicalize(binary).unwrap(),
            home: dir.to_path_buf(),
            timeout: Duration::from_secs(10),
        }
    }

    /// An rch stand-in that reports `version` and fails every command.
    fn failing_rch(version: &str) -> String {
        format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'rch {version} (commit test)'; exit 0; fi\nexit 1\n"
        )
    }

    /// `script` as an executable that passes the production trust checks: it
    /// sits in a private directory under the test user's home, because /tmp is
    /// untrusted and system binaries can have foreign owners.
    fn trusted_rch(script: &str) -> (tempfile::TempDir, PathBuf) {
        let test_home = std::env::var_os("HOME").expect("test user's home directory");
        let dir = tempfile::tempdir_in(test_home).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let runner = script_runner(dir.path(), script);
        let (binary, _) = trusted_binary(&runner.binary, effective_uid())
            .expect("isolated rch stand-in must pass the production trust checks");
        (dir, binary)
    }

    fn envelope(data: &serde_json::Value) -> String {
        json!({
            "api_version": "1.0",
            "timestamp": 0,
            "command": "cache clean",
            "success": true,
            "data": data,
        })
        .to_string()
    }

    fn plan(entries: &[(&Path, u64, u64, &str)]) -> String {
        let entries: Vec<_> = entries
            .iter()
            .map(|(path, size, age_hours, action)| {
                json!({
                    "path": path,
                    "size_bytes": size,
                    "age_secs": age_hours * 3600,
                    "action": action,
                    "reason": "",
                })
            })
            .collect();
        envelope(&json!({
            "entries": entries,
            "prunable_bytes": 0,
            "prunable_count": 0,
            "total_bytes": 0,
        }))
    }

    /// A staging tree holding one file.
    fn tree(path: &Path) {
        fs::create_dir_all(path.join("repo/src")).unwrap();
        fs::write(path.join("repo/src/lib.rs"), "pub fn f() {}\n").unwrap();
    }

    fn calls(dir: &Path) -> Vec<String> {
        let log = match fs::read_to_string(dir.join("calls.log")) {
            Err(error) if error.kind() == ErrorKind::NotFound => String::new(),
            read => read.expect("calls.log"),
        };
        log.lines().map(str::to_string).collect()
    }

    #[derive(Clone, Copy)]
    enum PauseAt {
        References,
        Filesystem,
    }

    /// Block either the initial admission probe or the final reference check.
    /// All other observations still come from the healthy mock platform.
    struct PausedPlatform {
        inner: MockPlatform,
        entered: mpsc::Sender<()>,
        resume: Mutex<mpsc::Receiver<()>>,
        fs_probes: AtomicUsize,
        pause_at: PauseAt,
    }

    impl PausedPlatform {
        fn references(entered: mpsc::Sender<()>, resume: mpsc::Receiver<()>) -> Self {
            Self {
                inner: MockPlatform::healthy(),
                entered,
                resume: Mutex::new(resume),
                fs_probes: AtomicUsize::new(0),
                pause_at: PauseAt::References,
            }
        }

        fn pause(&self) {
            self.entered.send(()).unwrap();
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(20))
                .expect("test must release the blocked platform call");
        }
    }

    impl Platform for PausedPlatform {
        fn fs_stats(&self, path: &Path) -> SbhResult<FsStats> {
            let previous = self.fs_probes.fetch_add(1, Ordering::Relaxed);
            if matches!(self.pause_at, PauseAt::Filesystem) && previous == 0 {
                self.pause();
            }
            self.inner.fs_stats(path)
        }

        fn mount_points(&self) -> SbhResult<Vec<MountPoint>> {
            self.inner.mount_points()
        }

        fn is_ram_backed(&self, path: &Path) -> SbhResult<bool> {
            self.inner.is_ram_backed(path)
        }

        fn default_paths(&self) -> PlatformPaths {
            self.inner.default_paths()
        }

        fn memory_info(&self) -> SbhResult<MemoryInfo> {
            self.inner.memory_info()
        }

        fn service_manager(&self) -> Box<dyn ServiceManager> {
            self.inner.service_manager()
        }

        fn process_list(&self) -> SbhResult<Vec<ProcessInfo>> {
            if matches!(self.pause_at, PauseAt::References) {
                self.pause();
            }
            self.inner.process_list()
        }

        fn open_files_under(&self, path: &Path) -> SbhResult<OpenFilesResult> {
            self.inner.open_files_under(path)
        }

        fn executables_under(&self, path: &Path) -> SbhResult<ExecutablesResult> {
            self.inner.executables_under(path)
        }

        fn mmap_regions_under(&self, path: &Path) -> SbhResult<Vec<MappedRegion>> {
            self.inner.mmap_regions_under(path)
        }
    }

    struct PausedPass {
        tier: RchStagingTier,
        config: Config,
        platform: Arc<PausedPlatform>,
        started: Instant,
        root: PathBuf,
        resume: Option<mpsc::Sender<()>>,
        logger: Logger,
        _dir: tempfile::TempDir,
    }

    impl PausedPass {
        fn new(level: PressureLevel) -> Self {
            Self::with_split(level, false)
        }

        fn with_split(level: PressureLevel, split: bool) -> Self {
            let (dir, root) = scratch();
            let base = root.join("rch");
            let path = base.join("clean/tree");
            tree(&path);
            let runner = fake_rch(&root);
            let protected = base.join("clean/protected");
            let planned = if split {
                tree(&protected);
                fs::write(protected.join(MARKER_FILENAME), "").unwrap();
                fs::write(
                    root.join("plan-clean.tree.json"),
                    plan(&[(path.join("repo").as_path(), 4096, 100, "prune")]),
                )
                .unwrap();
                fs::write(
                    root.join("outcome-clean.tree.json"),
                    envelope(&json!({"removed_count": 1, "removed_bytes": 4096, "failed": []})),
                )
                .unwrap();
                plan(&[
                    (path.as_path(), 4096, 100, "prune"),
                    (protected.as_path(), 4096, 100, "prune"),
                ])
            } else {
                plan(&[(path.as_path(), 4096, 100, "prune")])
            };
            fs::write(root.join("plan.json"), &planned).unwrap();
            fs::write(root.join("plan-clean.json"), &planned).unwrap();
            fs::write(
                root.join("outcome-clean.json"),
                envelope(&json!({"removed_count": 1, "removed_bytes": 4096, "failed": []})),
            )
            .unwrap();
            let mut config = Config::default();
            config.scanner.rch_staging_bases = vec![base.clone()];
            config.scanner.rch_binary = Some(runner.binary.clone());
            let (entered_tx, entered_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            let platform = Arc::new(PausedPlatform::references(entered_tx, resume_rx));
            let logger = Logger::new();
            let mut tier = RchStagingTier::default();
            tier.update_config(&config);
            let started = Instant::now();
            let worker_platform: Arc<dyn Platform> = platform.clone();
            tier.start_pass(
                started,
                &config,
                &worker_platform,
                vec![DueBase {
                    identity: identity_for_path(&base, true).unwrap(),
                    base,
                    mount: PathBuf::from("/"),
                    level,
                    min_idle: min_idle_for(level).unwrap(),
                }],
                runner,
                &logger.handle,
            );
            let pass = Self {
                tier,
                config,
                platform,
                started,
                root,
                resume: Some(resume_tx),
                logger,
                _dir: dir,
            };
            entered_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("worker must reach the final safety check");
            assert!(pass.tier.running.load(Ordering::Acquire));
            assert!(!pass.tier.stop.load(Ordering::Acquire));
            assert_eq!(
                calls(&pass.root).len(),
                if split { 3 } else { 2 },
                "all dry runs completed before the final reference check"
            );
            pass
        }

        fn tick(
            &mut self,
            config: &Config,
            mounts: &HashMap<PathBuf, (PressureLevel, f64)>,
            mode: ActiveMode,
        ) {
            self.observe(config, &eligible(mounts.clone()), mode);
        }

        fn observe(&mut self, config: &Config, mounts: &TierMounts, mode: ActiveMode) {
            let platform: Arc<dyn Platform> = self.platform.clone();
            // Make every interval eligible: only the occupied worker slot
            // may prevent a replacement pass from starting.
            self.tier.tick(
                self.started + BASE_INTERVAL + PROBE_INTERVAL,
                config,
                &platform,
                mounts,
                mode,
                &self.logger.handle,
            );
            assert_eq!(
                self.platform.fs_probes.load(Ordering::Relaxed),
                0,
                "revocation must not perform monitor-thread filesystem probes"
            );
        }

        fn release(&mut self) {
            if let Some(resume) = self.resume.take() {
                let _ = resume.send(());
            }
        }

        fn wait_for_exit(&self) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while self.tier.running.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn finish(mut self) -> Vec<String> {
            self.release();
            self.wait_for_exit();
            assert!(!self.tier.running.load(Ordering::Acquire));
            calls(&self.root)
        }
    }

    impl Drop for PausedPass {
        fn drop(&mut self) {
            self.tier.stop_running_pass("test");
            self.release();
            self.wait_for_exit();
        }
    }

    struct BlockedAdmission {
        tier: RchStagingTier,
        config: Config,
        platform: Arc<PausedPlatform>,
        base: PathBuf,
        started: Instant,
        resume: Option<mpsc::Sender<()>>,
        logger: Logger,
        _dir: tempfile::TempDir,
        _rch_dir: tempfile::TempDir,
    }

    impl BlockedAdmission {
        fn new() -> Self {
            let (dir, root) = scratch();
            let base = root.join("rch");
            fs::create_dir(&base).unwrap();
            // Keep the failing executable under the test user's trusted home:
            // system binaries can have foreign owners, and /tmp is untrusted.
            let test_home = std::env::var_os("HOME").expect("test user's home directory");
            let rch_dir = tempfile::tempdir_in(test_home).unwrap();
            // tempfile creates the dir 0777 & !umask: under a group-writable
            // umask (002) the trust check rightly refuses it, so pin the mode.
            fs::set_permissions(rch_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let runner = script_runner(rch_dir.path(), &failing_rch("2.1.40"));
            let (binary, _) = trusted_binary(&runner.binary, effective_uid())
                .expect("isolated probe executable must pass the production trust checks");
            let mut config = Config::default();
            config.scanner.rch_staging_bases = vec![base.clone()];
            config.scanner.rch_binary = Some(binary);
            let (entered_tx, entered_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            let platform = Arc::new(PausedPlatform {
                inner: MockPlatform::healthy(),
                entered: entered_tx,
                resume: Mutex::new(resume_rx),
                fs_probes: AtomicUsize::new(0),
                pause_at: PauseAt::Filesystem,
            });
            let mut probe = Self {
                tier: RchStagingTier::default(),
                config,
                platform,
                base,
                started: Instant::now(),
                resume: Some(resume_tx),
                logger: Logger::new(),
                _dir: dir,
                _rch_dir: rch_dir,
            };
            probe.tick(probe.started, &mount_at(PressureLevel::Critical));
            entered_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("admission worker must reach the filesystem probe");
            assert!(probe.tier.probe.is_some());
            assert!(!probe.tier.running.load(Ordering::Acquire));
            assert!(probe.tier.last_run.is_empty());
            probe
        }

        /// Run the monitor call with a bounded response. A regression that
        /// moves the held filesystem call back to tick fails instead of
        /// making the test itself wait for the platform gate's timeout.
        fn tick(&mut self, now: Instant, mounts: &HashMap<PathBuf, (PressureLevel, f64)>) {
            let mut tier = std::mem::take(&mut self.tier);
            let config = self.config.clone();
            let platform: Arc<dyn Platform> = self.platform.clone();
            let mounts = mounts.clone();
            let logger = self.logger.handle.clone();
            let (send, receive) = mpsc::channel();
            let monitor = std::thread::spawn(move || {
                tier.tick(
                    now,
                    &config,
                    &platform,
                    &eligible(mounts),
                    ActiveMode::Enforce,
                    &logger,
                );
                let _ = send.send(tier);
            });
            match receive.recv_timeout(Duration::from_secs(3)) {
                Ok(tier) => self.tier = tier,
                Err(error) => {
                    self.release();
                    let _ = monitor.join();
                    panic!("monitor waited for the blocked admission probe: {error}");
                }
            }
            monitor.join().unwrap();
        }

        fn release(&mut self) {
            if let Some(resume) = self.resume.take() {
                let _ = resume.send(());
            }
        }

        fn finish_probe(&mut self) {
            self.release();
            let deadline = Instant::now() + Duration::from_secs(10);
            while self
                .tier
                .probe
                .as_ref()
                .is_some_and(|probe| !probe.worker.is_finished())
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(
                self.tier
                    .probe
                    .as_ref()
                    .is_some_and(|probe| probe.worker.is_finished())
            );
        }
    }

    impl Drop for BlockedAdmission {
        fn drop(&mut self) {
            self.tier.stop_running_pass("test");
            self.release();
            let deadline = Instant::now() + Duration::from_secs(10);
            while (self.tier.running.load(Ordering::Acquire)
                || self
                    .tier
                    .probe
                    .as_ref()
                    .is_some_and(|probe| !probe.worker.is_finished()))
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn mount_at(level: PressureLevel) -> HashMap<PathBuf, (PressureLevel, f64)> {
        HashMap::from([(PathBuf::from("/"), (level, 0.8))])
    }

    fn eligible(mounts: HashMap<PathBuf, (PressureLevel, f64)>) -> TierMounts {
        TierMounts {
            eligible: mounts,
            ..TierMounts::default()
        }
    }

    fn tick_through_probe(
        tier: &mut RchStagingTier,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        mounts: &HashMap<PathBuf, (PressureLevel, f64)>,
        mode: ActiveMode,
        logger: &ActivityLoggerHandle,
    ) {
        let evidence = eligible(mounts.clone());
        tier.tick(now, config, platform, &evidence, mode, logger);
        let deadline = Instant::now() + Duration::from_secs(10);
        while tier.probe.is_some() {
            assert!(Instant::now() < deadline, "admission probe did not finish");
            std::thread::sleep(Duration::from_millis(5));
            tier.tick(now, config, platform, &evidence, mode, logger);
        }
    }

    /// Exercise a monitor's failure handler against an actual blocked native
    /// admission. The callback owns the daemon integration; this harness owns
    /// the worker, its filesystem gate and the subsequent healthy admission.
    pub(in crate::daemon) fn assert_monitor_withdraws_probe(
        withdraw: &mut impl FnMut(&mut RchStagingTier),
    ) {
        let mut probe = BlockedAdmission::new();
        withdraw(&mut probe.tier);
        let original_worker = probe.tier.probe.as_ref().unwrap().worker.thread().id();
        probe.tick(
            probe.started + Duration::from_secs(1),
            &mount_at(PressureLevel::Critical),
        );
        assert_eq!(
            probe.tier.probe.as_ref().unwrap().worker.thread().id(),
            original_worker,
            "withdrawal must retain a blocked admission's occupied slot"
        );
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 1);
        probe.finish_probe();
        probe.tick(
            probe.started + Duration::from_secs(2),
            &mount_at(PressureLevel::Critical),
        );
        assert!(probe.tier.probe.is_none());
        assert!(
            probe.tier.last_run.is_empty(),
            "a result obtained before withdrawal cannot authorize a pass"
        );

        // The failure does not permanently disable the tier. A new sample
        // after the normal probe interval can admit fresh work.
        let retry = probe.started + PROBE_INTERVAL + Duration::from_secs(1);
        probe.tick(retry, &mount_at(PressureLevel::Red));
        probe.finish_probe();
        probe.tick(retry, &mount_at(PressureLevel::Red));
        assert!(probe.tier.started_since(&probe.base, retry));
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 2);
    }

    /// Reach the last reference sweep on the real staging worker before the
    /// monitor withdraws permission. Its stand-in rch records commands, so a
    /// missing integration call is observed as an unwanted `--execute`.
    pub(in crate::daemon) fn assert_monitor_withdraws_pass(
        withdraw: &mut impl FnMut(&mut RchStagingTier),
        reason: &str,
    ) {
        let mut pass = PausedPass::new(PressureLevel::Critical);
        let config = pass.config.clone();
        withdraw(&mut pass.tier);
        pass.tick(
            &config,
            &mount_at(PressureLevel::Critical),
            ActiveMode::Enforce,
        );
        assert_eq!(pass.tier.stop_reason(), Some(reason), "bd-ayby");
        assert!(pass.tier.running.load(Ordering::Acquire));
        assert_eq!(calls(&pass.root).len(), 2, "the blocked slot is retained");
        pass.release();
        pass.wait_for_exit();
        assert!(!pass.tier.running.load(Ordering::Acquire));
        assert!(
            calls(&pass.root)
                .iter()
                .all(|call| !call.contains("--execute")),
            "the old pass must stop after its final native observation returns"
        );
        assert!(pass.root.join("rch/clean/tree/repo/src/lib.rs").is_file());

        // A separate, freshly admitted worker can still execute. The same
        // tree and rch result make this a positive control for the refused
        // pass, without needing a production rch installation in the test.
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::healthy());
        let started = Instant::now();
        pass.tier.start_pass(
            started,
            &config,
            &platform,
            vec![DueBase {
                identity: identity_for_path(&pass.root.join("rch"), true).unwrap(),
                base: pass.root.join("rch"),
                mount: PathBuf::from("/"),
                level: PressureLevel::Critical,
                min_idle: min_idle_for(PressureLevel::Critical).unwrap(),
            }],
            fake_rch(&pass.root),
            &pass.logger.handle,
        );
        pass.wait_for_exit();
        assert!(!pass.tier.running.load(Ordering::Acquire));
        let calls = calls(&pass.root);
        assert_eq!(calls.len(), 5, "{calls:?}");
        assert!(calls[4].ends_with("--project=clean --execute"), "{calls:?}");
    }

    /// The counterpart: a monitor event that leaves the pass's authority
    /// intact does not stop it, and the paused pass resumes to its prune.
    pub(in crate::daemon) fn assert_monitor_keeps_pass(
        observe: &mut impl FnMut(&mut RchStagingTier),
    ) {
        let mut pass = PausedPass::new(PressureLevel::Critical);
        let config = pass.config.clone();
        observe(&mut pass.tier);
        pass.tick(
            &config,
            &mount_at(PressureLevel::Critical),
            ActiveMode::Enforce,
        );
        assert_eq!(pass.tier.stop_reason(), None, "bd-ayby");
        pass.release();
        pass.wait_for_exit();
        assert!(!pass.tier.running.load(Ordering::Acquire));
        let calls = calls(&pass.root);
        assert!(
            calls
                .iter()
                .any(|call| call.ends_with("--project=clean --execute")),
            "the kept pass must reach its prune: {calls:?}"
        );
    }

    pub(in crate::daemon) fn with_forecast_pass(
        finished_before_observation: bool,
        observe: &mut impl FnMut(&mut RchStagingTier, bool),
    ) {
        let mut pass = PausedPass::new(PressureLevel::Red);
        if finished_before_observation {
            pass.release();
            pass.wait_for_exit();
            assert!(!pass.tier.running.load(Ordering::Acquire));
        }
        observe(&mut pass.tier, finished_before_observation);
        pass.tier.stop_running_pass("test");
        pass.release();
        pass.wait_for_exit();
        assert!(!pass.tier.running.load(Ordering::Acquire));
        if !finished_before_observation {
            observe(&mut pass.tier, true);
        }
        assert!(
            !pass.tier.take_forecast_intervention(),
            "completion was observed"
        );
    }

    #[test]
    fn forecast_intervention_survives_completion_and_tracks_an_active_pass() {
        for observed_while_running in [false, true] {
            let mut pass = PausedPass::new(PressureLevel::Red);
            if observed_while_running {
                assert!(pass.tier.take_forecast_intervention());
                assert!(pass.tier.take_forecast_intervention());
            }
            pass.release();
            pass.wait_for_exit();
            assert!(!pass.tier.running.load(Ordering::Acquire));
            assert!(
                pass.tier.take_forecast_intervention(),
                "an unobserved start or newly observed completion is retained",
            );
            assert!(!pass.tier.take_forecast_intervention());
        }
    }

    #[test]
    fn filesystem_recovery_revokes_a_paused_pass_without_another_tick() {
        for failure in ["device_alias", "unresolved_descendant", "healthy_peer"] {
            let mut pass = PausedPass::new(PressureLevel::Red);
            let base = pass.root.join("rch");
            let device = identity_for_path(&base, true).unwrap().device_id;
            let recovery = Arc::clone(&pass.tier.recovery_holds);
            let stop = Arc::clone(&pass.tier.stop);
            let failed_at = Instant::now();
            let (failed_path, failed_device) = match failure {
                "device_alias" => (pass.root.join("another-alias"), Some(device)),
                "unresolved_descendant" => (base.join("clean/tree"), None),
                "healthy_peer" => (pass.root.join("other-filesystem"), Some(device ^ 1)),
                _ => unreachable!(),
            };
            assert!(recovery.note_failure(&failed_path, failed_device, failed_at));
            let cancelled = failure != "healthy_peer";
            assert_eq!(stop.load(Ordering::Acquire), cancelled, "{failure}");
            if cancelled {
                if failed_device.is_none() {
                    assert!(recovery.resolve_path(&failed_path, failed_at, device));
                }
                assert!(recovery.release(recovery.generation(device)));
                assert!(
                    stop.load(Ordering::Acquire),
                    "recovery must not revive a worker holding old evidence"
                );
            }
            pass.release();
            pass.wait_for_exit();
            assert!(!pass.tier.running.load(Ordering::Acquire));
            assert_eq!(
                calls(&pass.root)
                    .iter()
                    .any(|call| call.contains("--execute")),
                !cancelled,
                "{failure}",
            );

            if cancelled {
                let platform: Arc<dyn Platform> = Arc::new(MockPlatform::healthy());
                pass.tier.start_pass(
                    Instant::now(),
                    &pass.config,
                    &platform,
                    vec![DueBase {
                        identity: identity_for_path(&base, true).unwrap(),
                        base,
                        mount: PathBuf::from("/"),
                        level: PressureLevel::Red,
                        min_idle: min_idle_for(PressureLevel::Red).unwrap(),
                    }],
                    fake_rch(&pass.root),
                    &pass.logger.handle,
                );
                pass.wait_for_exit();
                assert!(!pass.tier.running.load(Ordering::Acquire));
                assert!(
                    calls(&pass.root)
                        .iter()
                        .any(|call| call.ends_with("--project=clean --execute")),
                    "successful recovery must permit a newly admitted pass: {failure}",
                );
            }
        }
    }

    #[test]
    fn filesystem_recovery_cancels_an_executing_rch_child_without_a_tick() {
        let mut pass = PausedPass::new(PressureLevel::Red);
        // Let the already-admitted executable block only at --execute.
        fs::write(pass.root.join("block-execute"), b"").unwrap();
        pass.release();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !pass.root.join("executing").exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(pass.root.join("executing").exists());
        assert!(pass.tier.running.load(Ordering::Acquire));
        let device = identity_for_path(&pass.root.join("rch"), true)
            .unwrap()
            .device_id;
        assert!(pass.tier.recovery_holds.note_failure(
            &pass.root.join("different-alias"),
            Some(device),
            Instant::now(),
        ));
        assert!(pass.tier.stop.load(Ordering::Acquire));
        // The runner's own timeout is ten seconds. Exit before that timeout
        // proves the child saw recovery, rather than eventually timing out.
        let cancelled_by = Instant::now() + Duration::from_secs(5);
        while pass.tier.running.load(Ordering::Acquire) && Instant::now() < cancelled_by {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !pass.tier.running.load(Ordering::Acquire),
            "native recovery must kill the child before its 30-second sleep ends",
        );
        assert_eq!(calls(&pass.root).len(), 3);
    }

    #[test]
    fn recovery_arriving_during_admission_defers_without_spending_a_pass() {
        let mut probe = BlockedAdmission::new();
        let recovery = Arc::clone(&probe.tier.recovery_holds);
        let device = identity_for_path(&probe.base, true).unwrap().device_id;
        recovery.note_failure(
            &probe.base.with_extension("alias"),
            Some(device),
            Instant::now(),
        );
        probe.finish_probe();
        probe.tick(
            probe.started + Duration::from_secs(1),
            &mount_at(PressureLevel::Critical),
        );
        assert!(probe.tier.probe.is_none());
        assert!(!probe.tier.running.load(Ordering::Acquire));
        assert!(probe.tier.last_run.is_empty());
        assert!(recovery.release(recovery.generation(device)));

        let retry = probe.started + PROBE_INTERVAL + Duration::from_secs(2);
        probe.tick(retry, &mount_at(PressureLevel::Red));
        probe.finish_probe();
        probe.tick(
            retry + Duration::from_secs(1),
            &mount_at(PressureLevel::Red),
        );
        assert!(probe.tier.started_since(&probe.base, retry));
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn base_replacement_during_admission_cannot_borrow_its_old_device() {
        let mut probe = BlockedAdmission::new();
        let admitted = identity_for_path(&probe.base, true).unwrap();
        fs::rename(&probe.base, probe.base.with_extension("retained")).unwrap();
        fs::create_dir(&probe.base).unwrap();
        assert_ne!(identity_for_path(&probe.base, true).unwrap(), admitted);
        probe.finish_probe();
        probe.tick(
            probe.started + Duration::from_secs(1),
            &mount_at(PressureLevel::Critical),
        );
        assert!(probe.tier.probe.is_none());
        assert!(probe.tier.last_run.is_empty());
        assert!(!probe.tier.running.load(Ordering::Acquire));
    }

    #[test]
    fn held_admission_leaves_a_healthy_base_available_without_spending_its_cooldown() {
        let (_dir, root) = scratch();
        let held = root.join("held");
        let healthy = root.join("healthy");
        fs::create_dir(&held).unwrap();
        fs::create_dir(&healthy).unwrap();
        fs::write(root.join("plan.json"), plan(&[])).unwrap();
        let recovery = Arc::new(RecoveryHolds::default());
        recovery.note_failure(&held.join("unresolved/tree"), None, Instant::now());
        let mut tier = RchStagingTier::default().with_recovery_holds(recovery);
        let config = Config::default();
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::healthy());
        let logger = Logger::new();
        let started = Instant::now();
        tier.start_pass(
            started,
            &config,
            &platform,
            [&held, &healthy]
                .into_iter()
                .map(|base| DueBase {
                    identity: identity_for_path(base, true).unwrap(),
                    base: base.clone(),
                    mount: PathBuf::from("/"),
                    level: PressureLevel::Red,
                    min_idle: min_idle_for(PressureLevel::Red).unwrap(),
                })
                .collect(),
            fake_rch(&root),
            &logger.handle,
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while tier.running.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!tier.running.load(Ordering::Acquire));
        assert!(!tier.last_run.contains_key(&held));
        assert!(tier.started_since(&healthy, started));
        assert_eq!(
            calls(&root),
            [format!(
                "--json cache clean --older=48h --base={}",
                healthy.display(),
            )],
        );
    }

    #[test]
    fn blocked_admission_keeps_monitor_responsive_and_retains_one_worker() {
        let mut probe = BlockedAdmission::new();
        let stop = Arc::clone(&probe.tier.stop);
        for seconds in [1, 61, 181] {
            probe.tick(
                probe.started + Duration::from_secs(seconds),
                &mount_at(PressureLevel::Critical),
            );
            assert!(Arc::ptr_eq(&stop, &probe.tier.stop));
            assert!(probe.tier.probe.is_some());
            assert!(!probe.tier.running.load(Ordering::Acquire));
            assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 1);
        }
        assert!(stop.load(Ordering::Acquire), "expired evidence is revoked");
        probe.finish_probe();
        probe.tick(
            probe.started + Duration::from_secs(182),
            &mount_at(PressureLevel::Critical),
        );
        assert!(probe.tier.probe.is_none());
        assert!(probe.tier.last_run.is_empty());
    }

    #[test]
    fn a_revoked_admission_probe_cannot_revive_when_reenabled() {
        let mut probe = BlockedAdmission::new();
        let stop = Arc::clone(&probe.tier.stop);
        let original = probe.config.clone();
        probe.config.scanner.rch_staging_bases.clear();
        probe.tick(
            probe.started + Duration::from_secs(1),
            &mount_at(PressureLevel::Red),
        );
        assert!(stop.load(Ordering::Acquire));
        probe.config = original;
        probe.tick(
            probe.started + Duration::from_secs(2),
            &mount_at(PressureLevel::Red),
        );
        assert!(Arc::ptr_eq(&stop, &probe.tier.stop));
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 1);
        probe.finish_probe();
        probe.tick(
            probe.started + Duration::from_secs(3),
            &mount_at(PressureLevel::Red),
        );
        assert!(probe.tier.last_run.is_empty(), "old evidence was discarded");
        assert!(probe.tier.probe.is_none());

        // A fresh probe is permitted only after the old native worker exits.
        probe.tick(
            probe.started + Duration::from_secs(4),
            &mount_at(PressureLevel::Red),
        );
        assert!(Arc::ptr_eq(&stop, &probe.tier.stop));
        assert!(
            !stop.load(Ordering::Acquire),
            "only a fresh probe after its predecessor exits can reset the policy token"
        );
        probe.finish_probe();
        let admitted_at = probe.started + Duration::from_secs(5);
        probe.tick(admitted_at, &mount_at(PressureLevel::Red));
        assert!(probe.tier.started_since(&probe.base, admitted_at));
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn completed_admission_refuses_recovered_or_missing_mount_pressure() {
        for level in [Some(PressureLevel::Green), None] {
            let mut probe = BlockedAdmission::new();
            let mut mounts = level.map_or_else(HashMap::new, mount_at);
            mounts.insert(PathBuf::from("/unrelated"), (PressureLevel::Critical, 1.0));
            probe.tick(probe.started + Duration::from_millis(500), &mounts);
            probe.finish_probe();
            probe.tick(probe.started + Duration::from_secs(1), &mounts);
            assert!(probe.tier.probe.is_none());
            assert!(probe.tier.last_run.is_empty(), "{level:?}");
            assert!(!probe.tier.running.load(Ordering::Acquire));
        }
    }

    #[test]
    fn fresh_admission_uses_current_pressure_to_choose_its_age_cutoff() {
        let mut probe = BlockedAdmission::new();
        probe.tick(
            probe.started + Duration::from_millis(500),
            &mount_at(PressureLevel::Orange),
        );
        probe.finish_probe();
        let admitted_at = probe.started + Duration::from_secs(1);
        probe.tick(admitted_at, &mount_at(PressureLevel::Orange));
        assert!(probe.tier.started_since(&probe.base, admitted_at));
        assert_eq!(
            probe.tier.admitted_mounts,
            [(PathBuf::from("/"), Duration::from_hours(72))],
            "the initial Critical sample must not supply a 24-hour cutoff"
        );
    }

    #[test]
    fn completed_admission_older_than_a_minute_cannot_start_a_pass() {
        let mut probe = BlockedAdmission::new();
        probe.finish_probe();
        probe.tick(
            probe.started + ADMISSION_MAX_AGE + Duration::from_millis(1),
            &mount_at(PressureLevel::Critical),
        );
        assert!(probe.tier.probe.is_none());
        assert!(probe.tier.last_run.is_empty());
        assert!(!probe.tier.running.load(Ordering::Acquire));
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn an_old_tick_timestamp_cannot_refresh_expired_admission_evidence() {
        let mut probe = BlockedAdmission::new();
        probe.finish_probe();
        let expired_start = Instant::now()
            .checked_sub(ADMISSION_MAX_AGE + Duration::from_secs(1))
            .expect("expired admission timestamp must be representable");
        probe.tier.probe.as_mut().unwrap().started = expired_start;
        // Simulate a tick captured before unrelated monitor work stalled.
        // Its timestamp says one second elapsed; real monotonic time says
        // the admission is already too old. No wall-clock sleep is needed.
        probe.tick(
            expired_start + Duration::from_secs(1),
            &mount_at(PressureLevel::Critical),
        );
        assert!(probe.tier.probe.is_none());
        assert!(probe.tier.last_run.is_empty());
        assert!(!probe.tier.running.load(Ordering::Acquire));
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn the_age_rch_may_prune_at_shrinks_with_pressure_and_stops_below_orange() {
        let hours = |level| min_idle_for(level).map(|idle| idle.as_secs() / 3600);
        assert_eq!(hours(PressureLevel::Green), None);
        assert_eq!(hours(PressureLevel::Yellow), None);
        assert_eq!(hours(PressureLevel::Orange), Some(72));
        assert_eq!(hours(PressureLevel::Red), Some(48));
        assert_eq!(hours(PressureLevel::Critical), Some(24));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn policy_changes_revoke_a_paused_real_pass_without_another_monitor_tick() {
        use crate::daemon::policy::FallbackReason;

        for change in [
            "demote_canary",
            "demote_observe",
            "fallback",
            "kill_switch",
            "unrelated_config",
        ] {
            let cancelled = change != "unrelated_config";
            let mut pass = PausedPass::new(PressureLevel::Red);
            let policy = parking_lot::Mutex::new(PolicyEngine::new(PolicyConfig {
                initial_mode: ActiveMode::Enforce,
                ..pass.config.policy.clone()
            }));
            let platform: Arc<dyn Platform> = pass.platform.clone();
            let now = pass.started + BASE_INTERVAL + PROBE_INTERVAL;
            // The real worker is paused after both dry runs. Register its
            // retained slot through the same entry point the monitor uses.
            pass.tier.tick_with_policy(
                now,
                &pass.config,
                &platform,
                &eligible(mount_at(PressureLevel::Red)),
                &pass.logger.handle,
                &policy,
            );
            let stop = Arc::clone(&pass.tier.stop);
            assert!(!stop.load(Ordering::Acquire));

            {
                let mut engine = policy.lock();
                match change {
                    "demote_canary" => assert!(engine.demote()),
                    "demote_observe" => {
                        assert!(engine.demote());
                        assert!(engine.demote());
                    }
                    "fallback" => engine.enter_fallback(FallbackReason::GuardrailDrift),
                    "kill_switch" => {
                        let mut updated = engine.config().clone();
                        updated.kill_switch = true;
                        engine.update_config(updated.clone());
                        assert!(stop.load(Ordering::Acquire));
                        updated.kill_switch = false;
                        engine.update_config(updated);
                    }
                    "unrelated_config" => {
                        let mut updated = engine.config().clone();
                        updated.observe_min_interval_secs += 1;
                        engine.update_config(updated);
                    }
                    _ => unreachable!(),
                }
                assert_eq!(stop.load(Ordering::Acquire), cancelled, "{change}");
                // Restore Enforce before any monitor call can observe the
                // revoked mode. Snapshot polling alone misses this interval.
                while engine.mode() != ActiveMode::Enforce {
                    assert!(engine.promote(), "{change}");
                }
                drop(engine);
            }
            assert_eq!(stop.load(Ordering::Acquire), cancelled, "{change}");
            pass.tier.tick_with_policy(
                now + Duration::from_secs(1),
                &pass.config,
                &platform,
                &eligible(mount_at(PressureLevel::Red)),
                &pass.logger.handle,
                &policy,
            );
            assert!(Arc::ptr_eq(&stop, &pass.tier.stop));
            assert_eq!(stop.load(Ordering::Acquire), cancelled, "{change}");
            assert!(pass.tier.running.load(Ordering::Acquire));
            assert_eq!(
                calls(&pass.root).len(),
                2,
                "{change}: blocked slot retained"
            );
            assert_eq!(
                pass.platform.fs_probes.load(Ordering::Relaxed),
                0,
                "policy changes must not perform filesystem admission on the monitor",
            );
            let calls = pass.finish();
            assert_eq!(
                calls.len(),
                if cancelled { 2 } else { 3 },
                "{change}: {calls:?}"
            );
            assert_eq!(
                calls.iter().any(|call| call.contains("--execute")),
                !cancelled,
                "{change}: {calls:?}",
            );
        }
    }

    #[test]
    fn policy_binding_survives_cancelled_probe_and_fresh_pass_admission() {
        let mut probe = BlockedAdmission::new();
        let policy = parking_lot::Mutex::new(PolicyEngine::new(PolicyConfig {
            initial_mode: ActiveMode::Enforce,
            ..probe.config.policy.clone()
        }));
        let tick = |probe: &mut BlockedAdmission, now| {
            let platform: Arc<dyn Platform> = probe.platform.clone();
            probe.tier.tick_with_policy(
                now,
                &probe.config,
                &platform,
                &eligible(mount_at(PressureLevel::Red)),
                &probe.logger.handle,
                &policy,
            );
        };
        let started = probe.started;
        tick(&mut probe, started + Duration::from_millis(500));
        let stop = Arc::clone(&probe.tier.stop);
        let worker = probe.tier.probe.as_ref().unwrap().worker.thread().id();
        {
            let mut engine = policy.lock();
            assert!(engine.demote());
            assert!(stop.load(Ordering::Acquire));
            assert!(engine.promote());
            drop(engine);
        }
        tick(&mut probe, started + Duration::from_secs(1));
        assert!(stop.load(Ordering::Acquire));
        assert_eq!(
            probe.tier.probe.as_ref().unwrap().worker.thread().id(),
            worker
        );
        probe.finish_probe();
        tick(&mut probe, started + Duration::from_secs(2));
        assert!(probe.tier.probe.is_none());
        assert!(
            probe.tier.last_run.is_empty(),
            "revoked evidence was discarded"
        );
        assert!(stop.load(Ordering::Acquire));

        let retry = started + PROBE_INTERVAL + Duration::from_secs(3);
        tick(&mut probe, retry);
        assert!(Arc::ptr_eq(&stop, &probe.tier.stop));
        assert!(!stop.load(Ordering::Acquire));
        probe.finish_probe();
        tick(&mut probe, retry + Duration::from_secs(1));
        assert!(probe.tier.started_since(&probe.base, retry));
        assert!(Arc::ptr_eq(&stop, &probe.tier.stop));
        assert_eq!(probe.platform.fs_probes.load(Ordering::Relaxed), 2);
        assert!(policy.lock().demote());
        assert!(
            stop.load(Ordering::Acquire),
            "fresh probe and pass resets must keep the live policy binding",
        );
    }

    #[test]
    fn reload_revokes_a_blocked_pass_before_execute_and_retains_its_worker_slot() {
        for change in [
            "bases",
            "excluded",
            "protected",
            "binary",
            "idle",
            "dry_run",
            "disabled",
            "kill_switch",
            "pressure",
            "behavior",
        ] {
            let mut pass = PausedPass::new(PressureLevel::Red);
            let original = pass.config.clone();
            let mut changed = original.clone();
            let protected = pass.root.join("rch/clean/tree");
            match change {
                "bases" => changed.scanner.rch_staging_bases = vec![pass.root.join("other")],
                "excluded" => changed.scanner.excluded_paths.push(protected),
                "protected" => changed
                    .scanner
                    .protected_paths
                    .push(protected.display().to_string()),
                "binary" => changed.scanner.rch_binary = Some(PathBuf::from("/usr/bin/false")),
                "idle" => changed.scanner.min_file_age_minutes += 1,
                "dry_run" => changed.scanner.dry_run = true,
                "disabled" => changed.scanner.rch_staging_bases.clear(),
                "kill_switch" => changed.policy.kill_switch = true,
                "pressure" => changed.pressure.green_min_free_pct += 1.0,
                "behavior" => {
                    changed.behavior.preset = crate::daemon::policy::BehaviorPreset::Custom;
                    changed.behavior.cells.insert(
                        "normal_red".to_string(),
                        crate::daemon::policy::BehaviorCellConfig {
                            scan: crate::daemon::policy::ScanAggressiveness::Normal,
                            cleanup: crate::daemon::policy::CleanupAction::IdentifyOnly,
                            ballast: crate::daemon::policy::BallastAction::None,
                            notify: crate::daemon::policy::NotificationPriority::Low,
                        },
                    );
                }
                _ => unreachable!(),
            }
            let old_stop = Arc::clone(&pass.tier.stop);
            pass.tier.update_config(&changed);
            assert!(old_stop.load(Ordering::Acquire), "{change}");
            assert!(pass.tier.running.load(Ordering::Acquire), "{change}");

            // Even restoring the old settings and advancing past all
            // cooldowns cannot revive or replace the blocked worker.
            pass.tick(
                &original,
                &mount_at(PressureLevel::Red),
                ActiveMode::Enforce,
            );
            assert!(Arc::ptr_eq(&old_stop, &pass.tier.stop), "{change}");
            assert!(old_stop.load(Ordering::Acquire), "{change}");
            assert!(pass.tier.running.load(Ordering::Acquire), "{change}");
            let calls = pass.finish();
            assert_eq!(calls.len(), 2, "{change}: {calls:?}");
            assert!(
                calls.iter().all(|call| !call.contains("--execute")),
                "{change}"
            );
        }
    }

    #[test]
    fn tick_also_revokes_changed_scope_before_its_running_shortcut() {
        let mut pass = PausedPass::new(PressureLevel::Red);
        let mut changed = pass.config.clone();
        changed.scanner.excluded_paths.push(pass.root.join("rch"));
        pass.tick(&changed, &mount_at(PressureLevel::Red), ActiveMode::Enforce);
        assert!(pass.tier.stop.load(Ordering::Acquire));
        assert_eq!(pass.tier.stop_reason(), Some("config_changed"));
        let calls = pass.finish();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(calls.iter().all(|call| !call.contains("--execute")));
    }

    #[test]
    fn pressure_recovery_or_a_missing_sample_revokes_before_execute() {
        for (admitted, recovered) in [
            (PressureLevel::Critical, Some(PressureLevel::Red)),
            (PressureLevel::Red, Some(PressureLevel::Orange)),
            (PressureLevel::Orange, Some(PressureLevel::Yellow)),
            (PressureLevel::Red, Some(PressureLevel::Green)),
            (PressureLevel::Red, None),
        ] {
            let mut pass = PausedPass::new(admitted);
            let config = pass.config.clone();
            let mut mounts = recovered.map_or_else(HashMap::new, mount_at);
            // Pressure elsewhere cannot renew this base's permission.
            mounts.insert(PathBuf::from("/unrelated"), (PressureLevel::Critical, 1.0));
            let old_stop = Arc::clone(&pass.tier.stop);
            pass.tick(&config, &mounts, ActiveMode::Enforce);
            assert!(
                old_stop.load(Ordering::Acquire),
                "{admitted:?} -> {recovered:?}"
            );
            assert_eq!(
                pass.tier.stop_reason(),
                Some(if recovered.is_some() {
                    "level_eased"
                } else {
                    "mount_absent"
                }),
                "{admitted:?} -> {recovered:?}"
            );
            assert!(pass.tier.running.load(Ordering::Acquire));

            // A bounce back to the old level does not restore authority to
            // this pass or free the blocked worker's slot.
            pass.tick(&config, &mount_at(admitted), ActiveMode::Enforce);
            assert!(Arc::ptr_eq(&old_stop, &pass.tier.stop));
            assert!(old_stop.load(Ordering::Acquire));
            let calls = pass.finish();
            assert_eq!(calls.len(), 2, "{admitted:?} -> {recovered:?}: {calls:?}");
            assert!(calls.iter().all(|call| !call.contains("--execute")));
        }
    }

    /// bd-ayby: a revoked pass's log line says why it stopped (the first
    /// reason wins) and how long the base ran.
    #[test]
    fn a_revoked_pass_logs_why_it_stopped_and_how_long_it_ran() {
        let mut pass = PausedPass::new(PressureLevel::Red);
        let config = pass.config.clone();
        let elsewhere =
            HashMap::from([(PathBuf::from("/unrelated"), (PressureLevel::Critical, 1.0))]);
        pass.tick(&config, &elsewhere, ActiveMode::Enforce);
        pass.tick(
            &config,
            &mount_at(PressureLevel::Green),
            ActiveMode::Enforce,
        );
        assert_eq!(
            pass.tier.stop_reason(),
            Some("mount_absent"),
            "first reason wins"
        );
        pass.release();
        pass.wait_for_exit();
        let log = pass.logger.read_log();
        let stopped = log.find("s; stopped: mount_absent").expect(&log);
        let ran = log[..stopped].rfind("; ran ").expect(&log);
        assert!(
            log[ran + "; ran ".len()..stopped]
                .bytes()
                .all(|byte| byte.is_ascii_digit()),
            "{log}"
        );
    }

    #[test]
    fn sole_pressured_mount_distinguishes_absent_sample_from_recovery() {
        for (sample, reason) in [
            (HashMap::new(), "mount_absent"),
            (mount_at(PressureLevel::Yellow), "level_eased"),
        ] {
            let mut pass = PausedPass::new(PressureLevel::Orange);
            let config = pass.config.clone();
            pass.tick(&config, &sample, ActiveMode::Enforce);
            assert!(pass.tier.stop.load(Ordering::Acquire));
            assert_eq!(pass.tier.stop_reason(), Some(reason));
            pass.tick(
                &config,
                &mount_at(PressureLevel::Orange),
                ActiveMode::Enforce,
            );
            assert_eq!(pass.tier.stop_reason(), Some(reason));
            pass.release();
            pass.wait_for_exit();
            assert!(
                pass.logger
                    .read_log()
                    .contains(&format!("stopped: {reason}"))
            );
            let commands = calls(&pass.root);
            assert_eq!(commands.len(), 2);
            assert!(commands.iter().all(|call| !call.contains("--execute")));
        }
    }

    #[test]
    fn filtered_mounts_stop_the_pass_with_the_original_gate_reason() {
        for (reason, pressure_elsewhere) in [
            ("mount_recovery", true),
            ("mount_dispatch_held", true),
            ("mount_compression_first", false),
        ] {
            let mut pass = PausedPass::new(PressureLevel::Orange);
            let config = pass.config.clone();
            let mut evidence = TierMounts::default();
            evidence.withheld.insert(PathBuf::from("/"), reason);
            if pressure_elsewhere {
                evidence
                    .eligible
                    .insert(PathBuf::from("/peer"), (PressureLevel::Critical, 1.0));
            }
            pass.observe(&config, &evidence, ActiveMode::Enforce);
            assert!(pass.tier.stop.load(Ordering::Acquire));
            pass.tick(
                &config,
                &mount_at(PressureLevel::Critical),
                ActiveMode::Enforce,
            );
            assert_eq!(pass.tier.stop_reason(), Some(reason));
            pass.release();
            pass.wait_for_exit();
            assert!(
                pass.logger
                    .read_log()
                    .contains(&format!("stopped: {reason}"))
            );
            assert!(
                calls(&pass.root)
                    .iter()
                    .all(|call| !call.contains("--execute"))
            );
        }
    }

    #[test]
    fn pass_line_names_wall_time_and_any_stop() {
        let line = |stopped, reason| {
            pass_line(
                "base=/b".to_string(),
                Duration::from_millis(61_900),
                stopped,
                reason,
            )
        };
        assert_eq!(line(false, None), "base=/b; ran 61s");
        assert_eq!(line(false, Some("config_changed")), "base=/b; ran 61s");
        assert_eq!(
            line(true, Some("level_eased")),
            "base=/b; ran 61s; stopped: level_eased"
        );
        assert_eq!(
            line(true, None),
            "base=/b; ran 61s; stopped: policy_or_recovery_hold"
        );
    }

    #[test]
    fn unchanged_scope_and_sustained_or_worsening_pressure_still_execute() {
        for (admitted, current) in [
            (PressureLevel::Red, PressureLevel::Red),
            (PressureLevel::Orange, PressureLevel::Critical),
        ] {
            let mut pass = PausedPass::new(admitted);
            let config = pass.config.clone();
            pass.tier.update_config(&config);
            pass.tick(&config, &mount_at(current), ActiveMode::Enforce);
            assert!(!pass.tier.stop.load(Ordering::Acquire));
            assert_eq!(pass.tier.stop_reason(), None);
            let calls = pass.finish();
            assert_eq!(calls.len(), 3, "{calls:?}");
            assert!(calls[2].ends_with("--project=clean --execute"), "{calls:?}");
            assert!(
                calls[2].contains(&format!(
                    "--older={}h",
                    min_idle_for(admitted).unwrap().as_secs() / 3600
                )),
                "the admitted conservative cutoff must be retained: {calls:?}"
            );
        }
    }

    #[test]
    fn leaving_enforce_revokes_an_existing_pass_before_execute() {
        for mode in [
            ActiveMode::Observe,
            ActiveMode::Canary,
            ActiveMode::FallbackSafe,
        ] {
            let mut pass = PausedPass::new(PressureLevel::Red);
            let config = pass.config.clone();
            pass.tick(&config, &mount_at(PressureLevel::Red), mode);
            assert!(pass.tier.stop.load(Ordering::Acquire), "{mode:?}");
            assert_eq!(pass.tier.stop_reason(), Some("not_enforcing"), "{mode:?}");
            let calls = pass.finish();
            assert_eq!(calls.len(), 2, "{mode:?}: {calls:?}");
            assert!(calls.iter().all(|call| !call.contains("--execute")));
        }
    }

    #[test]
    fn a_replacement_after_the_last_dry_run_never_receives_execute() {
        let pass = PausedPass::new(PressureLevel::Red);
        let old = pass.root.join("fake-rch");
        fs::rename(&old, pass.root.join("original-rch")).unwrap();
        let replacement = fake_rch(&pass.root);
        // Even a version-compatible replacement needs fresh admission.
        replacement
            .keeps_source_custody(&AtomicBool::new(false))
            .unwrap();
        let invocations = pass.finish();
        assert_eq!(invocations.len(), 2, "{invocations:?}");
        assert!(invocations.iter().all(|call| !call.contains("--execute")));
    }

    #[test]
    fn editing_the_admitted_program_invalidates_its_version_probe() {
        let (_dir, root) = scratch();
        let runner = fake_rch(&root);
        let stop = AtomicBool::new(false);
        runner.keeps_source_custody(&stop).unwrap();
        fs::write(&runner.binary, b"#!/bin/sh\nexit 0\n").unwrap();
        let err = runner
            .run(&[OsString::from("--version")], &stop)
            .unwrap_err();
        assert!(err.contains("changed after admission"), "{err}");
    }

    #[test]
    fn an_already_stopped_runner_never_attempts_to_start_a_command() {
        let (_temp, root) = scratch();
        let mut runner = fake_rch(&root);
        let stop = AtomicBool::new(true);
        let args = [OsString::from("--execute")];
        let error = runner.run(&args, &stop).unwrap_err();
        assert!(error.contains("stopped"), "{error}");
        assert!(!root.join("calls.log").exists());

        // A stopped pass must not even try to resolve/launch an executable.
        // This also detects the old spawn-then-kill behavior deterministically,
        // regardless of whether a valid child ran before it was killed.
        runner.binary = root.join("no-such-rch");
        let error = runner.run(&args, &stop).unwrap_err();
        assert!(error.contains("stopped"), "{error}");
    }

    #[test]
    fn only_root_or_the_daemon_user_may_own_what_it_runs_and_nobody_else_may_write_it() {
        assert!(trusted_owner_and_mode(0, 0o755, 1000));
        assert!(trusted_owner_and_mode(1000, 0o700, 1000));
        assert!(trusted_owner_and_mode(0, 0o1755, 0));
        assert!(!trusted_owner_and_mode(1001, 0o755, 1000), "another user");
        assert!(
            !trusted_owner_and_mode(1001, 0o755, 0),
            "another user, root daemon"
        );
        assert!(!trusted_owner_and_mode(0, 0o775, 1000), "group-writable");
        assert!(!trusted_owner_and_mode(0, 0o757, 1000), "world-writable");
        assert!(
            !trusted_owner_and_mode(0, 0o1777, 0),
            "a sticky /tmp is still writable"
        );

        let euid = nix::unistd::geteuid().as_raw();
        assert!(trusted_binary(Path::new("/bin/sh"), euid).is_ok());
        // A script under /tmp, which anyone can write to, is never run.
        let (_temp, root) = scratch();
        let runner = fake_rch(&root);
        let refused = trusted_binary(&runner.binary, euid).unwrap_err();
        assert!(refused.contains("mode"), "{refused}");
        // Nor is a file that is not executable.
        assert!(trusted_binary(Path::new("/etc/hosts"), euid).is_err());
    }

    #[test]
    fn only_a_successful_envelope_with_data_parses() {
        let ok = plan(&[(Path::new("/data/tmp/rch/p/t"), 5, 80, "prune")]);
        let parsed: Plan = parse(ok.as_bytes()).unwrap();
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.entries[0].prunes());
        assert_eq!(parsed.entries[0].project(), Some(OsStr::new("p")));

        let outcome: Outcome = parse(
            envelope(&json!({"removed_count": 2, "removed_bytes": 9, "failed": ["/x"]})).as_bytes(),
        )
        .unwrap();
        assert_eq!(
            outcome,
            Outcome {
                removed_count: 2,
                removed_bytes: 9,
                failed: vec!["/x".to_string()],
                removed: None,
            }
        );

        let failed = json!({"success": false, "error": {"code": "E1"}}).to_string();
        assert!(parse::<Plan>(failed.as_bytes()).unwrap_err().contains("E1"));
        assert!(parse::<Plan>(br#"{"success": true}"#).is_err());
        assert!(parse::<Plan>(b"Dry run over 1 base(s)").is_err());
    }

    #[test]
    fn replaced_staging_trees_cannot_inherit_an_old_safety_check() {
        for split in [false, true] {
            let mut pass = PausedPass::with_split(PressureLevel::Red, split);
            let path = pass.root.join("rch/clean/tree");
            let original = identity_for_path(&path, false).unwrap();
            fs::rename(&path, pass.root.join("original-tree")).unwrap();
            tree(&path);
            fs::write(path.join("repo/.sbh-protect"), "replacement is protected").unwrap();
            assert_ne!(identity_for_path(&path, false).unwrap(), original);

            pass.release();
            pass.wait_for_exit();
            assert!(!pass.tier.running.load(Ordering::Acquire));
            let log = pass.logger.read_log();
            let expected = if split {
                "tree_changed"
            } else {
                "project_changed"
            };
            assert!(log.contains(expected), "{log}");
            let calls = pass.finish();
            assert!(
                calls.iter().all(|call| !call.contains("--execute")),
                "{calls:?}"
            );
        }
    }

    #[test]
    fn a_retargeted_project_alias_cannot_reuse_its_resolved_path_check() {
        for split in [false, true] {
            let mut pass = PausedPass::with_split(PressureLevel::Red, split);
            let project = pass.root.join("rch/clean");
            let moved = pass.root.join("moved-project");
            let original = identity_for_path(&project.join("tree"), false).unwrap();
            fs::rename(&project, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &project).unwrap();
            assert_eq!(
                identity_for_path(&project.join("tree"), false).unwrap(),
                original
            );

            pass.release();
            pass.wait_for_exit();
            assert!(!pass.tier.running.load(Ordering::Acquire));
            let log = pass.logger.read_log();
            let expected = if split {
                "tree_changed"
            } else {
                "project_changed"
            };
            assert!(log.contains(expected), "{log}");
            let calls = pass.finish();
            assert!(
                calls.iter().all(|call| !call.contains("--execute")),
                "{calls:?}"
            );
        }
    }

    #[test]
    fn a_new_marker_on_the_same_tree_revokes_a_paused_prune() {
        for split in [false, true] {
            let mut pass = PausedPass::with_split(PressureLevel::Red, split);
            let path = pass.root.join("rch/clean/tree");
            let original = identity_for_path(&path, false).unwrap();
            // This changes a deeper directory, leaving the tree and project
            // entries unchanged. A generation check alone is insufficient.
            fs::write(
                path.join("repo/src/.sbh-protect"),
                "new operator protection",
            )
            .unwrap();
            assert_eq!(identity_for_path(&path, false).unwrap(), original);

            pass.release();
            pass.wait_for_exit();
            assert!(!pass.tier.running.load(Ordering::Acquire));
            let log = pass.logger.read_log();
            assert!(log.contains("protected="), "{log}");
            let calls = pass.finish();
            assert!(
                calls.iter().all(|call| !call.contains("--execute")),
                "{calls:?}"
            );
        }
    }

    #[test]
    fn newly_arrived_old_trees_cannot_expand_an_approved_plan() {
        for split in [false, true] {
            let mut pass = PausedPass::with_split(PressureLevel::Red, split);
            let inventory = if split {
                pass.root.join("rch/clean/tree")
            } else {
                pass.root.join("rch/clean")
            };
            let modified = fs::metadata(&inventory).unwrap().modified().unwrap();
            let incoming = pass.root.join("incoming-old-tree");
            tree(&incoming);
            fs::write(
                incoming.join("repo/.sbh-protect"),
                "not in the approved plan",
            )
            .unwrap();
            let old = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
            for entry in [
                incoming.clone(),
                incoming.join("repo"),
                incoming.join("repo/.sbh-protect"),
                incoming.join("repo/src"),
                incoming.join("repo/src/lib.rs"),
            ] {
                fs::File::open(entry).unwrap().set_modified(old).unwrap();
            }
            fs::rename(&incoming, inventory.join("arrived-after-dry-run")).unwrap();
            // A restored mtime is not evidence that the listing stayed the
            // same; the native change timestamp must still revoke it.
            fs::File::open(&inventory)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(modified))
                .unwrap();

            pass.release();
            pass.wait_for_exit();
            assert!(!pass.tier.running.load(Ordering::Acquire));
            let log = pass.logger.read_log();
            let expected = if split {
                "tree_changed"
            } else {
                "project_changed"
            };
            assert!(log.contains(expected), "{log}");
            let calls = pass.finish();
            assert!(
                calls.iter().all(|call| !call.contains("--execute")),
                "{calls:?}"
            );
        }
    }

    #[test]
    fn a_listed_foreign_base_cannot_expand_the_admitted_pruning_scope() {
        let (_temp, root) = scratch();
        let base = root.join("rch");
        let own = base.join("shared/tree");
        let outside = root.join("other-base/shared/tree");
        tree(&own);
        tree(&outside);
        let runner = fake_rch(&root);
        let expanded = plan(&[
            (own.as_path(), 4096, 100, "prune"),
            (outside.as_path(), 8192, 100, "prune"),
        ]);
        fs::write(root.join("plan.json"), &expanded).unwrap();
        fs::write(root.join("plan-shared.json"), &expanded).unwrap();
        fs::write(
            root.join("plan-shared.tree.json"),
            plan(&[(own.join("repo").as_path(), 4096, 100, "prune")]),
        )
        .unwrap();
        fs::write(
            root.join("outcome-shared.tree.json"),
            envelope(&json!({"removed_count": 1, "removed_bytes": 4096})),
        )
        .unwrap();
        fs::write(
            root.join("outcome-shared.json"),
            envelope(&json!({"removed_count": 2, "removed_bytes": 12288})),
        )
        .unwrap();

        let report = run_base(
            &base,
            identity_for_path(&base, true).unwrap(),
            Duration::from_hours(48),
            &Config::default(),
            &MockPlatform::healthy(),
            &runner,
            &AtomicBool::new(false),
        );
        assert_eq!(report.error, None);
        assert_eq!(report.removed_count, 1);
        assert_eq!(report.projects, 0);
        assert_eq!(report.split_projects, 1);
        assert_eq!(report.left.get("other_base"), Some(&1));
        assert_eq!(report.trees_kept.get("other_base"), Some(&1));
        let executions: Vec<_> = calls(&root)
            .into_iter()
            .filter(|call| call.contains("--execute"))
            .collect();
        assert_eq!(
            executions,
            [format!(
                "--json cache clean --older=48h --base={} --project=tree --execute",
                base.join("shared").display()
            )]
        );
    }

    #[test]
    fn a_stable_base_alias_can_prune_a_canonical_tree_individually() {
        let (_temp, root) = scratch();
        let actual_base = root.join("rch");
        let alias_base = root.join("rch-alias");
        let idle = actual_base.join("shared/idle");
        let protected = actual_base.join("shared/protected");
        tree(&idle);
        tree(&protected);
        fs::write(protected.join(MARKER_FILENAME), "").unwrap();
        std::os::unix::fs::symlink(&actual_base, &alias_base).unwrap();
        let runner = fake_rch(&root);
        let planned = plan(&[
            (idle.as_path(), 4096, 100, "prune"),
            (protected.as_path(), 8192, 100, "prune"),
        ]);
        fs::write(root.join("plan.json"), &planned).unwrap();
        fs::write(root.join("plan-shared.json"), &planned).unwrap();
        fs::write(
            root.join("plan-shared.idle.json"),
            plan(&[(idle.join("repo").as_path(), 4096, 100, "prune")]),
        )
        .unwrap();
        fs::write(
            root.join("outcome-shared.idle.json"),
            envelope(&json!({"removed_count": 1, "removed_bytes": 4096})),
        )
        .unwrap();

        let report = run_base(
            &alias_base,
            identity_for_path(&alias_base, true).unwrap(),
            Duration::from_hours(48),
            &Config::default(),
            &MockPlatform::healthy(),
            &runner,
            &AtomicBool::new(false),
        );
        assert_eq!(report.error, None);
        assert_eq!(report.removed_count, 1);
        assert_eq!(report.split_projects, 1);
        assert_eq!(report.trees_kept.get("protected"), Some(&1));
        assert!(!report.trees_kept.contains_key("other_base"));
        assert_eq!(
            calls(&root)
                .iter()
                .filter(|call| call.contains("--execute"))
                .count(),
            1
        );
    }

    /// An actual bind alias, not a mocked identity: both roots keep the same
    /// dev/inode while only the execution spelling gains a protected ancestor.
    #[cfg(target_os = "linux")]
    fn run_bind_alias_fixture() {
        let (dir, root) = scratch();
        // Retain native fixture contents. The child's private mount vanishes
        // when its namespace exits, without cleanup crossing a bind mount.
        let _retained = dir.keep();
        let original = root.join("original");
        let mirrored = root.join("protected/mirror");
        let alias = root.join("rch-alias");
        let idle = original.join("clean/tree");
        let protected = original.join("clean/protected");
        tree(&idle);
        tree(&protected);
        fs::write(protected.join(MARKER_FILENAME), "hold sibling").unwrap();
        fs::create_dir_all(&mirrored).unwrap();
        fs::write(
            root.join("protected/.sbh-protect"),
            "hold alternate ancestry",
        )
        .unwrap();
        let mounted = Command::new("mount")
            .arg("--bind")
            .arg(&original)
            .arg(&mirrored)
            .output()
            .unwrap();
        assert!(mounted.status.success(), "{mounted:?}");
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let original_id = identity_for_path(&alias, true).unwrap();
        assert_eq!(original_id, identity_for_path(&mirrored, true).unwrap());
        let runner = fake_rch(&root);
        let planned = plan(&[
            (idle.as_path(), 4096, 100, "prune"),
            (protected.as_path(), 4096, 100, "prune"),
            (alias.join("clean/tree").as_path(), 4096, 100, "prune"),
            (alias.join("clean/protected").as_path(), 4096, 100, "prune"),
        ]);
        fs::write(root.join("plan.json"), &planned).unwrap();
        fs::write(root.join("plan-clean.json"), &planned).unwrap();
        fs::write(
            root.join("plan-clean.tree.json"),
            plan(&[(idle.join("repo").as_path(), 4096, 100, "prune")]),
        )
        .unwrap();
        fs::write(
            root.join("outcome-clean.tree.json"),
            envelope(&json!({"removed_count": 1, "removed_bytes": 4096, "failed": []})),
        )
        .unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let platform = PausedPlatform::references(entered_tx, resume_rx);
        let worker_base = alias.clone();
        let worker = std::thread::spawn(move || {
            run_base(
                &worker_base,
                original_id,
                Duration::from_hours(48),
                &Config::default(),
                &platform,
                &runner,
                &AtomicBool::new(false),
            )
        });
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("split reference check must be reached");
        assert_eq!(calls(&root).len(), 3);
        fs::rename(&alias, root.join("previous-alias")).unwrap();
        std::os::unix::fs::symlink(&mirrored, &alias).unwrap();
        assert_eq!(identity_for_path(&alias, true).unwrap(), original_id);
        assert_eq!(fs::canonicalize(&idle).unwrap(), idle);
        assert_ne!(fs::canonicalize(alias.join("clean/tree")).unwrap(), idle);
        resume_tx.send(()).unwrap();
        let report = worker.join().unwrap();
        assert_eq!(
            report.removed_count,
            0,
            "{report:?}, retained={}",
            root.display()
        );
        assert!(
            calls(&root).iter().all(|call| !call.contains("--execute")),
            "{report:?}, retained={}",
            root.display()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux user/mount namespaces and util-linux unshare/mount"]
    fn a_canonical_split_plan_cannot_hide_a_retargeted_bind_alias() {
        const PARENT_NAMESPACE: &str = "SBH_RCH_BIND_PARENT_MOUNT_NAMESPACE";
        let current = fs::read_link("/proc/self/ns/mnt").unwrap();
        if let Some(parent) = std::env::var_os(PARENT_NAMESPACE) {
            assert_ne!(
                current,
                Path::new(&parent),
                "refuse mounts in the caller namespace"
            );
            for line in fs::read_to_string("/proc/self/mountinfo").unwrap().lines() {
                assert!(
                    !line
                        .split_whitespace()
                        .skip(6)
                        .take_while(|field| *field != "-")
                        .any(|field| field.starts_with("shared:") || field.starts_with("master:")),
                    "fixture requires private mount propagation: {line}"
                );
            }
            run_bind_alias_fixture();
            return;
        }
        let test_name = "daemon::rch_staging::tests::a_canonical_split_plan_cannot_hide_a_retargeted_bind_alias";
        let output = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--mount",
                "--propagation",
                "private",
                "--",
            ])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--ignored", "--test-threads=1"])
            .env(PARENT_NAMESPACE, &current)
            .output()
            .expect("native RCH proof requires unshare");
        assert_eq!(fs::read_link("/proc/self/ns/mnt").unwrap(), current);
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
            "the native child must execute exactly one test: {output:?}"
        );
    }

    #[test]
    fn journal_uses_execute_paths_even_when_the_plan_had_the_same_count() {
        let mut pass = PausedPass::new(PressureLevel::Red);
        // Both dry runs have returned clean/tree. The fake executor now
        // reports a different removal, as can happen at the age boundary.
        let removed = pass.root.join("rch/clean/aged-in");
        fs::write(
            pass.root.join("outcome-clean.json"),
            envelope(&json!({
                "removed_count": 1,
                "removed_bytes": 512,
                "removed": [{"path": removed, "size_bytes": 512}],
            })),
        )
        .unwrap();
        pass.release();
        pass.wait_for_exit();
        let log = pass.logger.read_log();
        assert!(log.contains("removed_path="), "{log}");
        assert!(log.contains("clean/aged-in"), "{log}");
        assert!(log.contains("size_bytes=512"), "{log}");
        assert!(!log.contains("clean/tree"), "{log}");
        assert!(!log.contains("plan_path="), "{log}");
    }

    #[test]
    fn no_execution_details_or_contradictory_details_only_label_the_plan() {
        let fresh: Plan = parse(
            plan(&[
                (Path::new("/base/project/idle"), 5, 80, "prune"),
                (Path::new("/base/project/recent"), 6, 47, "keep_recent"),
            ])
            .as_bytes(),
        )
        .unwrap();
        for details in [
            json!(null),
            json!(["/base/project/failed"]),
            json!(["/base/project/a", "/base/project/b"]),
            json!([{"path": "/base/project/a", "size_bytes": 8}]),
            json!([{"unknown": true}]),
        ] {
            let outcome: Outcome = parse(
                envelope(&json!({
                    "removed_count": 1,
                    "removed_bytes": 5,
                    "failed": ["/base/project/failed"],
                    "removed_paths": details,
                }))
                .as_bytes(),
            )
            .unwrap();
            let mut report = BaseReport::default();
            report.record_execution(OsStr::new("project"), &fresh, &outcome);
            let line = report.summary(
                Path::new("/base"),
                PressureLevel::Red,
                Duration::from_hours(48),
            );
            assert!(line.contains("removals_without_paths=1"), "{line}");
            assert!(
                line.contains("removed_count=1 plan_path=\"/base/project/idle\""),
                "{line}"
            );
            assert!(!line.contains("removed_path="), "{line}");
            assert!(!line.contains("/recent"), "{line}");
            assert_eq!(report.failed_trees, 1);
        }
    }

    #[test]
    fn audit_escapes_names_and_bounds_the_whole_pass_by_names_and_bytes() {
        let mut audit = TreeAudit::default();
        let plan = Plan { entries: vec![] };
        let names: Vec<_> = (0..=MAX_AUDIT_PATHS)
            .map(|index| format!("/p/t{index}\n\x1b[31m"))
            .collect();
        let mut outcome = Outcome {
            removed_count: names.len() as u64,
            removed_bytes: 800,
            removed: Some(json!(names)),
            ..Outcome::default()
        };
        audit.record(OsStr::new("bad\nname"), &plan, &outcome);
        audit.record(OsStr::new("again"), &plan, &outcome);
        let mut line = String::new();
        audit.append_summary(&mut line);
        assert_eq!(line.matches("removed_path=").count(), MAX_AUDIT_PATHS);
        assert_eq!(audit.omitted_removed, MAX_AUDIT_PATHS + 2);
        assert!(line.contains("omitted_removed_paths="));
        assert!(!line.chars().any(char::is_control));

        let mut audit = TreeAudit::default();
        outcome.removed_count = 2;
        outcome.removed = Some(json!([
            format!("/p/{}", "\n".repeat(MAX_AUDIT_BYTES / 2)),
            "/p/ok"
        ]));
        audit.record(OsStr::new("p"), &plan, &outcome);
        assert_eq!(audit.omitted_removed, 1);
        assert_eq!(audit.names, 1);
        assert!(audit.detail.contains("/p/ok"));
        assert!(audit.detail.len() <= MAX_AUDIT_BYTES);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_pass_prunes_only_projects_whose_every_tree_passes_sbhs_checks() {
        let (_temp, root) = scratch();
        let base = root.join("rch");
        let min_idle = Duration::from_hours(48);
        let tree_of = |project: &str| base.join(project).join("projects");
        let names = [
            "clean", "deep", "above", "guarded", "excluded", "busy", "near", "fresh",
        ];
        for name in names {
            tree(&tree_of(name));
        }
        // A marker copied deep inside the tree, one on the project directory,
        // a protected path, an excluded path and an open file.
        fs::write(tree_of("deep").join("repo/src/.sbh-protect"), "").unwrap();
        fs::write(base.join("above/.sbh-protect"), "").unwrap();
        // `near` holds a second tree that rch keeps as recent now but would
        // prune within the margin, and it carries a marker.
        let near_second = base.join("near/second");
        tree(&near_second);
        fs::write(near_second.join(".sbh-protect"), "").unwrap();

        let mut config = Config::default();
        config.scanner.protected_paths = vec![base.join("guarded").display().to_string()];
        // Added to the default exclusions, which name `/` and must not keep
        // the rest.
        config.scanner.excluded_paths.push(base.join("excluded"));
        let platform = MockPlatform::healthy().with_open_file(OpenFile {
            pid: 4242,
            path: tree_of("busy").join("repo/src/lib.rs"),
            fd: Some(3),
            kind: OpenFileKind::Regular,
            mode: OpenFileMode::Read,
        });

        let runner = fake_rch(&root);
        let trees: Vec<PathBuf> = names.iter().map(|name| tree_of(name)).collect();
        let everything: Vec<(&Path, u64, u64, &str)> = trees
            .iter()
            .map(|path| (path.as_path(), 1 << 30, 100, "prune"))
            .collect();
        fs::write(root.join("plan.json"), plan(&everything)).unwrap();
        for (name, path) in names.iter().zip(&trees) {
            let own = match *name {
                "near" => plan(&[
                    (path.as_path(), 1 << 30, 100, "prune"),
                    (near_second.as_path(), 1 << 20, 47, "keep_recent"),
                ]),
                // Touched again since the first dry run.
                "fresh" => plan(&[(path.as_path(), 1 << 30, 0, "keep_recent")]),
                _ => plan(&[(path.as_path(), 1 << 30, 100, "prune")]),
            };
            fs::write(root.join(format!("plan-{name}.json")), own).unwrap();
        }
        fs::write(
            root.join("outcome-clean.json"),
            envelope(&json!({"removed_count": 1, "removed_bytes": 1u64 << 30, "failed": []})),
        )
        .unwrap();
        // A refused project falls back to tree-by-tree runs, which name each
        // tree ("projects") as the project: they list nothing here.
        fs::write(root.join("plan-projects.json"), plan(&[])).unwrap();

        let report = run_base(
            &base,
            identity_for_path(&base, true).unwrap(),
            min_idle,
            &config,
            &platform,
            &runner,
            &AtomicBool::new(false),
        );
        let summary = report.summary(&base, PressureLevel::Red, min_idle);
        assert_eq!(report.error, None, "{summary}");
        assert_eq!(report.trees, names.len());
        assert_eq!(report.prunable, names.len());
        assert_eq!(report.projects, 1, "{summary}");
        assert_eq!(report.removed_count, 1);
        assert_eq!(report.removed_bytes, 1 << 30);
        assert!(summary.contains("removals_without_paths=1"), "{summary}");
        assert!(
            summary.contains(&format!("plan_path=\"{}\"", tree_of("clean").display())),
            "{summary}"
        );
        assert!(!summary.contains("removed_path="), "{summary}");
        let left: Vec<(&str, usize)> = report.left.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(
            left,
            [
                ("excluded", 1),
                ("in_use", 1),
                ("now_recent", 1),
                ("protected", 4),
            ],
            "{summary}"
        );

        let calls = calls(&root);
        assert_eq!(
            calls[0],
            format!("--json cache clean --older=48h --base={}", base.display())
        );
        let executed: Vec<&String> = calls.iter().filter(|c| c.contains("--execute")).collect();
        assert_eq!(executed.len(), 1, "{calls:#?}");
        assert!(
            executed[0].ends_with("--project=clean --execute"),
            "{executed:?}"
        );
        // Nothing sbh checked was touched: rch, not sbh, removes the trees.
        for name in names {
            assert!(tree_of(name).join("repo/src/lib.rs").exists(), "{name}");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_refused_tree_no_longer_keeps_its_idle_siblings() {
        // bd-rizv: rch files every off-root build under one project id. A
        // marker committed inside one copy of a repo kept them all.
        let (_temp, root) = scratch();
        let base = root.join("rch");
        let min_idle = Duration::from_hours(24);
        let offroot = base.join("offroot");
        let names = ["aa11", "bb22", "cc33", "dd44"];
        for name in names {
            tree(&offroot.join(name));
        }
        // A fixture marker deep in one copy; a live file in another.
        let fixture = offroot.join("bb22/repo/tests/fixtures/x");
        fs::create_dir_all(&fixture).unwrap();
        fs::write(fixture.join(".sbh-protect"), "").unwrap();
        let platform = MockPlatform::healthy().with_open_file(OpenFile {
            pid: 4242,
            path: offroot.join("cc33/repo/src/lib.rs"),
            fd: Some(3),
            kind: OpenFileKind::Regular,
            mode: OpenFileMode::Read,
        });
        let runner = fake_rch(&root);
        let trees: Vec<PathBuf> = names.iter().map(|name| offroot.join(name)).collect();
        let listed: Vec<(&Path, u64, u64, &str)> = trees
            .iter()
            .map(|path| (path.as_path(), 1 << 30, 40, "prune"))
            .collect();
        fs::write(root.join("plan.json"), plan(&listed)).unwrap();
        fs::write(root.join("plan-offroot.json"), plan(&listed)).unwrap();
        for (name, path) in names.iter().zip(&trees) {
            let repo = path.join("repo");
            let own = if *name == "dd44" {
                // Something under this tree is recent: not a whole-tree prune.
                plan(&[
                    (repo.as_path(), 1 << 30, 40, "prune"),
                    (path.join("x").as_path(), 1, 0, "keep_recent"),
                ])
            } else {
                plan(&[(repo.as_path(), 1 << 30, 40, "prune")])
            };
            fs::write(root.join(format!("plan-offroot.{name}.json")), own).unwrap();
            fs::write(
                root.join(format!("outcome-offroot.{name}.json")),
                envelope(&json!({"removed_count": 1, "removed_bytes": 1u64 << 30, "failed": []})),
            )
            .unwrap();
        }

        let report = run_base(
            &base,
            identity_for_path(&base, true).unwrap(),
            min_idle,
            &Config::default(),
            &platform,
            &runner,
            &AtomicBool::new(false),
        );
        let summary = report.summary(&base, PressureLevel::Critical, min_idle);
        assert_eq!(report.error, None, "{summary}");
        assert_eq!(report.removed_count, 1, "{summary}");
        assert_eq!(report.split_projects, 1, "{summary}");
        assert!(
            summary.contains("project=\"offroot\" removed_count=1 plan_path="),
            "{summary}"
        );
        assert!(summary.contains("offroot/aa11/repo"), "{summary}");
        assert!(!summary.contains("offroot/bb22"), "{summary}");
        let left: Vec<(&str, usize)> = report.left.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(left, [("protected", 1)], "{summary}");
        let kept: Vec<(&str, usize)> = report.trees_kept.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(
            kept,
            [("in_use", 1), ("protected", 1), ("tree_not_idle", 1)],
            "{summary}"
        );
        assert!(
            summary.contains("pruned tree by tree in 1 project(s)"),
            "{summary}"
        );

        let calls = calls(&root);
        let executed: Vec<&String> = calls.iter().filter(|c| c.contains("--execute")).collect();
        assert_eq!(executed.len(), 1, "{calls:#?}");
        assert_eq!(
            *executed[0],
            format!(
                "--json cache clean --older=24h --base={} --project=aa11 --execute",
                offroot.display()
            )
        );
        // The whole project was never handed to rch, and the marked copy was
        // never even dry-run on its own.
        assert!(
            !calls
                .iter()
                .any(|c| c.contains("--project=offroot --execute"))
        );
        assert!(
            !calls.iter().any(|c| c.contains("--project=bb22")),
            "{calls:#?}"
        );
        for name in names {
            assert!(
                offroot.join(name).join("repo/src/lib.rs").exists(),
                "{name}"
            );
        }
    }

    #[test]
    fn a_failed_or_unreadable_dry_run_prunes_nothing() {
        let (_temp, root) = scratch();
        let base = root.join("rch");
        tree(&base.join("p/t"));
        let runner = fake_rch(&root);
        let run = |runner: &RchRunner| {
            run_base(
                &base,
                identity_for_path(&base, true).unwrap(),
                Duration::from_hours(24),
                &Config::default(),
                &MockPlatform::healthy(),
                runner,
                &AtomicBool::new(false),
            )
        };

        // No plan.json: the stand-in exits non-zero.
        let report = run(&runner);
        assert!(
            report.error.as_deref().unwrap().contains("exited"),
            "{report:?}"
        );
        assert_eq!(report.projects, 0);

        fs::write(
            root.join("plan.json"),
            json!({"success": false, "error": "config"}).to_string(),
        )
        .unwrap();
        let report = run(&runner);
        assert!(
            report.error.as_deref().unwrap().contains("failure"),
            "{report:?}"
        );

        // The project's own dry run fails: it is left, nothing is executed.
        let tree_path = base.join("p/t");
        fs::write(
            root.join("plan.json"),
            plan(&[(tree_path.as_path(), 10, 100, "prune")]),
        )
        .unwrap();
        let report = run(&runner);
        assert_eq!(report.left.get("rch_failed"), Some(&1), "{report:?}");
        assert!(calls(&root).iter().all(|call| !call.contains("--execute")));
    }

    #[test]
    fn a_pipe_poll_yields_after_bounded_reads_even_when_interrupted() {
        struct AlwaysReady {
            reads: usize,
            interrupted: bool,
        }

        impl Read for AlwaysReady {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                assert!(
                    self.reads <= PIPE_READS_PER_POLL,
                    "one pipe must yield before starving its peer and cancellation"
                );
                if self.interrupted {
                    return Err(std::io::Error::from(ErrorKind::Interrupted));
                }
                buffer.fill(b'x');
                Ok(buffer.len())
            }
        }

        for interrupted in [false, true] {
            let mut pipe = AlwaysReady {
                reads: 0,
                interrupted,
            };
            let mut capture = PipeCapture::default();
            assert_eq!(capture.drain_ready(&mut pipe).unwrap(), !interrupted);
            assert_eq!(pipe.reads, PIPE_READS_PER_POLL);
            assert!(!capture.eof);
            assert!(!capture.truncated);

            let mut peer = PipeCapture::default();
            assert!(peer.drain_ready(&mut &b"peer"[..]).unwrap());
            assert_eq!(peer.kept, b"peer");
            assert!(peer.eof);
        }
    }

    #[test]
    fn pipe_capture_distinguishes_pending_eof_and_failed_reads() {
        struct PendingThenData(u8);

        impl Read for PendingThenData {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let step = self.0;
                self.0 += 1;
                match step {
                    0 => Err(std::io::Error::from(ErrorKind::Interrupted)),
                    1 => Err(std::io::Error::from(ErrorKind::WouldBlock)),
                    2 => {
                        buffer[..5].copy_from_slice(b"ready");
                        Ok(5)
                    }
                    _ => Ok(0),
                }
            }
        }

        struct FailedRead;

        impl Read for FailedRead {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(ErrorKind::PermissionDenied))
            }
        }

        let mut pipe = PendingThenData(0);
        let mut capture = PipeCapture::default();
        assert!(!capture.drain_ready(&mut pipe).unwrap());
        assert!(!capture.eof);
        assert_eq!(capture.kept, [] as [u8; 0]);
        assert!(capture.drain_ready(&mut pipe).unwrap());
        assert!(capture.eof);
        assert_eq!(capture.kept, b"ready");
        let reads_at_eof = pipe.0;
        assert!(!capture.drain_ready(&mut pipe).unwrap());
        assert_eq!(pipe.0, reads_at_eof);

        let mut capture = PipeCapture::default();
        let mut failed = (&b"partial"[..]).chain(FailedRead);
        let error = capture.drain_ready(&mut failed).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(capture.kept, b"partial");
        assert!(
            !capture.eof,
            "a read failure cannot establish complete output"
        );
    }

    #[test]
    fn waiting_for_output_ends_when_it_arrives() {
        let (reader, mut writer) = std::io::pipe().unwrap();
        let (quiet, _held_open) = std::io::pipe().unwrap();
        std::io::Write::write_all(&mut writer, b"x").unwrap();
        for (stdout, stderr) in [
            (Some(&reader), Some(&quiet)),
            (Some(&quiet), Some(&reader)),
            (None, Some(&reader)),
        ] {
            let started = Instant::now();
            wait_for_output(stdout, stderr, Duration::from_mins(1));
            assert!(started.elapsed() < Duration::from_secs(30));
        }
        // Nothing to read, or no pipe left: the whole pause.
        for stdout in [Some(&quiet), None] {
            let started = Instant::now();
            wait_for_output(
                stdout,
                None::<&std::io::PipeReader>,
                Duration::from_millis(50),
            );
            assert!(started.elapsed() >= Duration::from_millis(50));
        }
    }

    #[test]
    fn pipe_capture_preserves_exact_output_limit() {
        for extra in [0, 1] {
            let size = u64::try_from(MAX_OUTPUT_BYTES + extra).unwrap();
            let mut source = std::io::repeat(b'x').take(size);
            let mut capture = PipeCapture::default();
            while !capture.eof {
                capture.drain_ready(&mut source).unwrap();
                assert!(capture.kept.len() <= MAX_OUTPUT_BYTES);
            }
            assert_eq!(capture.kept.len(), MAX_OUTPUT_BYTES);
            assert_eq!(capture.truncated, extra != 0);
            assert!(capture.kept.iter().all(|byte| *byte == b'x'));
        }
    }

    #[test]
    fn rch_drains_both_full_pipes_before_reporting_success_or_exit_failure() {
        let (_temp, root) = scratch();
        let runner = script_runner(
            &root,
            "#!/bin/sh\nhead -c 262144 /dev/zero\nhead -c 262144 /dev/zero >&2\nprintf 'done\\n'\n",
        );
        let out = runner.run(&[], &AtomicBool::new(false)).unwrap();
        assert_eq!(out.len(), 262_149);
        assert!(out[..262_144].iter().all(|byte| *byte == 0));
        assert_eq!(&out[262_144..], b"done\n");

        let runner = script_runner(
            &root,
            "#!/bin/sh\nhead -c 262144 /dev/zero\nhead -c 262144 /dev/zero >&2\nprintf '\\nexpected failure\\n' >&2\nexit 7\n",
        );
        let error = runner.run(&[], &AtomicBool::new(false)).unwrap_err();
        assert!(error.contains("exited"), "{error}");
        assert!(error.ends_with("expected failure"), "{error}");
    }

    /// Keep one inherited pipe open after the command exits. Releasing the
    /// descendant by a file also cleans up a failed assertion without signals
    /// or a long-lived background sleeper.
    struct HeldRchPipe {
        dir: PathBuf,
    }

    impl HeldRchPipe {
        fn new(dir: &Path, stream: &str) -> (RchRunner, Self) {
            let close_peer = match stream {
                "stdout" => "exec 2>/dev/null",
                "stderr" => "exec >/dev/null",
                _ => panic!("unsupported pipe {stream}"),
            };
            let script = format!(
                "#!/bin/sh\n\
                 (\n\
                   {close_peer}\n\
                   : > '{dir}/holding-pipe'\n\
                   count=1200\n\
                   while [ ! -f '{dir}/release-pipe' ] && [ \"$count\" -gt 0 ]; do\n\
                     sleep 0.05\n\
                     count=$((count - 1))\n\
                   done\n\
                   : > '{dir}/pipe-finished'\n\
                 ) &\n\
                 printf '%s\\n' \"$$\" > '{dir}/rch-pid'\n\
                 printf 'complete reply\\n'\n\
                 printf 'diagnostic\\n' >&2\n\
                 exit 0\n",
                dir = dir.display()
            );
            let mut runner = script_runner(dir, &script);
            runner.timeout = Duration::from_secs(30);
            (
                runner,
                Self {
                    dir: dir.to_path_buf(),
                },
            )
        }

        /// Observe exit without requiring a reap: the waitable leader pins
        /// the process-group ID while a descendant retains either pipe.
        fn wait_for_child_exit(&self) -> bool {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let pid = fs::read_to_string(self.dir.join("rch-pid"))
                    .ok()
                    .and_then(|text| text.trim().parse::<i32>().ok());
                if let Some(pid) = pid
                    && pid > 0
                    && self.dir.join("holding-pipe").exists()
                    && child_exit_is_observed(pid)
                {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        }
    }

    impl Drop for HeldRchPipe {
        fn drop(&mut self) {
            let _ = fs::write(self.dir.join("release-pipe"), b"");
            let deadline = Instant::now() + Duration::from_secs(2);
            while self.dir.join("holding-pipe").exists()
                && !self.dir.join("pipe-finished").exists()
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[test]
    fn a_finished_rch_still_obeys_stop_while_either_pipe_is_inherited() {
        for stream in ["stdout", "stderr"] {
            let (_temp, root) = scratch();
            let (runner, held) = HeldRchPipe::new(&root, stream);
            let stop = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(1);
            let worker = {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let _ = tx.send(runner.run(&[], &stop));
                })
            };
            let child_exited = held.wait_for_child_exit();
            stop.store(true, Ordering::Release);
            let result = rx.recv_timeout(Duration::from_secs(3));
            // Release before any assertion or join so even the old blocked
            // reader implementation can exit cleanly when this test fails.
            drop(held);
            worker.join().unwrap();
            assert!(child_exited, "rch must have exited while {stream} is held");
            let error = result
                .expect("post-exit output capture ignored cancellation")
                .unwrap_err();
            assert!(error.contains("stopped"), "{stream}: {error}");
        }
    }

    #[test]
    fn a_finished_rch_with_an_inherited_pipe_times_out_instead_of_returning_empty_success() {
        let (_temp, root) = scratch();
        let (mut runner, held) = HeldRchPipe::new(&root, "stdout");
        runner.timeout = Duration::from_secs(2);
        let (tx, rx) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let _ = tx.send(runner.run(&[], &AtomicBool::new(false)));
        });
        let child_exited = held.wait_for_child_exit();
        let result = rx.recv_timeout(Duration::from_secs(5));
        drop(held);
        worker.join().unwrap();
        assert!(
            child_exited,
            "rch must exit while its descendant holds stdout"
        );
        let error = result
            .expect("post-exit output capture ignored its deadline")
            .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
    }

    #[test]
    fn a_hung_stopped_or_flooding_rch_is_cut_off() {
        let (_temp, root) = scratch();
        let mut runner = script_runner(&root, "#!/bin/sh\nexec sleep 30\n");
        runner.timeout = Duration::from_millis(300);
        let started = Instant::now();
        let error = runner.run(&[], &AtomicBool::new(false)).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(10));

        runner.timeout = Duration::from_secs(30);
        let stop = Arc::new(AtomicBool::new(false));
        let stopper = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                stop.store(true, Ordering::Release);
            })
        };
        let started = Instant::now();
        let error = runner.run(&[], &stop).unwrap_err();
        stopper.join().unwrap();
        assert!(error.contains("stopped"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(10));

        // Once stdout exceeds its limit, the response is unusable. Refuse
        // immediately even when the writer then stays alive with both pipes.
        let flood = format!(
            "#!/bin/sh\nhead -c {} /dev/zero\nexec sleep 30\n",
            MAX_OUTPUT_BYTES + 1
        );
        let runner = script_runner(&root, &flood);
        let error = runner.run(&[], &AtomicBool::new(false)).unwrap_err();
        assert!(error.contains("over"), "{error}");
    }

    /// A fake RCH command with a shell helper and a grandchild that mutates
    /// only after the test releases it. This models the real cache-clean
    /// chain: rch -> sh -> rch-wkr staging-gc.
    struct CleanupDescendant {
        dir: PathBuf,
    }

    impl CleanupDescendant {
        fn new(dir: &Path, mode: &str) -> (RchRunner, Self) {
            let worker = dir.join("cleanup-worker.sh");
            fs::write(
                &worker,
                "#!/bin/sh\n\
                 : > \"$1/cleanup-ready\"\n\
                 count=600\n\
                 while [ ! -f \"$1/release-cleanup\" ] && [ \"$count\" -gt 0 ]; do\n\
                   sleep 0.05\n\
                   count=$((count - 1))\n\
                 done\n\
                 if [ -f \"$1/release-cleanup\" ]; then printf changed > \"$1/mutated\"; fi\n\
                 : > \"$1/cleanup-finished\"\n",
            )
            .unwrap();
            let parent_stdio = if mode == "closed_stdio" {
                "exec >/dev/null 2>&1"
            } else {
                ""
            };
            let helper_stdio = if mode == "silent_exit" {
                "exec >/dev/null 2>&1"
            } else {
                ""
            };
            let parent_end = if matches!(mode, "exit" | "silent_exit") {
                "printf 'complete reply\\n'; exit 0"
            } else {
                "wait; printf 'complete reply\\n'"
            };
            let script = format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$$\" > '{dir}/cleanup-leader'\n\
                 {parent_stdio}\n\
                 (\n\
                   {helper_stdio}\n\
                   /bin/sh '{dir}/cleanup-worker.sh' '{dir}' &\n\
                   wait\n\
                 ) &\n\
                 count=600\n\
                 while [ ! -f '{dir}/cleanup-ready' ] && [ \"$count\" -gt 0 ]; do\n\
                   sleep 0.05\n\
                   count=$((count - 1))\n\
                 done\n\
                 {parent_end}\n",
                dir = dir.display()
            );
            let mut runner = script_runner(dir, &script);
            runner.timeout = Duration::from_secs(15);
            (
                runner,
                Self {
                    dir: dir.to_path_buf(),
                },
            )
        }

        fn ready(&self) -> bool {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if self.dir.join("cleanup-ready").exists() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        }

        fn leader_exited(&self) -> bool {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let pid = fs::read_to_string(self.dir.join("cleanup-leader"))
                    .ok()
                    .and_then(|text| text.trim().parse::<i32>().ok());
                if pid.is_some_and(child_exit_is_observed) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        }

        fn release_and_observe(&self) -> bool {
            fs::write(self.dir.join("release-cleanup"), b"").unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !self.dir.join("cleanup-finished").exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.dir.join("mutated").exists()
        }
    }

    impl Drop for CleanupDescendant {
        fn drop(&mut self) {
            // Release an old runner's surviving helper even if a test fails.
            // Never signal a PID obtained from a fixture file.
            let _ = fs::write(self.dir.join("release-cleanup"), b"");
        }
    }

    /// Observe a direct child's exit without requiring the runner to reap it.
    /// The retained leader is exactly what pins a cancellation's group ID.
    fn child_exit_is_observed(pid: i32) -> bool {
        if pid <= 0 {
            return false;
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
            matches!(
                waitid(
                    WaitId::Pid(Pid::from_raw(pid).unwrap()),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                ),
                Ok(Some(_)) | Err(rustix::io::Errno::CHILD)
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid),
                None::<nix::sys::signal::Signal>,
            ) == Err(nix::errno::Errno::ESRCH)
        }
    }

    #[test]
    fn stopping_rch_prevents_its_cleanup_grandchild_from_mutating() {
        let mut survived = Vec::new();
        for mode in ["running", "closed_stdio", "exit"] {
            let (_temp, root) = scratch();
            let (runner, cleanup) = CleanupDescendant::new(&root, mode);
            let stop = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::sync_channel(1);
            let worker = {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let _ = tx.send(runner.run(&[], &stop));
                })
            };
            let ready = cleanup.ready();
            let exited = mode != "exit" || cleanup.leader_exited();
            stop.store(true, Ordering::Release);
            let result = rx.recv_timeout(Duration::from_secs(3));
            let mutated = cleanup.release_and_observe();
            worker.join().unwrap();
            assert!(ready, "{mode}: cleanup grandchild did not reach its gate");
            assert!(
                exited,
                "fixture leader must exit before post-exit cancellation"
            );
            let error = result.expect("rch ignored cancellation").unwrap_err();
            assert!(error.contains("stopped"), "{mode}: {error}");
            if mutated {
                survived.push(mode);
            }
        }
        assert!(
            survived.is_empty(),
            "cleanup continued after the pass was revoked: {survived:?}"
        );
    }

    #[test]
    fn timeout_and_success_do_not_leave_cleanup_descendants_running() {
        let mut survived = Vec::new();
        for mode in ["timeout", "silent_exit"] {
            let (_temp, root) = scratch();
            let (mut runner, cleanup) = CleanupDescendant::new(&root, mode);
            if mode == "timeout" {
                // The grandchild must be running when this deadline passes. A
                // Mac busy with builds took more than 2 s to start it.
                runner.timeout = Duration::from_secs(10);
            }
            let (tx, rx) = mpsc::sync_channel(1);
            let worker = std::thread::spawn(move || {
                let _ = tx.send(runner.run(&[], &AtomicBool::new(false)));
            });
            let ready = cleanup.ready();
            let result = rx.recv_timeout(Duration::from_secs(20));
            let mutated = cleanup.release_and_observe();
            worker.join().unwrap();
            assert!(ready, "{mode}: cleanup grandchild did not reach its gate");
            let result = result.expect("rch outlived its deadline");
            if mode == "timeout" {
                let error = result.unwrap_err();
                assert!(error.contains("timed out"), "{error}");
            } else {
                assert_eq!(result.unwrap(), b"complete reply\n");
            }
            if mutated {
                survived.push(mode);
            }
        }
        assert!(
            survived.is_empty(),
            "cleanup outlived its invocation: {survived:?}"
        );
    }

    #[test]
    fn the_same_cleanup_grandchild_can_finish_while_authority_is_live() {
        let (_temp, root) = scratch();
        let (runner, cleanup) = CleanupDescendant::new(&root, "running");
        let worker = std::thread::spawn(move || runner.run(&[], &AtomicBool::new(false)));
        let ready = cleanup.ready();
        let mutated = cleanup.release_and_observe();
        let result = worker.join().unwrap();
        assert!(ready, "cleanup grandchild did not reach its gate");
        assert!(mutated, "the mutation control did not run");
        assert_eq!(result.unwrap(), b"complete reply\n");
    }

    struct Logger {
        handle: ActivityLoggerHandle,
        join: Option<std::thread::JoinHandle<()>>,
        dir: tempfile::TempDir,
    }

    impl Logger {
        fn new() -> Self {
            let dir = tempfile::tempdir_in("/tmp").unwrap();
            let (handle, join) =
                crate::logger::dual::spawn_logger(crate::logger::dual::DualLoggerConfig {
                    sqlite_path: None,
                    jsonl_config: crate::logger::jsonl::JsonlConfig {
                        path: dir.path().join("activity.jsonl"),
                        fallback_path: None,
                        max_size_bytes: 1_048_576,
                        max_rotated_files: 0,
                        fsync_interval_secs: 0,
                    },
                    channel_capacity: 64,
                    run_id: None,
                })
                .unwrap();
            Self {
                handle,
                join: Some(join),
                dir,
            }
        }
    }

    impl Logger {
        /// Flush and stop the writer, then read everything it wrote.
        fn read_log(&mut self) -> String {
            self.handle.shutdown();
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
            fs::read_to_string(self.dir.path().join("activity.jsonl")).unwrap_or_default()
        }
    }

    impl Drop for Logger {
        fn drop(&mut self) {
            self.handle.shutdown();
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    #[test]
    fn rch_version_reads_the_cli_version_line() {
        assert_eq!(
            rch_version("rch 2.1.40 (commit 0998b2d04696)\n"),
            Some((2, 1, 40))
        );
        assert_eq!(
            rch_version("rch 2.1.37 (commit 550f62e7f4d9)"),
            Some((2, 1, 37))
        );
        assert_eq!(rch_version("rch 10.0.3-rc1"), Some((10, 0, 3)));
        for text in [
            "rch-wkr 2.1.40 (commit x)",
            "rch 2.1",
            "rch two",
            "",
            "{\"entries\": []}",
        ] {
            assert_eq!(rch_version(text), None, "{text:?}");
        }
        assert!((2, 1, 37) < MIN_CUSTODY_RCH && MIN_CUSTODY_RCH <= (2, 1, 38));
        assert!((2, 2, 0) > MIN_CUSTODY_RCH, "a later minor release");
        assert!((1, 99, 99) < MIN_CUSTODY_RCH, "an earlier major release");
    }

    /// bd-ttxc: rch before 2.1.38 plans source-content containers and
    /// retention-held trees as ordinary staging, and its `--execute` removes
    /// them. Such an rch is never admitted, so it never runs a dry run or an
    /// `--execute`; 2.1.38 and later are admitted as before.
    #[test]
    fn an_rch_that_predates_source_custody_never_runs() {
        let (_temp, root) = scratch();
        let base = root.join("rch");
        let path = base.join("clean/tree");
        tree(&path);
        let logger = Logger::new();
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::healthy());
        let red = HashMap::from([(PathBuf::from("/"), (PressureLevel::Red, 0.8))]);
        let calls_log = root.join("calls.log");
        let stand_in = |version: &str| {
            format!(
                "#!/bin/sh\nif [ \"$1\" = --version ]; then echo '{version}'; exit 0; fi\n\
                 echo \"$*\" >> '{log}'\nexit 1\n",
                log = calls_log.display()
            )
        };
        let admitted = |line: &str| {
            let (_dir, binary) = trusted_rch(&stand_in(line));
            let mut config = Config::default();
            config.scanner.rch_staging_bases = vec![base.clone()];
            config.scanner.rch_binary = Some(binary);
            let resolved = RchRunner::resolve(&config, &AtomicBool::new(false));
            let mut tier = RchStagingTier::default();
            let now = Instant::now();
            tick_through_probe(
                &mut tier,
                now,
                &config,
                &platform,
                &red,
                ActiveMode::Enforce,
                &logger.handle,
            );
            let started = tier.started_since(&base, now);
            let deadline = Instant::now() + Duration::from_secs(20);
            while tier.running.load(Ordering::Acquire) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            (resolved.map(|_| ()), started)
        };

        for old in [
            "rch 2.1.37 (commit 550f62e7f4d9)",
            "rch 1.0.58",
            "not rch at all",
        ] {
            let (resolved, started) = admitted(old);
            let why = resolved.expect_err(old);
            assert!(
                why.contains("--version printed") || why.contains("prunes source-custody trees"),
                "{old}: {why}"
            );
            assert!(!started, "{old}");
        }
        assert!(
            !calls_log.exists(),
            "a refused rch ran: {:?}",
            fs::read_to_string(&calls_log)
        );
        let (resolved, started) = admitted("rch 2.1.37 (commit 550f62e7f4d9)");
        assert!(resolved.unwrap_err().contains("is rch 2.1.37"));
        assert!(!started);

        for current in ["rch 2.1.38 (commit b)", "rch 2.1.40 (commit 0998b2d04696)"] {
            let (resolved, started) = admitted(current);
            assert_eq!(resolved, Ok(()), "{current}");
            assert!(started, "{current}");
        }
        assert!(calls_log.exists(), "an admitted rch runs its dry run");
    }

    #[test]
    fn a_pass_starts_only_in_enforce_mode_under_pressure_with_a_trusted_rch() {
        let (_temp, root) = scratch();
        let base = root.join("rch");
        fs::create_dir(&base).unwrap();
        let logger = Logger::new();
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::healthy());
        let red = HashMap::from([(PathBuf::from("/"), (PressureLevel::Red, 0.8))]);
        let yellow = HashMap::from([(PathBuf::from("/"), (PressureLevel::Yellow, 0.3))]);
        let mut config = Config::default();
        config.scanner.rch_staging_bases = vec![base.clone()];
        // Trusted and custody-aware; as rch it fails, which is enough to see
        // a pass start.
        let (_rch_dir, binary) = trusted_rch(&failing_rch("2.1.40"));
        config.scanner.rch_binary = Some(binary);

        let starts = |config: &Config, mounts: &HashMap<_, _>, mode| {
            let mut tier = RchStagingTier::default();
            let now = Instant::now();
            tick_through_probe(
                &mut tier,
                now,
                config,
                &platform,
                mounts,
                mode,
                &logger.handle,
            );
            tier.started_since(&base, now)
        };
        assert!(starts(&config, &red, ActiveMode::Enforce));
        assert!(
            !starts(&config, &yellow, ActiveMode::Enforce),
            "below Orange"
        );
        for mode in [
            ActiveMode::Observe,
            ActiveMode::Canary,
            ActiveMode::FallbackSafe,
        ] {
            assert!(!starts(&config, &red, mode), "{mode:?}");
        }
        let mut dry = config.clone();
        dry.scanner.dry_run = true;
        assert!(!starts(&dry, &red, ActiveMode::Enforce), "dry run");
        let mut absent = config.clone();
        absent.scanner.rch_staging_bases = vec![root.join("missing")];
        assert!(!starts(&absent, &red, ActiveMode::Enforce), "no base");
        let mut untrusted = config.clone();
        untrusted.scanner.rch_binary = Some(fake_rch(&root).binary);
        assert!(
            !starts(&untrusted, &red, ActiveMode::Enforce),
            "untrusted rch"
        );

        // One pass per base per interval, however often the loop ticks.
        let mut tier = RchStagingTier::default();
        let first = Instant::now();
        tick_through_probe(
            &mut tier,
            first,
            &config,
            &platform,
            &red,
            ActiveMode::Enforce,
            &logger.handle,
        );
        assert!(tier.started_since(&base, first));
        let deadline = Instant::now() + Duration::from_secs(20);
        while tier.running.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!tier.running.load(Ordering::Acquire));
        let later = first + PROBE_INTERVAL;
        tick_through_probe(
            &mut tier,
            later,
            &config,
            &platform,
            &red,
            ActiveMode::Enforce,
            &logger.handle,
        );
        assert!(!tier.started_since(&base, later));
        let due = first + BASE_INTERVAL;
        tick_through_probe(
            &mut tier,
            due,
            &config,
            &platform,
            &red,
            ActiveMode::Enforce,
            &logger.handle,
        );
        assert!(tier.started_since(&base, due));
    }
}
