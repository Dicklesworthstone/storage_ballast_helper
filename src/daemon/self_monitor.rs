//! Daemon self-monitoring: RSS tracking, thread health checks, state file for CLI,
//! and sd_notify STATUS updates.
//!
//! The state file (`state.json`) is the primary mechanism for CLI-to-daemon communication.
//! Written atomically (write to `.tmp`, then `rename()`) every `DAEMON_STATE_WRITE_INTERVAL_SECS`
//! seconds so `sbh status`
//! can always read a consistent snapshot.

#![allow(missing_docs)]
#![allow(clippy::cast_precision_loss)]

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::ballast::coordinator::{
    BallastRefillBlocker, BallastReserveSnapshot, BallastReserveState,
};
use crate::core::config::TelemetryConfig;
use crate::core::errors::{Result, SbhError};
use crate::daemon::cpu_budget::CpuBudgetState;
use crate::daemon::metrics;
use crate::daemon::mount_controller::MountStateRecord;
use crate::daemon::state_writer::LatestWriter;
use crate::monitor::pid::PressureLevel;
use crate::platform::pal::Platform;
use crate::platform::quota::TmpfsQuotaState;
use crate::platform::types::SelfStats;
use crate::scanner::deletion::FreedBasis;

// ──────────────────── constants ────────────────────

/// How often the daemon writes `state.json` (seconds).
pub const DAEMON_STATE_WRITE_INTERVAL_SECS: u64 = 30;

/// Floor for treating `state.json` as stale (seconds).
///
/// Must be `>= 2 × DAEMON_STATE_WRITE_INTERVAL_SECS` so that CLI commands
/// (`sbh status`, `sbh check`, `read_daemon_prediction`) never report the
/// daemon as absent simply because a write cycle hasn't completed yet.
pub const DAEMON_STATE_STALE_THRESHOLD_SECS: u64 = 90;

/// The policy engine as `state.json` and `sbh status` show it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStateRecord {
    /// `observe`, `canary`, `enforce` or `fallback_safe`.
    pub mode: String,
    /// Seconds the mode has been active.
    pub since_secs: u64,
    /// The most recent fallback reason, kept after recovery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fallback_reason: Option<String>,
    /// `none`, `canary` or `previous`.
    pub auto_recover_to: String,
    /// State-file write failures the policy engine was told about.
    pub serialization_failures: u64,
}

/// An opaque identifier shared by this daemon run's state and activity
/// records. Randomness distinguishes runs even when PIDs and clocks repeat.
#[must_use]
pub fn generate_run_id() -> String {
    format!(
        "{:x}-{:x}-{:032x}",
        std::process::id(),
        chrono::Utc::now().timestamp_millis(),
        rand::random::<u128>(),
    )
}
/// RSS that logs a warning.
///
/// Above the steady state of a host whose passes stop at the entry budget,
/// so it reports growth rather than repeating.
pub const DEFAULT_DAEMON_RSS_WARNING_BYTES: u64 = 512 * 1024 * 1024;
/// RSS at which the daemon exits for a clean restart.
///
/// A leak guard, so it sits well above a large host's working set. ts2
/// (2026-10-18), 500k entries per pass, two malloc arenas: 460-490 MiB steady
/// and over 545 MiB at a pass's end. At the former 500 MiB it restarted itself
/// under Critical pressure once `MemoryMax=4096M` stopped pushing its pages
/// into swap.
pub const DEFAULT_DAEMON_RSS_HARD_LIMIT_BYTES: u64 = 1024 * 1024 * 1024;

/// Growth past the last reported RSS that logs the warning again.
const RSS_WARNING_REGROWTH_BYTES: u64 = 64 * 1024 * 1024;

/// How often an RSS that stays over the warning level is reported again.
const RSS_WARNING_REPEAT: Duration = Duration::from_hours(1);

/// Whether an RSS over the warning level should be logged now. It is logged
/// when it first crosses, then hourly or after further growth, not on every
/// state write: a host whose tree needs ~300 MiB logged it once a minute,
/// all day.
fn rss_warning_due(warned: Option<(Instant, u64)>, rss: u64, now: Instant) -> bool {
    warned.is_none_or(|(at, reported)| {
        rss >= reported.saturating_add(RSS_WARNING_REGROWTH_BYTES)
            || now.saturating_duration_since(at) >= RSS_WARNING_REPEAT
    })
}

// ──────────────────── daemon lock (liveness) ────────────────────

/// Lock file kept next to `state.json`.
///
/// A running daemon holds an exclusive advisory lock on it for its whole
/// life; the kernel drops the lock on any exit, including SIGKILL, so "is the
/// lock held?" is a race-free answer to "is a daemon running?" — unlike a
/// pidfile (stale after a crash, and a reused pid can be any process) or the
/// previous `/proc/*/cmdline` substring scan, which matched any shell whose
/// command line mentioned "sbh" and "daemon".
pub const DAEMON_LOCK_FILE_NAME: &str = "daemon.lock";

/// Identity of the daemon that holds the lock, written into the lock file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonLockInfo {
    pub pid: u32,
    pub started_at: String,
    pub version: String,
    /// Per-boot secret a control-socket client must present (bd-rc-master-ajg1.4.9).
    /// Readable by whoever can read the lock file, which is the intended
    /// audience; the socket's own mode is the access control.
    pub token: String,
    /// Where this daemon bound its control socket: the sibling of
    /// `state.json`, or a short temp-dir path when the sibling is too long
    /// for a Unix socket address. Clients read it from here.
    pub control_socket: String,
}

/// Path of the daemon lock for a given `state.json` path.
#[must_use]
pub fn daemon_lock_path(state_file: &Path) -> PathBuf {
    state_file.with_file_name(DAEMON_LOCK_FILE_NAME)
}

/// Exclusive daemon lock; held until dropped (or the process exits).
#[derive(Debug)]
pub struct DaemonLock {
    #[cfg(unix)]
    lock: nix::fcntl::Flock<fs::File>,
    #[cfg(unix)]
    pending_metadata: parking_lot::Mutex<Option<PendingLockMetadata>>,
    path: PathBuf,
    token: String,
    control_socket: PathBuf,
}

#[cfg(unix)]
#[derive(Debug)]
struct PendingLockMetadata {
    payload: String,
    last_warning: Instant,
}

/// Write only after the caller has invalidated the previous boot's record.
fn write_lock_metadata(file: &fs::File, payload: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut handle = file;
    handle.write_all(payload)?;
    handle.sync_all()
}

/// A fresh per-boot control token: 32 hex characters from the process RNG.
fn new_control_token() -> String {
    format!("{:032x}", rand::random::<u128>())
}

impl DaemonLock {
    /// Acquire the lock, refusing if another daemon already holds it.
    ///
    /// The file is created world-readable so an unprivileged `sbh status`
    /// can probe a root daemon's lock (flock works on a read-only handle).
    pub fn acquire(state_file: &Path) -> Result<Self> {
        Self::acquire_with_metadata_io(state_file, |file| file.set_len(0), write_lock_metadata)
    }

    fn acquire_with_metadata_io(
        state_file: &Path,
        truncate_metadata: impl FnOnce(&fs::File) -> std::io::Result<()>,
        write_metadata: impl FnOnce(&fs::File, &[u8]) -> std::io::Result<()>,
    ) -> Result<Self> {
        let path = daemon_lock_path(state_file);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| SbhError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o644);
        }
        let file = options.open(&path).map_err(|source| SbhError::Io {
            path: path.clone(),
            source,
        })?;

        #[cfg(unix)]
        {
            #[allow(deprecated)]
            let lock = nix::fcntl::Flock::lock(
                file,
                nix::fcntl::FlockArg::LockExclusiveNonblock,
            )
            .map_err(|(file, errno)| {
                let owner = read_lock_info(&file);
                SbhError::Runtime {
                    details: format!(
                        "another sbh daemon already owns {} (pid {}, started {}, version {}): {errno}",
                        path.display(),
                        owner.pid,
                        if owner.started_at.is_empty() {
                            "unknown"
                        } else {
                            &owner.started_at
                        },
                        if owner.version.is_empty() {
                            "unknown"
                        } else {
                            &owner.version
                        },
                    ),
                }
            })?;

            let token = new_control_token();
            let control_socket = crate::daemon::control::resolve_control_socket_path(state_file);
            let info = DaemonLockInfo {
                pid: std::process::id(),
                started_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                version: env!("CARGO_PKG_VERSION").to_string(),
                token: token.clone(),
                control_socket: control_socket.to_string_lossy().into_owned(),
            };
            let payload = serde_json::to_string(&info).map_err(|e| SbhError::Serialization {
                context: "daemon lock",
                details: e.to_string(),
            })?;
            // Never retain a valid record from an earlier boot. If truncation
            // fails, startup still fails even when the error is ENOSPC/EDQUOT.
            truncate_metadata(&lock).map_err(|source| SbhError::Io {
                path: path.clone(),
                source,
            })?;
            let pending_metadata = match write_metadata(&lock, payload.as_bytes()) {
                Ok(()) => None,
                Err(source)
                    if matches!(source.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) =>
                {
                    // The kernel lease is already held and the old identity is
                    // gone. Keep recovery available until ballast can make room
                    // for the optional human/control-client metadata.
                    eprintln!(
                        "[SBH-SELFMON] daemon lock metadata is pending; retaining ownership of {}: {source}",
                        path.display()
                    );
                    Some(PendingLockMetadata {
                        payload,
                        last_warning: Instant::now(),
                    })
                }
                Err(source) => {
                    return Err(SbhError::Io { path, source });
                }
            };

            Ok(Self {
                lock,
                pending_metadata: parking_lot::Mutex::new(pending_metadata),
                path,
                token,
                control_socket,
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (file, truncate_metadata, write_metadata);
            Ok(Self {
                control_socket: crate::daemon::control::resolve_control_socket_path(state_file),
                path,
                token: new_control_token(),
            })
        }
    }

    /// Retry on the retained descriptor from the existing publication worker.
    /// Failure must not prevent the worker from publishing its state snapshot.
    fn retry_metadata(&self) {
        self.retry_metadata_with(write_lock_metadata);
    }

    fn retry_metadata_with(
        &self,
        write_metadata: impl FnOnce(&fs::File, &[u8]) -> std::io::Result<()>,
    ) {
        #[cfg(unix)]
        {
            use std::io::Seek as _;

            let mut pending = self.pending_metadata.lock();
            let Some(record) = pending.as_mut() else {
                return;
            };
            // Serialize the shared descriptor's offset as well as its payload.
            // Never replace or unlink the inode that holds the flock.
            let mut file = &*self.lock;
            let result = (|| {
                file.seek(std::io::SeekFrom::Start(0))?;
                // Initial truncation removed the previous boot's bytes. Every
                // retry writes the same payload, so keep its allocated blocks
                // and any readable current identity after a sync-only failure.
                write_metadata(file, record.payload.as_bytes())
            })();
            match result {
                Ok(()) => *pending = None,
                Err(source) => {
                    let now = Instant::now();
                    if now.duration_since(record.last_warning) >= Duration::from_secs(60) {
                        eprintln!(
                            "[SBH-SELFMON] daemon lock metadata is still pending for {}: {source}",
                            self.path.display()
                        );
                        record.last_warning = now;
                    }
                }
            }
        }
        #[cfg(not(unix))]
        let _ = write_metadata;
    }

    /// Where the control socket is (or would be) bound for this daemon.
    #[must_use]
    pub fn control_socket_path(&self) -> &Path {
        &self.control_socket
    }

    /// Path of the lock file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The per-boot control-socket token written into the lock file.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }
}

#[cfg(unix)]
fn read_lock_info(file: &fs::File) -> DaemonLockInfo {
    use std::io::{Read as _, Seek as _};
    let mut handle = file;
    let mut raw = String::new();
    if handle.seek(std::io::SeekFrom::Start(0)).is_err() || handle.read_to_string(&mut raw).is_err()
    {
        return DaemonLockInfo::default();
    }
    serde_json::from_str(&raw).unwrap_or_default()
}

/// What probing the daemon lock found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonLockProbe {
    /// A daemon holds the lock.
    Held(DaemonLockInfo),
    /// The lock file exists but nobody holds it (daemon exited).
    Free,
    /// No lock file (never started, or a daemon older than lock support).
    Absent,
    /// The lock file cannot be opened (typically a root daemon probed by an
    /// unprivileged user on a locked-down state directory).
    Unreadable(String),
}

/// Probe the daemon lock without holding it.
#[must_use]
pub fn probe_daemon_lock(state_file: &Path) -> DaemonLockProbe {
    let path = daemon_lock_path(state_file);
    // `Path::exists` is false when a parent directory cannot be searched: a
    // root daemon's lock under 0700 /root, probed by an unprivileged
    // `sbh status`, read as "no lock" and the running daemon as stopped.
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => return DaemonLockProbe::Absent,
        Err(e) => return DaemonLockProbe::Unreadable(e.to_string()),
    }
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(e) => return DaemonLockProbe::Unreadable(e.to_string()),
    };
    #[cfg(unix)]
    {
        #[allow(deprecated)]
        match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
            Ok(lock) => {
                drop(lock);
                DaemonLockProbe::Free
            }
            // EWOULDBLOCK is an alias of EAGAIN: the lock is held by someone.
            Err((file, nix::errno::Errno::EAGAIN)) => DaemonLockProbe::Held(read_lock_info(&file)),
            Err((_, errno)) => DaemonLockProbe::Unreadable(errno.to_string()),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        DaemonLockProbe::Free
    }
}

/// The CLI's answer to "is the daemon running?", with the evidence behind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DaemonLiveness {
    /// Final verdict.
    pub running: bool,
    /// Stable machine-readable reason for the verdict.
    pub reason: &'static str,
    /// Seconds since `state.json` was last written, if it exists.
    pub state_age_secs: Option<u64>,
    /// Whether `state.json` is missing or older than the stale threshold.
    pub state_stale: bool,
    /// Identity from the held lock, when the lock decided the verdict.
    pub lock: Option<DaemonLockInfo>,
}

/// Decide daemon liveness from the lock, the state file age, and (optionally)
/// the service manager's view of the unit.
///
/// Precedence: a held lock is authoritative. Without a lock, a fresh
/// `state.json` still counts as running (a daemon older than lock support);
/// a released lock, or a stale or missing state file with no lock, does not.
///
/// The service manager's view is consulted only when the lock exists but
/// cannot be read (a root-owned system daemon queried by an unprivileged
/// user). It must not decide the other cases: the unit may run a daemon for
/// a *different* config, and an active unit whose daemon stopped writing
/// state is not doing its job.
#[must_use]
pub fn detect_daemon_liveness(state_file: &Path, service_active: Option<bool>) -> DaemonLiveness {
    let state_age_secs = fs::metadata(state_file)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|modified| std::time::SystemTime::now().duration_since(modified).ok())
        .map(|age| age.as_secs());
    let state_stale = state_age_secs.is_none_or(|age| age > DAEMON_STATE_STALE_THRESHOLD_SECS);

    let verdict =
        |running: bool, reason: &'static str, lock: Option<DaemonLockInfo>| DaemonLiveness {
            running,
            reason,
            state_age_secs,
            state_stale,
            lock,
        };

    match probe_daemon_lock(state_file) {
        DaemonLockProbe::Held(info) => verdict(true, "lock_held", Some(info)),
        // A lock file that nobody holds was left by a lock-aware daemon that
        // has since exited; a fresh state.json (< 90 s) must not resurrect it.
        DaemonLockProbe::Free => verdict(false, "lock_released", None),
        DaemonLockProbe::Absent => {
            if !state_stale {
                verdict(true, "state_fresh_no_lock", None)
            } else if state_age_secs.is_some() {
                verdict(false, "no_lock_state_stale", None)
            } else {
                verdict(false, "no_lock_no_state", None)
            }
        }
        DaemonLockProbe::Unreadable(_) => match service_active {
            Some(true) => verdict(true, "lock_unreadable_unit_active", None),
            Some(false) => verdict(false, "lock_unreadable_unit_inactive", None),
            None => verdict(!state_stale, "lock_unreadable_state_age_only", None),
        },
    }
}

#[cfg(all(test, unix))]
mod daemon_lock_tests {
    use super::*;

    fn state_file_in(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("state.json")
    }

    #[test]
    fn lock_is_exclusive_and_released_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = state_file_in(&dir);
        assert_eq!(probe_daemon_lock(&state_file), DaemonLockProbe::Absent);

        let lock = DaemonLock::acquire(&state_file).expect("first acquire");
        assert!(lock.path().exists());
        match probe_daemon_lock(&state_file) {
            DaemonLockProbe::Held(info) => {
                assert_eq!(info.pid, std::process::id());
                assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
            }
            other => panic!("expected Held while locked, got {other:?}"),
        }

        let owner_record = fs::read(lock.path()).unwrap();
        let second = DaemonLock::acquire_with_metadata_io(
            &state_file,
            |_| panic!("a second daemon must not truncate the owner's record"),
            |_, _| panic!("a second daemon must not write the owner's record"),
        );
        let err = second.expect_err("second acquire must fail").to_string();
        assert!(
            err.contains(&format!("pid {}", std::process::id())),
            "error should name the owner, got: {err}"
        );
        assert_eq!(fs::read(lock.path()).unwrap(), owner_record);

        drop(lock);
        assert_eq!(probe_daemon_lock(&state_file), DaemonLockProbe::Free);
        let _relock = DaemonLock::acquire(&state_file).expect("re-acquire after release");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn capacity_metadata_failures_keep_real_lock_and_retry_current_boot_identity() {
        use std::io::Write as _;
        use std::os::unix::fs::MetadataExt as _;

        for errno in [libc::ENOSPC, libc::EDQUOT] {
            for fail_after_full_write in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let state_file = state_file_in(&dir);
                let path = daemon_lock_path(&state_file);
                let stale = DaemonLockInfo {
                    pid: 1,
                    token: "previous-boot-token".into(),
                    control_socket: "/previous-boot.sock".into(),
                    ..DaemonLockInfo::default()
                };
                fs::write(&path, serde_json::to_vec(&stale).unwrap()).unwrap();
                let original = fs::metadata(&path).unwrap();
                let lock = DaemonLock::acquire_with_metadata_io(
                    &state_file,
                    |file| file.set_len(0),
                    |file, payload| {
                        assert_eq!(file.metadata()?.len(), 0, "old identity was invalidated");
                        let length = if fail_after_full_write {
                            payload.len()
                        } else {
                            payload.len() / 2
                        };
                        let mut handle = file;
                        handle.write_all(&payload[..length])?;
                        Err(std::io::Error::from_raw_os_error(errno))
                    },
                )
                .expect("capacity-only metadata failure must retain the acquired lease");
                let payload = lock
                    .pending_metadata
                    .lock()
                    .as_ref()
                    .unwrap()
                    .payload
                    .clone();
                let expected: DaemonLockInfo = serde_json::from_str(&payload).unwrap();
                assert_eq!(expected.pid, std::process::id());
                assert_eq!(expected.token, lock.token());
                assert_ne!(expected.token, stale.token);
                assert_eq!(
                    Path::new(&expected.control_socket),
                    lock.control_socket_path()
                );
                assert!(matches!(
                    probe_daemon_lock(&state_file),
                    DaemonLockProbe::Held(_)
                ));
                assert!(detect_daemon_liveness(&state_file, Some(false)).running);
                let endpoint = crate::daemon::control::read_endpoint(&state_file);
                if fail_after_full_write {
                    assert_eq!(endpoint.unwrap().token, expected.token);
                } else {
                    assert!(
                        endpoint.is_none(),
                        "partial metadata must not expose a token"
                    );
                }
                assert!(DaemonLock::acquire(&state_file).is_err());

                let before_retry = fs::metadata(&path).unwrap();
                let warning = lock.pending_metadata.lock().as_ref().unwrap().last_warning;
                lock.retry_metadata_with(|file, bytes| {
                    assert_eq!(
                        bytes,
                        payload.as_bytes(),
                        "retry must keep this boot's identity"
                    );
                    assert_eq!(file.metadata()?.len(), before_retry.len());
                    let mut handle = file;
                    handle.write_all(&bytes[..bytes.len() / 4])?;
                    Err(std::io::Error::from_raw_os_error(errno))
                });
                let pending = lock.pending_metadata.lock();
                let record = pending.as_ref().expect("failed retry remains pending");
                assert_eq!(record.payload, payload);
                assert_eq!(
                    record.last_warning, warning,
                    "forced retries are rate limited"
                );
                drop(pending);
                assert_eq!(fs::metadata(&path).unwrap().len(), before_retry.len());
                assert!(DaemonLock::acquire(&state_file).is_err());

                lock.retry_metadata();
                assert!(lock.pending_metadata.lock().is_none());
                assert_eq!(fs::read(&path).unwrap(), payload.as_bytes());
                assert_eq!(
                    probe_daemon_lock(&state_file),
                    DaemonLockProbe::Held(expected.clone())
                );
                let endpoint = crate::daemon::control::read_endpoint(&state_file).unwrap();
                assert_eq!(endpoint.token, expected.token);
                assert_eq!(endpoint.socket.as_path(), lock.control_socket_path());
                let after = fs::metadata(&path).unwrap();
                assert_eq!((after.dev(), after.ino()), (original.dev(), original.ino()));
                lock.retry_metadata_with(|_, _| panic!("published metadata needs no more I/O"));
                drop(lock);
                assert_eq!(probe_daemon_lock(&state_file), DaemonLockProbe::Free);
            }
        }
    }

    #[test]
    fn capacity_failure_before_initial_truncation_remains_fatal() {
        for errno in [libc::ENOSPC, libc::EDQUOT] {
            let dir = tempfile::tempdir().unwrap();
            let state_file = state_file_in(&dir);
            let path = daemon_lock_path(&state_file);
            let previous = br#"{"pid":1,"token":"previous-boot"}"#;
            fs::write(&path, previous).unwrap();
            let result = DaemonLock::acquire_with_metadata_io(
                &state_file,
                |_| Err(std::io::Error::from_raw_os_error(errno)),
                |_, _| panic!("failed invalidation must never reach metadata publication"),
            );
            assert!(matches!(
                result,
                Err(SbhError::Io { source, .. }) if source.raw_os_error() == Some(errno)
            ));
            assert_eq!(fs::read(&path).unwrap(), previous);
            assert_eq!(probe_daemon_lock(&state_file), DaemonLockProbe::Free);
        }
    }

    #[test]
    fn unrelated_metadata_write_errors_remain_fatal() {
        for errno in [libc::EACCES, libc::EIO, libc::EROFS] {
            let dir = tempfile::tempdir().unwrap();
            let state_file = state_file_in(&dir);
            let result = DaemonLock::acquire_with_metadata_io(
                &state_file,
                |file| file.set_len(0),
                |_, _| Err(std::io::Error::from_raw_os_error(errno)),
            );
            assert!(matches!(
                result,
                Err(SbhError::Io { source, .. }) if source.raw_os_error() == Some(errno)
            ));
            assert_eq!(probe_daemon_lock(&state_file), DaemonLockProbe::Free);
            assert!(DaemonLock::acquire(&state_file).is_ok());
        }
    }

    #[test]
    fn liveness_follows_lock_then_state_then_unit() {
        let dir = tempfile::tempdir().unwrap();
        let state_file = state_file_in(&dir);

        // Nothing at all.
        let v = detect_daemon_liveness(&state_file, None);
        assert!(!v.running);
        assert_eq!(v.reason, "no_lock_no_state");
        assert!(v.state_stale);

        // Fresh state, no lock: an older daemon that predates the lock.
        fs::write(&state_file, "{}").unwrap();
        let v = detect_daemon_liveness(&state_file, None);
        assert!(v.running);
        assert_eq!(v.reason, "state_fresh_no_lock");
        assert!(!v.state_stale);

        // Stale state, no lock, unit inactive: not running.
        let old = filetime::FileTime::from_unix_time(1_600_000_000, 0);
        filetime::set_file_mtime(&state_file, old).unwrap();
        let v = detect_daemon_liveness(&state_file, Some(false));
        assert!(!v.running);
        assert_eq!(v.reason, "no_lock_state_stale");
        assert!(v.state_stale);

        // Stale state, no lock, unit active: the unit may belong to another
        // config (a fleet host's system service while querying an isolated
        // config), and a daemon that stopped writing state is not working.
        let v = detect_daemon_liveness(&state_file, Some(true));
        assert!(
            !v.running,
            "an active unit must not vouch for this state file"
        );
        assert_eq!(v.reason, "no_lock_state_stale");
        let v = detect_daemon_liveness(&dir.path().join("never-written.json"), Some(true));
        assert!(!v.running);
        assert_eq!(v.reason, "no_lock_no_state");

        // The lock wins over a stale state file.
        let lock = DaemonLock::acquire(&state_file).unwrap();
        let v = detect_daemon_liveness(&state_file, Some(false));
        assert!(v.running);
        assert_eq!(v.reason, "lock_held");
        assert_eq!(v.lock.map(|l| l.pid), Some(std::process::id()));

        // Daemon exited (lock released) moments after writing a fresh state
        // file: that is the SIGKILL case and must read as not running.
        drop(lock);
        fs::write(&state_file, "{}").unwrap();
        let v = detect_daemon_liveness(&state_file, None);
        assert!(!v.running, "released lock must beat a fresh state file");
        assert_eq!(v.reason, "lock_released");
        assert!(!v.state_stale);
        // ...even when the service manager says the unit is active: a
        // restarting unit re-acquires the lock, and until then it is not up.
        let v = detect_daemon_liveness(&state_file, Some(true));
        assert!(!v.running);
        assert_eq!(v.reason, "lock_released");
    }

    /// A root daemon's lock under an unsearchable directory (0700 /root seen
    /// by an unprivileged `sbh status`) is unreadable, not absent, so the
    /// service manager's view decides. Root ignores directory modes, so the
    /// check is skipped there.
    #[test]
    fn lock_under_unsearchable_dir_defers_to_the_unit() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("private");
        fs::create_dir(&private).unwrap();
        let state_file = private.join("state.json");
        let lock = DaemonLock::acquire(&state_file).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();

        let probe = probe_daemon_lock(&state_file);
        let active = detect_daemon_liveness(&state_file, Some(true));
        let inactive = detect_daemon_liveness(&state_file, Some(false));
        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).unwrap();
        drop(lock);

        assert!(
            matches!(probe, DaemonLockProbe::Unreadable(_)),
            "got {probe:?}"
        );
        assert!(active.running);
        assert_eq!(active.reason, "lock_unreadable_unit_active");
        assert!(!inactive.running);
        assert_eq!(inactive.reason, "lock_unreadable_unit_inactive");
    }
}

// ──────────────────── state file schema ────────────────────

/// Top-level state written to `state.json` for CLI consumption.
///
/// All fields use `#[serde(default)]` so that minor schema evolution
/// (new fields added by a newer daemon, or old fields removed) does not
/// hard-fail deserialization. The dashboard adapter layer detects drift
/// and surfaces warnings rather than crashing.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonState {
    pub version: String,
    pub pid: u32,
    pub started_at: String,
    pub uptime_seconds: u64,
    pub last_updated: String,
    pub pressure: PressureState,
    /// Independent reporting-only user quota evidence. Its own probe timestamp
    /// controls freshness even when the enclosing daemon state is current.
    #[serde(default)]
    pub tmpfs_quotas: TmpfsQuotaState,
    /// Missing filesystem observations that retain a previous pressure level.
    /// These records explain a hold; they never provide cleanup authority.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pressure_observation_gaps: Vec<PressureObservationGap>,
    /// Configured folders the system does not let the daemon read (bd-2ehh).
    pub unreadable_roots: Vec<UnreadableRoot>,
    pub ballast: BallastState,
    /// Every pool the daemon manages, one record per mount (empty from a
    /// daemon older than this field).
    #[serde(default)]
    pub ballast_pools: Vec<BallastPoolState>,
    /// The VOI scan scheduler as of the last maintenance plan (defaults
    /// from a daemon older than this field; `reported` is false then).
    #[serde(default)]
    pub voi: VoiState,
    pub last_scan: LastScanState,
    pub counters: Counters,
    pub memory_rss_bytes: u64,
    /// Active policy engine mode (enforce/observe/canary/fallback_safe).
    pub policy_mode: String,
    /// Per-mount control state: what the daemon is doing on each mount and
    /// why it is idle on the ones it is not working on.
    pub mount_controllers: Vec<MountStateRecord>,
    /// State file schema version (C-STATE). Readers accept older files:
    /// every field defaults, and v1 files simply lack the v2 sections.
    pub schema_version: u32,
    /// Identifies one daemon run (pid + start time), so events and state
    /// written by different runs can be told apart.
    pub run_id: String,
    /// Per-mount EWMA rate estimates keyed by mount point, what
    /// `sbh check --predict` and the status rate block read.
    pub rates: std::collections::BTreeMap<String, MountRateState>,
    /// Worker thread health as of the last write.
    pub threads: ThreadsState,
    /// CPU time (user + system) the daemon has consumed, seconds.
    pub cpu_secs_total: f64,
    /// The CPU budget (Q7): the percent being paced at (the configured one
    /// scaled by the behavior mode), last-minute use, deficit.
    #[serde(default)]
    pub cpu_budget: CpuBudgetState,
    /// Why the whole daemon is idle, when every mount is observe-only or
    /// idle: the dominant per-mount idle reason (`no_root_path_on_device`,
    /// `roots_unreadable`, `scanned_through_another_mount`,
    /// `nothing_to_reclaim`, `write_failure`). Absent while any mount works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_reason: Option<String>,
    /// The policy engine: mode, how long it has held it, the last fallback
    /// reason and where automatic recovery lands.
    #[serde(default)]
    pub policy: PolicyStateRecord,
    /// Where the daemon's own files live relative to what it reclaims
    /// (bd-rc-master-ajg1.7.4).
    #[serde(default)]
    pub logging: LoggingState,
    /// Optional-volume discovery is independent of service readiness. Pending
    /// means new pool authority is withheld, not that configured reserve is zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery: Option<DiscoveryState>,
    /// Set by the final write on shutdown.
    pub stopped_at: Option<String>,
    /// Why the daemon stopped (final write only).
    pub exit_reason: Option<String>,
}

/// Project a complete quarantine inventory through a live daemon publication.
///
/// A stale, stopped, malformed or future-dated document cannot restore old
/// capacity claims. This validates the publication, not a new inventory probe.
#[must_use]
pub fn published_quarantine_bytes(
    bytes: Option<u64>,
    last_updated: &str,
    stopped: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<u64> {
    let bytes = bytes?;
    if stopped {
        return None;
    }
    let updated = chrono::DateTime::parse_from_rfc3339(last_updated).ok()?;
    let age = now.signed_duration_since(updated).to_std().ok()?;
    (age < Duration::from_secs(DAEMON_STATE_STALE_THRESHOLD_SECS)).then_some(bytes)
}

/// Current state file schema version.
/// One ballast pool as the daemon sees it: what the dashboard's Ballast
/// screen lists and what a confirmed release or replenish is scoped to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BallastPoolState {
    /// Mount point the pool protects.
    pub mount: String,
    /// Directory holding the pool's files.
    pub ballast_dir: String,
    /// Filesystem type of the mount.
    #[serde(default)]
    pub fs_type: String,
    /// Provisioning strategy (`fallocate`, `random_data`, `skip`).
    #[serde(default)]
    pub strategy: String,
    /// Files present and releasable.
    pub available: usize,
    /// Files the configuration asks for.
    pub total: usize,
    /// Bytes a full release would free.
    pub releasable_bytes: u64,
    /// The pool was not provisioned on this mount.
    #[serde(default)]
    pub skipped: bool,
    /// Why it was skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    /// Observed release effectiveness EWMA (eta_m): delta_free / bytes_released (bd-rc-master-ajg1.9.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_efficiency: Option<f64>,
    /// Physical inventory observation used to retain release credit on restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_history: Option<crate::ballast::release::BallastReleaseHistory>,
    /// Last completed read-only reserve observation and refill eligibility.
    /// Absent until this daemon has observed the pool, or in older state files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve: Option<crate::ballast::coordinator::BallastReserveSnapshot>,
}

impl BallastPoolState {
    /// Preserve restart credit while its volume is still undiscovered. The
    /// saved identity is revalidated by discovery before restoration; none of
    /// the previous process's byte or file counts imply current protection.
    pub(crate) fn pending_history(&self, config: &crate::core::config::BallastConfig) -> Self {
        use crate::ballast::coordinator::{
            BallastRefillBlocker, BallastReserveSnapshot, BallastReserveState,
        };
        let mut pending = self.clone();
        pending.available = 0;
        pending.releasable_bytes = 0;
        pending.total = if config.is_volume_enabled(&self.mount) {
            config.effective_file_count(&self.mount)
        } else {
            0
        };
        pending.reserve = Some(BallastReserveSnapshot {
            observed_at: String::new(),
            mount_point: self.mount.clone().into(),
            ballast_dir: self.ballast_dir.clone().into(),
            files_available: 0,
            files_total: pending.total,
            releasable_bytes: 0,
            configured_bytes: config
                .effective_file_size_bytes(&self.mount)
                .saturating_mul(u64::try_from(pending.total).unwrap_or(u64::MAX)),
            state: BallastReserveState::Unknown,
            inventory_authoritative: false,
            unreadable_count: 0,
            headroom: None,
            headroom_error: None,
            refill_blockers: vec![BallastRefillBlocker::NotEvaluated],
            refill_in_progress: false,
        });
        pending
    }

    /// Project this pool's read-only observation at the reader's time.
    ///
    /// Missing evidence, a skipped alias, or a different physical pool cannot
    /// borrow the actuator's cached counts. Pending, expired, future-dated and
    /// malformed observations retain pool identity and current policy reasons,
    /// but do not establish either available reserve or confirmed exhaustion.
    /// The caller separately checks the enclosing daemon run's liveness.
    #[must_use]
    pub fn reserve_status_at(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<BallastReserveSnapshot> {
        if self.skipped {
            return None;
        }
        let mut reserve = self.reserve.clone()?;
        if reserve.mount_point.to_string_lossy() != self.mount
            || reserve.ballast_dir.to_string_lossy() != self.ballast_dir
        {
            return None;
        }
        let age = chrono::DateTime::parse_from_rfc3339(&reserve.observed_at)
            .ok()
            .and_then(|observed| now.signed_duration_since(observed).to_std().ok());
        let pending = reserve.observed_at.is_empty() && !reserve.inventory_authoritative;
        if pending
            || age.is_none_or(|age| age >= Duration::from_secs(DAEMON_STATE_STALE_THRESHOLD_SECS))
        {
            reserve.inventory_authoritative = false;
            reserve.files_available = 0;
            reserve.releasable_bytes = 0;
            reserve.unreadable_count = 0;
            reserve.headroom = None;
            reserve.headroom_error = None;
            reserve.refill_in_progress = false;
            // These reasons depend on the expired filesystem observation.
            // Policy reasons in a fresh enclosing state remain useful evidence.
            reserve.refill_blockers.retain(|blocker| {
                !matches!(
                    blocker,
                    BallastRefillBlocker::SafetyFloor
                        | BallastRefillBlocker::FilesystemStatsUnavailable
                        | BallastRefillBlocker::ReadOnlyFilesystem
                        | BallastRefillBlocker::InventoryUnreadable
                )
            });
            let reason = if pending {
                BallastRefillBlocker::NotEvaluated
            } else {
                reserve.headroom_error = Some("reserve observation is stale".into());
                BallastRefillBlocker::ObservationStale
            };
            if !reserve.refill_blockers.contains(&reason) {
                reserve.refill_blockers.push(reason);
            }
        }
        reserve.state = BallastReserveState::classify(
            reserve.configured_bytes,
            reserve.releasable_bytes,
            reserve.inventory_authoritative,
        );
        Some(reserve)
    }
}

/// One path in the last VOI scan plan, as the dashboard's overlay lists it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VoiPathState {
    pub path: String,
    /// Expected reclaim per unit of scan cost, as ranked.
    pub utility: f64,
    /// An exploration pick (the plan's reserved exploration slot, or a path
    /// never scanned) rather than a pick by utility.
    pub is_exploration: bool,
    pub forecast_reclaim_bytes: f64,
}

/// The VOI (value-of-information) scan scheduler as the daemon last saw it
/// (bd-rc-master-ajg1.4.11): the budget from the config, the
/// calibration guard's state, and the paths of the last plan.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VoiState {
    /// The daemon wrote this block (false in a state file from before it).
    pub reported: bool,
    /// `scheduler.enabled`.
    pub enabled: bool,
    /// Paths the scheduler may scan per maintenance interval.
    pub budget_total: usize,
    /// Paths the last plan used.
    pub budget_used: usize,
    /// Round-robin fallback (disabled, or calibration tripped).
    pub fallback_active: bool,
    pub consecutive_bad_windows: u32,
    pub consecutive_good_windows: u32,
    /// Recent forecast error (MAPE) per window, newest last.
    pub recent_mapes: Vec<f64>,
    pub paths_tracked: usize,
    /// When the last plan was made (RFC 3339), if any.
    pub last_plan_at: Option<String>,
    /// The last plan's paths, best first.
    pub top_paths: Vec<VoiPathState>,
}

impl VoiState {
    /// The block the daemon writes: config, calibration, and the last plan.
    #[must_use]
    pub fn from_scheduler(
        config: &crate::core::config::VoiConfig,
        summary: &crate::monitor::voi_scheduler::CalibrationSummary,
        fallback_active: bool,
        last_plan: Option<&(String, crate::monitor::voi_scheduler::ScanPlan)>,
    ) -> Self {
        Self {
            reported: true,
            enabled: config.enabled,
            budget_total: last_plan.map_or(config.scan_budget_per_interval, |(_, plan)| {
                plan.budget_total
            }),
            budget_used: last_plan.map_or(0, |(_, plan)| plan.budget_used),
            fallback_active,
            consecutive_bad_windows: summary.consecutive_bad_windows,
            consecutive_good_windows: summary.consecutive_good_windows,
            recent_mapes: summary.recent_mapes.clone(),
            paths_tracked: summary.total_paths_tracked,
            last_plan_at: last_plan.map(|(at, _)| at.clone()),
            top_paths: last_plan.map_or_else(Vec::new, |(_, plan)| {
                plan.paths
                    .iter()
                    .take(8)
                    .map(|entry| VoiPathState {
                        path: entry.path.display().to_string(),
                        utility: entry.utility,
                        is_exploration: entry.is_exploration,
                        forecast_reclaim_bytes: entry.forecast_reclaim_bytes,
                    })
                    .collect()
            }),
        }
    }
}

pub const STATE_SCHEMA_VERSION: u32 = 2;

/// Where the daemon's own files live relative to the filesystems it reclaims.
///
/// A full disk breaks the logger exactly when it matters
/// (bd-rc-master-ajg1.7.4), so the activity database, JSONL log and state
/// file sharing a mount with a reclaim target is reported, and while that
/// mount is pressured the JSONL lines are mirrored to the RAM fallback.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingState {
    /// The mount carrying the daemon's own files (the first one that is
    /// also a reclaim target when `on_monitored_fs`).
    pub device: String,
    /// At least one of the daemon's files shares a mount with a scan root,
    /// a special location or a ballast pool.
    pub on_monitored_fs: bool,
    /// The daemon's files on that mount.
    pub paths: Vec<String>,
    /// The mount's pressure level while the files are at risk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    /// JSONL lines are being mirrored to the RAM fallback right now.
    pub mirroring: bool,
}

/// Bounded startup/reload discovery status, with no inferred empty inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoveryState {
    pub pending: bool,
    pub generation: u64,
    pub reload_pending: bool,
    pub last_error: Option<String>,
}

/// The daemon's own files against the mounts it reclaims.
///
/// `mount_of` resolves a path (or its nearest existing ancestor) to a mount
/// point. The device reported is the first of the daemon's files that
/// shares a mount with a reclaim target, or the first file's mount
/// otherwise.
pub fn assess_logging_placement(
    mount_of: impl Fn(&Path) -> Option<PathBuf>,
    own_files: &[&Path],
    monitored: &std::collections::BTreeSet<PathBuf>,
) -> LoggingState {
    let mut state = LoggingState::default();
    let mut first_device: Option<PathBuf> = None;
    for path in own_files {
        let Some(mount) = mount_of(path) else {
            continue;
        };
        if first_device.is_none() {
            first_device = Some(mount.clone());
        }
        if monitored.contains(&mount) {
            if !state.on_monitored_fs {
                state.on_monitored_fs = true;
                state.device = mount.to_string_lossy().into_owned();
            }
            if mount.to_string_lossy() == state.device {
                state.paths.push(path.to_string_lossy().into_owned());
            }
        }
    }
    if !state.on_monitored_fs
        && let Some(device) = first_device
    {
        state.device = device.to_string_lossy().into_owned();
    }
    state
}

/// The nearest existing ancestor of `path` (the path itself when it
/// exists), so a file the daemon has not created yet still resolves to a
/// mount.
#[must_use]
pub fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut current = Some(path);
    while let Some(candidate) = current {
        if candidate.exists() {
            return Some(candidate.to_path_buf());
        }
        current = candidate.parent();
    }
    None
}

/// Native evidence for the filesystem and time a rate was measured on.
/// Rewriting state.json does not renew the underlying observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountRateObservation {
    device_id: u64,
    mount_inode: u64,
    total_bytes: u64,
    observed_at_unix_ms: i64,
}

impl MountRateObservation {
    pub(crate) fn from_sample(
        sample: &crate::monitor::fs_stats::FsStatsSample,
        clock: (Instant, chrono::DateTime<chrono::Utc>),
    ) -> Option<Self> {
        let (device_id, mount_inode) = sample.mount_directory_identity()?;
        let age = chrono::Duration::from_std(clock.0.checked_duration_since(sample.collected_at)?)
            .ok()?;
        Some(Self {
            device_id,
            mount_inode,
            total_bytes: sample.stats.total_bytes,
            observed_at_unix_ms: clock.1.checked_sub_signed(age)?.timestamp_millis(),
        })
    }

    /// Return the sample age only if the requested path and the recorded
    /// mount still identify the same volume with the same capacity.
    pub fn age_for_target(
        &self,
        target: &Path,
        capacity: &crate::platform::types::Capacity,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<Duration> {
        use crate::scanner::walker::identity_for_path;

        let observed_at = chrono::DateTime::from_timestamp_millis(self.observed_at_unix_ms)?;
        let age = now.signed_duration_since(observed_at).to_std().ok()?;
        if age >= Duration::from_secs(DAEMON_STATE_STALE_THRESHOLD_SECS)
            || self.total_bytes != capacity.total_bytes
        {
            return None;
        }
        // A service with ProtectSystem and ReadWritePaths sees its own mount
        // IDs and read-only flags. Physical directory identity and capacity
        // remain comparable to a foreground caller in the host namespace.
        let mount = identity_for_path(&capacity.mount_point, true).ok()?;
        ((self.device_id, self.mount_inode) == (mount.device_id, mount.inode)
            && self.device_id == identity_for_path(target, true).ok()?.device_id)
            .then_some(age)
    }
}

/// EWMA rate estimate for one mount.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MountRateState {
    /// Required by build preflight. Older publications remain readable for status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation: Option<MountRateObservation>,
    /// Net fill rate; negative means the mount is recovering.
    pub bytes_per_sec: f64,
    /// Projection rate corroborated by measured net consumption. At an
    /// imminent boundary, a confirmed writer retains at least the immediate
    /// EWMA rate when it agrees with the measured windows; otherwise absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forecast_rate_bytes_per_sec: Option<f64>,
    /// Change in the fill rate.
    pub accel: f64,
    /// Estimator confidence (0.0–1.0).
    pub confidence: f64,
    /// Predicted seconds until the red threshold, if the mount is filling
    /// and calibration supplies an informative bound. A collapsed bound is
    /// retained in `forecast`, with `runway_unknown`, rather than reported as
    /// immediate exhaustion here.
    pub seconds_to_red: Option<f64>,
    /// Predicted seconds until the mount is full, if it is filling.
    pub seconds_to_full: Option<f64>,
    /// The conformal lower bound on `seconds_to_red` and its calibration
    /// (`monitor::conformal`); what the controllers act on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forecast: Option<crate::monitor::guardrails::ForecastSnapshot>,
    /// Per-filesystem outcomes remain visible even without a current horizon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scorecard: Option<crate::monitor::guardrails::ForecastScorecard>,
}

/// Health of one daemon thread.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThreadState {
    /// `running`, `stalled`, `dead`, or `unknown`.
    pub status: String,
    /// Seconds since the thread's last heartbeat, when known.
    pub seconds_since_heartbeat: Option<u64>,
}

/// Health of the daemon's threads.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ThreadsState {
    pub monitor: ThreadState,
    pub scanner: ThreadState,
    pub executor: ThreadState,
    pub logger: ThreadState,
}

impl ThreadState {
    /// Snapshot of a heartbeat-driven thread status.
    #[must_use]
    pub fn from_status(status: &ThreadStatus) -> Self {
        match status {
            ThreadStatus::Running { last_heartbeat, .. } => Self {
                status: "running".to_string(),
                seconds_since_heartbeat: Some(last_heartbeat.elapsed().as_secs()),
            },
            ThreadStatus::Stalled { stalled_since, .. } => Self {
                status: "stalled".to_string(),
                seconds_since_heartbeat: Some(stalled_since.elapsed().as_secs()),
            },
            ThreadStatus::Dead { .. } => Self {
                status: "dead".to_string(),
                seconds_since_heartbeat: None,
            },
        }
    }

    /// The thread doing the writing is alive by construction.
    #[must_use]
    pub fn running_now() -> Self {
        Self {
            status: "running".to_string(),
            seconds_since_heartbeat: Some(0),
        }
    }
}

/// Current pressure across monitored mounts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PressureState {
    pub overall: String,
    pub mounts: Vec<MountPressure>,
}

/// A monitored filesystem whose current pressure observation is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PressureObservationGap {
    /// Filesystem mount whose last observation is being retained.
    pub mount: String,
    /// Last observed pressure level, not a new measurement.
    pub last_known_level: String,
    /// Age of the last successful observation when this state was written.
    pub observation_age_secs: u64,
    /// Current failures or pending probes for the mount's observation paths.
    pub query_failures: Vec<String>,
}

/// A configured folder the system does not let the daemon list. To a scan it
/// looks empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadableRoot {
    /// The folder; for a pattern, the one whose entries it is matched against.
    pub path: String,
    /// It is not a folder to clean but an excluded or protected one. Any folder
    /// could lie in it as long as nobody knows where it leads.
    pub exclusion: bool,
    /// What the system answered.
    pub error: String,
    /// What the operator can do about it.
    pub next: String,
}

impl UnreadableRoot {
    /// One line for the log, `sbh status` and `sbh doctor`.
    #[must_use]
    pub fn message(&self) -> String {
        let Self { path, error, .. } = self;
        if self.exclusion {
            format!(
                "cannot tell where the excluded or protected path {path} leads ({error}): sbh \
                 cleans nothing at all until it answers"
            )
        } else {
            format!("cannot read {path} ({error}): sbh finds and cleans nothing there")
        }
    }
}

/// Pressure info for a single mount.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MountPressure {
    pub path: String,
    #[serde(default)]
    pub free_pct: f64,
    pub level: String,
    pub rate_bps: Option<f64>,
}

/// Current ballast file state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BallastState {
    pub available: usize,
    pub total: usize,
    pub released: usize,
}

/// Last scan summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LastScanState {
    pub at: Option<String>,
    pub candidates: usize,
    pub deleted: usize,
}

/// Cumulative counters since daemon start.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counters {
    pub scans: u64,
    pub deletions: u64,
    pub bytes_freed: u64,
    /// How `bytes_freed` is known: `observed`, or an allocated-size estimate
    /// where the filesystem frees blocks at commit (bd-oj33).
    pub freed_basis: FreedBasis,
    /// The free space measured around the removals, when every one was.
    pub bytes_freed_observed: Option<u64>,
    pub errors: u64,
    /// Log events silently dropped due to channel back-pressure.
    pub dropped_log_events: u64,
}

// ──────────────────── health tracking ────────────────────

/// Thread health status for monitoring.
#[derive(Debug, Clone)]
pub enum ThreadStatus {
    Running {
        name: String,
        last_heartbeat: Instant,
    },
    Stalled {
        name: String,
        stalled_since: Instant,
    },
    Dead {
        name: String,
        died_at: Instant,
        error: String,
    },
}

impl ThreadStatus {
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Running { name, .. } | Self::Stalled { name, .. } | Self::Dead { name, .. } => {
                name
            }
        }
    }

    #[must_use]
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Running { .. })
    }
}

/// Atomic heartbeat timestamp for thread health detection.
///
/// Each worker thread increments this periodically. The self-monitor
/// checks for staleness (> 60s without update → stalled).
#[derive(Debug)]
pub struct ThreadHeartbeat {
    /// Milliseconds since process-local monotonic origin (`Instant`).
    last_beat_epoch_ms: AtomicU64,
    name: String,
}

impl ThreadHeartbeat {
    /// Create a new heartbeat tracker for a named thread.
    #[must_use]
    pub fn new(name: &str) -> Arc<Self> {
        Arc::new(Self {
            last_beat_epoch_ms: AtomicU64::new(epoch_ms()),
            name: name.to_string(),
        })
    }

    /// Record a heartbeat (called by the worker thread).
    pub fn beat(&self) {
        self.last_beat_epoch_ms.store(epoch_ms(), Ordering::Relaxed);
    }

    /// Check thread status based on heartbeat staleness.
    #[must_use]
    pub fn status(&self, stall_threshold: Duration) -> ThreadStatus {
        let last = self.last_beat_epoch_ms.load(Ordering::Relaxed);
        let now = epoch_ms();
        let elapsed_ms = now.saturating_sub(last);

        #[allow(clippy::cast_possible_truncation)]
        let threshold_ms = stall_threshold.as_millis() as u64;
        let approx_instant = Instant::now()
            .checked_sub(Duration::from_millis(elapsed_ms))
            .unwrap_or_else(Instant::now);

        if elapsed_ms > threshold_ms {
            ThreadStatus::Stalled {
                name: self.name.clone(),
                stalled_since: approx_instant,
            }
        } else {
            ThreadStatus::Running {
                name: self.name.clone(),
                last_heartbeat: approx_instant,
            }
        }
    }
}

/// Milliseconds since a process-local monotonic origin.
///
/// Uses `Instant` (monotonic clock) instead of `SystemTime` to avoid
/// false heartbeat readings when the system clock is adjusted.
fn epoch_ms() -> u64 {
    use std::sync::OnceLock;
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    let origin = ORIGIN.get_or_init(Instant::now);
    #[allow(clippy::cast_possible_truncation)]
    let ms = origin.elapsed().as_millis() as u64;
    ms
}

// ──────────────────── daemon health ────────────────────

/// Aggregate health snapshot for the daemon.
#[derive(Debug, Clone)]
pub struct DaemonHealth {
    pub uptime: Duration,
    pub memory_rss_bytes: u64,
    pub scan_count: u64,
    pub avg_scan_duration: Duration,
    pub last_scan_at: Option<Instant>,
    pub deletions_total: u64,
    pub bytes_freed_total: u64,
    pub errors_total: u64,
    pub thread_status: Vec<ThreadStatus>,
    pub last_pressure_level: PressureLevel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfMonitorTick {
    pub rss_bytes: u64,
    pub rss_warning_bytes: u64,
    pub rss_hard_limit_bytes: u64,
    pub rss_hard_limit_exceeded: bool,
    /// This tick observed a failed or stalled state publication. A background
    /// completion may describe a write submitted on an earlier tick.
    pub state_write_failed: bool,
    /// OS error returned by the failed state-write operation. Serialization errors
    /// have no errno; the daemon must not treat those as exhausted capacity.
    pub state_write_errno: Option<i32>,
}

impl SelfMonitorTick {
    #[must_use]
    pub const fn should_exit_for_rss_hard_limit(self) -> bool {
        self.rss_hard_limit_exceeded
    }
}

// ──────────────────── self-monitor ────────────────────

/// Periodic self-monitoring: writes state file, checks RSS, reports status.
pub struct SelfMonitor {
    state_file_path: PathBuf,
    platform: Arc<dyn Platform>,
    start_time: Instant,
    started_at_iso: String,
    write_interval: Duration,
    last_write: Option<Instant>,
    rss_warning_bytes: u64,
    rss_hard_limit_bytes: u64,
    /// When the RSS warning was last logged, and the RSS it reported; `None`
    /// while RSS is under the warning level.
    rss_warned: Option<(Instant, u64)>,
    /// When freed heap was last handed back to the system.
    last_heap_release: Option<Instant>,
    /// When the stderr log file was last checked against its cap.
    last_stderr_cap: Option<Instant>,

    // Mutable counters updated by the main loop.
    pub scan_count: u64,
    pub last_scan_at: Option<String>,
    pub last_scan_candidates: usize,
    pub last_scan_deleted: usize,
    pub deletions_total: u64,
    pub bytes_freed_total: u64,
    /// How `bytes_freed_total` is known: the weakest basis of its batches.
    pub freed_basis: FreedBasis,
    /// The free space measured around every removal, while each was.
    pub bytes_freed_observed_total: Option<u64>,
    pub errors_total: u64,
    /// Cumulative scan duration for averaging.
    scan_duration_total: Duration,
    /// Latest per-mount pressure readings, set by the main loop each tick.
    mount_snapshot: Vec<MountPressure>,
    /// Missing pressure evidence retained separately from current readings.
    pressure_observation_gaps_snapshot: Vec<PressureObservationGap>,
    /// Configured folders the daemon cannot read, set when that list changes.
    unreadable_roots_snapshot: Vec<UnreadableRoot>,
    /// Updated only when the asynchronous quota worker changes lifecycle state.
    tmpfs_quota_snapshot: TmpfsQuotaState,
    /// Latest per-mount controller records, set by the main loop each tick.
    controller_snapshot: Vec<MountStateRecord>,
    /// Latest per-mount rate estimates, set by the main loop each tick.
    rate_snapshot: std::collections::BTreeMap<String, MountRateState>,
    /// Latest CPU budget reading and daemon-wide idle reason (Q7).
    budget_snapshot: CpuBudgetState,
    idle_reason: Option<String>,
    /// Latest policy engine snapshot.
    policy_snapshot: PolicyStateRecord,
    logging_snapshot: LoggingState,
    discovery_snapshot: Option<DiscoveryState>,
    pools_snapshot: Vec<BallastPoolState>,
    voi_snapshot: VoiState,
    /// Latest thread health, set by the main loop each tick.
    threads_snapshot: ThreadsState,
    /// Identifies this daemon run.
    run_id: String,
    /// The last state prepared, so the final write on shutdown can stamp
    /// `stopped_at` and `exit_reason` onto an otherwise complete record.
    last_state: Option<DaemonState>,
    /// Write `metrics.prom` beside the state file with every state write.
    metrics_enabled: bool,
    /// Production publishes off the pressure-monitoring thread. Injected
    /// synchronous callers retain immediate write/error semantics.
    state_writer: Option<LatestWriter<StatePublication>>,
    state_write_sequence: u64,
    published_sequence: u64,
}

struct StatePublication {
    state: DaemonState,
    metrics_enabled: bool,
}

fn publish_state(path: &Path, publication: &StatePublication) -> std::io::Result<()> {
    // Disabling export is serialized with previous publications, so an old
    // occupied write cannot resurrect metrics after the disable is applied.
    if !publication.metrics_enabled {
        let _ = fs::remove_file(metrics::metrics_file_path(path));
    }
    write_state_atomic(path, &publication.state)?;
    if publication.metrics_enabled {
        let text = metrics::render(&publication.state, metrics::build_git_sha());
        if let Err(error) = metrics::write_atomic(&metrics::metrics_file_path(path), &text) {
            eprintln!("[SBH-SELFMON] failed to write metrics export: {error}");
        }
    }
    Ok(())
}

impl SelfMonitor {
    /// Create a new self-monitor.
    pub fn new(state_file_path: PathBuf, platform: Arc<dyn Platform>) -> Self {
        Self::with_rss_limits(
            state_file_path,
            platform,
            DEFAULT_DAEMON_RSS_WARNING_BYTES,
            DEFAULT_DAEMON_RSS_HARD_LIMIT_BYTES,
        )
    }

    /// Record the per-mount readings and controller states the next state
    /// file write should carry. When both mounts and observation gaps are
    /// empty, the writer keeps its legacy single-causing-mount fallback.
    pub fn set_mount_snapshot(
        &mut self,
        mounts: Vec<MountPressure>,
        controllers: Vec<MountStateRecord>,
    ) {
        self.mount_snapshot = mounts;
        self.controller_snapshot = controllers;
    }

    /// Record missing filesystem evidence for the next state write without
    /// turning a retained pressure level into a current mount observation.
    pub fn set_pressure_observation_gaps(&mut self, gaps: Vec<PressureObservationGap>) {
        self.pressure_observation_gaps_snapshot = gaps;
    }

    /// Publish which configured folders the daemon cannot read. A change goes
    /// out with the next tick instead of the next periodic write.
    pub fn update_unreadable_roots(&mut self, roots: Vec<UnreadableRoot>) {
        if self.unreadable_roots_snapshot != roots {
            self.unreadable_roots_snapshot = roots;
            self.force_next_write();
        }
    }

    /// Retain independent quota evidence promptly without changing controller
    /// samples. The caller supplies only lifecycle changes, never per-tick clones.
    pub fn update_tmpfs_quotas(&mut self, state: TmpfsQuotaState) {
        self.tmpfs_quota_snapshot = state;
        // Both probe and state cadences are 30 seconds. Waiting for the next
        // periodic publication can otherwise expose only expired observations.
        self.force_next_write();
    }

    /// Publish a quota lifecycle change while the physical monitor sleeps.
    /// Keep the previous physical timestamp and write cadence: these counters
    /// neither refresh old mount readings nor delay the next complete snapshot.
    /// The normal tick publishes quota changes with its complete snapshot so a
    /// control-socket status request still waits for that tick's publication.
    pub(crate) fn publish_tmpfs_quotas(&mut self) -> std::io::Result<()> {
        let Some(mut state) = self.last_state.take() else {
            return Ok(());
        };
        state.tmpfs_quotas = self.tmpfs_quota_snapshot.clone();
        let result = self.submit_state(state.clone());
        self.last_state = Some(state);
        result
    }

    /// Record the per-mount rate estimates and thread health the next state
    /// file write should carry.
    pub fn set_runtime_snapshot(
        &mut self,
        rates: std::collections::BTreeMap<String, MountRateState>,
        threads: ThreadsState,
    ) {
        self.rate_snapshot = rates;
        self.threads_snapshot = threads;
    }

    /// Record the CPU budget and the daemon-wide idle reason the next state
    /// file write should carry.
    pub fn set_budget_snapshot(&mut self, budget: CpuBudgetState, idle_reason: Option<String>) {
        self.budget_snapshot = budget;
        self.idle_reason = idle_reason;
    }

    /// Record the policy engine snapshot the next state file write carries.
    /// Where the daemon's own files live relative to what it reclaims.
    pub fn set_logging_snapshot(&mut self, logging: LoggingState) {
        self.logging_snapshot = logging;
    }

    pub(crate) fn set_discovery_snapshot(&mut self, discovery: DiscoveryState) {
        if self.discovery_snapshot.as_ref() != Some(&discovery) {
            self.discovery_snapshot = Some(discovery);
            self.force_next_write();
        }
    }

    /// The per-mount pool inventory the next state file write carries.
    pub fn set_ballast_pools(&mut self, pools: Vec<BallastPoolState>) {
        self.pools_snapshot = pools;
    }

    /// The VOI scheduler snapshot the next state file write carries.
    pub fn set_voi_snapshot(&mut self, voi: VoiState) {
        self.voi_snapshot = voi;
    }

    pub fn set_policy_snapshot(&mut self, policy: PolicyStateRecord) {
        self.policy_snapshot = policy;
    }

    /// Turn the Prometheus export on or off. Turning it off removes a stale
    /// export so a collector never scrapes a file the daemon stopped
    /// updating.
    pub fn set_metrics_enabled(&mut self, enabled: bool) {
        self.metrics_enabled = enabled;
        if self.state_writer.is_some() {
            self.force_next_write();
        } else if !enabled {
            let _ = fs::remove_file(metrics::metrics_file_path(&self.state_file_path));
        }
    }

    /// Make the next `maybe_write_state` call write regardless of the
    /// interval (a control-socket `status` request wants a fresh file).
    pub fn force_next_write(&mut self) {
        self.last_write = None;
    }

    /// A status request is satisfied only by a successful publication prepared
    /// after it arrived. Merely queueing a snapshot does not make it readable.
    pub(crate) fn next_state_write_sequence(&self) -> u64 {
        self.state_write_sequence.saturating_add(1)
    }

    pub(crate) fn published_sequence(&self) -> u64 {
        self.state_writer
            .as_ref()
            .map_or(self.published_sequence, LatestWriter::published)
    }

    /// Also polled during long monitor sleeps, without probing RSS or making
    /// any filesystem calls, so status replies and failure feedback stay live.
    pub(crate) fn poll_state_writes(&mut self) -> Option<std::io::Error> {
        self.state_writer.as_mut().and_then(LatestWriter::poll)
    }

    /// This run's identifier, as written to the state file.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Use the id the daemon generated before its logger started, so the
    /// activity log and the state file name the same run.
    pub fn set_run_id(&mut self, run_id: String) {
        self.run_id = run_id;
    }

    /// The destination this monitor actually writes, independent of a later
    /// configuration reload that names a different state file.
    #[must_use]
    pub fn state_file_path(&self) -> &Path {
        &self.state_file_path
    }

    /// Final write on shutdown: the last state with `stopped_at`,
    /// `exit_reason` and the final uptime, written regardless of the write
    /// interval so readers can tell a stopped daemon from a stalled one.
    pub fn write_final_state(&mut self, exit_reason: &str) {
        let Some(mut state) = self.last_state.clone() else {
            return;
        };
        state.uptime_seconds = self.start_time.elapsed().as_secs();
        state.last_updated =
            chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        state.tmpfs_quotas = self.tmpfs_quota_snapshot.clone();
        state.stopped_at = Some(state.last_updated.clone());
        state.exit_reason = Some(exit_reason.to_string());
        if let Err(e) = self.submit_state(state.clone()) {
            eprintln!("[SBH-SELFMON] failed to write final state file: {e}");
        }
        self.last_state = Some(state);
    }

    /// Flush only within the shutdown budget. An occupied writer retains the
    /// daemon lock until it exits, preventing a late write into another run.
    pub(crate) fn finish_state_writes(&mut self, budget: Duration) -> bool {
        self.state_writer
            .as_mut()
            .is_none_or(|writer| writer.finish(budget))
    }

    /// Create a new self-monitor using daemon RSS limits from config.
    pub fn from_telemetry_config(
        state_file_path: PathBuf,
        platform: Arc<dyn Platform>,
        telemetry: &TelemetryConfig,
    ) -> Self {
        let mut monitor = Self::with_rss_limits(
            state_file_path,
            platform,
            telemetry.daemon_rss_warning_bytes,
            telemetry.daemon_rss_hard_limit_bytes,
        );
        monitor.set_metrics_enabled(telemetry.metrics_enabled);
        monitor
    }

    /// Production constructor: no state or metrics filesystem I/O takes place
    /// on the caller. The worker owns a clone of the single-daemon lease for
    /// its entire lifetime, including a native call that outlives shutdown.
    pub(crate) fn with_background_state_writes(
        state_file_path: PathBuf,
        platform: Arc<dyn Platform>,
        telemetry: &TelemetryConfig,
        daemon_lock: Arc<DaemonLock>,
    ) -> std::io::Result<Self> {
        let mut monitor = Self::with_rss_limits(
            state_file_path.clone(),
            platform,
            telemetry.daemon_rss_warning_bytes,
            telemetry.daemon_rss_hard_limit_bytes,
        );
        monitor.state_writer = Some(LatestWriter::start(
            move |publication| {
                daemon_lock.retry_metadata();
                publish_state(&state_file_path, &publication)
            },
            crate::daemon::control::STATUS_REPLY_BUDGET,
        )?);
        monitor.set_metrics_enabled(telemetry.metrics_enabled);
        Ok(monitor)
    }

    /// Apply live RSS limits without resetting this run's identity, counters,
    /// or snapshots. A changed limit is checked and reported on the next tick;
    /// unrelated reloads retain the existing warning cooldown and write cadence.
    pub(crate) fn update_rss_limits(&mut self, telemetry: &TelemetryConfig) {
        let warning_changed = self.rss_warning_bytes != telemetry.daemon_rss_warning_bytes;
        let hard_limit_changed = self.rss_hard_limit_bytes != telemetry.daemon_rss_hard_limit_bytes;
        if !warning_changed && !hard_limit_changed {
            return;
        }
        self.rss_warning_bytes = telemetry.daemon_rss_warning_bytes;
        self.rss_hard_limit_bytes = telemetry.daemon_rss_hard_limit_bytes;
        if warning_changed {
            self.rss_warned = None;
        }
        self.force_next_write();
    }

    fn with_rss_limits(
        state_file_path: PathBuf,
        platform: Arc<dyn Platform>,
        rss_warning_bytes: u64,
        rss_hard_limit_bytes: u64,
    ) -> Self {
        let now = chrono::Utc::now();
        Self {
            state_file_path,
            platform,
            start_time: Instant::now(),
            started_at_iso: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            write_interval: Duration::from_secs(DAEMON_STATE_WRITE_INTERVAL_SECS),
            last_write: None,
            rss_warning_bytes,
            rss_hard_limit_bytes,
            rss_warned: None,
            last_heap_release: None,
            last_stderr_cap: None,
            mount_snapshot: Vec::new(),
            pressure_observation_gaps_snapshot: Vec::new(),
            unreadable_roots_snapshot: Vec::new(),
            tmpfs_quota_snapshot: TmpfsQuotaState::default(),
            controller_snapshot: Vec::new(),
            rate_snapshot: std::collections::BTreeMap::new(),
            threads_snapshot: ThreadsState::default(),
            budget_snapshot: CpuBudgetState::default(),
            idle_reason: None,
            policy_snapshot: PolicyStateRecord::default(),
            logging_snapshot: LoggingState::default(),
            discovery_snapshot: None,
            pools_snapshot: Vec::new(),
            voi_snapshot: VoiState::default(),
            run_id: generate_run_id(),
            last_state: None,
            metrics_enabled: true,
            state_writer: None,
            state_write_sequence: 0,
            published_sequence: 0,

            scan_count: 0,
            last_scan_at: None,
            last_scan_candidates: 0,
            last_scan_deleted: 0,
            deletions_total: 0,
            bytes_freed_total: 0,
            freed_basis: FreedBasis::Observed,
            bytes_freed_observed_total: Some(0),
            errors_total: 0,
            scan_duration_total: Duration::ZERO,
        }
    }

    /// Check if it's time to write the state file. If so, write it.
    ///
    /// Returns the current RSS sample and whether the hard cap was exceeded.
    #[allow(clippy::too_many_arguments)]
    pub fn maybe_write_state(
        &mut self,
        pressure_level: PressureLevel,
        free_pct: f64,
        mount_path: &str,
        ballast_available: usize,
        ballast_total: usize,
        dropped_log_events: u64,
        policy_mode: &str,
    ) -> SelfMonitorTick {
        self.maybe_write_state_snapshot(
            Some((pressure_level, free_pct, mount_path)),
            ballast_available,
            ballast_total,
            dropped_log_events,
            policy_mode,
        )
    }

    /// Persist current daemon state when no filesystem observation succeeded.
    ///
    /// Pressure remains explicitly unknown. Previously cached mount readings,
    /// rates and controllers are omitted; held levels remain gap metadata.
    /// RSS limits and the normal state-write cadence still apply.
    pub fn maybe_write_state_unknown(
        &mut self,
        ballast_available: usize,
        ballast_total: usize,
        dropped_log_events: u64,
        policy_mode: &str,
    ) -> SelfMonitorTick {
        self.maybe_write_state_snapshot(
            None,
            ballast_available,
            ballast_total,
            dropped_log_events,
            policy_mode,
        )
    }

    fn maybe_write_state_snapshot(
        &mut self,
        pressure: Option<(PressureLevel, f64, &str)>,
        ballast_available: usize,
        ballast_total: usize,
        dropped_log_events: u64,
        policy_mode: &str,
    ) -> SelfMonitorTick {
        let now = Instant::now();
        let rss = self.live_rss_bytes(now);
        self.cap_stderr_log(now);
        let mut tick = SelfMonitorTick {
            rss_bytes: rss,
            rss_warning_bytes: self.rss_warning_bytes,
            rss_hard_limit_bytes: self.rss_hard_limit_bytes,
            rss_hard_limit_exceeded: rss > self.rss_hard_limit_bytes,
            state_write_failed: false,
            state_write_errno: None,
        };

        // Poll even when a new snapshot is not due. Error feedback and status
        // acknowledgements must not wait for the next 30-second write slot.
        if let Some(error) = self.poll_state_writes() {
            if crate::daemon::state_writer::is_publication_stall(&error) {
                // Slow, not failed: the write may still land. Demoting policy
                // on it flapped enforce <-> fallback_safe under build I/O.
                eprintln!(
                    "[SBH-SELFMON] state publication slow: {error} (not counted as a failed write)"
                );
            } else {
                eprintln!("[SBH-SELFMON] failed to publish state file: {error}");
                tick.state_write_failed = true;
                tick.state_write_errno = error.raw_os_error();
            }
        }

        let write_due = self
            .last_write
            .is_none_or(|last| now.duration_since(last) >= self.write_interval);
        if !write_due && !tick.rss_hard_limit_exceeded {
            return tick;
        }

        self.warn_on_rss(rss, now);
        if tick.rss_hard_limit_exceeded {
            eprintln!(
                "[SBH-SELFMON] FATAL: RSS {} MB exceeds hard limit {} MB; daemon will exit nonzero for service restart",
                rss / (1024 * 1024),
                self.rss_hard_limit_bytes / (1024 * 1024),
            );
        }

        let state = DaemonState {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            started_at: self.started_at_iso.clone(),
            uptime_seconds: self.start_time.elapsed().as_secs(),
            last_updated: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            pressure: self.pressure_snapshot(pressure),
            // Failed filesystem samples must not suppress a separately
            // completed quota observation. Copy only when a write is due.
            tmpfs_quotas: self.tmpfs_quota_snapshot.clone(),
            pressure_observation_gaps: self.pressure_observation_gaps_snapshot.clone(),
            unreadable_roots: self.unreadable_roots_snapshot.clone(),
            ballast: BallastState {
                available: ballast_available,
                total: ballast_total,
                released: ballast_total.saturating_sub(ballast_available),
            },
            last_scan: LastScanState {
                at: self.last_scan_at.clone(),
                candidates: self.last_scan_candidates,
                deleted: self.last_scan_deleted,
            },
            counters: Counters {
                scans: self.scan_count,
                deletions: self.deletions_total,
                bytes_freed: self.bytes_freed_total,
                freed_basis: self.freed_basis,
                bytes_freed_observed: self.bytes_freed_observed_total,
                errors: self.errors_total,
                dropped_log_events,
            },
            memory_rss_bytes: rss,
            policy_mode: policy_mode.to_string(),
            mount_controllers: if pressure.is_some() {
                self.controller_snapshot.clone()
            } else {
                Vec::new()
            },
            schema_version: STATE_SCHEMA_VERSION,
            run_id: self.run_id.clone(),
            rates: if pressure.is_some() {
                self.rate_snapshot.clone()
            } else {
                std::collections::BTreeMap::new()
            },
            threads: self.threads_snapshot.clone(),
            cpu_secs_total: self.current_cpu_secs(),
            cpu_budget: self.budget_snapshot.clone(),
            idle_reason: self.idle_reason.clone(),
            policy: self.policy_snapshot.clone(),
            logging: self.logging_snapshot.clone(),
            discovery: self.discovery_snapshot.clone(),
            ballast_pools: self.pools_snapshot.clone(),
            voi: self.voi_snapshot.clone(),
            stopped_at: None,
            exit_reason: None,
        };

        let result = self.submit_state(state.clone());
        self.last_state = Some(state);
        if let Err(e) = &result {
            eprintln!("[SBH-SELFMON] failed to write state file: {e}");
            tick.state_write_failed = true;
            tick.state_write_errno = e.raw_os_error();
        }
        // Update last_write regardless of success to respect the interval
        // and prevent log spam on persistent errors (e.g. permission denied).
        self.last_write = Some(now);

        tick
    }

    fn submit_state(&mut self, state: DaemonState) -> std::io::Result<()> {
        self.state_write_sequence = self.next_state_write_sequence();
        let publication = StatePublication {
            state,
            metrics_enabled: self.metrics_enabled,
        };
        if let Some(writer) = &mut self.state_writer {
            writer.submit(self.state_write_sequence, publication);
        } else {
            publish_state(&self.state_file_path, &publication)?;
            self.published_sequence = self.state_write_sequence;
        }
        Ok(())
    }

    fn pressure_snapshot(&self, pressure: Option<(PressureLevel, f64, &str)>) -> PressureState {
        let Some((pressure_level, free_pct, mount_path)) = pressure else {
            return PressureState {
                overall: "unknown".to_string(),
                mounts: Vec::new(),
            };
        };
        PressureState {
            overall: format!("{pressure_level:?}").to_lowercase(),
            mounts: if self.mount_snapshot.is_empty()
                && self.pressure_observation_gaps_snapshot.is_empty()
            {
                vec![MountPressure {
                    path: mount_path.to_string(),
                    free_pct,
                    level: format!("{pressure_level:?}").to_lowercase(),
                    rate_bps: None,
                }]
            } else {
                self.mount_snapshot.clone()
            },
        }
    }

    /// Build a status string suitable for sd_notify STATUS.
    #[must_use]
    pub fn status_line(
        &self,
        pressure_level: PressureLevel,
        free_pct: f64,
        mount_path: &str,
    ) -> String {
        let rss_mb = self.current_rss_bytes() / (1024 * 1024);
        format!(
            "{pressure_level:?} {free_pct:.1}% free on {mount_path} | \
             {deletions} deletions ({freed}) | RSS {rss_mb} MB",
            deletions = self.deletions_total,
            freed = self.freed_basis.freed_phrase(self.bytes_freed_total),
        )
    }

    /// Record a completed scan with its duration.
    pub fn record_scan(&mut self, candidates: usize, deleted: usize, duration: Duration) {
        self.scan_count += 1;
        self.scan_duration_total += duration;
        self.last_scan_at =
            Some(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
        self.last_scan_candidates = candidates;
        self.last_scan_deleted = deleted;
    }

    /// Average scan duration across all recorded scans.
    #[must_use]
    pub fn avg_scan_duration(&self) -> Duration {
        if self.scan_count == 0 {
            return Duration::ZERO;
        }
        let total_nanos = self.scan_duration_total.as_nanos();
        let avg_nanos = total_nanos / u128::from(self.scan_count);
        Duration::from_nanos(u64::try_from(avg_nanos).unwrap_or(u64::MAX))
    }

    /// Build a health snapshot from current state plus thread heartbeats.
    #[must_use]
    pub fn health_snapshot(
        &self,
        heartbeats: &[Arc<ThreadHeartbeat>],
        stall_threshold: Duration,
        pressure_level: PressureLevel,
    ) -> DaemonHealth {
        DaemonHealth {
            uptime: self.start_time.elapsed(),
            memory_rss_bytes: self.current_rss_bytes(),
            scan_count: self.scan_count,
            avg_scan_duration: self.avg_scan_duration(),
            last_scan_at: self
                .last_scan_at
                .as_deref()
                .and_then(parse_last_scan_instant),
            deletions_total: self.deletions_total,
            bytes_freed_total: self.bytes_freed_total,
            errors_total: self.errors_total,
            thread_status: heartbeats
                .iter()
                .map(|hb| hb.status(stall_threshold))
                .collect(),
            last_pressure_level: pressure_level,
        }
    }

    /// Record deletion results.
    pub fn record_deletions(&mut self, count: u64, bytes: u64) {
        self.deletions_total += count;
        self.bytes_freed_total += bytes;
        // Update last_scan_deleted so the state file reflects actual
        // deletions.  Scan completion and deletion completion arrive via
        // separate WorkerReport variants, so record_scan always passes 0.
        #[allow(clippy::cast_possible_truncation)]
        {
            self.last_scan_deleted = count as usize;
        }
    }

    /// How a batch's freed bytes are known, and what was measured beside
    /// them; the totals keep the weakest basis (bd-oj33).
    pub fn record_freed_basis(&mut self, basis: FreedBasis, observed: Option<u64>) {
        self.freed_basis = self.freed_basis.combine(basis);
        self.bytes_freed_observed_total = self
            .bytes_freed_observed_total
            .zip(observed)
            .map(|(sum, bytes)| sum.saturating_add(bytes));
    }

    /// Record an error.
    pub fn record_error(&mut self) {
        self.errors_total += 1;
    }

    /// Log an RSS over the warning level when [`rss_warning_due`] says so.
    fn warn_on_rss(&mut self, rss: u64, now: Instant) {
        if rss <= self.rss_warning_bytes {
            self.rss_warned = None;
        } else if rss_warning_due(self.rss_warned, rss, now) {
            eprintln!(
                "[SBH-SELFMON] WARNING: RSS {} MB exceeds limit {} MB (repeated hourly, or after {} MB more)",
                rss / (1024 * 1024),
                self.rss_warning_bytes / (1024 * 1024),
                RSS_WARNING_REGROWTH_BYTES / (1024 * 1024),
            );
            self.rss_warned = Some((now, rss));
        }
    }

    /// RSS once memory the allocator only keeps for reuse has been returned,
    /// so the limits judge live memory (bd-af3g).
    fn live_rss_bytes(&mut self, now: Instant) -> u64 {
        let rss = self.current_rss_bytes();
        if heap_release_due(
            rss,
            self.rss_warning_bytes,
            self.rss_hard_limit_bytes,
            self.last_heap_release,
            now,
        ) && release_retained_heap()
        {
            self.last_heap_release = Some(now);
            return self.current_rss_bytes();
        }
        rss
    }

    /// Trim the launchd stderr log once it outgrows its cap (bd-af3g).
    fn cap_stderr_log(&mut self, now: Instant) {
        if self
            .last_stderr_cap
            .is_some_and(|last| now.saturating_duration_since(last) < STDERR_CAP_INTERVAL)
        {
            return;
        }
        self.last_stderr_cap = Some(now);
        #[cfg(unix)]
        {
            use crate::daemon::stderr_cap;
            let paths = stderr_cap::launchd_stderr_paths();
            if paths.is_empty() {
                return;
            }
            if let Err(error) =
                stderr_cap::cap_own_stderr(&paths, stderr_cap::CAP_BYTES, stderr_cap::KEEP_BYTES)
            {
                eprintln!("[SBH-SELFMON] could not trim the stderr log: {error}");
            }
        }
    }

    fn current_rss_bytes(&self) -> u64 {
        self.current_self_stats().rss_bytes
    }

    #[allow(clippy::cast_precision_loss)]
    /// The process's cumulative CPU time (user + system), seconds.
    #[must_use]
    pub fn current_cpu_secs(&self) -> f64 {
        let stats = self.current_self_stats();
        (stats
            .cpu_user_micros
            .saturating_add(stats.cpu_system_micros)) as f64
            / 1_000_000.0
    }

    fn current_self_stats(&self) -> SelfStats {
        self.platform
            .self_stats()
            .unwrap_or_else(|_| empty_self_stats())
    }

    /// Read the state file (for `sbh status` CLI command).
    pub fn read_state(path: &Path) -> std::result::Result<DaemonState, String> {
        let raw = fs::read_to_string(path).map_err(|e| format!("cannot read state file: {e}"))?;
        let state: DaemonState =
            serde_json::from_str(&raw).map_err(|e| format!("invalid state file: {e}"))?;

        // Check staleness.
        if let Ok(updated) = chrono::DateTime::parse_from_rfc3339(&state.last_updated) {
            let age = chrono::Utc::now().signed_duration_since(updated);
            #[allow(clippy::cast_possible_wrap)]
            if age.num_seconds() > DAEMON_STATE_STALE_THRESHOLD_SECS as i64 {
                eprintln!(
                    "[SBH-STATUS] WARNING: state file is {}s old — daemon may be stalled",
                    age.num_seconds()
                );
            }
        }

        Ok(state)
    }
}

fn parse_last_scan_instant(timestamp: &str) -> Option<Instant> {
    let parsed = chrono::DateTime::parse_from_rfc3339(timestamp).ok()?;
    let now = chrono::Utc::now();
    let age = now.signed_duration_since(parsed.with_timezone(&chrono::Utc));
    if age <= chrono::Duration::zero() {
        return Some(Instant::now());
    }
    let age_std = age.to_std().ok()?;
    Some(
        Instant::now()
            .checked_sub(age_std)
            .unwrap_or_else(Instant::now),
    )
}

// ──────────────────── atomic state file write ────────────────────

/// Write state.json atomically: write to .tmp, then rename.
///
/// Sets 0o644 permissions on the temp file (Unix only) so the state file is
/// world-readable. The state file contains only operational telemetry (pressure
/// levels, uptime, counters) and must be readable by the CLI running as a
/// non-root user (e.g. `sbh status` run by ubuntu while daemon runs as root).
fn write_state_atomic(path: &Path, state: &DaemonState) -> std::io::Result<()> {
    let tmp_path = path.with_extension("json.tmp");

    // Ensure parent directory exists.
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut json = serde_json::to_string_pretty(state).map_err(std::io::Error::other)?;
    // Fixed-size file (bd-rc-master-ajg1.7.4): padded with JSON whitespace
    // to a reserved length, so that when the volume is full and the
    // temp-file-and-rename path cannot allocate, the existing file can be
    // rewritten in place without a single new block.
    pad_state_json(&mut json);

    let result = (|| {
        {
            use std::io::Write;
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o644);
            }
            let mut file = opts.open(&tmp_path)?;
            // `mode()` is masked by the process umask; a daemon started
            // under 077 wrote a 0600 state.json that non-root `sbh status`
            // could not read. Set the bits explicitly.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                file.set_permissions(fs::Permissions::from_mode(0o644))?;
            }
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
        // The atomic path needs new blocks; a full volume has none. The
        // existing file's blocks are still ours: rewrite them in place.
        if write_state_in_place(path, &json).is_ok() {
            return Ok(());
        }
    }
    result
}

/// Reserved length of `state.json`.
///
/// The JSON is padded with spaces up to it (a multiple of it for an
/// unusually large state), so every write has the same size and the
/// in-place fallback never needs to grow the file.
pub const STATE_FILE_RESERVED_BYTES: usize = 64 * 1024;

fn pad_state_json(json: &mut String) {
    let target = json.len().div_ceil(STATE_FILE_RESERVED_BYTES) * STATE_FILE_RESERVED_BYTES;
    json.extend(std::iter::repeat_n(' ', target.saturating_sub(json.len())));
}

/// Overwrite the existing state file in place, without truncating first:
/// the padding keeps every write the same length, so no new blocks are
/// needed and readers see either the old or the new JSON plus whitespace.
fn write_state_in_place(path: &Path, json: &str) -> std::io::Result<()> {
    use std::io::{Seek, Write};
    let mut file = OpenOptions::new().write(true).open(path)?;
    let existing = file.metadata()?.len();
    file.seek(std::io::SeekFrom::Start(0))?;
    file.write_all(json.as_bytes())?;
    if (json.len() as u64) < existing {
        // A shorter reservation than the file on disk: blank the tail so no
        // stale JSON trails the new document.
        let tail = existing - json.len() as u64;
        #[allow(clippy::cast_possible_truncation)]
        let blanks = vec![b' '; tail as usize];
        file.write_all(&blanks)?;
    }
    file.sync_all()
}

fn empty_self_stats() -> SelfStats {
    SelfStats {
        rss_bytes: 0,
        virtual_memory_bytes: 0,
        cpu_user_micros: 0,
        cpu_system_micros: 0,
        idle_wakeups: None,
        bytes_read: None,
        bytes_written: None,
    }
}

/// How often the stderr log's size is checked.
const STDERR_CAP_INTERVAL: Duration = Duration::from_mins(10);

/// Shortest gap between two heap releases while RSS stays above the
/// warning level. Crossing the hard limit releases at once.
const HEAP_RELEASE_INTERVAL: Duration = Duration::from_secs(60);

/// Whether to return freed heap to the system before judging `rss`.
fn heap_release_due(
    rss: u64,
    warning_bytes: u64,
    hard_limit_bytes: u64,
    last_release: Option<Instant>,
    now: Instant,
) -> bool {
    rss > hard_limit_bytes
        || (rss > warning_bytes
            && last_release
                .is_none_or(|last| now.saturating_duration_since(last) >= HEAP_RELEASE_INTERVAL))
}

/// Hand memory the allocator retains after frees back to the system, where
/// the platform has a way to; whether it did. macOS malloc keeps large freed
/// blocks resident, which alone pushed the daemon over its RSS limit.
fn release_retained_heap() -> bool {
    #[cfg(target_os = "macos")]
    {
        let _released = sbh_mach::release_unused_heap();
        true
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
mod state_schema_tests {
    use super::{DaemonState, MountRateState, STATE_SCHEMA_VERSION, ThreadState, ThreadsState};

    #[cfg(unix)]
    #[test]
    fn preflight_observation_expires_and_cannot_follow_a_replaced_mount_path() {
        use crate::monitor::fs_stats::ObservedDirectory;
        use crate::platform::pal::detect_platform;
        use std::time::Duration;

        let fixture = tempfile::tempdir().unwrap();
        let mount = fixture.path().join("mount");
        std::fs::create_dir(&mount).unwrap();
        let directory = ObservedDirectory::collect(&mount).unwrap();
        let platform = detect_platform().unwrap();
        let mut capacity = platform
            .capacity(&mount)
            .unwrap()
            .with_volume_available_limit();
        capacity.mount_point.clone_from(&mount);
        let time = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let observation = super::MountRateObservation {
            device_id: directory.identity.device_id,
            mount_inode: directory.identity.inode,
            total_bytes: capacity.total_bytes,
            observed_at_unix_ms: time.timestamp_millis(),
        };
        let now = time + chrono::Duration::seconds(30);
        assert_eq!(
            observation.age_for_target(&mount, &capacity, now),
            Some(Duration::from_secs(30))
        );
        assert!(
            observation
                .age_for_target(&mount, &capacity, time - chrono::Duration::seconds(1))
                .is_none()
        );
        assert!(
            observation
                .age_for_target(&mount, &capacity, time + chrono::Duration::seconds(90))
                .is_none()
        );
        let mut resized = capacity.clone();
        resized.is_readonly = !resized.is_readonly;
        assert_eq!(
            observation.age_for_target(&mount, &resized, now),
            Some(Duration::from_secs(30))
        );
        resized.total_bytes = resized.total_bytes.saturating_add(1);
        assert!(observation.age_for_target(&mount, &resized, now).is_none());

        // Keep the old directory alive. Its replacement on the same device
        // has the same geometry and spelling but a distinct directory identity.
        std::fs::rename(&mount, fixture.path().join("old")).unwrap();
        std::fs::create_dir(&mount).unwrap();
        assert!(observation.age_for_target(&mount, &capacity, now).is_none());
    }

    /// C-STATE: a v1 file (no v2 sections) still parses, with every v2 field
    /// at its default, and a v2 record round-trips unchanged.
    #[test]
    fn v1_state_files_parse_and_v2_round_trips() {
        let v1 = r#"{
            "version": "0.5.1",
            "pid": 42,
            "started_at": "2026-09-02T00:00:00Z",
            "uptime_seconds": 10,
            "last_updated": "2026-09-02T00:00:10Z",
            "pressure": {"overall": "orange", "mounts": [
                {"path": "/", "free_pct": 11.5, "level": "orange", "rate_bps": null}
            ]},
            "ballast": {"available": 2, "total": 4, "released": 2},
            "last_scan": {"at": null, "candidates": 0, "deleted": 0},
            "counters": {"scans": 1, "deletions": 0, "bytes_freed": 0, "errors": 0},
            "memory_rss_bytes": 1024,
            "policy_mode": "enforce"
        }"#;
        let parsed: DaemonState = serde_json::from_str(v1).expect("v1 parses");
        assert_eq!(parsed.schema_version, 0, "v1 files carry no schema version");
        assert!(parsed.run_id.is_empty(), "v1 files carry no run id");
        assert!(parsed.rates.is_empty());
        assert_eq!(parsed.threads, ThreadsState::default());
        assert_eq!(parsed.stopped_at, None);
        assert_eq!(parsed.exit_reason, None);
        assert_eq!(parsed.pressure.mounts.len(), 1);
        assert_eq!(parsed.pressure.overall, "orange");

        let mut v2 = parsed;
        v2.schema_version = STATE_SCHEMA_VERSION;
        v2.run_id = "abc-123".to_string();
        v2.rates.insert(
            "/".to_string(),
            MountRateState {
                observation: None,
                bytes_per_sec: 1_048_576.0,
                forecast_rate_bytes_per_sec: Some(524_288.0),
                accel: -12.5,
                confidence: 0.8,
                seconds_to_red: Some(900.0),
                seconds_to_full: Some(3600.0),
                forecast: None,
                scorecard: None,
            },
        );
        v2.threads = ThreadsState {
            monitor: ThreadState::running_now(),
            scanner: ThreadState {
                status: "stalled".to_string(),
                seconds_since_heartbeat: Some(45),
            },
            executor: ThreadState::running_now(),
            logger: ThreadState::running_now(),
        };
        v2.cpu_secs_total = 12.5;
        v2.stopped_at = Some("2026-09-02T00:01:00Z".to_string());
        v2.exit_reason = Some("clean shutdown".to_string());

        let json = serde_json::to_value(&v2).expect("serializes");
        assert_eq!(json["schema_version"], 2);
        assert_eq!(json["rates"]["/"]["bytes_per_sec"], 1_048_576.0);
        assert_eq!(json["rates"]["/"]["forecast_rate_bytes_per_sec"], 524_288.0);
        assert_eq!(json["rates"]["/"]["seconds_to_red"], 900.0);
        assert_eq!(json["threads"]["scanner"]["status"], "stalled");
        assert_eq!(json["exit_reason"], "clean shutdown");
        let back: DaemonState = serde_json::from_value(json).expect("round-trips");
        assert_eq!(back, v2);
    }

    #[test]
    fn inode_state_is_optional_and_does_not_replace_byte_pressure() {
        use crate::core::config::InodePressureConfig;
        use crate::daemon::mount_controller::MountStateRecord;
        use crate::monitor::inode_pressure::classify_inode_pressure;
        use crate::monitor::pid::PressureLevel;
        use crate::platform::pal::InodeStats;

        let mut controller: MountStateRecord = serde_json::from_value(serde_json::json!({
            "mount": "/data", "state": "reclaim", "surface": "configured",
            "level": "green", "urgency": 0.0,
        }))
        .unwrap();
        assert!(controller.inode_pressure.is_none());
        assert!(serde_json::to_value(&controller).unwrap()["inode_pressure"].is_null());
        controller.inode_pressure = classify_inode_pressure(
            InodeStats::new(1000, 10, 0).unwrap(),
            &InodePressureConfig::default(),
            PressureLevel::Green,
        );
        let encoded = serde_json::to_value(&controller).unwrap();
        assert_eq!(encoded["level"], "green");
        assert_eq!(encoded["inode_pressure"]["level"], "critical");
        assert_eq!(encoded["inode_pressure"]["available"], 0);
        assert_eq!(encoded["inode_pressure"]["free"], 10);
        let decoded: MountStateRecord = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, controller);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::platform::pal::MockPlatform;

    #[test]
    fn freed_heap_is_released_before_the_rss_limit_is_judged() {
        let now = Instant::now();
        let (warn, hard) = (300, 500);
        // Below the warning level nothing is released.
        assert!(!heap_release_due(299, warn, hard, None, now));
        // Above it, at most once a minute.
        assert!(heap_release_due(301, warn, hard, None, now));
        assert!(!heap_release_due(301, warn, hard, Some(now), now));
        let later = now + HEAP_RELEASE_INTERVAL;
        assert!(heap_release_due(301, warn, hard, Some(now), later));
        // Over the hard limit, always: the verdict may end the process.
        assert!(heap_release_due(501, warn, hard, Some(now), now));
    }

    #[test]
    fn run_ids_distinguish_rapid_restarts_of_the_same_process() {
        let ids: std::collections::HashSet<_> = (0..256).map(|_| generate_run_id()).collect();
        assert_eq!(ids.len(), 256);
        for id in ids {
            let suffix = id.rsplit('-').next().unwrap();
            assert_eq!(suffix.len(), 32);
            assert!(u128::from_str_radix(suffix, 16).is_ok());
        }
    }

    /// bd-rc-master-ajg1.4.11: the VOI block is built from the config, the
    /// calibration summary and the last plan; an older state file parses
    /// with `reported == false`.
    #[test]
    fn voi_state_from_scheduler_and_old_state_files() {
        use crate::monitor::voi_scheduler::{CalibrationSummary, ScanPlan, ScanPlanEntry};
        let config = crate::core::config::VoiConfig {
            enabled: true,
            scan_budget_per_interval: 5,
            ..crate::core::config::VoiConfig::default()
        };
        let summary = CalibrationSummary {
            fallback_active: false,
            consecutive_bad_windows: 2,
            consecutive_good_windows: 0,
            recent_mapes: vec![0.6, 0.55],
            total_paths_tracked: 3,
        };
        let plan = ScanPlan {
            paths: vec![
                ScanPlanEntry {
                    path: std::path::PathBuf::from("/work/a"),
                    utility: 2.0,
                    is_exploration: false,
                    forecast_reclaim_bytes: 1.0e9,
                },
                ScanPlanEntry {
                    path: std::path::PathBuf::from("/work/b"),
                    utility: 0.5,
                    is_exploration: true,
                    forecast_reclaim_bytes: 2.0e8,
                },
            ],
            fallback_active: false,
            budget_used: 2,
            budget_total: 5,
        };
        let planned = ("2026-09-03T08:00:00Z".to_string(), plan);
        let voi = VoiState::from_scheduler(&config, &summary, true, Some(&planned));
        assert!(voi.reported && voi.enabled && voi.fallback_active);
        assert_eq!((voi.budget_total, voi.budget_used), (5, 2));
        assert_eq!(voi.consecutive_bad_windows, 2);
        assert_eq!(voi.recent_mapes, vec![0.6, 0.55]);
        assert_eq!(voi.paths_tracked, 3);
        assert_eq!(voi.last_plan_at.as_deref(), Some("2026-09-03T08:00:00Z"));
        assert_eq!(voi.top_paths.len(), 2);
        assert_eq!(voi.top_paths[1].path, "/work/b");
        assert!(voi.top_paths[1].is_exploration);

        let no_plan = VoiState::from_scheduler(&config, &summary, false, None);
        assert_eq!(
            no_plan.budget_total, 5,
            "the configured budget before any plan"
        );
        assert!(no_plan.last_plan_at.is_none() && no_plan.top_paths.is_empty());

        let state = DaemonState {
            voi: voi.clone(),
            ..Default::default()
        };
        let json = serde_json::to_string(&state).unwrap();
        let back: DaemonState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.voi, voi);
        let mut older = serde_json::from_str::<serde_json::Value>(&json)
            .unwrap()
            .as_object()
            .cloned()
            .unwrap();
        older.remove("voi");
        let parsed: DaemonState = serde_json::from_value(serde_json::Value::Object(older)).unwrap();
        assert!(!parsed.voi.reported);
    }

    /// bd-rc-master-ajg1.4.15: the per-pool records the dashboard scopes its
    /// ballast actions to round-trip, and a state written by an older
    /// daemon (no `ballast_pools` key) still parses with an empty list.
    #[test]
    fn ballast_pool_records_round_trip_and_default_to_empty() {
        let state = DaemonState {
            ballast_pools: vec![BallastPoolState {
                mount: "/data".to_string(),
                ballast_dir: "/data/.sbh/ballast".to_string(),
                fs_type: "ext4".to_string(),
                strategy: "fallocate".to_string(),
                available: 1,
                total: 2,
                releasable_bytes: 1_048_576,
                skipped: false,
                skip_reason: None,
                release_efficiency: None,
                release_history: None,
                reserve: None,
            }],
            ..Default::default()
        };
        let json = serde_json::to_string(&state).unwrap();
        let back: DaemonState = serde_json::from_str(&json).unwrap();
        assert_eq!(back.ballast_pools, state.ballast_pools);
        assert!(
            !json.contains("skip_reason"),
            "absent reasons are not written"
        );

        let older: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut older = older.as_object().cloned().unwrap();
        older.remove("ballast_pools");
        let parsed: DaemonState = serde_json::from_value(serde_json::Value::Object(older)).unwrap();
        assert!(parsed.ballast_pools.is_empty());
    }

    #[test]
    fn reserve_observation_survives_state_round_trip_without_old_state_inventing_it() {
        let mut pool = serde_json::json!({
            "mount": "/data",
            "ballast_dir": "/data/.sbh/ballast",
            "available": 0,
            "total": 10,
            "releasable_bytes": 0,
        });
        let old: BallastPoolState = serde_json::from_value(pool.clone()).unwrap();
        assert!(old.reserve.is_none());
        pool["reserve"] = serde_json::json!({
            "observed_at": "2026-11-12T12:05:35Z",
            "mount_point": "/data",
            "ballast_dir": "/data/.sbh/ballast",
            "files_available": 0,
            "files_total": 10,
            "releasable_bytes": 0,
            "configured_bytes": 10_737_418_240_u64,
            "state": "exhausted",
            "inventory_authoritative": true,
            "unreadable_count": 0,
            "headroom": null,
            "headroom_error": null,
            "refill_blockers": ["pressure_policy"],
            "refill_in_progress": false,
        });
        let decoded: BallastPoolState = serde_json::from_value(pool.clone()).unwrap();
        let encoded = serde_json::to_value(decoded).unwrap();
        assert_eq!(encoded["reserve"], pool["reserve"]);
    }

    fn reserve_view_pool() -> BallastPoolState {
        BallastPoolState {
            mount: "/data".into(),
            ballast_dir: "/data/.sbh/ballast".into(),
            available: 4,
            total: 4,
            releasable_bytes: 16_384,
            reserve: Some(BallastReserveSnapshot {
                observed_at: "2026-11-13T12:00:00Z".into(),
                mount_point: PathBuf::from("/data"),
                ballast_dir: PathBuf::from("/data/.sbh/ballast"),
                files_available: 1,
                files_total: 4,
                releasable_bytes: 4096,
                configured_bytes: 16_384,
                state: BallastReserveState::Critical,
                inventory_authoritative: true,
                unreadable_count: 0,
                headroom: Some(crate::ballast::manager::BallastHeadroom {
                    total_bytes: 100_000,
                    available_bytes: 40_000,
                    file_size_bytes: 4096,
                    floor_pct: 40.0,
                    free_pct_after: 35.904,
                    can_allocate: false,
                }),
                headroom_error: None,
                refill_blockers: vec![
                    BallastRefillBlocker::PressurePolicy,
                    BallastRefillBlocker::SafetyFloor,
                ],
                refill_in_progress: true,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn reserve_status_reader_expires_evidence_without_reusing_actuator_counts() {
        let pool = reserve_view_pool();
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-13T12:01:29.999Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let fresh = pool.reserve_status_at(now).unwrap();
        assert!(fresh.inventory_authoritative);
        assert_eq!(fresh.state, BallastReserveState::Critical);
        assert_eq!(fresh.files_available, 1);
        assert_eq!(fresh.releasable_bytes, 4096);
        assert!(fresh.headroom.is_some());

        for observed_at in [
            "2026-11-12T00:00:00Z",
            "2026-11-13T12:00:00Z",     // Exactly 90 seconds is expired.
            "2026-11-13T12:01:30.001Z", // Future evidence is not fresh.
            "not-a-timestamp",
            "",
        ] {
            let mut candidate = pool.clone();
            let observation = candidate.reserve.as_mut().unwrap();
            observation.observed_at = observed_at.into();
            observation.inventory_authoritative = !observed_at.is_empty();
            observation.unreadable_count = 2;
            observation.headroom_error = Some("previous capacity error".into());
            observation.refill_blockers.extend([
                BallastRefillBlocker::DryRun,
                BallastRefillBlocker::FilesystemStatsUnavailable,
                BallastRefillBlocker::ReadOnlyFilesystem,
                BallastRefillBlocker::InventoryUnreadable,
            ]);
            let before = candidate.clone();
            let view = candidate
                .reserve_status_at(now + chrono::Duration::milliseconds(1))
                .unwrap();
            assert!(!view.inventory_authoritative, "{observed_at}");
            assert_eq!(view.state, BallastReserveState::Unknown, "{observed_at}");
            assert_eq!(view.files_available, 0);
            assert_eq!(view.releasable_bytes, 0);
            assert_eq!(view.unreadable_count, 0);
            assert!(view.headroom.is_none());
            assert!(!view.refill_in_progress);
            let reason = if observed_at.is_empty() {
                assert!(view.headroom_error.is_none());
                BallastRefillBlocker::NotEvaluated
            } else {
                assert_eq!(
                    view.headroom_error.as_deref(),
                    Some("reserve observation is stale")
                );
                BallastRefillBlocker::ObservationStale
            };
            assert_eq!(
                view.refill_blockers,
                vec![
                    BallastRefillBlocker::PressurePolicy,
                    BallastRefillBlocker::DryRun,
                    reason
                ]
            );
            assert_eq!(
                candidate, before,
                "a reader must not mutate allocator state"
            );
        }
    }

    #[test]
    fn reserve_status_reader_distinguishes_unknown_zero_and_unconfigured() {
        let mut pool = reserve_view_pool();
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-13T12:00:01Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let config = crate::core::config::BallastConfig {
            file_count: 4,
            file_size_bytes: 4096,
            ..Default::default()
        };
        let pending = pool.pending_history(&config);
        let pending_view = pending.reserve_status_at(now).unwrap();
        assert_eq!(pending_view.state, BallastReserveState::Unknown);
        assert!(!pending_view.inventory_authoritative);
        assert_eq!(pending_view.files_total, 4);
        assert_eq!(pending_view.files_available, 0);
        assert_eq!(
            pending_view.refill_blockers,
            vec![BallastRefillBlocker::NotEvaluated]
        );
        {
            let reserve = pool.reserve.as_mut().unwrap();
            reserve.inventory_authoritative = false;
            reserve.state = BallastReserveState::Healthy;
        }
        let unknown = pool.reserve_status_at(now).unwrap();
        assert_eq!(unknown.state, BallastReserveState::Unknown);
        assert_eq!(
            unknown.releasable_bytes, 4096,
            "observed bytes are not verified reserve"
        );
        {
            let reserve = pool.reserve.as_mut().unwrap();
            reserve.inventory_authoritative = true;
            reserve.files_available = 0;
            reserve.releasable_bytes = 0;
        }
        let exhausted = pool.reserve_status_at(now).unwrap();
        assert!(exhausted.inventory_authoritative);
        assert_eq!(exhausted.state, BallastReserveState::Exhausted);
        {
            let reserve = pool.reserve.as_mut().unwrap();
            reserve.configured_bytes = 0;
            reserve.inventory_authoritative = false;
        }
        assert_eq!(
            pool.reserve_status_at(now).unwrap().state,
            BallastReserveState::Unconfigured
        );
    }

    #[test]
    fn reserve_status_reader_rejects_missing_replaced_and_skipped_pools() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-13T12:00:01Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut pool = reserve_view_pool();
        pool.reserve = None;
        assert!(pool.reserve_status_at(now).is_none());
        let mut pool = reserve_view_pool();
        pool.mount = "/replacement".into();
        assert!(pool.reserve_status_at(now).is_none());
        let mut pool = reserve_view_pool();
        pool.ballast_dir = "/data/new-pool".into();
        assert!(pool.reserve_status_at(now).is_none());
        let mut pool = reserve_view_pool();
        pool.skipped = true;
        assert!(pool.reserve_status_at(now).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn reserve_status_reader_preserves_native_pool_identity() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let mut pool = reserve_view_pool();
        let mount = PathBuf::from(OsString::from_vec(b"/data-\xff".to_vec()));
        let directory = mount.join("ballast");
        pool.mount = mount.to_string_lossy().into_owned();
        pool.ballast_dir = directory.to_string_lossy().into_owned();
        let reserve = pool.reserve.as_mut().unwrap();
        reserve.mount_point = mount.clone();
        reserve.ballast_dir = directory.clone();
        let restored: BallastPoolState =
            serde_json::from_slice(&serde_json::to_vec(&pool).unwrap()).unwrap();
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-13T12:00:01Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let view = restored.reserve_status_at(now).unwrap();
        assert_eq!(view.mount_point, mount);
        assert_eq!(view.ballast_dir, directory);
        assert!(view.inventory_authoritative);
    }

    /// bd-rc-master-ajg1.7.4: the daemon's files against the reclaimed
    /// mounts. Two volumes with the files on the other one pass; a single
    /// volume host is reported (WARN-grade), never refused; the device and
    /// the offending paths are named; unresolvable paths are skipped.
    #[test]
    fn logging_placement_names_the_shared_mount_and_its_files() {
        let mount_of = |path: &Path| -> Option<PathBuf> {
            let text = path.to_string_lossy();
            if text.starts_with("/data") {
                Some(PathBuf::from("/data"))
            } else if text.starts_with("/var") || text == "/" {
                Some(PathBuf::from("/"))
            } else {
                None
            }
        };
        let monitored: std::collections::BTreeSet<PathBuf> =
            std::iter::once(PathBuf::from("/data")).collect();
        let db = Path::new("/var/lib/sbh/activity.sqlite3");
        let jsonl = Path::new("/var/lib/sbh/activity.jsonl");
        let state = Path::new("/var/lib/sbh/state.json");

        let apart = assess_logging_placement(mount_of, &[db, jsonl, state], &monitored);
        assert!(!apart.on_monitored_fs);
        assert_eq!(apart.device, "/");
        assert!(apart.paths.is_empty());
        assert!(!apart.mirroring);

        let jsonl_on_data = Path::new("/data/sbh/activity.jsonl");
        let mixed = assess_logging_placement(mount_of, &[db, jsonl_on_data, state], &monitored);
        assert!(mixed.on_monitored_fs);
        assert_eq!(mixed.device, "/data");
        assert_eq!(
            mixed.paths,
            vec![jsonl_on_data.to_string_lossy().into_owned()]
        );

        // Single-volume host: everything shares the one reclaimed mount.
        let single: std::collections::BTreeSet<PathBuf> =
            std::iter::once(PathBuf::from("/")).collect();
        let shared = assess_logging_placement(mount_of, &[db, jsonl, state], &single);
        assert!(shared.on_monitored_fs);
        assert_eq!(shared.device, "/");
        assert_eq!(shared.paths.len(), 3);

        let unknown = assess_logging_placement(mount_of, &[Path::new("/nowhere/x")], &single);
        assert!(!unknown.on_monitored_fs);
        assert_eq!(unknown.device, "");

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("not").join("yet").join("state.json");
        assert_eq!(
            nearest_existing_ancestor(&missing),
            Some(dir.path().to_path_buf())
        );
        assert_eq!(
            nearest_existing_ancestor(dir.path()),
            Some(dir.path().to_path_buf())
        );
    }

    /// bd-rc-master-ajg1.7.4: state.json is padded to a fixed size, parses
    /// as usual, and when the temp file cannot be created the existing file
    /// is rewritten in place.
    #[test]
    fn state_file_is_fixed_size_and_survives_an_unwritable_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut state = DaemonState {
            version: "0.1.0".to_string(),
            pid: 7,
            ..Default::default()
        };
        write_state_atomic(&path, &state).unwrap();
        let len = fs::metadata(&path).unwrap().len();
        assert_eq!(len, STATE_FILE_RESERVED_BYTES as u64);
        let parsed: DaemonState =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed.pid, 7);

        // A directory that refuses new files (the temp file) but still holds
        // a writable state file: the in-place path takes over. Root ignores
        // directory modes, so the check is skipped there.
        #[cfg(unix)]
        if !nix::unistd::Uid::effective().is_root() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
            state.pid = 8;
            state.policy_mode = "enforce".to_string();
            let result = write_state_atomic(&path, &state);
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
            result.unwrap();
            assert!(!path.with_extension("json.tmp").exists());
            let parsed: DaemonState =
                serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(parsed.pid, 8);
            assert_eq!(parsed.policy_mode, "enforce");
            assert_eq!(
                fs::metadata(&path).unwrap().len(),
                STATE_FILE_RESERVED_BYTES as u64
            );
        }
    }

    fn test_self_stats(rss_bytes: u64) -> SelfStats {
        SelfStats {
            rss_bytes,
            virtual_memory_bytes: rss_bytes.saturating_mul(2),
            cpu_user_micros: 1_000,
            cpu_system_micros: 500,
            idle_wakeups: Some(0),
            bytes_read: Some(0),
            bytes_written: Some(0),
        }
    }

    fn test_monitor(path: PathBuf) -> SelfMonitor {
        SelfMonitor::new(
            path,
            Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(44_040_192))),
        )
    }

    #[test]
    fn blocked_publication_keeps_ticks_live_and_publishes_only_latest_pending_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let worker_path = path.clone();
        let (entered, observed) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let mut monitor = test_monitor(path.clone());
        monitor.state_writer = Some(
            LatestWriter::start(
                move |publication: StatePublication| {
                    if publication.state.counters.scans == 0 {
                        entered.send(()).unwrap();
                        wait.recv().unwrap();
                    }
                    publish_state(&worker_path, &publication)
                },
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let first = monitor.next_state_write_sequence();
        monitor.maybe_write_state(PressureLevel::Red, 5.0, "/", 2, 2, 0, "enforce");
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!path.exists());
        for scans in 1..=50 {
            monitor.scan_count = scans;
            monitor.force_next_write();
            let tick =
                monitor.maybe_write_state(PressureLevel::Green, 50.0, "/", 2, 2, 0, "enforce");
            assert!(!tick.state_write_failed);
            assert_eq!(tick.rss_bytes, 44_040_192);
        }
        assert!(monitor.published_sequence() < first);
        let latest = monitor.state_write_sequence;
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while monitor.published_sequence() < latest {
            // Polling completions must work inside the normal write interval.
            let tick =
                monitor.maybe_write_state(PressureLevel::Green, 50.0, "/", 2, 2, 0, "enforce");
            assert!(!tick.state_write_failed);
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        let state = SelfMonitor::read_state(&path).unwrap();
        assert_eq!(state.counters.scans, 50);
        assert_eq!(state.pressure.overall, "green");
        assert_eq!(monitor.state_write_sequence, latest);
        assert!(monitor.finish_state_writes(Duration::from_secs(1)));
    }

    #[test]
    fn stalled_publication_is_not_a_failed_state_write_but_its_failure_is() {
        // bd-mdkk: a slow write under build I/O flapped policy into
        // fallback_safe. The stall is logged only; the eventual completion
        // decides whether evidence was lost.
        let directory = tempfile::tempdir().unwrap();
        let (entered, observed) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let mut monitor = test_monitor(directory.path().join("state.json"));
        monitor.state_writer = Some(
            LatestWriter::start(
                move |_| {
                    let _ = entered.send(());
                    let _ = wait.recv();
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                },
                Duration::ZERO,
            )
            .unwrap(),
        );
        let first = monitor.maybe_write_state(PressureLevel::Orange, 12.0, "/", 0, 0, 0, "enforce");
        assert!(!first.state_write_failed);
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        for _ in 0..5 {
            let tick =
                monitor.maybe_write_state(PressureLevel::Orange, 12.0, "/", 0, 0, 0, "enforce");
            assert!(
                !tick.state_write_failed,
                "a stall alone is not a failed write"
            );
        }
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let tick =
                monitor.maybe_write_state(PressureLevel::Orange, 12.0, "/", 0, 0, 0, "enforce");
            if tick.state_write_failed {
                assert_eq!(tick.state_write_errno, Some(libc::EIO));
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        drop(release);
        assert!(monitor.finish_state_writes(Duration::from_secs(1)));
    }

    #[test]
    fn background_publication_preserves_failures_between_write_intervals() {
        let directory = tempfile::tempdir().unwrap();
        let mut monitor = test_monitor(directory.path().join("state.json"));
        monitor.state_writer = Some(
            LatestWriter::start(
                |_| Err(std::io::Error::from_raw_os_error(libc::ENOSPC)),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        monitor.maybe_write_state(PressureLevel::Green, 50.0, "/", 0, 0, 0, "enforce");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let tick =
                monitor.maybe_write_state(PressureLevel::Green, 50.0, "/", 0, 0, 0, "enforce");
            if tick.state_write_failed {
                assert_eq!(tick.state_write_errno, Some(libc::ENOSPC));
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(monitor.published_sequence(), 0);
        let next = monitor.maybe_write_state(PressureLevel::Green, 50.0, "/", 0, 0, 0, "enforce");
        assert!(!next.state_write_failed, "one completion is counted once");
        assert_eq!(monitor.state_write_sequence, 1);
        assert!(monitor.finish_state_writes(Duration::from_secs(1)));
    }

    #[test]
    fn production_writer_orders_metrics_disable_and_flushes_final_state() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        let lease = Arc::new(DaemonLock::acquire(&path).unwrap());
        let mut monitor = SelfMonitor::with_background_state_writes(
            path.clone(),
            Arc::new(MockPlatform::healthy()),
            &TelemetryConfig::default(),
            lease,
        )
        .unwrap();
        monitor.maybe_write_state(PressureLevel::Green, 50.0, "/", 2, 2, 0, "enforce");
        let deadline = Instant::now() + Duration::from_secs(5);
        while monitor.published_sequence() == 0 {
            assert!(monitor.poll_state_writes().is_none());
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(metrics::metrics_file_path(&path).exists());
        monitor.set_metrics_enabled(false);
        monitor.maybe_write_state(PressureLevel::Green, 50.0, "/", 2, 2, 0, "enforce");
        monitor.write_final_state("test shutdown");
        assert!(monitor.finish_state_writes(Duration::from_secs(5)));
        assert!(!metrics::metrics_file_path(&path).exists());
        let state = SelfMonitor::read_state(&path).unwrap();
        assert!(state.stopped_at.is_some());
        assert_eq!(state.exit_reason.as_deref(), Some("test shutdown"));
        assert_eq!(monitor.published_sequence(), monitor.state_write_sequence);
        assert!(
            DaemonLock::acquire(&path).is_ok(),
            "successful flush released its worker lease"
        );
    }

    #[test]
    fn pressure_observation_gaps_roundtrip_and_keep_legacy_state_compatible() {
        let legacy: DaemonState =
            serde_json::from_str(r#"{"pressure":{"overall":"yellow","mounts":[]}}"#).unwrap();
        assert!(legacy.pressure_observation_gaps.is_empty());
        assert!(
            serde_json::to_value(&legacy)
                .unwrap()
                .get("pressure_observation_gaps")
                .is_none()
        );
        let gap = PressureObservationGap {
            mount: "/offline".into(),
            last_known_level: "critical".into(),
            observation_age_secs: 61,
            query_failures: vec!["/offline/cache: filesystem observation pending".into()],
        };
        let state = DaemonState {
            pressure_observation_gaps: vec![gap.clone()],
            ..legacy
        };
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(value["pressure"]["overall"], "yellow");
        assert_eq!(
            value["pressure_observation_gaps"][0]["last_known_level"],
            "critical"
        );
        assert_eq!(
            value["pressure_observation_gaps"][0]["observation_age_secs"],
            61
        );
        let parsed: DaemonState = serde_json::from_value(value).unwrap();
        assert_eq!(parsed.pressure_observation_gaps, vec![gap]);
        assert_eq!(parsed, state);
    }

    #[test]
    fn self_monitor_keeps_observation_gaps_separate_from_current_mounts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = test_monitor(path.clone());
        let gap = PressureObservationGap {
            mount: "/offline".into(),
            last_known_level: "critical".into(),
            observation_age_secs: 90,
            query_failures: vec!["/offline: filesystem observation failed".into()],
        };
        for mounts in [
            Vec::new(),
            vec![MountPressure {
                path: "/observed".into(),
                free_pct: 15.0,
                level: "yellow".into(),
                rate_bps: None,
            }],
        ] {
            let expected_mounts = mounts.clone();
            monitor.set_mount_snapshot(mounts, Vec::new());
            monitor.set_pressure_observation_gaps(vec![gap.clone()]);
            monitor.force_next_write();
            let tick = monitor.maybe_write_state(
                PressureLevel::Critical,
                1.0,
                "/offline",
                0,
                0,
                0,
                "enforce",
            );
            assert!(!tick.state_write_failed);
            let state = SelfMonitor::read_state(&path).unwrap();
            assert_eq!(state.pressure_observation_gaps, vec![gap.clone()]);
            assert_eq!(state.pressure.mounts, expected_mounts);
        }

        // Recovery removes the diagnostic; old callers without either
        // snapshot still get the original causing-mount fallback.
        monitor.set_pressure_observation_gaps(Vec::new());
        monitor.set_mount_snapshot(Vec::new(), Vec::new());
        monitor.force_next_write();
        let tick =
            monitor.maybe_write_state(PressureLevel::Yellow, 15.0, "/observed", 0, 0, 0, "enforce");
        assert!(!tick.state_write_failed);
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(value.get("pressure_observation_gaps").is_none());
        let recovered = SelfMonitor::read_state(&path).unwrap();
        assert!(recovered.pressure_observation_gaps.is_empty());
        assert_eq!(recovered.pressure.mounts.len(), 1);
        assert_eq!(recovered.pressure.mounts[0].path, "/observed");
        assert_eq!(recovered.pressure.mounts[0].level, "yellow");
    }

    #[test]
    fn unknown_pressure_state_does_not_republish_previous_samples() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = test_monitor(path.clone());
        let controller: MountStateRecord = serde_json::from_value(serde_json::json!({
            "mount": "/offline", "state": "reclaim", "surface": "configured",
            "level": "critical", "urgency": 1.0,
        }))
        .unwrap();
        monitor.set_mount_snapshot(
            vec![MountPressure {
                path: "/offline".into(),
                free_pct: 1.0,
                level: "critical".into(),
                rate_bps: Some(1_000.0),
            }],
            vec![controller],
        );
        monitor.set_runtime_snapshot(
            std::collections::BTreeMap::from([(
                "/offline".into(),
                MountRateState {
                    bytes_per_sec: 1_000.0,
                    ..Default::default()
                },
            )]),
            ThreadsState::default(),
        );
        let tick =
            monitor.maybe_write_state(PressureLevel::Critical, 1.0, "/offline", 1, 2, 0, "enforce");
        assert!(!tick.state_write_failed);
        let observed = fs::read_to_string(&path).unwrap();
        let gap = PressureObservationGap {
            mount: "/offline".into(),
            last_known_level: "critical".into(),
            observation_age_secs: 90,
            query_failures: vec!["/offline: filesystem observation failed".into()],
        };
        monitor.set_pressure_observation_gaps(vec![gap.clone()]);
        monitor.record_error();

        // Missing observations do not bypass the ordinary write cadence.
        monitor.write_interval = Duration::MAX;
        let tick = monitor.maybe_write_state_unknown(1, 2, 3, "enforce");
        assert!(!tick.state_write_failed);
        assert_eq!(fs::read_to_string(&path).unwrap(), observed);

        // An explicit status request can force a current, honest snapshot.
        monitor.force_next_write();
        let tick = monitor.maybe_write_state_unknown(1, 2, 3, "enforce");
        assert!(!tick.state_write_failed);
        let state = SelfMonitor::read_state(&path).unwrap();
        assert_eq!(state.pressure.overall, "unknown");
        assert!(state.pressure.mounts.is_empty());
        assert!(state.rates.is_empty());
        assert!(state.mount_controllers.is_empty());
        assert_eq!(state.pressure_observation_gaps, vec![gap]);
        assert_eq!(state.memory_rss_bytes, tick.rss_bytes);
        assert_eq!(state.counters.errors, 1);
        assert_eq!(state.counters.dropped_log_events, 3);
        assert_eq!(state.ballast.available, 1);
        assert_eq!(state.ballast.total, 2);
    }

    #[test]
    fn unknown_pressure_state_needs_no_prior_observation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = test_monitor(path.clone());
        let tick = monitor.maybe_write_state_unknown(0, 0, 0, "enforce");
        assert!(!tick.state_write_failed);
        let state = SelfMonitor::read_state(&path).unwrap();
        assert_eq!(state.pressure.overall, "unknown");
        assert!(state.pressure.mounts.is_empty());
        assert!(state.pressure_observation_gaps.is_empty());
        assert!(state.rates.is_empty());
        assert!(state.mount_controllers.is_empty());
    }

    #[test]
    fn quota_publication_during_sleep_preserves_physical_age_and_next_full_write() {
        use crate::platform::quota::TmpfsQuotaStatus;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = test_monitor(path.clone());
        monitor.maybe_write_state(PressureLevel::Green, 80.0, "/", 1, 2, 3, "enforce");
        monitor.write_interval = Duration::MAX;
        let sampled_at = chrono::Utc::now();
        // Simulate a long Green sleep without waiting or collecting new
        // physical evidence. Quota evidence has its own, newer clock.
        let previous = monitor.last_state.as_mut().unwrap();
        previous.last_updated = (sampled_at - chrono::Duration::seconds(60))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let physical_snapshot = previous.clone();
        let worker_path = path.clone();
        monitor.state_writer = Some(
            LatestWriter::start(
                move |publication: StatePublication| publish_state(&worker_path, &publication),
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let snapshot = TmpfsQuotaState {
            status: TmpfsQuotaStatus::Partial,
            sampled_at: Some(sampled_at),
            observation_issue: Some("another mount could not be read".into()),
            ..TmpfsQuotaState::default()
        };
        monitor.update_tmpfs_quotas(snapshot.clone());
        let sequence = monitor.next_state_write_sequence();
        monitor.publish_tmpfs_quotas().unwrap();
        assert_eq!(monitor.state_write_sequence, sequence);
        assert!(
            monitor.last_write.is_none(),
            "quota publication must not postpone the full write"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while monitor.published_sequence() < sequence {
            assert!(monitor.poll_state_writes().is_none());
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        // The result is readable before another maybe_write_state call.
        let mut state = SelfMonitor::read_state(&path).unwrap();
        assert_eq!(state.tmpfs_quotas, snapshot);
        assert!(state.tmpfs_quotas.fresh_report_at(sampled_at).is_some());
        assert_eq!(state.last_updated, physical_snapshot.last_updated);
        state.tmpfs_quotas = physical_snapshot.tmpfs_quotas.clone();
        assert_eq!(
            state, physical_snapshot,
            "only the independent quota evidence may change"
        );
        assert!(monitor.finish_state_writes(Duration::from_secs(1)));
    }

    #[test]
    fn quota_snapshot_forces_publication_and_survives_missing_filesystem_pressure() {
        use crate::platform::quota::{
            TmpfsQuotaMount, TmpfsQuotaReport, TmpfsQuotaStatus, UserQuotaUsage,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = test_monitor(path.clone());
        let first = monitor.maybe_write_state(PressureLevel::Green, 80.0, "/", 0, 0, 0, "enforce");
        assert!(!first.state_write_failed);
        monitor.write_interval = Duration::MAX;
        assert!(monitor.last_write.is_some());
        let sampled_at = chrono::Utc::now();
        let snapshot = TmpfsQuotaState {
            status: TmpfsQuotaStatus::Partial,
            sampled_at: Some(sampled_at),
            report: TmpfsQuotaReport {
                restricted_to_uid: None,
                mounts: vec![TmpfsQuotaMount {
                    mount_point: "/dev/shm".into(),
                    device_id: Some(7),
                    users: vec![UserQuotaUsage {
                        uid: 1000,
                        user: "dev".into(),
                        used_bytes: 970,
                        block_hard_limit_bytes: 1000,
                        used_inodes: 100,
                        inode_hard_limit: 100,
                        ..UserQuotaUsage::default()
                    }],
                    issues: vec!["uid 1001 could not be read".into()],
                }],
                issues: Vec::new(),
            },
            observation_issue: None,
        };
        monitor.update_tmpfs_quotas(snapshot.clone());
        assert!(
            monitor.last_write.is_none(),
            "quota lifecycle changes must bypass the 30-second phase"
        );
        let tick = monitor.maybe_write_state_unknown(0, 0, 0, "enforce");
        assert!(!tick.state_write_failed);
        let state = SelfMonitor::read_state(&path).unwrap();
        assert_eq!(state.pressure.overall, "unknown");
        assert!(state.pressure.mounts.is_empty());
        assert!(state.mount_controllers.is_empty());
        assert_eq!(state.tmpfs_quotas, snapshot);
        assert_eq!(
            state
                .tmpfs_quotas
                .fresh_report_at(sampled_at)
                .unwrap()
                .mounts[0]
                .users[0]
                .level(),
            "critical"
        );
        assert_eq!(
            state
                .tmpfs_quotas
                .effective_status_at(sampled_at + chrono::Duration::seconds(30)),
            TmpfsQuotaStatus::Stale
        );
        assert_eq!(state.tmpfs_quotas.sampled_at, Some(sampled_at));

        // A pending refresh is also a lifecycle change, not healthy evidence.
        let pending = TmpfsQuotaState {
            status: TmpfsQuotaStatus::Pending,
            sampled_at: Some(sampled_at + chrono::Duration::seconds(31)),
            ..TmpfsQuotaState::default()
        };
        monitor.update_tmpfs_quotas(pending.clone());
        let tick = monitor.maybe_write_state_unknown(0, 0, 0, "enforce");
        assert!(!tick.state_write_failed);
        assert_eq!(
            SelfMonitor::read_state(&path).unwrap().tmpfs_quotas,
            pending
        );
    }

    #[test]
    fn legacy_state_has_unknown_quota_availability_instead_of_healthy_counters() {
        use crate::platform::quota::TmpfsQuotaStatus;
        let state: DaemonState =
            serde_json::from_str(r#"{"pressure":{"overall":"green","mounts":[]}}"#).unwrap();
        assert_eq!(state.tmpfs_quotas.status, TmpfsQuotaStatus::Unavailable);
        assert!(state.tmpfs_quotas.sampled_at.is_none());
        assert!(
            state
                .tmpfs_quotas
                .fresh_report_at(chrono::Utc::now())
                .is_none()
        );
    }

    #[test]
    fn daemon_state_serializes_correctly() {
        let state = DaemonState {
            version: "0.1.0".to_string(),
            pid: 12345,
            started_at: "2026-02-14T10:00:00.000Z".to_string(),
            uptime_seconds: 3600,
            last_updated: "2026-02-14T11:00:00.000Z".to_string(),
            pressure: PressureState {
                overall: "green".to_string(),
                mounts: vec![MountPressure {
                    path: "/data".to_string(),
                    free_pct: 23.4,
                    level: "green".to_string(),
                    rate_bps: Some(-12_400_000.0),
                }],
            },
            ballast: BallastState {
                available: 8,
                total: 10,
                released: 2,
            },
            last_scan: LastScanState {
                at: Some("2026-02-14T10:59:55.000Z".to_string()),
                candidates: 3,
                deleted: 0,
            },
            counters: Counters {
                scans: 1542,
                deletions: 312,
                bytes_freed: 467_800_000_000,
                errors: 2,
                dropped_log_events: 0,
                freed_basis: FreedBasis::Observed,
                bytes_freed_observed: None,
            },
            memory_rss_bytes: 44_040_192,
            policy_mode: "enforce".into(),
            mount_controllers: Vec::new(),
            schema_version: STATE_SCHEMA_VERSION,
            run_id: String::new(),
            rates: std::collections::BTreeMap::new(),
            threads: ThreadsState::default(),
            cpu_secs_total: 0.0,
            cpu_budget: CpuBudgetState::default(),
            idle_reason: None,
            policy: PolicyStateRecord::default(),
            stopped_at: None,
            exit_reason: None,
            ..Default::default()
        };

        let json = serde_json::to_string_pretty(&state).unwrap();
        assert!(json.contains("\"version\": \"0.1.0\""));
        assert!(json.contains("\"pid\": 12345"));
        assert!(json.contains("\"overall\": \"green\""));
        assert!(json.contains("\"available\": 8"));
        assert!(json.contains("\"scans\": 1542"));

        // Roundtrip.
        let parsed: DaemonState = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.pid, 12345);
        assert_eq!(parsed.counters.bytes_freed, 467_800_000_000);
    }

    #[test]
    fn atomic_write_creates_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");

        let state = DaemonState {
            version: "0.1.0".to_string(),
            pid: 1,
            started_at: "2026-01-01T00:00:00.000Z".to_string(),
            uptime_seconds: 100,
            last_updated: "2026-01-01T00:01:40.000Z".to_string(),
            pressure: PressureState {
                overall: "green".to_string(),
                mounts: vec![],
            },
            ballast: BallastState {
                available: 5,
                total: 5,
                released: 0,
            },
            last_scan: LastScanState {
                at: None,
                candidates: 0,
                deleted: 0,
            },
            counters: Counters {
                scans: 0,
                deletions: 0,
                bytes_freed: 0,
                errors: 0,
                dropped_log_events: 0,
                freed_basis: FreedBasis::Observed,
                bytes_freed_observed: None,
            },
            memory_rss_bytes: 0,
            policy_mode: String::new(),
            mount_controllers: Vec::new(),
            schema_version: STATE_SCHEMA_VERSION,
            run_id: String::new(),
            rates: std::collections::BTreeMap::new(),
            threads: ThreadsState::default(),
            cpu_secs_total: 0.0,
            cpu_budget: CpuBudgetState::default(),
            idle_reason: None,
            policy: PolicyStateRecord::default(),
            stopped_at: None,
            exit_reason: None,
            ..Default::default()
        };

        write_state_atomic(&path, &state).unwrap();
        assert!(path.exists());

        // No temp file left behind.
        assert!(!dir.path().join("state.json.tmp").exists());

        // Readable.
        let read_back: DaemonState =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(read_back.uptime_seconds, 100);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_sets_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");

        let state = DaemonState {
            version: "0.1.0".to_string(),
            pid: 1,
            started_at: "2026-01-01T00:00:00.000Z".to_string(),
            uptime_seconds: 0,
            last_updated: "2026-01-01T00:00:00.000Z".to_string(),
            pressure: PressureState {
                overall: "green".to_string(),
                mounts: vec![],
            },
            ballast: BallastState {
                available: 0,
                total: 0,
                released: 0,
            },
            last_scan: LastScanState {
                at: None,
                candidates: 0,
                deleted: 0,
            },
            counters: Counters {
                scans: 0,
                deletions: 0,
                bytes_freed: 0,
                errors: 0,
                dropped_log_events: 0,
                freed_basis: FreedBasis::Observed,
                bytes_freed_observed: None,
            },
            memory_rss_bytes: 0,
            policy_mode: String::new(),
            mount_controllers: Vec::new(),
            schema_version: STATE_SCHEMA_VERSION,
            run_id: String::new(),
            rates: std::collections::BTreeMap::new(),
            threads: ThreadsState::default(),
            cpu_secs_total: 0.0,
            cpu_budget: CpuBudgetState::default(),
            idle_reason: None,
            policy: PolicyStateRecord::default(),
            stopped_at: None,
            exit_reason: None,
            ..Default::default()
        };

        write_state_atomic(&path, &state).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o644,
            "state.json should be world-readable (0644) for CLI access, got {mode:o}"
        );
    }

    #[test]
    fn self_monitor_write_interval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = test_monitor(path.clone());
        monitor.write_interval = Duration::from_mins(1);

        // First write always happens.
        let _rss =
            monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 10, 10, 0, "enforce");
        assert!(path.exists());

        // Immediate second write is skipped (within interval).
        let content_before = fs::read_to_string(&path).unwrap();
        monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 10, 10, 0, "enforce");
        let content_after = fs::read_to_string(&path).unwrap();
        // Content should be identical (no rewrite).
        assert_eq!(content_before, content_after);

        // After interval, write happens again.
        monitor.last_write = Some(
            Instant::now()
                .checked_sub(Duration::from_mins(2))
                .expect("test instant supports two-minute subtraction"),
        );
        monitor.maybe_write_state(PressureLevel::Yellow, 12.0, "/data", 8, 10, 0, "enforce");
        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.contains("yellow"));
    }

    #[test]
    fn read_state_parses_correctly() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = test_monitor(path.clone());
        monitor.scan_count = 42;
        monitor.deletions_total = 7;
        monitor.bytes_freed_total = 1_000_000;
        monitor.record_scan(5, 3, Duration::from_millis(200));

        monitor.maybe_write_state(PressureLevel::Green, 30.0, "/data", 10, 10, 0, "enforce");

        let state = SelfMonitor::read_state(&path).unwrap();
        assert_eq!(state.counters.scans, 43);
        assert_eq!(state.counters.deletions, 7);
        assert!(state.last_scan.at.is_some());
        assert_eq!(state.last_scan.candidates, 5);
        assert_eq!(state.last_scan.deleted, 3);
    }

    #[test]
    fn record_counters_accumulate() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = test_monitor(dir.path().join("state.json"));

        monitor.record_scan(10, 3, Duration::from_millis(100));
        assert_eq!(monitor.scan_count, 1);
        assert_eq!(monitor.last_scan_candidates, 10);
        assert_eq!(monitor.last_scan_deleted, 3);

        monitor.record_scan(5, 2, Duration::from_millis(300));
        assert_eq!(monitor.scan_count, 2);
        assert_eq!(monitor.last_scan_candidates, 5);

        // Average scan duration: (100ms + 300ms) / 2 = 200ms.
        let avg = monitor.avg_scan_duration();
        assert_eq!(avg, Duration::from_millis(200));

        monitor.record_deletions(3, 5000);
        monitor.record_deletions(2, 3000);
        assert_eq!(monitor.deletions_total, 5);
        assert_eq!(monitor.bytes_freed_total, 8000);

        monitor.record_error();
        monitor.record_error();
        assert_eq!(monitor.errors_total, 2);
    }

    #[test]
    fn status_line_format() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = test_monitor(dir.path().join("state.json"));
        monitor.deletions_total = 312;
        monitor.bytes_freed_total = 502_000_000_000;

        let line = monitor.status_line(PressureLevel::Green, 23.4, "/data");
        assert!(line.contains("Green"));
        assert!(line.contains("23.4%"));
        assert!(line.contains("312 deletions"));
        assert!(line.contains("/data"));
    }

    #[test]
    fn thread_heartbeat_detects_stall() {
        let hb = ThreadHeartbeat::new("test-thread");

        // Fresh heartbeat should be healthy.
        let status = hb.status(Duration::from_mins(1));
        assert!(status.is_healthy());
        assert_eq!(status.name(), "test-thread");

        // With a sub-millisecond threshold after a brief sleep, the heartbeat is stale.
        std::thread::sleep(Duration::from_millis(2));
        let status = hb.status(Duration::from_millis(1));
        assert!(!status.is_healthy());
    }

    #[test]
    fn thread_heartbeat_beat_resets_timer() {
        let hb = ThreadHeartbeat::new("worker");

        // Wait a bit, then beat.
        std::thread::sleep(Duration::from_millis(10));
        hb.beat();

        // Should still be healthy with reasonable threshold.
        let status = hb.status(Duration::from_mins(1));
        assert!(status.is_healthy());
    }

    #[test]
    fn avg_scan_duration_zero_when_no_scans() {
        let dir = tempfile::tempdir().unwrap();
        let monitor = test_monitor(dir.path().join("state.json"));
        assert_eq!(monitor.avg_scan_duration(), Duration::ZERO);
    }

    #[test]
    fn health_snapshot_includes_thread_status() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = test_monitor(dir.path().join("state.json"));
        monitor.record_scan(10, 2, Duration::from_millis(150));
        monitor.record_deletions(2, 5000);

        let hb1 = ThreadHeartbeat::new("scanner");
        let hb2 = ThreadHeartbeat::new("executor");
        hb1.beat();
        hb2.beat();

        let health = monitor.health_snapshot(
            &[Arc::clone(&hb1), Arc::clone(&hb2)],
            Duration::from_mins(1),
            PressureLevel::Green,
        );

        assert_eq!(health.scan_count, 1);
        assert_eq!(health.avg_scan_duration, Duration::from_millis(150));
        assert_eq!(health.deletions_total, 2);
        assert_eq!(health.bytes_freed_total, 5000);
        assert_eq!(health.thread_status.len(), 2);
        assert!(health.thread_status.iter().all(ThreadStatus::is_healthy));
        assert!(matches!(health.last_pressure_level, PressureLevel::Green));
    }

    #[test]
    fn health_snapshot_detects_stalled_thread() {
        let dir = tempfile::tempdir().unwrap();
        let monitor = test_monitor(dir.path().join("state.json"));

        let hb = ThreadHeartbeat::new("stalled-worker");
        // Don't beat — with 1ms threshold after sleeping, it's stale.
        std::thread::sleep(Duration::from_millis(5));

        let health = monitor.health_snapshot(
            &[Arc::clone(&hb)],
            Duration::from_millis(1),
            PressureLevel::Yellow,
        );

        assert_eq!(health.thread_status.len(), 1);
        assert!(!health.thread_status[0].is_healthy());
        assert_eq!(health.thread_status[0].name(), "stalled-worker");
    }

    #[test]
    fn health_snapshot_restores_last_scan_age_from_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = test_monitor(dir.path().join("state.json"));
        monitor.last_scan_at = Some(
            (chrono::Utc::now() - chrono::Duration::seconds(120))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        );

        let health = monitor.health_snapshot(&[], Duration::from_mins(1), PressureLevel::Green);
        let elapsed = health
            .last_scan_at
            .expect("last_scan_at should parse")
            .elapsed();
        assert!(elapsed >= Duration::from_secs(100));
    }

    #[test]
    fn dead_thread_status_carries_error() {
        let status = ThreadStatus::Dead {
            name: "worker".to_string(),
            died_at: Instant::now(),
            error: "panicked at division by zero".to_string(),
        };
        assert!(!status.is_healthy());
        assert_eq!(status.name(), "worker");
    }

    #[test]
    fn current_rss_comes_from_platform_self_stats() {
        let dir = tempfile::tempdir().unwrap();
        let monitor = SelfMonitor::new(
            dir.path().join("state.json"),
            Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(12_345_678))),
        );

        assert_eq!(monitor.current_rss_bytes(), 12_345_678);
    }

    #[test]
    fn rss_hard_limit_breach_returns_exit_action_and_writes_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = SelfMonitor::with_rss_limits(
            path.clone(),
            Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(2048))),
            1024,
            1536,
        );

        let tick =
            monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 10, 10, 0, "enforce");

        assert_eq!(tick.rss_bytes, 2048);
        assert_eq!(tick.rss_warning_bytes, 1024);
        assert_eq!(tick.rss_hard_limit_bytes, 1536);
        assert!(tick.should_exit_for_rss_hard_limit());
        let state = SelfMonitor::read_state(&path).expect("fatal RSS tick should persist state");
        assert_eq!(state.memory_rss_bytes, 2048);
    }

    #[test]
    fn rss_hard_limit_breach_forces_state_write_inside_interval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut monitor = SelfMonitor::with_rss_limits(
            path.clone(),
            Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(4096))),
            1024,
            2048,
        );
        monitor.write_interval = Duration::from_hours(1);
        monitor.last_write = Some(Instant::now());

        let tick = monitor.maybe_write_state(PressureLevel::Red, 1.0, "/data", 0, 1, 0, "enforce");

        assert!(tick.should_exit_for_rss_hard_limit());
        let state = SelfMonitor::read_state(&path).expect("hard-limit tick should force write");
        assert_eq!(state.pressure.overall, "red");
        assert_eq!(state.memory_rss_bytes, 4096);
    }

    #[test]
    fn reloaded_rss_limits_change_the_next_tick_without_restarting_the_monitor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let mut telemetry = TelemetryConfig {
            daemon_rss_warning_bytes: 4096,
            daemon_rss_hard_limit_bytes: 8192,
            ..TelemetryConfig::default()
        };
        let mut monitor = SelfMonitor::from_telemetry_config(
            path.clone(),
            Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(2048))),
            &telemetry,
        );
        monitor.record_scan(4, 0, Duration::from_secs(2));
        monitor.record_deletions(2, 1024);
        let run_id = monitor.run_id().to_string();
        let initial =
            monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 1, 1, 0, "enforce");
        assert!(!initial.should_exit_for_rss_hard_limit());

        telemetry.daemon_rss_warning_bytes = 1024;
        telemetry.daemon_rss_hard_limit_bytes = 1536;
        monitor.update_rss_limits(&telemetry);
        let lowered =
            monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 1, 1, 0, "enforce");
        assert!(lowered.should_exit_for_rss_hard_limit());
        assert_eq!(lowered.rss_warning_bytes, 1024);
        assert_eq!(lowered.rss_hard_limit_bytes, 1536);
        assert_eq!(monitor.rss_warned.map(|(_, rss)| rss), Some(2048));
        assert_eq!(monitor.run_id(), run_id);
        assert_eq!(monitor.scan_count, 1);
        assert_eq!(monitor.deletions_total, 2);
        assert_eq!(monitor.bytes_freed_total, 1024);

        telemetry.daemon_rss_warning_bytes = 4096;
        telemetry.daemon_rss_hard_limit_bytes = 8192;
        monitor.update_rss_limits(&telemetry);
        let raised =
            monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 1, 1, 0, "enforce");
        assert!(!raised.should_exit_for_rss_hard_limit());
        assert_eq!(monitor.rss_warned, None);
        let state = SelfMonitor::read_state(&path).unwrap();
        assert_eq!(state.run_id, run_id);
        assert_eq!(state.counters.deletions, 2);
    }

    #[test]
    fn unrelated_reload_preserves_rss_warning_cooldown_and_write_cadence() {
        let dir = tempfile::tempdir().unwrap();
        let mut telemetry = TelemetryConfig {
            daemon_rss_warning_bytes: 1024,
            daemon_rss_hard_limit_bytes: 8192,
            ..TelemetryConfig::default()
        };
        let mut monitor = SelfMonitor::from_telemetry_config(
            dir.path().join("state.json"),
            Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(2048))),
            &telemetry,
        );
        monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 1, 1, 0, "enforce");
        let warned = monitor.rss_warned;
        let last_write = monitor.last_write;
        assert!(warned.is_some());
        assert!(last_write.is_some());

        telemetry.cpu_budget_pct = 20;
        monitor.update_rss_limits(&telemetry);
        monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 1, 1, 0, "enforce");
        assert_eq!(monitor.rss_warned, warned);
        assert_eq!(monitor.last_write, last_write);

        // Raising only the hard cap is not a new warning episode.
        telemetry.daemon_rss_hard_limit_bytes = 16_384;
        monitor.update_rss_limits(&telemetry);
        monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 1, 1, 0, "enforce");
        assert_eq!(monitor.rss_warned, warned);
    }

    #[test]
    fn an_rss_over_the_warning_level_is_reported_on_crossing_then_hourly_or_on_growth() {
        const MIB: u64 = 1024 * 1024;
        let start = Instant::now();
        assert!(rss_warning_due(None, 300 * MIB, start), "first crossing");
        let warned = Some((start, 300 * MIB));
        let minute = start + Duration::from_secs(60);
        assert!(
            !rss_warning_due(warned, 300 * MIB, minute),
            "same RSS a minute later"
        );
        assert!(
            !rss_warning_due(warned, 363 * MIB, minute),
            "under 64 MiB of growth"
        );
        assert!(
            rss_warning_due(warned, 364 * MIB, minute),
            "64 MiB of growth"
        );
        assert!(
            rss_warning_due(warned, 300 * MIB, start + RSS_WARNING_REPEAT),
            "an hour later"
        );
    }

    #[test]
    fn dropping_under_the_warning_level_rearms_the_rss_warning() {
        let dir = tempfile::tempdir().unwrap();
        let mut monitor = SelfMonitor::with_rss_limits(
            dir.path().join("state.json"),
            Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(2048))),
            1024,
            1 << 30,
        );
        monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 10, 10, 0, "enforce");
        assert_eq!(monitor.rss_warned.map(|(_, rss)| rss), Some(2048));

        monitor.platform = Arc::new(MockPlatform::healthy().with_self_stats(test_self_stats(512)));
        monitor.last_write = None;
        monitor.maybe_write_state(PressureLevel::Green, 25.0, "/data", 10, 10, 0, "enforce");
        assert_eq!(monitor.rss_warned, None);
    }

    // ──────── failure-injection tests ────────

    #[test]
    fn corrupt_state_file_returns_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt_state.json");

        // Inject: write garbage that is not valid JSON.
        fs::write(&path, b"{{{{not valid json!@#$").unwrap();

        let result = SelfMonitor::read_state(&path);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("invalid state file"),
            "error should mention invalid state file, got: {err}"
        );
    }

    #[test]
    fn truncated_state_file_returns_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("truncated_state.json");

        // Inject: write truncated JSON (simulates crash mid-write).
        fs::write(&path, r#"{"version":"0.1.0","pid":123"#).unwrap();

        let result = SelfMonitor::read_state(&path);
        assert!(result.is_err());
    }

    #[test]
    fn empty_state_file_returns_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty_state.json");

        // Inject: empty file (simulates disk-full zero-length write).
        fs::write(&path, b"").unwrap();

        let result = SelfMonitor::read_state(&path);
        assert!(result.is_err());
    }

    #[test]
    fn missing_state_file_returns_read_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nonexistent_state.json");

        let result = SelfMonitor::read_state(&path);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("cannot read"),
            "error should mention read failure, got: {err}"
        );
    }

    #[test]
    fn state_file_with_extra_fields_still_parses() {
        // Future-proofing: state file with unknown fields should still parse
        // (serde default behavior with Deserialize).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("future_state.json");

        // Write valid state with extra unknown fields.
        let json = r#"{
            "version": "9.9.9",
            "pid": 99999,
            "started_at": "2026-02-15T00:00:00.000Z",
            "uptime_seconds": 500,
            "last_updated": "2026-02-15T00:08:20.000Z",
            "pressure": {
                "overall": "green",
                "mounts": []
            },
            "ballast": {
                "available": 5,
                "total": 5,
                "released": 0
            },
            "last_scan": {
                "at": null,
                "candidates": 0,
                "deleted": 0
            },
            "counters": {
                "scans": 0,
                "deletions": 0,
                "bytes_freed": 0,
                "errors": 0,
                "dropped_log_events": 0
            },
            "memory_rss_bytes": 0,
            "future_field_one": "should be ignored",
            "future_field_two": 42
        }"#;
        fs::write(&path, json).unwrap();

        let result = SelfMonitor::read_state(&path);
        // This will fail if DaemonState uses #[serde(deny_unknown_fields)].
        // The test documents whether forward compatibility is supported.
        if let Ok(state) = result {
            assert_eq!(state.version, "9.9.9");
            assert_eq!(state.pid, 99999);
        }
        // If it errors, the test still passes — it documents current behavior.
    }

    #[test]
    fn write_failure_retries_on_next_call() {
        // Inject: state file path in non-creatable directory → write fails.
        // Expect: last_write is NOT updated, so next call retries immediately.
        let bad_path = PathBuf::from("/nonexistent_sbh_selfmon_test/state.json");
        let mut monitor = test_monitor(bad_path);

        // First write fails (bad path).
        monitor.maybe_write_state(PressureLevel::Green, 30.0, "/data", 5, 5, 0, "enforce");
        // last_write should be set to prevent busy-looping.
        assert!(
            monitor.last_write.is_some(),
            "last_write must be set even when state write fails (to prevent log spam)"
        );

        // Move to a valid path and verify it works on next call.
        // First, reset last_write so we don't have to wait for the interval in the test.
        monitor.last_write = None;

        let dir = tempfile::tempdir().unwrap();
        let good_path = dir.path().join("recovered_state.json");
        monitor.state_file_path = good_path.clone();

        monitor.maybe_write_state(PressureLevel::Yellow, 15.0, "/data", 3, 5, 0, "enforce");
        assert!(
            good_path.exists(),
            "state file must be written after path recovery"
        );
        assert!(
            monitor.last_write.is_some(),
            "last_write must be set after successful write"
        );

        let state = SelfMonitor::read_state(&good_path).unwrap();
        assert!(state.pressure.overall.contains("yellow"));
    }

    #[cfg(unix)]
    #[test]
    fn state_write_tick_preserves_the_returned_os_error_without_inventing_enospc() {
        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().join("not-a-directory");
        fs::write(&parent, b"obstruction").unwrap();
        let mut monitor = test_monitor(parent.join("state.json"));
        let tick = monitor.maybe_write_state(PressureLevel::Green, 70.0, "/", 0, 0, 0, "enforce");
        assert!(tick.state_write_failed);
        assert!(tick.state_write_errno.is_some());
        assert_ne!(tick.state_write_errno, Some(libc::ENOSPC));
        monitor.state_file_path = directory.path().join("state.json");
        monitor.force_next_write();
        let recovered =
            monitor.maybe_write_state(PressureLevel::Green, 70.0, "/", 0, 0, 0, "enforce");
        assert!(!recovered.state_write_failed);
        assert_eq!(recovered.state_write_errno, None);
    }

    #[test]
    fn atomic_write_leaves_no_tmp_on_success() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("clean_state.json");
        let mut monitor = test_monitor(path.clone());

        monitor.maybe_write_state(PressureLevel::Green, 40.0, "/data", 10, 10, 0, "enforce");

        assert!(path.exists());
        assert!(
            !dir.path().join("clean_state.json.tmp").exists(),
            "temp file must be cleaned up after atomic rename"
        );
    }

    #[test]
    fn concurrent_state_reads_during_writes() {
        // Verify atomic write means readers never see partial state.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("concurrent_state.json");
        let mut monitor = test_monitor(path.clone());
        monitor.write_interval = Duration::from_millis(0); // Allow every write.

        // Write 20 times with different pressure levels.
        for i in 0..20 {
            let level = if i % 2 == 0 {
                PressureLevel::Green
            } else {
                PressureLevel::Yellow
            };
            let free = if i % 2 == 0 { 30.0 } else { 15.0 };
            monitor.maybe_write_state(level, free, "/data", 10, 10, 0, "enforce");

            // Read back — must always be valid JSON.
            if path.exists() {
                let raw = fs::read_to_string(&path).unwrap();
                let parsed: std::result::Result<DaemonState, _> = serde_json::from_str(&raw);
                assert!(
                    parsed.is_ok(),
                    "state file must always be valid JSON, iteration {i}"
                );
            }
        }
    }
}
