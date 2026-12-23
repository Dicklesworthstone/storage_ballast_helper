//! Daemon control socket (bd-rc-master-ajg1.4.9).
//!
//! A Unix domain socket beside `state.json` (`control.sock`, mode `0600`)
//! that answers one JSON request per connection with one JSON response:
//!
//! ```text
//! {"cmd": "ping", "args": {}, "token": "<32 hex>"}
//! {"ok": true, "result": {...}}
//! {"ok": false, "result": null, "error": {"code": "unauthorized", "message": "..."}}
//! ```
//!
//! The token is minted per boot by [`crate::daemon::self_monitor::DaemonLock`]
//! and written into `daemon.lock`; a client that can read the lock file can
//! talk. The socket's mode is the real access control, the token guards
//! against a stale or foreign client talking to a daemon that restarted.
//!
//! The listener admits connections before spawning workers. Each admitted
//! worker holds a slot through its bounded request read and response write,
//! checks the token, and hands the parsed [`ControlCommand`] to the
//! daemon's [`ControlBackend`]. Everything the daemon has to execute on its
//! own thread (a fresh state write, ballast release) goes through the
//! backend's channel to the main loop; `ping`, `explain` and the signal-flag
//! commands are answered by the connection thread itself.

use std::io::Write as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::core::errors::{Result, SbhError};
use crate::daemon::self_monitor::{DaemonLockProbe, probe_daemon_lock};

mod endpoint;
mod transport;

pub use endpoint::refused_lease;

#[cfg(test)]
mod connection_tests;

/// File name of the socket, a sibling of `state.json`.
pub const CONTROL_SOCKET_FILE_NAME: &str = "control.sock";
/// Connections handled at the same time; the rest get `busy`.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 8;
/// Sustained request rate the socket accepts before answering `rate_limited`.
pub const MAX_REQUESTS_PER_SECOND: f64 = 10.0;
/// Longest request line accepted; longer ones are rejected unread.
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Longest response frame, including its newline. Status and decision records
/// need more room than commands, but a peer cannot grow a client without bound.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Budget for each read/write phase, not a fresh timeout per partial syscall.
/// Backend execution has its own timeout policy; it is not cancelled by I/O.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const STATUS_REPLY_BUDGET: Duration = Duration::from_secs(10);
pub(super) const SCAN_REPLY_BUDGET: Duration = Duration::from_secs(10);
pub(super) const BALLAST_REPLY_BUDGET: Duration = Duration::from_secs(60);

/// A dispatched request can legitimately wait for the monitor before the
/// response is ready. Keep the extra I/O budget for response delivery.
fn response_budget(cmd: &str) -> Duration {
    let backend = match cmd {
        "status" => STATUS_REPLY_BUDGET,
        "scan-now" | "scan_now" => SCAN_REPLY_BUDGET,
        "ballast" => BALLAST_REPLY_BUDGET,
        _ => Duration::ZERO,
    };
    backend + IO_TIMEOUT
}

/// How often the listener thread checks the shutdown flag while idle.
const ACCEPT_POLL: Duration = Duration::from_millis(100);

/// Longest socket path the daemon will try to bind. `sockaddr_un` holds 108
/// bytes including the terminator; a few are kept in reserve.
pub const MAX_SOCKET_PATH_BYTES: usize = 100;

/// The preferred socket path for a given `state.json` path: a sibling.
#[must_use]
pub fn control_socket_path(state_file: &Path) -> PathBuf {
    state_file.with_file_name(CONTROL_SOCKET_FILE_NAME)
}

/// Where the daemon actually binds.
///
/// Prefer the sibling of `state.json`, then the hashed name in the temporary
/// directory. A managed TMPDIR can itself consume the entire socket address.
/// In that case use a private, per-user directory checked at bind time.
/// Clients discover the selected address from `daemon.lock`.
#[must_use]
pub fn resolve_control_socket_path(state_file: &Path) -> PathBuf {
    socket_path_in(state_file, &std::env::temp_dir())
}

fn socket_path_in(state_file: &Path, temp: &Path) -> PathBuf {
    use std::hash::{Hash as _, Hasher as _};

    let preferred = control_socket_path(state_file);
    if socket_path_fits(&preferred) {
        return preferred;
    }
    let mut hasher = std::hash::DefaultHasher::new();
    preferred.hash(&mut hasher);
    let name = format!("sbh-control-{:016x}.sock", hasher.finish());
    let candidate = temp.join(&name);
    if socket_path_fits(&candidate) {
        candidate
    } else {
        short_socket_parent().join(name)
    }
}

fn socket_path_fits(path: &Path) -> bool {
    // Clients use the recorded name, while endpoint::bind resolves its parent.
    // A short symlink can hide a long directory. A new parent may not exist yet.
    if path.as_os_str().len() > MAX_SOCKET_PATH_BYTES || path.to_str().is_none() {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(parent) = parent.canonicalize() else {
        return true;
    };
    path.file_name()
        .is_some_and(|name| parent.join(name).as_os_str().len() <= MAX_SOCKET_PATH_BYTES)
}

const SYSTEM_SOCKET_ROOT: &str = if cfg!(target_os = "macos") {
    "/private/tmp"
} else {
    "/tmp"
};

fn short_socket_parent() -> PathBuf {
    // Use the physical system temporary root, including on macOS where /tmp
    // itself is a symlink. Never derive this fallback from the oversized path.
    Path::new(SYSTEM_SOCKET_ROOT).join(format!(".sbh-control-{}", nix::unistd::geteuid()))
}

/// What a client needs to talk to the running daemon: the socket it bound
/// and this boot's token, both from `daemon.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlEndpoint {
    /// The socket the daemon bound (see [`resolve_control_socket_path`]).
    pub socket: PathBuf,
    /// The per-boot token every request must carry.
    pub token: String,
}

/// The endpoint of the daemon holding the lock beside `state_file`, if
/// there is one and its lock file carries a token. A lock written before
/// the socket path was recorded falls back to the sibling path.
#[must_use]
pub fn read_endpoint(state_file: &Path) -> Option<ControlEndpoint> {
    match probe_daemon_lock(state_file) {
        DaemonLockProbe::Held(info) if !info.token.is_empty() => Some(ControlEndpoint {
            socket: if info.control_socket.is_empty() {
                control_socket_path(state_file)
            } else {
                PathBuf::from(info.control_socket)
            },
            token: info.token,
        }),
        _ => None,
    }
}

/// One request line.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlRequest {
    /// Command name: `ping`, `status`, `scan-now`, `reload`, `policy`,
    /// `explain`, `ballast` or `shutdown`.
    pub cmd: String,
    /// Command arguments; an object, or absent.
    #[serde(default)]
    pub args: Value,
    /// The daemon's per-boot token from `daemon.lock`.
    #[serde(default)]
    pub token: String,
}

/// A failed request: a stable code plus a human sentence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    /// `unauthorized`, `bad_request`, `unknown_command`, `rate_limited`,
    /// `busy`, `not_found`, `unavailable`, `timeout`, `response_too_large` or `failed`.
    pub code: String,
    /// What went wrong, for a person.
    pub message: String,
}

/// One response line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    /// Whether the command ran.
    pub ok: bool,
    /// The command's result document (null on failure).
    #[serde(default)]
    pub result: Value,
    /// Why the command did not run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ControlError>,
}

impl ControlResponse {
    /// A successful response carrying `result`.
    #[must_use]
    pub fn success(result: Value) -> Self {
        Self {
            ok: true,
            result,
            error: None,
        }
    }

    /// A refused or failed response with a stable `code`.
    #[must_use]
    pub fn failure(code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: Value::Null,
            error: Some(ControlError {
                code: code.to_string(),
                message: message.into(),
            }),
        }
    }
}

/// `policy` sub-actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyAction {
    /// observe -> canary, canary -> enforce.
    Promote,
    /// enforce -> canary, canary -> observe.
    Demote,
    /// Report the active mode.
    Status,
}

impl PolicyAction {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Promote => "promote",
            Self::Demote => "demote",
            Self::Status => "status",
        }
    }
}

/// `ballast` sub-actions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BallastAction {
    /// Release up to `count` ballast files on `mount` (every pool when
    /// `None`).
    Release {
        /// Files to release, at least one.
        count: usize,
        /// The pool's mount point, or every pool.
        mount: Option<PathBuf>,
    },
    /// Rebuild one released file per pool (or on `mount`).
    Replenish {
        /// The pool's mount point, or every pool.
        mount: Option<PathBuf>,
    },
}

/// A parsed, validated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommand {
    /// Liveness and identity of the daemon.
    Ping,
    /// A fresh `state.json`, written on request.
    Status,
    /// Queue a forced scan on the next tick.
    ScanNow {
        /// Roots to scan; empty means the configured roots.
        paths: Vec<PathBuf>,
        /// Ignore the rescan cooldown.
        force: bool,
    },
    /// Re-read the configuration (the SIGHUP path).
    Reload,
    /// Show or move the policy engine's mode.
    Policy(PolicyAction),
    /// Look a decision up in the ledger by its stable id.
    Explain {
        /// The decision id (12 hex characters).
        id: String,
    },
    /// Release or replenish ballast.
    Ballast(BallastAction),
    /// Stop the daemon cleanly.
    Shutdown,
}

impl ControlCommand {
    /// Parse a request; unknown commands and malformed arguments are errors
    /// the client sees verbatim.
    pub fn parse(request: &ControlRequest) -> std::result::Result<Self, ControlError> {
        let args = &request.args;
        let bad = |message: String| ControlError {
            code: "bad_request".to_string(),
            message,
        };
        // A misspelled scope must not become the default (all mounts/roots),
        // and scalar args must not make a mutating command silently ignore
        // its intended options. Null remains the wire spelling of no args.
        let fields: Option<&[&str]> = match request.cmd.as_str() {
            "ping" | "status" | "reload" | "shutdown" => Some(&[]),
            "scan-now" | "scan_now" => Some(&["paths", "force"]),
            "policy" => Some(&["action"]),
            "explain" => Some(&["id"]),
            "ballast" => Some(&["mount", "release", "replenish"]),
            _ => None,
        };
        if let Some(fields) = fields {
            match args {
                Value::Null => {}
                Value::Object(args) => {
                    if let Some(key) = args.keys().find(|key| !fields.contains(&key.as_str())) {
                        return Err(bad(format!("{}: unknown argument {key:?}", request.cmd)));
                    }
                }
                _ => {
                    return Err(bad(format!(
                        "{}: args must be an object or null",
                        request.cmd
                    )));
                }
            }
        }
        match request.cmd.as_str() {
            "ping" => Ok(Self::Ping),
            "status" => Ok(Self::Status),
            "scan-now" | "scan_now" => {
                let paths = match args.get("paths") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Array(items)) => items
                        .iter()
                        .map(|item| {
                            item.as_str()
                                .filter(|path| !path.trim().is_empty() && !path.contains('\0'))
                                .map(PathBuf::from)
                                .ok_or_else(|| {
                                    bad("scan-now: every path must be a nonempty string without NUL".to_string())
                                })
                        })
                        .collect::<std::result::Result<Vec<_>, _>>()?,
                    Some(other) => {
                        return Err(bad(format!(
                            "scan-now: paths must be an array of strings, got {other}"
                        )));
                    }
                };
                let force = match args.get("force") {
                    // Existing dashboard and CLI requests omit arguments
                    // and mean the immediate SIGUSR1-style full scan.
                    // A new selected scope observes pacing unless forced.
                    None => paths.is_empty(),
                    Some(value) => value
                        .as_bool()
                        .ok_or_else(|| bad("scan-now: force must be a boolean".to_string()))?,
                };
                Ok(Self::ScanNow { paths, force })
            }
            "reload" => Ok(Self::Reload),
            "policy" => {
                let action = args
                    .get("action")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad("policy: args.action is required".to_string()))?;
                match action {
                    "promote" => Ok(Self::Policy(PolicyAction::Promote)),
                    "demote" => Ok(Self::Policy(PolicyAction::Demote)),
                    "status" => Ok(Self::Policy(PolicyAction::Status)),
                    other => Err(bad(format!(
                        "policy: action must be promote, demote or status, got {other:?}"
                    ))),
                }
            }
            "explain" => {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .ok_or_else(|| bad("explain: args.id is required".to_string()))?;
                Ok(Self::Explain { id: id.to_string() })
            }
            "ballast" => Self::parse_ballast(args),
            "shutdown" => Ok(Self::Shutdown),
            other => Err(ControlError {
                code: "unknown_command".to_string(),
                message: format!(
                    "unknown command {other:?}; known: ping, status, scan-now, reload, policy, explain, ballast, shutdown"
                ),
            }),
        }
    }

    fn parse_ballast(args: &Value) -> std::result::Result<Self, ControlError> {
        let bad = |message: &str| ControlError {
            code: "bad_request".to_string(),
            message: message.to_string(),
        };
        let mount = match args.get("mount") {
            None | Some(Value::Null) => None,
            Some(Value::String(path)) if Path::new(path).is_absolute() && !path.contains('\0') => {
                Some(PathBuf::from(path))
            }
            Some(_) => {
                return Err(bad(
                    "ballast: mount must be an absolute path string or null",
                ));
            }
        };
        let replenish = match args.get("replenish") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| bad("ballast: replenish must be a boolean"))?,
        };
        if args.get("release").is_some() && replenish {
            return Err(bad("ballast: release and replenish are mutually exclusive"));
        }
        if let Some(count) = args.get("release") {
            let count = count
                .as_u64()
                .filter(|count| *count > 0)
                .ok_or_else(|| bad("ballast: release must be a positive integer"))?;
            let count =
                usize::try_from(count).map_err(|_| bad("ballast: release count is too large"))?;
            return Ok(Self::Ballast(BallastAction::Release { count, mount }));
        }
        if replenish {
            return Ok(Self::Ballast(BallastAction::Replenish { mount }));
        }
        Err(bad("ballast: give release = <count> or replenish = true"))
    }

    /// The wire name of the command.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Ping => "ping",
            Self::Status => "status",
            Self::ScanNow { .. } => "scan-now",
            Self::Reload => "reload",
            Self::Policy(_) => "policy",
            Self::Explain { .. } => "explain",
            Self::Ballast(_) => "ballast",
            Self::Shutdown => "shutdown",
        }
    }

    /// Whether the command changes daemon state (logged with the caller's
    /// uid) rather than reading it.
    #[must_use]
    pub const fn is_mutating(&self) -> bool {
        match self {
            Self::Ping | Self::Status | Self::Explain { .. } => false,
            Self::Policy(action) => !matches!(action, PolicyAction::Status),
            Self::ScanNow { .. } | Self::Reload | Self::Ballast(_) | Self::Shutdown => true,
        }
    }
}

/// Who connected, from `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// Effective user id of the client process.
    pub uid: u32,
    /// Effective group id of the client process.
    pub gid: u32,
    /// Process id of the client.
    pub pid: i32,
}

impl Peer {
    fn of(stream: &UnixStream) -> Option<Self> {
        // Linux: SO_PEERCRED gives uid/gid/pid. Other platforms have no
        // safe (forbid(unsafe_code)) peer-credential API in nix; `peer` is
        // audit-log-only, so None ("?") is honest there. The macOS socket
        // is a user-scoped LaunchAgent socket (same user), and mutating
        // commands are not gated on the uid.
        #[cfg(target_os = "linux")]
        {
            let creds =
                nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
                    .ok()?;
            Some(Self {
                uid: creds.uid(),
                gid: creds.gid(),
                pid: creds.pid(),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stream;
            None
        }
    }
}

/// What the daemon does with a parsed command.
pub trait ControlBackend: Send + Sync {
    /// Run `command` for `peer` (`None` when the peer credentials could not
    /// be read) and produce the response line.
    fn handle(&self, command: ControlCommand, peer: Option<Peer>) -> ControlResponse;
}

/// Token bucket: `MAX_REQUESTS_PER_SECOND` sustained, a burst of the same
/// size.
struct RateLimiter {
    tokens: f64,
    last: Instant,
    per_second: f64,
}

impl RateLimiter {
    fn new(per_second: f64) -> Self {
        Self {
            tokens: per_second,
            last: Instant::now(),
            per_second,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = elapsed
            .mul_add(self.per_second, self.tokens)
            .min(self.per_second);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// A counted slot; dropping it frees the slot.
struct ConnectionSlot(Arc<AtomicUsize>);

impl ConnectionSlot {
    fn acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self(Arc::clone(active))),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Shared {
    token: String,
    backend: Arc<dyn ControlBackend>,
    limiter: Mutex<RateLimiter>,
    active: Arc<AtomicUsize>,
}

/// The running listener. Dropping it (or calling [`Self::stop`]) removes
/// only the socket it bound, then releases its persistent sidecar lease.
pub struct ControlServer {
    path: PathBuf,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
    endpoint: Option<endpoint::EndpointGuard>,
}

impl ControlServer {
    /// Lease `path`, reclaim only a confirmed stale owned socket, restrict
    /// the new endpoint to its owner, and start serving. Regular files,
    /// symlinks, live listeners and uncertain liveness are never overwritten.
    /// `token` is the per-boot secret every request must carry.
    pub fn start(path: &Path, token: &str, backend: Arc<dyn ControlBackend>) -> Result<Self> {
        let (listener, endpoint) = endpoint::bind(path).map_err(|source| SbhError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Shared {
            token: token.to_string(),
            backend,
            limiter: Mutex::new(RateLimiter::new(MAX_REQUESTS_PER_SECOND)),
            active: Arc::new(AtomicUsize::new(0)),
        });
        let accept_shutdown = Arc::clone(&shutdown);
        let join = thread::Builder::new()
            .name("sbh-control".to_string())
            .spawn(move || accept_loop(&listener, &accept_shutdown, &shared))
            .map_err(|source| SbhError::Runtime {
                details: format!("failed to spawn control socket thread: {source}"),
            })?;
        Ok(Self {
            path: path.to_path_buf(),
            shutdown,
            join: Some(join),
            endpoint: Some(endpoint),
        })
    }

    /// Where the socket lives.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Stop accepting, join the listener, then clean up the owned endpoint.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        drop(self.endpoint.take());
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        drop(self.endpoint.take());
    }
}

fn accept_loop(listener: &UnixListener, shutdown: &AtomicBool, shared: &Arc<Shared>) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let accepted_at = Instant::now();
                let slot = match admit_connection(shared, accepted_at) {
                    Ok(slot) => slot,
                    Err(response) => {
                        reject_connection(&stream, &response);
                        continue;
                    }
                };
                let shared = Arc::clone(shared);
                let spawned = thread::Builder::new()
                    .name("sbh-control-conn".to_string())
                    .spawn(move || serve_connection(&stream, &shared, slot, accepted_at));
                if let Err(error) = spawned {
                    eprintln!("[SBH-CONTROL] could not spawn a connection thread: {error}");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
            }
            Err(error) => {
                eprintln!("[SBH-CONTROL] accept failed: {error}");
                thread::sleep(ACCEPT_POLL);
            }
        }
    }
}

fn admit_connection(
    shared: &Shared,
    now: Instant,
) -> std::result::Result<ConnectionSlot, ControlResponse> {
    let Some(slot) = ConnectionSlot::acquire(&shared.active, MAX_CONCURRENT_CONNECTIONS) else {
        return Err(ControlResponse::failure(
            "busy",
            format!("{MAX_CONCURRENT_CONNECTIONS} control connections are already open"),
        ));
    };
    if !shared.limiter.lock().allow(now) {
        return Err(ControlResponse::failure(
            "rate_limited",
            format!("more than {MAX_REQUESTS_PER_SECOND} requests per second"),
        ));
    }
    Ok(slot)
}

// Refusals must not spawn a thread or wait behind a peer that is not reading.
// A fresh local socket normally accepts this tiny response in one write. If
// it cannot, close it rather than blocking the listener or adding more workers.
fn reject_connection(stream: &UnixStream, response: &ControlResponse) {
    if stream.set_nonblocking(true).is_ok()
        && let Ok(line) = transport::encode_frame(response, MAX_LINE_BYTES)
    {
        let mut writer = stream;
        let _ = writer.write(&line);
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

fn serve_connection(
    stream: &UnixStream,
    shared: &Shared,
    _slot: ConnectionSlot,
    accepted_at: Instant,
) {
    if stream.set_nonblocking(false).is_err() {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return;
    }
    let response = respond(stream, shared, accepted_at);
    let frame = transport::encode_frame(&response, MAX_RESPONSE_BYTES).or_else(|error| {
        transport::encode_frame(
            &ControlResponse::failure(
                "response_too_large",
                format!("cannot encode response: {error}; command may have completed, inspect status before retrying"),
            ),
            MAX_RESPONSE_BYTES,
        )
    });
    if let Ok(line) = frame {
        let _ = transport::write_frame(stream, &line, Instant::now(), IO_TIMEOUT);
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    // `_slot` is deliberately held until after response delivery, including
    // failed writes. A slow reader still owns one of the bounded worker slots.
}

fn respond(stream: &UnixStream, shared: &Shared, accepted_at: Instant) -> ControlResponse {
    let line = match transport::read_frame(stream, MAX_LINE_BYTES, accepted_at, IO_TIMEOUT) {
        Ok(line) if line.is_empty() => {
            return ControlResponse::failure("bad_request", "empty request");
        }
        Ok(line) => line,
        Err(error) => {
            let code = if error.kind() == std::io::ErrorKind::TimedOut {
                "timeout"
            } else {
                "bad_request"
            };
            return ControlResponse::failure(code, format!("could not read request: {error}"));
        }
    };
    let request: ControlRequest = match serde_json::from_slice(&line) {
        Ok(request) => request,
        Err(error) => {
            return ControlResponse::failure("bad_request", format!("not a request: {error}"));
        }
    };
    if request.token != shared.token {
        return ControlResponse::failure(
            "unauthorized",
            "token does not match the running daemon's lock file",
        );
    }
    let command = match ControlCommand::parse(&request) {
        Ok(command) => command,
        Err(error) => {
            return ControlResponse {
                ok: false,
                result: Value::Null,
                error: Some(error),
            };
        }
    };
    let peer = Peer::of(stream);
    shared.backend.handle(command, peer)
}

/// Send one request and read one response. `token` is the daemon's current
/// token (see [`read_endpoint`]).
pub fn request(
    socket_path: &Path,
    token: &str,
    cmd: &str,
    args: &Value,
) -> Result<ControlResponse> {
    // Reject an oversized request before opening a connection or dispatching it.
    let line = transport::encode_frame(
        &json!({ "cmd": cmd, "args": args, "token": token }),
        MAX_LINE_BYTES,
    )
    .map_err(|source| SbhError::Io {
        path: socket_path.to_path_buf(),
        source,
    })?;
    let stream = UnixStream::connect(socket_path).map_err(|source| SbhError::Io {
        path: socket_path.to_path_buf(),
        source,
    })?;
    let io = |source: std::io::Error| SbhError::Io {
        path: socket_path.to_path_buf(),
        source,
    };
    let write_error = transport::write_frame(&stream, &line, Instant::now(), IO_TIMEOUT).err();
    let outcome_hint =
        if write_error.is_none() && matches!(cmd, "ballast" | "scan-now" | "scan_now") {
            "; command outcome is unknown, inspect status before retrying"
        } else {
            ""
        };
    let reply = transport::read_frame(
        &stream,
        MAX_RESPONSE_BYTES,
        Instant::now(),
        response_budget(cmd),
    )
    .map_err(|error| match &write_error {
        Some(write_error) => io(std::io::Error::new(
            write_error.kind(),
            write_error.to_string(),
        )),
        None if !outcome_hint.is_empty() => io(std::io::Error::new(
            error.kind(),
            format!("{error}{outcome_hint}"),
        )),
        None => io(error),
    })?;
    if reply.iter().all(u8::is_ascii_whitespace) {
        return Err(SbhError::Runtime {
            details: format!(
                "{}: the daemon closed the connection without answering{outcome_hint}",
                socket_path.display()
            ),
        });
    }
    let response: ControlResponse =
        serde_json::from_slice(&reply).map_err(|error| SbhError::Serialization {
            context: "control response",
            details: format!("{error}{outcome_hint}"),
        })?;
    // Admission can refuse and close before the client's first write. Surface
    // that explicit pre-dispatch refusal, not an incidental BrokenPipe. Never
    // accept a success response after an incomplete request write.
    if let Some(error) = write_error
        && (response.ok
            || !response
                .error
                .as_ref()
                .is_some_and(|error| matches!(error.code.as_str(), "busy" | "rate_limited")))
    {
        return Err(io(error));
    }
    Ok(response)
}

/// Persist `[policy] initial_mode = <mode>` so a promotion survives restarts.
///
/// The rewritten file must still load before publication. A unique backup
/// preserves the existing file, and its path comes back (`None` when no
/// config file existed yet).
pub fn persist_policy_mode(config_path: &Path, mode: &str) -> Result<Option<PathBuf>> {
    let io = |path: &Path, source: std::io::Error| SbhError::Io {
        path: path.to_path_buf(),
        source,
    };
    let transaction = crate::core::config::ConfigWriteTransaction::acquire(config_path)
        .map_err(|error| io(config_path, error))?;
    let mut document: toml::Value = if let Some(raw) = transaction
        .contents()
        .map_err(|error| io(config_path, error))?
    {
        toml::from_str(raw).map_err(|e| SbhError::Serialization {
            context: "config",
            details: e.to_string(),
        })?
    } else {
        toml::Value::Table(toml::map::Map::new())
    };
    let table = document
        .as_table_mut()
        .ok_or_else(|| SbhError::Serialization {
            context: "config",
            details: "config root is not a table".to_string(),
        })?;
    let policy = table
        .entry("policy")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let policy = policy
        .as_table_mut()
        .ok_or_else(|| SbhError::Serialization {
            context: "config",
            details: "[policy] is not a table".to_string(),
        })?;
    policy.insert(
        "initial_mode".to_string(),
        toml::Value::String(mode.to_string()),
    );
    let rendered = toml::to_string_pretty(&document).map_err(|e| SbhError::Serialization {
        context: "config",
        details: e.to_string(),
    })?;
    transaction
        .publish(&rendered, |staged| {
            let raw = std::fs::read_to_string(staged)?;
            crate::core::config::Config::validate_for_write(config_path, &raw)
                .map(|_| ())
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        })
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                SbhError::Runtime {
                    details: format!("refusing to write a config that does not load: {error}"),
                }
            } else {
                io(config_path, error)
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoBackend;

    impl ControlBackend for EchoBackend {
        fn handle(&self, command: ControlCommand, peer: Option<Peer>) -> ControlResponse {
            ControlResponse::success(json!({
                "command": command.name(),
                "mutating": command.is_mutating(),
                "peer_uid": peer.map(|p| p.uid),
            }))
        }
    }

    struct SlowBackend(Duration);

    impl ControlBackend for SlowBackend {
        fn handle(&self, command: ControlCommand, _peer: Option<Peer>) -> ControlResponse {
            thread::sleep(self.0);
            ControlResponse::success(json!({ "command": command.name() }))
        }
    }

    fn req(cmd: &str, args: Value) -> ControlRequest {
        ControlRequest {
            cmd: cmd.to_string(),
            args,
            token: String::new(),
        }
    }

    #[test]
    fn parse_accepts_every_documented_command_and_rejects_the_rest() {
        assert_eq!(
            ControlCommand::parse(&req("ping", Value::Null)).unwrap(),
            ControlCommand::Ping
        );
        assert_eq!(
            ControlCommand::parse(&req(
                "scan-now",
                json!({"paths": ["/a", "/b"], "force": true})
            ))
            .unwrap(),
            ControlCommand::ScanNow {
                paths: vec![PathBuf::from("/a"), PathBuf::from("/b")],
                force: true
            }
        );
        for (args, paths, force) in [
            (json!({}), Vec::new(), true),
            (json!({"force": false}), Vec::new(), false),
            (
                json!({"paths": ["/selected"]}),
                vec![PathBuf::from("/selected")],
                false,
            ),
        ] {
            assert_eq!(
                ControlCommand::parse(&req("scan-now", args)).unwrap(),
                ControlCommand::ScanNow { paths, force },
            );
        }
        assert_eq!(
            ControlCommand::parse(&req("policy", json!({"action": "promote"}))).unwrap(),
            ControlCommand::Policy(PolicyAction::Promote)
        );
        assert_eq!(
            ControlCommand::parse(&req("explain", json!({"id": "41d4fafc918d"}))).unwrap(),
            ControlCommand::Explain {
                id: "41d4fafc918d".to_string()
            }
        );
        assert_eq!(
            ControlCommand::parse(&req("ballast", json!({"release": 2, "mount": "/data"})))
                .unwrap(),
            ControlCommand::Ballast(BallastAction::Release {
                count: 2,
                mount: Some(PathBuf::from("/data"))
            })
        );
        assert_eq!(
            ControlCommand::parse(&req("ballast", json!({"replenish": true}))).unwrap(),
            ControlCommand::Ballast(BallastAction::Replenish { mount: None })
        );
        assert_eq!(
            ControlCommand::parse(&req("shutdown", Value::Null)).unwrap(),
            ControlCommand::Shutdown
        );

        let unknown = ControlCommand::parse(&req("reboot", Value::Null)).unwrap_err();
        assert_eq!(unknown.code, "unknown_command");
        let bad_policy =
            ControlCommand::parse(&req("policy", json!({"action": "yolo"}))).unwrap_err();
        assert_eq!(bad_policy.code, "bad_request");
        let bad_paths =
            ControlCommand::parse(&req("scan-now", json!({"paths": "/a"}))).unwrap_err();
        assert_eq!(bad_paths.code, "bad_request");
        let no_id = ControlCommand::parse(&req("explain", json!({}))).unwrap_err();
        assert_eq!(no_id.code, "bad_request");
        let zero = ControlCommand::parse(&req("ballast", json!({"release": 0}))).unwrap_err();
        assert_eq!(zero.code, "bad_request");
    }

    #[test]
    fn mutating_commands_are_the_ones_that_change_state() {
        assert!(!ControlCommand::Ping.is_mutating());
        assert!(!ControlCommand::Status.is_mutating());
        assert!(!ControlCommand::Policy(PolicyAction::Status).is_mutating());
        assert!(ControlCommand::Policy(PolicyAction::Promote).is_mutating());
        assert!(ControlCommand::Reload.is_mutating());
        assert!(ControlCommand::Shutdown.is_mutating());
    }

    #[test]
    fn rate_limiter_allows_a_burst_then_refills_at_the_rate() {
        let mut limiter = RateLimiter::new(10.0);
        let start = Instant::now();
        let allowed = (0..15).filter(|_| limiter.allow(start)).count();
        assert_eq!(allowed, 10, "burst of one second's worth");
        assert!(!limiter.allow(start + Duration::from_millis(50)));
        assert!(limiter.allow(start + Duration::from_millis(200)));
    }

    #[test]
    fn connection_slots_are_bounded_and_released_on_drop() {
        let active = Arc::new(AtomicUsize::new(0));
        let held: Vec<ConnectionSlot> = (0..3)
            .map(|_| ConnectionSlot::acquire(&active, 3).unwrap())
            .collect();
        assert!(ConnectionSlot::acquire(&active, 3).is_none());
        drop(held);
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert!(ConnectionSlot::acquire(&active, 3).is_some());
    }

    #[test]
    fn server_replaces_a_stale_socket_answers_with_the_token_and_refuses_without_it() {
        let temp = crate::socket_test_dir();
        let state = temp.path().join("state.json");
        let socket = control_socket_path(&state);
        // A closed listener leaves a real stale socket, not a regular file
        // which startup has no authority to delete.
        endpoint::close_until_stale(UnixListener::bind(&socket).unwrap(), &socket);

        let server = ControlServer::start(&socket, "secret", Arc::new(EchoBackend)).unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "socket mode");
        }

        let started = Instant::now();
        let reply = request(&socket, "secret", "ping", &json!({})).unwrap();
        let latency = started.elapsed();
        assert!(reply.ok, "{reply:?}");
        assert_eq!(reply.result["command"], "ping");
        assert_eq!(reply.result["mutating"], false);
        // SO_PEERCRED is Linux-only; off-Linux Peer::of degrades to None and
        // the echo reports no uid (peer is audit-only, see Peer::of).
        if cfg!(target_os = "linux") {
            assert_eq!(
                reply.result["peer_uid"],
                json!(nix::unistd::getuid().as_raw()),
                "SO_PEERCRED reports the client"
            );
        }
        assert!(
            latency < Duration::from_millis(500),
            "ping took {latency:?}; the design target is 50 ms on an idle host"
        );
        eprintln!("control socket ping latency: {latency:?}");

        let refused = request(&socket, "wrong", "shutdown", &json!({})).unwrap();
        assert!(!refused.ok);
        assert_eq!(refused.error.unwrap().code, "unauthorized");

        let unknown = request(&socket, "secret", "reboot", &json!({})).unwrap();
        assert_eq!(unknown.error.unwrap().code, "unknown_command");

        server.stop();
        assert!(!socket.exists(), "stop unlinks the socket");
    }

    // The intermediate Vec is the point: every thread must be spawned before
    // any is joined, or the requests would run one at a time.
    #[allow(clippy::needless_collect)]
    #[test]
    fn server_rate_limits_a_flood_and_bounds_concurrent_connections() {
        let temp = crate::socket_test_dir();
        let socket = temp.path().join("control.sock");
        let server = ControlServer::start(
            &socket,
            "secret",
            Arc::new(SlowBackend(Duration::from_millis(300))),
        )
        .unwrap();

        // Twelve connections at once against an 8-slot server that holds
        // each for 300 ms: at least one is turned away as busy, and the
        // token bucket (10/s) refuses at least one more.
        let handles: Vec<_> = (0..12)
            .map(|_| {
                let socket = socket.clone();
                thread::spawn(move || request(&socket, "secret", "ping", &json!({})).unwrap())
            })
            .collect();
        let replies: Vec<ControlResponse> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let codes: Vec<String> = replies
            .iter()
            .filter_map(|r| r.error.as_ref().map(|e| e.code.clone()))
            .collect();
        let ok = replies.iter().filter(|r| r.ok).count();
        assert!(ok >= 1, "{codes:?}");
        assert!(
            codes.iter().any(|c| c == "busy" || c == "rate_limited"),
            "12 simultaneous requests must trip a limit: ok={ok} codes={codes:?}"
        );
        assert!(ok <= MAX_CONCURRENT_CONNECTIONS, "ok={ok}");
        server.stop();
    }

    #[test]
    fn socket_path_falls_back_to_a_short_temp_path_when_the_sibling_is_too_long() {
        let short = PathBuf::from("/var/lib/sbh/state.json");
        assert_eq!(
            resolve_control_socket_path(&short),
            PathBuf::from("/var/lib/sbh/control.sock")
        );

        let long = PathBuf::from(format!("/{}/state.json", "d".repeat(120)));
        let resolved = resolve_control_socket_path(&long);
        assert!(
            resolved.as_os_str().len() <= MAX_SOCKET_PATH_BYTES,
            "{}",
            resolved.display()
        );
        let temp = crate::socket_test_dir();
        let short_fallback = socket_path_in(&long, temp.path());
        assert_eq!(short_fallback.parent(), Some(temp.path()));
        assert_eq!(resolved.file_name(), short_fallback.file_name());
        assert_eq!(
            resolved,
            resolve_control_socket_path(&long),
            "deterministic for the same state file"
        );
        assert_ne!(
            resolved,
            resolve_control_socket_path(&PathBuf::from(format!("/{}/state.json", "e".repeat(120))))
        );
    }

    #[test]
    fn long_socket_fallback_bounds_both_names_and_preserves_the_complete_hash() {
        let state = PathBuf::from(format!("/{}/state.json", "d".repeat(120)));
        let short = socket_path_in(&state, Path::new("/tmp"));
        let name = short.file_name().unwrap();
        let exact = PathBuf::from(format!(
            "/{}",
            "x".repeat(MAX_SOCKET_PATH_BYTES - name.len() - 2)
        ));
        assert_eq!(socket_path_in(&state, &exact), exact.join(name));
        let too_long = PathBuf::from(format!("{}x", exact.display()));
        let fallback = socket_path_in(&state, &too_long);
        assert_eq!(fallback, short_socket_parent().join(name));
        assert!(fallback.as_os_str().len() <= MAX_SOCKET_PATH_BYTES);
        assert_eq!(
            fallback,
            socket_path_in(&state, &PathBuf::from("é".repeat(85)))
        );
        assert_ne!(fallback, socket_path_in(&state.join("other"), &too_long));
    }

    #[test]
    fn short_alias_to_a_long_socket_parent_uses_a_bindable_address() {
        let root = crate::socket_test_dir();
        let parent = root.path().join("p".repeat(120));
        std::fs::create_dir(&parent).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&parent, &alias).unwrap();
        let socket = socket_path_in(&alias.join("state.json"), &alias);
        assert_eq!(socket.parent().unwrap(), short_socket_parent());
    }

    #[test]
    fn daemon_lock_advertises_the_actual_long_state_endpoint() {
        use crate::daemon::self_monitor::DaemonLock;

        let root = crate::socket_test_dir();
        let state = root.path().join("d".repeat(120)).join("state.json");
        let lock = DaemonLock::acquire(&state).unwrap();
        let socket = lock.control_socket_path();
        assert!(socket.as_os_str().len() <= MAX_SOCKET_PATH_BYTES);
        let server = ControlServer::start(socket, lock.token(), Arc::new(EchoBackend)).unwrap();
        let endpoint = read_endpoint(&state).unwrap();
        assert_eq!(endpoint.socket, socket);
        let reply = request(&endpoint.socket, &endpoint.token, "ping", &json!({})).unwrap();
        assert!(reply.ok);
        server.stop();
        assert!(!socket.exists());
    }

    #[test]
    fn persist_policy_mode_leaves_a_legacy_temp_symlink_untouched() {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path().join("config.toml");
        let unrelated = temp.path().join("unrelated.txt");
        std::fs::write(&config, "[policy]\ninitial_mode = \"observe\"\n").unwrap();
        std::fs::write(&unrelated, "keep this data").unwrap();
        let legacy_temp = config.with_extension("toml.tmp");
        std::os::unix::fs::symlink(&unrelated, &legacy_temp).unwrap();

        let backup = persist_policy_mode(&config, "canary").unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(&unrelated).unwrap(),
            "keep this data"
        );
        assert!(
            std::fs::symlink_metadata(&legacy_temp)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::read_to_string(backup)
                .unwrap()
                .contains("initial_mode = \"observe\"")
        );
        let previous = std::fs::read(&config).unwrap();
        assert!(persist_policy_mode(&config, "invalid-mode").is_err());
        assert_eq!(std::fs::read(&config).unwrap(), previous);
    }

    #[test]
    fn persist_policy_mode_retries_against_the_latest_accepted_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.toml");
        let original = "[policy]\ninitial_mode = \"observe\"\n";
        std::fs::write(&path, original).unwrap();
        let owner = crate::core::config::ConfigWriteTransaction::acquire(&path).unwrap();
        let error = persist_policy_mode(&path, "canary").unwrap_err();
        assert!(matches!(
            error,
            SbhError::Io { source, .. } if source.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        let accepted = concat!(
            "[policy]\ninitial_mode = \"observe\"\n",
            "[scanner]\nmax_depth = 7\n",
            "[operator]\nnote = \"keep this accepted edit\"\n",
        );
        owner.publish(accepted, |_| Ok(())).unwrap();

        let backup = persist_policy_mode(&path, "canary").unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(backup).unwrap(), accepted);
        let document: toml::Table =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(document["policy"]["initial_mode"].as_str(), Some("canary"));
        assert_eq!(document["scanner"]["max_depth"].as_integer(), Some(7));
        assert_eq!(
            document["operator"]["note"].as_str(),
            Some("keep this accepted edit")
        );
    }

    #[test]
    fn persist_policy_mode_backs_up_and_rewrites_only_the_policy_table() {
        let temp = tempfile::tempdir().unwrap();
        let config = temp.path().join("config.toml");
        std::fs::write(
            &config,
            "[scanner]\nroot_paths = [\"/data/projects\"]\n\n[policy]\ninitial_mode = \"observe\"\n",
        )
        .unwrap();
        let backup = persist_policy_mode(&config, "canary").unwrap().unwrap();
        assert!(backup.exists());
        assert!(
            std::fs::read_to_string(&backup)
                .unwrap()
                .contains("initial_mode = \"observe\"")
        );
        let rewritten = std::fs::read_to_string(&config).unwrap();
        assert!(
            rewritten.contains("initial_mode = \"canary\""),
            "{rewritten}"
        );
        assert!(rewritten.contains("root_paths"), "{rewritten}");
        let loaded = crate::core::config::Config::load(Some(&config)).unwrap();
        assert_eq!(
            loaded.policy.initial_mode,
            crate::daemon::policy::ActiveMode::Canary
        );

        let next_backup = persist_policy_mode(&config, "enforce").unwrap().unwrap();
        assert_ne!(backup, next_backup);
        assert!(
            std::fs::read_to_string(&backup)
                .unwrap()
                .contains("initial_mode = \"observe\"")
        );
        assert!(
            std::fs::read_to_string(&next_backup)
                .unwrap()
                .contains("initial_mode = \"canary\"")
        );

        let fresh = temp.path().join("new").join("config.toml");
        assert!(persist_policy_mode(&fresh, "enforce").unwrap().is_none());
        assert!(
            std::fs::read_to_string(&fresh)
                .unwrap()
                .contains("initial_mode = \"enforce\"")
        );
    }
}
