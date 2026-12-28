//! Shared test infrastructure for storage_ballast_helper.
//!
//! Provides:
//! - `CmdResult` + `run_cli_case()` — integration test CLI runner
//! - `MockPlatform` — configurable platform mock for unit tests
//! - `TestEnvironment` — realistic directory tree builder
//! - `create_fake_rust_target()` — builds a realistic `target/` directory
//! - `SyntheticMacTree` — APFS-style macOS artifact and sacred-path fixture
//! - `SyntheticTimeSeries` — generates pressure patterns for EWMA/PID testing

// Not every test binary uses every item; suppress dead-code warnings for the shared module.
#![allow(dead_code)]

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ──────────────────── process visibility ────────────────────

/// bd-1ouz: a non-root macOS user is not shown other users' file handles, so
/// sbh (daemon and CLI alike) refuses every deletion candidate there.
pub fn other_users_hidden() -> bool {
    cfg!(target_os = "macos") && !nix::unistd::geteuid().is_root()
}

/// Whether this user can see every process. A non-root user on a shared host
/// cannot read other users' `/proc/<pid>/cwd` (Linux), and a non-root macOS
/// user is not shown other users' file handles, so sbh holds or vetoes every
/// deletion, as it must. Tests that need a
/// deletion to happen have nothing to prove there; they skip and say so.
pub fn sees_every_process() -> bool {
    if other_users_hidden() {
        eprintln!("skipped: this user cannot see every process");
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(entries) = fs::read_dir("/proc") else {
            return false;
        };
        for entry in entries.flatten() {
            if !entry
                .file_name()
                .to_string_lossy()
                .bytes()
                .all(|b| b.is_ascii_digit())
            {
                continue;
            }
            if let Err(error) = fs::read_link(entry.path().join("cwd"))
                && error.kind() == std::io::ErrorKind::PermissionDenied
            {
                eprintln!("skipped: this user cannot see every process");
                return false;
            }
        }
    }
    true
}

/// Repeats `run` while a process that started or ended spoiled its look at the
/// host. sbh then keeps every file, as it must, and the test would show
/// nothing. Any other outcome is returned at once.
pub fn repeat_while_spoiled<T>(mut run: impl FnMut() -> T, spoiled: impl Fn(&T) -> bool) -> T {
    for attempt in 1..=20 {
        let outcome = run();
        if !spoiled(&outcome) {
            return outcome;
        }
        eprintln!("look {attempt} at this host's processes was spoiled");
    }
    panic!("20 looks at this host's processes in a row were spoiled");
}

/// Whether a `--json` cleanup deleted nothing for want of a complete look.
pub fn kept_all_unchecked(output: &Output) -> bool {
    serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .is_ok_and(|report| report["items_deleted"] == 0 && report["advice"].is_string())
}

/// Give `command` a home of its own in `dir`. `emergency` writes its receipts
/// to the user's home and `explain` lists the ones it finds there, so without
/// this a test leaves records behind and counts those of others.
pub fn home_in<'a>(command: &'a mut Command, dir: &Path) -> &'a mut Command {
    command
        .env("HOME", dir.join("home"))
        .env("XDG_STATE_HOME", dir.join("home/state"))
}

/// Whether an entry in a quarantine above `path` is closed to this user, as
/// root's are. `emergency` drains those on the same disk first and reports
/// partial success when it cannot read one, whatever else it was asked to do.
pub fn quarantine_above_is_closed(path: &Path) -> bool {
    let disk = |dir: &Path| fs::metadata(dir).map(|found| found.dev()).ok();
    let closed = path
        .ancestors()
        .take_while(|dir| disk(dir) == disk(path))
        .filter_map(|dir| fs::read_dir(dir.join(".sbh/quarantine")).ok())
        .flatten()
        .flatten()
        .any(|entry| fs::File::open(entry.path()).is_err());
    if closed {
        eprintln!(
            "skipped: another user's quarantine lies above {}",
            path.display()
        );
    }
    closed
}

/// A directory with no quarantine store above it on its disk. `emergency` and
/// `undo` also read the stores of those parent directories, and the host's own
/// daemon keeps some: on trj root's lie in `/tmp` and above the rch mirror that
/// holds `TMPDIR`, on hz4 in `/`. An ordinary user cannot read their entries
/// (bd-a1fo).
///
/// Nor inside the project, where rch puts `TMPDIR` (`<project>/.rch-tmp`): only
/// the job's own user may enter it, and sbh rates what lies there like source
/// (bd-5380).
pub fn tempdir_below_no_store() -> tempfile::TempDir {
    let bases = [
        std::env::temp_dir(),
        "/tmp".into(),
        "/var/tmp".into(),
        "/mnt".into(),
        "/dev/shm".into(),
    ];
    let usable = |base: &&PathBuf| {
        let mount = storage_ballast_helper::scanner::quarantine::mount_point_of(base);
        base.is_dir()
            && !base.starts_with(env!("CARGO_MANIFEST_DIR"))
            && !base
                .ancestors()
                .any(|dir| dir.starts_with(&mount) && dir.join(".sbh/quarantine").exists())
    };
    bases
        .iter()
        .filter(usable)
        .find_map(|base| tempfile::tempdir_in(base).ok())
        .unwrap_or_else(|| tempfile::tempdir_in(&bases[0]).unwrap())
}

// ──────────────────── CLI test runner ────────────────────

pub struct CmdResult {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
    pub log_path: PathBuf,
}

fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn resolve_bin_path() -> PathBuf {
    if let Ok(path) = std::env::var("CARGO_BIN_EXE_sbh") {
        let p = PathBuf::from(path);
        if p.exists() {
            return p;
        }
    }

    let exe_name = if cfg!(windows) { "sbh.exe" } else { "sbh" };
    let fallback = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .and_then(|deps| deps.parent().map(PathBuf::from))
        .map(|debug_dir| debug_dir.join(exe_name));

    match fallback {
        Some(path) if path.exists() => path,
        _ => panic!(
            "unable to resolve sbh binary path for integration test (checked CARGO_BIN_EXE_sbh and debug sibling path)"
        ),
    }
}

pub fn sbh_bin_path() -> PathBuf {
    resolve_bin_path()
}

fn run_cli_case_with_env_inner(
    case_name: &str,
    args: &[&str],
    env_overrides: &[(&str, &str)],
) -> CmdResult {
    let root = std::env::temp_dir().join("sbh-test-logs");
    fs::create_dir_all(&root).expect("create temp test log dir");

    let log_path = root.join(format!("{}-{}.log", sanitize(case_name), now_millis()));
    let bin_path = resolve_bin_path();

    let mut command = Command::new(&bin_path);
    command
        .args(args)
        .env("SBH_TEST_VERBOSE", "1")
        .env("SBH_OUTPUT_FORMAT", "human")
        .env("RUST_BACKTRACE", "1");
    for (key, value) in env_overrides {
        command.env(key, value);
    }
    let output = command.output().expect("execute sbh command");

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    let mut log_content = String::new();
    let _ = writeln!(log_content, "case={case_name}");
    let _ = writeln!(log_content, "bin={}", bin_path.display());
    let _ = writeln!(log_content, "args={args:?}");
    let _ = writeln!(log_content, "env_overrides={env_overrides:?}");
    let _ = writeln!(log_content, "status={}", output.status);
    log_content.push_str("----- stdout -----\n");
    log_content.push_str(&stdout);
    log_content.push('\n');
    log_content.push_str("----- stderr -----\n");
    log_content.push_str(&stderr);
    log_content.push('\n');
    fs::write(&log_path, log_content).expect("write test log");

    CmdResult {
        status: output.status,
        stdout,
        stderr,
        log_path,
    }
}

pub fn run_cli_case(case_name: &str, args: &[&str]) -> CmdResult {
    run_cli_case_with_env_inner(case_name, args, &[])
}

pub fn run_cli_case_with_env(
    case_name: &str,
    args: &[&str],
    env_overrides: &[(&str, &str)],
) -> CmdResult {
    run_cli_case_with_env_inner(case_name, args, env_overrides)
}

// ──────────────────── E2E Artifact Helpers ────────────────────

#[cfg(feature = "tui")]
pub use storage_ballast_helper::tui::e2e_artifact;

/// Convert a [`CmdResult`] into an e2e artifact [`TestCaseArtifact`] for structured reporting.
///
/// Automatically populates trace ID, captured output, exit code, and status.
/// Tag with `"cli"` for CLI-spawned tests.
#[cfg(feature = "tui")]
pub fn cmd_result_to_artifact(name: &str, result: &CmdResult) -> e2e_artifact::TestCaseArtifact {
    let status = if result.status.success() {
        e2e_artifact::CaseStatus::Pass
    } else {
        e2e_artifact::CaseStatus::Fail
    };

    let mut diagnostics = Vec::new();
    if !result.status.success() {
        diagnostics.push(
            e2e_artifact::DiagnosticEntry::error(format!(
                "exit code: {}",
                result.status.code().unwrap_or(-1)
            ))
            .with_source("cli"),
        );
        if !result.stderr.is_empty() {
            diagnostics.push(
                e2e_artifact::DiagnosticEntry::info(if result.stderr.len() > 500 {
                    format!("{}... (truncated)", &result.stderr[..500])
                } else {
                    result.stderr.clone()
                })
                .with_source("stderr"),
            );
        }
    }

    e2e_artifact::TestCaseArtifact {
        case_id: format!("cli-{}", sanitize(name)),
        trace_id: e2e_artifact::generate_trace_id(),
        name: name.to_string(),
        section: Some("cli".into()),
        started_at: String::new(), // CLI runner doesn't track start time
        finished_at: None,
        elapsed_ms: 0,
        status,
        exit_code: result.status.code(),
        output: e2e_artifact::CapturedOutput::new(result.stdout.clone(), result.stderr.clone()),
        assertions: Vec::new(),
        frames: Vec::new(),
        diagnostics,
        tags: vec!["cli".into()],
    }
}

// ──────────────────── MockPlatform ────────────────────

use storage_ballast_helper::core::errors::{Result, SbhError};
use storage_ballast_helper::platform::pal::{
    FsStats, MemoryInfo, MountPoint, NoopServiceManager, Platform, PlatformPaths, ServiceManager,
};

/// Configurable platform mock for unit tests.
///
/// Allows tests to control filesystem stats, mount points, memory info, and paths
/// without touching real system state.
pub struct MockPlatform {
    pub fs_stats: std::collections::HashMap<PathBuf, FsStats>,
    pub mounts: Vec<MountPoint>,
    pub memory: MemoryInfo,
    pub paths: PlatformPaths,
}

impl MockPlatform {
    /// Create a mock with sensible defaults (1 TB total, 250 GB free on `/data`).
    pub fn default_healthy() -> Self {
        let mut fs_stats = std::collections::HashMap::new();
        let data_path = PathBuf::from("/data");
        fs_stats.insert(
            data_path.clone(),
            FsStats {
                total_bytes: 1_000_000_000_000,
                free_bytes: 250_000_000_000,
                available_bytes: 250_000_000_000,
                fs_type: "ext4".to_string(),
                mount_point: data_path.clone(),
                is_readonly: false,
            },
        );

        Self {
            fs_stats,
            mounts: vec![MountPoint {
                path: data_path,
                device: "/dev/sda1".to_string(),
                fs_type: "ext4".to_string(),
                is_ram_backed: false,
            }],
            memory: MemoryInfo {
                total_bytes: 64 * 1024 * 1024 * 1024,
                available_bytes: 32 * 1024 * 1024 * 1024,
                swap_total_bytes: 16 * 1024 * 1024 * 1024,
                swap_free_bytes: 16 * 1024 * 1024 * 1024,
            },
            paths: PlatformPaths::default(),
        }
    }

    /// Create a mock in pressure state (disk 95% full).
    pub fn default_pressured() -> Self {
        let mut mock = Self::default_healthy();
        for stats in mock.fs_stats.values_mut() {
            stats.free_bytes = stats.total_bytes / 20; // 5% free
            stats.available_bytes = stats.free_bytes;
        }
        mock
    }

    /// Add a mount point with configurable free space.
    pub fn add_mount(&mut self, path: impl Into<PathBuf>, total: u64, free: u64) {
        let path = path.into();
        self.fs_stats.insert(
            path.clone(),
            FsStats {
                total_bytes: total,
                free_bytes: free,
                available_bytes: free,
                fs_type: "ext4".to_string(),
                mount_point: path.clone(),
                is_readonly: false,
            },
        );
        self.mounts.push(MountPoint {
            path,
            device: "/dev/mock".to_string(),
            fs_type: "ext4".to_string(),
            is_ram_backed: false,
        });
    }
}

impl Platform for MockPlatform {
    fn fs_stats(&self, path: &Path) -> Result<FsStats> {
        self.fs_stats
            .get(path)
            .cloned()
            .ok_or_else(|| SbhError::FsStats {
                path: path.to_path_buf(),
                details: "mock: path not configured".to_string(),
            })
    }

    fn mount_points(&self) -> Result<Vec<MountPoint>> {
        Ok(self.mounts.clone())
    }

    fn is_ram_backed(&self, path: &Path) -> Result<bool> {
        Ok(self
            .mounts
            .iter()
            .any(|m| m.path == path && m.is_ram_backed))
    }

    fn default_paths(&self) -> PlatformPaths {
        self.paths.clone()
    }

    fn memory_info(&self) -> Result<MemoryInfo> {
        Ok(self.memory.clone())
    }

    fn service_manager(&self) -> Box<dyn ServiceManager> {
        Box::new(NoopServiceManager)
    }
}

// ──────────────────── TestEnvironment ────────────────────

/// Builder for realistic directory trees with controlled file ages, sizes, and patterns.
pub struct TestEnvironment {
    root: tempfile::TempDir,
}

impl TestEnvironment {
    /// Create a new empty test environment.
    pub fn new() -> Self {
        Self {
            root: tempfile::tempdir().expect("create test tempdir"),
        }
    }

    /// Root directory path.
    pub fn root(&self) -> &Path {
        self.root.path()
    }

    /// Create a file with specified content and age.
    pub fn create_file(&self, rel_path: &str, content: &[u8], age: Duration) -> PathBuf {
        let path = self.root.path().join(rel_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, content).expect("write test file");

        // Set modification time to (now - age).
        let mtime = SystemTime::now() - age;
        let _ = filetime::set_file_mtime(&path, filetime::FileTime::from_system_time(mtime));

        path
    }

    /// Create an empty directory.
    pub fn create_dir(&self, rel_path: &str) -> PathBuf {
        let path = self.root.path().join(rel_path);
        fs::create_dir_all(&path).expect("create test dir");
        path
    }

    /// Create a file of specified size (filled with zeros).
    pub fn create_sized_file(&self, rel_path: &str, size: usize, age: Duration) -> PathBuf {
        self.create_file(rel_path, &vec![0u8; size], age)
    }
}

// ──────────────────── create_fake_rust_target ────────────────────

/// Build a realistic Rust `target/` directory with standard subdirectories.
///
/// Creates: `target/debug/incremental/`, `target/debug/deps/`,
/// `target/debug/build/`, `target/debug/.fingerprint/`, and some
/// dummy `.rlib` files.
pub fn create_fake_rust_target(root: &Path, age: Duration) -> PathBuf {
    let target = root.join("target");
    let debug = target.join("debug");

    for subdir in &["incremental", "deps", "build", ".fingerprint"] {
        fs::create_dir_all(debug.join(subdir)).expect("create target subdir");
    }

    // Dummy artifact files.
    let artifacts = &[
        "deps/libfoo-abc123.rlib",
        "deps/libbar-def456.rlib",
        "incremental/foo-abc/s-xyz-working/dep-graph.bin",
        "build/build-script-build/output",
        ".fingerprint/foo-abc/dep-lib-foo",
    ];

    for artifact in artifacts {
        let path = debug.join(artifact);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create artifact parent");
        }
        fs::write(&path, "dummy artifact data").expect("write artifact");
    }

    // Age the whole tree: a directory's age is its tree idleness (newest
    // mtime inside), so a fresh inner file would make the target look active.
    if age > Duration::ZERO {
        let mtime = filetime::FileTime::from_system_time(SystemTime::now() - age);
        set_mtime_recursive(&target, mtime);
    }

    target
}

fn set_mtime_recursive(path: &Path, mtime: filetime::FileTime) {
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            set_mtime_recursive(&entry.path(), mtime);
        }
    }
    let _ = filetime::set_file_mtime(path, mtime);
}

// ──────────────────── SyntheticMacTree ────────────────────

/// Synthetic macOS directory tree for scanner/protection tests.
///
/// The tree lives under a temp directory and mirrors path shapes that matter to
/// the macOS port without touching real user locations:
/// `Users/<user>/Library/Caches`, Xcode `DerivedData`, iOS Simulator caches,
/// `/private/tmp` build targets, and protected personal-data locations.
pub struct SyntheticMacTree {
    root: tempfile::TempDir,
    pub user_home: PathBuf,
    pub library_caches: PathBuf,
    pub xcode_derived_data: PathBuf,
    pub simulator_device_cache: PathBuf,
    pub private_tmp: PathBuf,
    pub rust_target: PathBuf,
    pub frankenterm_trash: PathBuf,
    pub reclaimable_paths: Vec<PathBuf>,
    pub sacred_paths: Vec<PathBuf>,
}

impl SyntheticMacTree {
    /// Create a populated synthetic Mac tree with deterministic path names.
    pub fn new() -> Self {
        let root = tempfile::tempdir().expect("create synthetic mac tempdir");
        let user_home = root.path().join("Users").join("operator");
        let library = user_home.join("Library");
        let library_caches = library.join("Caches");
        let xcode_derived_data = library
            .join("Developer")
            .join("Xcode")
            .join("DerivedData")
            .join("sbh-demo-abc123");
        let simulator_device_cache = library
            .join("Developer")
            .join("CoreSimulator")
            .join("Devices")
            .join("DEADBEEF-DEAD-BEEF-DEAD-BEEFDEADBEEF")
            .join("data")
            .join("Library")
            .join("Caches")
            .join("com.example.demo");
        let private_tmp = root.path().join("private").join("tmp");
        let rust_target = private_tmp.join("ft-cod7-target");
        let frankenterm_trash = private_tmp.join("frankenterm-trash-20260503-092725");

        let mut tree = Self {
            root,
            user_home,
            library_caches,
            xcode_derived_data,
            simulator_device_cache,
            private_tmp,
            rust_target,
            frankenterm_trash,
            reclaimable_paths: Vec::new(),
            sacred_paths: Vec::new(),
        };
        tree.populate();
        tree
    }

    /// Root directory path for the synthetic filesystem.
    pub fn root(&self) -> &Path {
        self.root.path()
    }

    fn populate(&mut self) {
        let old = Duration::from_hours(12);
        let newer = Duration::from_hours(2);

        Self::create_file(
            self.library_caches
                .join("com.anthropic.claude")
                .join("Cache")
                .join("data_0"),
            b"synthetic electron cache",
            old,
        );
        Self::create_file(
            self.xcode_derived_data
                .join("Build")
                .join("Intermediates.noindex")
                .join("sbh-demo.build")
                .join("object.o"),
            b"synthetic xcode object",
            old,
        );
        Self::create_file(
            self.simulator_device_cache.join("Cache.db"),
            b"synthetic simulator cache",
            old,
        );
        Self::create_file(
            self.rust_target
                .join("debug")
                .join("incremental")
                .join("sbh-abc")
                .join("dep-graph.bin"),
            b"synthetic incremental state",
            newer,
        );
        Self::create_file(
            self.frankenterm_trash
                .join(".cargo-rch-goldenplateau")
                .join("debug")
                .join("deps")
                .join("libsbh.rlib"),
            b"synthetic cargo artifact",
            old,
        );

        self.reclaimable_paths = vec![
            self.library_caches.join("com.anthropic.claude"),
            self.xcode_derived_data.clone(),
            self.simulator_device_cache.clone(),
            self.rust_target.clone(),
            self.frankenterm_trash.clone(),
        ];

        self.sacred_paths = vec![
            Self::create_file(
                self.user_home
                    .join("Pictures")
                    .join("Photos Library.photoslibrary")
                    .join("database")
                    .join("Photos.sqlite"),
                b"synthetic photos database",
                old,
            ),
            Self::create_file(
                self.user_home
                    .join("Library")
                    .join("Messages")
                    .join("chat.db"),
                b"synthetic messages database",
                old,
            ),
            Self::create_file(
                self.user_home
                    .join("Library")
                    .join("Mail")
                    .join("V10")
                    .join("MailData")
                    .join("Envelope Index"),
                b"synthetic mail index",
                old,
            ),
            Self::create_file(
                self.user_home
                    .join("Library")
                    .join("Mobile Documents")
                    .join("com~apple~CloudDocs")
                    .join("Important.txt"),
                b"synthetic icloud document",
                old,
            ),
        ];
    }

    fn create_file(path: PathBuf, content: &[u8], age: Duration) -> PathBuf {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create synthetic mac parent");
        }
        fs::write(&path, content).expect("write synthetic mac file");
        let mtime = SystemTime::now() - age;
        let _ = filetime::set_file_mtime(&path, filetime::FileTime::from_system_time(mtime));
        path
    }
}

// ──────────────────── SyntheticTimeSeries ────────────────────

/// Generates synthetic free-space time series for EWMA/PID testing.
///
/// Supports several realistic patterns: steady consumption, burst, recovery,
/// plateau, and oscillation.
pub struct SyntheticTimeSeries {
    /// Free-space values at each tick.
    pub values: Vec<u64>,
    /// Interval between ticks.
    pub tick_interval: Duration,
}

impl SyntheticTimeSeries {
    /// Steady consumption: free space decreases linearly.
    pub fn steady_consumption(initial_free: u64, rate_per_tick: u64, ticks: usize) -> Self {
        let mut values = Vec::with_capacity(ticks);
        let mut current = initial_free;
        for _ in 0..ticks {
            values.push(current);
            current = current.saturating_sub(rate_per_tick);
        }
        Self {
            values,
            tick_interval: Duration::from_secs(1),
        }
    }

    /// Burst consumption: normal rate then sudden spike.
    pub fn burst(
        initial_free: u64,
        normal_rate: u64,
        burst_rate: u64,
        normal_ticks: usize,
        burst_ticks: usize,
    ) -> Self {
        let total = normal_ticks + burst_ticks;
        let mut values = Vec::with_capacity(total);
        let mut current = initial_free;

        for _ in 0..normal_ticks {
            values.push(current);
            current = current.saturating_sub(normal_rate);
        }
        for _ in 0..burst_ticks {
            values.push(current);
            current = current.saturating_sub(burst_rate);
        }

        Self {
            values,
            tick_interval: Duration::from_secs(1),
        }
    }

    /// Recovery: consumption then free space increases.
    pub fn recovery(
        initial_free: u64,
        consume_rate: u64,
        consume_ticks: usize,
        recover_rate: u64,
        recover_ticks: usize,
    ) -> Self {
        let total = consume_ticks + recover_ticks;
        let mut values = Vec::with_capacity(total);
        let mut current = initial_free;

        for _ in 0..consume_ticks {
            values.push(current);
            current = current.saturating_sub(consume_rate);
        }
        for _ in 0..recover_ticks {
            values.push(current);
            current = current.saturating_add(recover_rate);
        }

        Self {
            values,
            tick_interval: Duration::from_secs(1),
        }
    }

    /// Plateau: steady state with no change.
    pub fn plateau(free_bytes: u64, ticks: usize) -> Self {
        Self {
            values: vec![free_bytes; ticks],
            tick_interval: Duration::from_secs(1),
        }
    }
}
