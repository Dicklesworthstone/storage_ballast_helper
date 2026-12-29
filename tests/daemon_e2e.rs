//! Real-daemon end-to-end runner and scenario table (W10,
//! bd-rc-master-ajg1.11.1 and .11.2).
//!
//! Spawns the built `sbh` binary as a daemon against a temporary config,
//! optionally with injected filesystem statistics (`SBH_TEST_MODE=1` +
//! `SBH_TEST_FS_STATS`), captures stderr, the JSONL activity log and
//! `state.json`, polls with deadlines, and kills the daemon on timeout. A
//! scenario that never sees a state file fails; nothing here passes
//! vacuously.
//!
//! Three scenarios need a real filesystem whose free space and write mode the
//! test controls (a loop-mounted ext4 image): they are `#[ignore]`d and run
//! with `--ignored` where passwordless sudo is available.
//!
//! Run serially (`-- --test-threads=1`). Each scenario is a real daemon with
//! wall-clock deadlines and a CPU-share budget (an idle daemon must stay
//! under 2% of a CPU); scenarios running side by side, on a build host at
//! load 200, blew those budgets (2026-09-24: `special_locations_stay_quiet`
//! and `green_quarantine_holds...` failed in parallel runs on hz3 and passed
//! 2/2 serially on vmi1153651).
#![allow(missing_docs)]

mod common;

use std::ffi::OsStr;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value, json};
use storage_ballast_helper::scanner::active_lease::ActiveLease;

// ──────────────────── fixtures ────────────────────

/// A temp tree with the standard fixtures: a stale Definite cargo target,
/// a fresh target, and a source project with a `.git` sibling of its target.
pub struct Fixtures {
    pub root: PathBuf,
    pub stale_target: PathBuf,
    pub fresh_target: PathBuf,
    pub project_target: PathBuf,
}

impl Fixtures {
    /// Build the fixtures under `dir`. `stale_age` is applied to every
    /// mtime under the stale target; the directory's birth time is now, so
    /// callers gate on `min_file_age_minutes` accordingly.
    pub fn build(dir: &Path, stale_age: Duration, rlib_bytes: usize) -> Self {
        let root = dir.join("root");
        let stale_target = definite_target(&root.join("stale-proj"), stale_age, rlib_bytes);
        let fresh_target = definite_target(&root.join("fresh-proj"), Duration::ZERO, 1024);
        let project = root.join("src-proj");
        fs::create_dir_all(&project).unwrap();
        let git = Command::new("git")
            .args(["init", "--initial-branch=main"])
            .arg(&project)
            .output()
            .expect("initialize real source repository");
        assert!(
            git.status.success(),
            "{}",
            String::from_utf8_lossy(&git.stderr)
        );
        let project_target = definite_target(&project, stale_age, 1024);
        for target in [&stale_target, &fresh_target, &project_target] {
            write_manifest_beside(target);
        }
        Self {
            root,
            stale_target,
            fresh_target,
            project_target,
        }
    }

    /// Keep the fresh target fresh: a new write under it every call.
    pub fn touch_fresh(&self) {
        let path = self
            .fresh_target
            .join("debug")
            .join("deps")
            .join("libfresh-touch.rlib");
        let _ = fs::write(
            path,
            SystemTime::now()
                .elapsed()
                .map_or(0u128, |d| d.as_nanos())
                .to_string(),
        );
    }
}

/// A cargo target that classifies as Definite: valid `CACHEDIR.TAG` plus the
/// `debug/{deps,incremental,build,.fingerprint}` layout.
fn definite_target(project: &Path, age: Duration, rlib_bytes: usize) -> PathBuf {
    let target = project.join("target");
    let debug = target.join("debug");
    for sub in ["deps", "incremental", "build", ".fingerprint"] {
        fs::create_dir_all(debug.join(sub)).unwrap();
    }
    fs::write(
        target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n# cargo\n",
    )
    .unwrap();
    fs::write(
        debug.join("deps").join("libfixture.rlib"),
        vec![0xA5u8; rlib_bytes],
    )
    .unwrap();
    fs::write(debug.join("incremental").join("unit-0"), b"x").unwrap();
    fs::write(debug.join(".fingerprint").join("lib-fixture"), b"x").unwrap();
    if age > Duration::ZERO {
        let mtime = filetime::FileTime::from_system_time(SystemTime::now() - age);
        set_mtime_recursive(&target, mtime);
    }
    target
}

/// A real project's manifest sits beside its `target`. Without it only a temp
/// root such as /data/tmp makes the whole target one unit; elsewhere the
/// daemon takes `target/debug` (bd-bzky).
fn write_manifest_beside(target: &Path) {
    fs::write(
        target.with_file_name("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
}

fn set_mtime_recursive(path: &Path, mtime: filetime::FileTime) {
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            set_mtime_recursive(&entry.path(), mtime);
        }
    }
    let _ = filetime::set_file_mtime(path, mtime);
}

// ──────────────────── config ────────────────────

/// Knobs a scenario sets; everything else is the daemon's default.
#[allow(clippy::struct_excessive_bools)]
pub struct ScenarioConfig {
    pub root_paths: Vec<PathBuf>,
    pub poll_interval_ms: u64,
    pub min_file_age_minutes: u64,
    /// `scoring.definite_floor_maintenance_idle_hours`. 0 by default: every
    /// fixture's birth time is now, so a Green or Yellow pass would otherwise
    /// wait 12 h before the definite fast lane applies (bd-i9uh).
    pub definite_floor_maintenance_idle_hours: u64,
    pub maintenance_interval_secs: u64,
    pub min_rescan_interval_secs: u64,
    pub cross_devices: bool,
    pub catalog_roots: bool,
    pub thresholds: (f64, f64, f64, f64),
    pub ballast_files: usize,
    pub ballast_file_bytes: u64,
    /// Extra lines for the `[ballast]` table (e.g. `auto_provision = false`).
    pub ballast_toml: String,
    /// Extra lines for the `[scanner]` table.
    pub scanner_toml: String,
    /// Extra lines for the `[telemetry]` table.
    pub telemetry_toml: String,
    /// Scanner engine: `v2` (default) or the `v1` rollback engine.
    pub engine: &'static str,
    /// `scanner.dry_run`: plan deletions without removing anything.
    pub dry_run: bool,
    /// `telemetry.metrics_enabled`: write `metrics.prom` with every state write.
    pub metrics_enabled: bool,
    /// When set, notifications go to this file (JSON lines) instead of
    /// being disabled.
    pub notify_file: Option<PathBuf>,
    /// Raw TOML appended after the generated sections.
    pub extra_toml: String,
    /// `scanner.max_scan_duty_cycle_pct` (100 disables the per-pass limiter).
    pub duty_cycle_pct: u8,
    /// `telemetry.cpu_budget_pct` (0 disables the daemon-wide budget).
    pub cpu_budget_pct: u8,
}

impl Default for ScenarioConfig {
    fn default() -> Self {
        Self {
            root_paths: Vec::new(),
            poll_interval_ms: 500,
            min_file_age_minutes: 30,
            definite_floor_maintenance_idle_hours: 0,
            maintenance_interval_secs: 1800,
            min_rescan_interval_secs: 90,
            cross_devices: false,
            catalog_roots: false,
            thresholds: (20.0, 14.0, 10.0, 6.0),
            // The config refuses a zero-file pool; one 1 MiB file is the
            // smallest reserve the daemon accepts.
            ballast_files: 1,
            ballast_file_bytes: 1_048_576,
            ballast_toml: String::new(),
            scanner_toml: String::new(),
            telemetry_toml: String::new(),
            engine: "v2",
            dry_run: false,
            metrics_enabled: true,
            notify_file: None,
            extra_toml: String::new(),
            duty_cycle_pct: 25,
            cpu_budget_pct: 25,
        }
    }
}

/// The latest `logging.on_monitored_fs=true` line the daemon printed.
fn latest_logging_line(run: &DaemonRun) -> String {
    run.stderr()
        .lines()
        .rfind(|line| line.contains("logging.on_monitored_fs=true"))
        .unwrap_or_default()
        .to_string()
}

/// Whether that line settles the RAM log mirror: mirroring, or a refusal
/// other than the pending "RAM log headroom is unavailable" one.
fn mirror_settled(line: &str) -> bool {
    line.contains("mirror_to_ram=true")
        || (line.contains("(not mirroring:") && !line.contains("RAM log headroom is unavailable"))
}

fn write_config(dir: &Path, scenario: &ScenarioConfig) -> PathBuf {
    let data = dir.join("data");
    fs::create_dir_all(&data).unwrap();
    let roots = scenario
        .root_paths
        .iter()
        .map(|p| format!("{:?}", p.display().to_string()))
        .collect::<Vec<_>>()
        .join(", ");
    let (green, yellow, orange, red) = scenario.thresholds;
    let notifications = scenario.notify_file.as_ref().map_or_else(
        || "[notifications]\nenabled = false\n".to_string(),
        |path| {
            format!(
                "[notifications]\nenabled = true\nchannels = [\"file\"]\n[notifications.file]\npath = {:?}\n",
                path.display().to_string()
            )
        },
    );
    let config = format!(
        r"[paths]
ballast_dir = {ballast:?}
jsonl_log = {jsonl:?}
sqlite_db = {sqlite:?}
state_file = {state:?}
[ballast]
file_count = {ballast_files}
file_size_bytes = {ballast_bytes}
{ballast_extra}[pressure]
poll_interval_ms = {poll}
maintenance_interval_secs = {maint}
green_min_free_pct = {green}
yellow_min_free_pct = {yellow}
orange_min_free_pct = {orange}
red_min_free_pct = {red}
[scanner]
include_user_temp_dir = false
rch_staging_bases = []
engine = {engine:?}
dry_run = {dry_run}
cross_devices = {cross}
catalog_roots_on_pressured_device = {catalog}
root_paths = [{roots}]
min_file_age_minutes = {min_age}
min_rescan_interval_secs = {rescan}
max_scan_duty_cycle_pct = {duty}
max_depth = 6
parallelism = 2
{scanner_extra}[scoring]
definite_floor_maintenance_idle_hours = {definite_idle}
[telemetry]
cpu_budget_pct = {budget}
metrics_enabled = {metrics}
{telemetry_extra}{notifications}{extra}",
        ballast = data.join("ballast").display().to_string(),
        jsonl = data.join("activity.jsonl").display().to_string(),
        sqlite = data.join("activity.sqlite3").display().to_string(),
        state = data.join("state.json").display().to_string(),
        ballast_files = scenario.ballast_files,
        ballast_bytes = scenario.ballast_file_bytes,
        ballast_extra = scenario.ballast_toml,
        scanner_extra = scenario.scanner_toml,
        telemetry_extra = scenario.telemetry_toml,
        poll = scenario.poll_interval_ms,
        maint = scenario.maintenance_interval_secs,
        engine = scenario.engine,
        dry_run = scenario.dry_run,
        cross = scenario.cross_devices,
        catalog = scenario.catalog_roots,
        roots = roots,
        min_age = scenario.min_file_age_minutes,
        definite_idle = scenario.definite_floor_maintenance_idle_hours,
        rescan = scenario.min_rescan_interval_secs,
        duty = scenario.duty_cycle_pct,
        budget = scenario.cpu_budget_pct,
        metrics = scenario.metrics_enabled,
        extra = scenario.extra_toml,
    );
    let path = dir.join("config.toml");
    fs::write(&path, config).unwrap();
    path
}

// ──────────────────── runner ────────────────────

/// A running daemon plus everything it writes.
pub struct DaemonRun {
    child: Child,
    pub config_path: PathBuf,
    pub data_dir: PathBuf,
    pub stderr_path: PathBuf,
    started: Instant,
}

/// What the runner refused or could not prove.
#[derive(Debug)]
pub enum RunnerError {
    /// The daemon exited before the scenario finished.
    Exited(std::process::ExitStatus, String),
    /// The daemon never wrote what the scenario waited for.
    Timeout(String),
}

impl std::fmt::Display for RunnerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exited(status, stderr) => {
                write!(f, "daemon exited early ({status}); stderr tail:\n{stderr}")
            }
            Self::Timeout(what) => write!(f, "timed out waiting for {what}"),
        }
    }
}

impl DaemonRun {
    /// Spawn the built binary as a daemon. `injected` is the JSON mount table
    /// for `SBH_TEST_FS_STATS` (test mode is enabled whenever it is given).
    pub fn spawn(dir: &Path, scenario: &ScenarioConfig, injected: Option<&str>) -> Self {
        let config_path = write_config(dir, scenario);
        let data_dir = dir.join("data");
        let stderr_path = dir.join("daemon.stderr");
        let stderr = fs::File::create(&stderr_path).unwrap();
        let mut command = Command::new(common::sbh_bin_path());
        command
            .arg("--config")
            .arg(&config_path)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .env_remove("INVOCATION_ID")
            .env_remove("NOTIFY_SOCKET");
        if let Some(table) = injected {
            command
                .env("SBH_TEST_MODE", "1")
                // macOS GUI terminals export XPC_SERVICE_NAME to every child; the
                // daemon would read it as launchd and refuse injected statistics.
                .env_remove("XPC_SERVICE_NAME")
                .env("SBH_TEST_FS_STATS", table);
        }
        let child = command.spawn().expect("spawn sbh daemon");
        Self {
            child,
            config_path,
            data_dir,
            stderr_path,
            started: Instant::now(),
        }
    }

    pub fn state_path(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    pub fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    fn stderr_tail(&self) -> String {
        let text = self.stderr();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(20)..].join("\n")
    }

    pub fn state(&self) -> Option<Value> {
        let raw = fs::read_to_string(self.state_path()).ok()?;
        serde_json::from_str(&raw).ok()
    }

    /// Parsed JSONL activity events.
    pub fn events(&self) -> Vec<Value> {
        fs::read_to_string(self.data_dir.join("activity.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    pub fn events_of(&self, kind: &str) -> Vec<Value> {
        self.events()
            .into_iter()
            .filter(|event| event.get("event").and_then(Value::as_str) == Some(kind))
            .collect()
    }

    /// Paths the daemon deleted so far (failed attempts excluded).
    pub fn deleted_paths(&self) -> Vec<PathBuf> {
        self.events_of("artifact_delete")
            .iter()
            .filter(|event| event.get("ok") != Some(&Value::Bool(false)))
            .filter_map(|event| event.get("path").and_then(Value::as_str))
            .map(PathBuf::from)
            .collect()
    }

    /// Send a signal by `kill` name (`-HUP`, `-USR1`).
    pub fn signal(&self, sig: &str) {
        let status = Command::new("kill")
            .arg(sig)
            .arg(self.child.id().to_string())
            .status()
            .expect("run kill");
        assert!(status.success(), "kill {sig} failed");
    }

    /// Sample both clocks together. A persisted CPU count can miss the
    /// final part of a measurement window between state writes.
    pub fn cpu_sample(&self) -> (f64, f64) {
        (self.proc_cpu_secs(), self.wall_secs())
    }

    /// The daemon's CPU time right now from the kernel (user + system), so
    /// a budget assertion does not depend on the 30 s state-write cadence.
    #[cfg(target_os = "linux")]
    #[allow(clippy::cast_precision_loss)]
    pub fn proc_cpu_secs(&self) -> f64 {
        let stat = fs::read_to_string(format!("/proc/{}/stat", self.child.id())).unwrap();
        let tail = &stat[stat.rfind(')').unwrap() + 1..];
        let fields: Vec<&str> = tail.split_whitespace().collect();
        let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
        let hz = nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)
            .expect("query clock ticks per second")
            .filter(|hz| *hz > 0)
            .expect("positive clock ticks per second");
        ticks as f64 / hz as f64
    }

    /// No `/proc` on macOS: `ps` reports user + system CPU time as
    /// `[[dd-]hh:]mm:ss.cc`.
    #[cfg(not(target_os = "linux"))]
    pub fn proc_cpu_secs(&self) -> f64 {
        let output = Command::new("ps")
            .args(["-o", "cputime=", "-p", &self.child.id().to_string()])
            .output()
            .expect("run ps for the daemon's CPU time");
        let text = String::from_utf8_lossy(&output.stdout);
        let text = text.trim();
        assert!(
            output.status.success() && !text.is_empty(),
            "no live CPU reading for daemon {}: {output:?}",
            self.child.id()
        );
        let (days, clock) = text.split_once('-').map_or((0.0, text), |(days, clock)| {
            (days.parse::<f64>().expect("ps cputime days"), clock)
        });
        let clock_secs = clock.split(':').fold(0.0, |total: f64, part| {
            total.mul_add(60.0, part.parse::<f64>().expect("ps cputime field"))
        });
        days.mul_add(86_400.0, clock_secs)
    }

    pub fn wall_secs(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// Number of stderr lines containing `needle`.
    pub fn stderr_count(&self, needle: &str) -> usize {
        self.stderr()
            .lines()
            .filter(|line| line.contains(needle))
            .count()
    }

    /// The controller record for `mount` from the latest state file.
    pub fn mount_record(&self, mount: &Path) -> Option<Value> {
        let state = self.state()?;
        let wanted = mount.to_string_lossy();
        state["mount_controllers"]
            .as_array()?
            .iter()
            .find(|c| c["mount"] == wanted.as_ref())
            .cloned()
    }

    /// Copy the daemon's stderr, activity log and state file somewhere that
    /// survives the scratch directory, for post-mortems; returns that dir.
    fn preserve_outputs(&self) -> PathBuf {
        let name = self
            .data_dir
            .parent()
            .and_then(Path::file_name)
            .map_or_else(|| "run".to_string(), |n| n.to_string_lossy().into_owned());
        let kept = scratch_base().join("sbh-e2e-failures");
        let dir = kept.join(format!("{name}-{}", self.child.id()));
        let _ = fs::create_dir_all(&dir);
        // The host's own sbh scans this scratch base too, and a kept
        // `.tmpXXXX-<pid>` dir reads as an abandoned temp dir: a worker at
        // Red deleted kept outputs before anyone read them. Only these
        // copies are protected, never a live fixture.
        let marker = kept.join(".sbh-protect");
        if !marker.exists() {
            let _ = fs::write(
                &marker,
                "reason = \"sbh e2e failure outputs kept for post-mortems; remove by hand\"\n\
                 added_by = \"tests/daemon_e2e.rs\"\n",
            );
        }
        for (from, to) in [
            (self.stderr_path.clone(), "daemon.stderr"),
            (self.data_dir.join("activity.jsonl"), "activity.jsonl"),
            (self.state_path(), "state.json"),
        ] {
            let _ = fs::copy(from, dir.join(to));
        }
        dir
    }

    fn timeout(&self, what: &str) -> RunnerError {
        RunnerError::Timeout(format!(
            "{what} after {:?}; deleted so far: {:?}; outputs kept in {}; stderr tail:\n{}",
            self.started.elapsed(),
            self.deleted_paths(),
            self.preserve_outputs().display(),
            self.stderr_tail()
        ))
    }

    /// Poll until `predicate` holds for the state file, the daemon exits, or
    /// the deadline passes. Never passes vacuously: no state means failure.
    pub fn wait_for_state(
        &mut self,
        what: &str,
        timeout: Duration,
        predicate: impl Fn(&Value) -> bool,
    ) -> Result<Value, RunnerError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("poll daemon") {
                return Err(RunnerError::Exited(status, self.stderr_tail()));
            }
            if let Some(state) = self.state()
                && predicate(&state)
            {
                return Ok(state);
            }
            if Instant::now() >= deadline {
                return Err(self.timeout(what));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Poll until `predicate` holds for the run (events, deletions, ...).
    pub fn wait_until(
        &mut self,
        what: &str,
        timeout: Duration,
        mut predicate: impl FnMut(&Self) -> bool,
    ) -> Result<(), RunnerError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("poll daemon") {
                return Err(RunnerError::Exited(status, self.stderr_tail()));
            }
            if predicate(self) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(self.timeout(what));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// SIGTERM, then wait; SIGKILL if the daemon ignores it.
    pub fn stop(mut self) -> std::process::ExitStatus {
        let pid = self.child.id();
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait().expect("poll daemon") {
                return status;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                return self.child.wait().expect("reap daemon");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for DaemonRun {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Timeouts keep the daemon's outputs, but a failed assertion on a
        // finished run (a release count, a final state) used to leave
        // nothing behind to explain a rare failure.
        if std::thread::panicking() {
            let kept = self.preserve_outputs();
            let _ = writeln!(
                std::io::stderr(),
                "daemon outputs kept in {}",
                kept.display()
            );
        }
    }
}

/// One injected mount as JSON: `series` steps `free` at the given seconds
/// after daemon start.
fn mount_entry(
    path: &Path,
    total: u64,
    free: u64,
    readonly: bool,
    series: &[(u64, u64)],
) -> String {
    let points = series
        .iter()
        .map(|(after_secs, free)| format!(r#"{{"after_secs":{after_secs},"free":{free}}}"#))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"path":{:?},"fs_type":"ext4","total":{total},"free":{free},"readonly":{readonly},"series":[{points}]}}"#,
        path.display().to_string()
    )
}

/// JSON mount table: `(path, total, free, readonly)`. A read-only mount gets
/// no ballast pool, which is how a scenario keeps a pressured mount without
/// any surface.
fn injected_table(mounts: &[(&Path, u64, u64, bool)]) -> String {
    let entries = mounts
        .iter()
        .map(|(path, total, free, readonly)| mount_entry(path, *total, *free, *readonly, &[]))
        .collect::<Vec<_>>();
    table_of(&entries)
}

/// Memory stays healthy for the daemon whatever the build host is short of: a
/// real shortage cuts its scans short and slows its pace (bd-xlwu).
fn table_of(entries: &[String]) -> String {
    format!(
        r#"{{"memory_level":"Normal","mounts":[{}]}}"#,
        entries.join(",")
    )
}

/// C-EVENT conformance: every line of the run's activity log validates at
/// the current schema version and names this run.
fn assert_log_conforms(data_dir: &Path) {
    let text = fs::read_to_string(data_dir.join("activity.jsonl")).unwrap();
    let report = storage_ballast_helper::logger::schema::validate_jsonl(&text)
        .unwrap_or_else(|errors| panic!("activity.jsonl does not conform: {errors:?}"));
    assert!(report.lines > 0, "an empty log proves nothing");
    assert_eq!(report.v1_lines, 0, "{report:?}");
    assert_eq!(report.v2_lines, report.lines, "{report:?}");
    let state: Value =
        serde_json::from_str(&fs::read_to_string(data_dir.join("state.json")).unwrap()).unwrap();
    let run_id = state["run_id"].as_str().expect("state.json carries run_id");
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let event: Value = serde_json::from_str(line).unwrap();
        assert_eq!(event["run_id"], run_id, "{event}");
    }
}

/// `reason=...` from a `scan_complete` event's details.
fn scan_reason(event: &Value) -> Option<&str> {
    event
        .get("details")?
        .as_str()?
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix("reason="))
}

/// A 1 TB `/` at 50% free that is read-only: Green, no root, no pool, so a
/// scenario's fixture mount is the only actionable surface.
fn quiet_root_mount() -> (&'static Path, u64, u64, bool) {
    (Path::new("/"), 1_000_000_000_000, 500_000_000_000, true)
}

/// Where scratch trees and preserved failure outputs live.
fn scratch_base() -> PathBuf {
    if let Some(dir) = std::env::var_os("SBH_E2E_SCRATCH").map(PathBuf::from)
        && dir.is_dir()
    {
        return dir;
    }
    let preferred = PathBuf::from("/data/tmp");
    if preferred.is_dir() {
        preferred
    } else {
        std::env::temp_dir()
    }
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir_in(scratch_base()).unwrap()
}

/// The notification history coalesces real device aliases by st_dev alone.
/// For scenarios with independent pressure histories use a second device
/// even when /data/tmp lives on /. Keep large loop images on normal scratch.
fn two_mount_scratch() -> tempfile::TempDir {
    use std::os::unix::fs::MetadataExt;

    let root_device = fs::metadata("/").unwrap().dev();
    let preferred = scratch_base();
    let mut choices = vec![preferred];
    if std::env::var_os("SBH_E2E_SCRATCH").is_none() {
        choices.push(std::env::temp_dir());
        choices.push(PathBuf::from("/tmp"));
        #[cfg(target_os = "linux")]
        choices.push(PathBuf::from("/dev/shm"));
    }
    for base in choices {
        if fs::metadata(&base).is_ok_and(|meta| meta.dev() != root_device)
            && let Ok(dir) = tempfile::tempdir_in(&base)
            && fs::metadata(dir.path()).unwrap().dev() != root_device
        {
            return dir;
        }
    }
    panic!("set SBH_E2E_SCRATCH to a writable directory on a different filesystem from /");
}

// ──────────────────── scenarios ────────────────────

/// The trivial start/stop scenario the bead's acceptance asks for: the
/// daemon writes a v2 state file, and the final write after SIGTERM records
/// a clean shutdown.
#[test]
fn runner_starts_and_stops_a_daemon() {
    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 4096);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root],
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, None);
    let state = run
        .wait_for_state("first state file", Duration::from_secs(30), |state| {
            state.get("schema_version").and_then(Value::as_u64) == Some(2)
        })
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        state
            .get("run_id")
            .and_then(Value::as_str)
            .is_some_and(|id| !id.is_empty())
    );
    assert_eq!(state["threads"]["monitor"]["status"], "running");
    // Every worker reports through its own heartbeat, the logger included.
    for thread in ["scanner", "executor", "logger"] {
        let record = &state["threads"][thread];
        assert_eq!(record["status"], "running", "{thread}: {record}");
        assert!(
            record["seconds_since_heartbeat"].as_u64().is_some(),
            "{thread}: {record}"
        );
    }

    let stopped = Instant::now();
    let status = run.stop();
    assert!(status.success(), "clean SIGTERM exit, got {status}");
    assert!(
        stopped.elapsed() < Duration::from_secs(10),
        "an idle daemon stops well inside the join budget: {:?}",
        stopped.elapsed()
    );
    let final_state: Value =
        serde_json::from_str(&fs::read_to_string(dir.path().join("data/state.json")).unwrap())
            .unwrap();
    assert_eq!(final_state["exit_reason"], "clean shutdown");
    assert!(final_state["stopped_at"].as_str().is_some());
    let stderr = fs::read_to_string(dir.path().join("daemon.stderr")).unwrap();
    assert!(stderr.contains("shutdown complete"), "{stderr}");

    // `sbh status` right after a clean stop: not running, the state file is
    // fresh (no stale flag), and the daemon block says why it stopped.
    let status = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(dir.path().join("config.toml"))
        .args(["--json", "status"])
        .env_remove("SBH_TEST_MODE")
        .output()
        .expect("run sbh status");
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&status.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&status.stdout)));
    assert_eq!(payload["daemon_running"], false, "{payload}");
    assert_eq!(payload["state_stale"], false, "{payload}");
    assert_eq!(
        payload["daemon"]["exit_reason"], "clean shutdown",
        "{payload}"
    );
    assert!(
        payload["daemon"]["stopped_at"].as_str().is_some(),
        "{payload}"
    );
    assert_log_conforms(&dir.path().join("data"));
}

/// A daemon that exits at once, or never writes a state file, fails the
/// runner instead of passing vacuously.
#[test]
fn runner_fails_on_silent_daemon() {
    let dir = scratch();
    // A config the daemon refuses: an unknown key under strict mode.
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();
    fs::write(
        dir.path().join("config.toml"),
        format!(
            "[core]\nstrict_config = true\nno_such_key = 1\n[paths]\nstate_file = {:?}\n",
            data.join("state.json").display().to_string()
        ),
    )
    .unwrap();
    let stderr = fs::File::create(dir.path().join("daemon.stderr")).unwrap();
    let child = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(dir.path().join("config.toml"))
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap();
    let mut run = DaemonRun {
        child,
        config_path: dir.path().join("config.toml"),
        data_dir: data,
        stderr_path: dir.path().join("daemon.stderr"),
        started: Instant::now(),
    };
    let outcome = run.wait_for_state(
        "a state file from a refusing daemon",
        Duration::from_secs(20),
        |_| true,
    );
    match outcome {
        Err(RunnerError::Exited(status, _)) => assert!(!status.success()),
        Err(RunnerError::Timeout(_)) => {}
        Ok(state) => panic!("a refusing daemon must not produce a state file: {state}"),
    }
}

/// Injected statistics never drive a managed daemon: with `SBH_TEST_MODE=1`
/// and a service-manager marker in the environment, `sbh daemon` refuses to
/// start and says why.
#[test]
fn test_mode_daemon_refuses_to_start_under_a_service_manager() {
    let dir = scratch();
    let scenario = ScenarioConfig::default();
    let config_path = write_config(dir.path(), &scenario);
    let output = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&config_path)
        .arg("daemon")
        .env("SBH_TEST_MODE", "1")
        .env_remove("XPC_SERVICE_NAME")
        .env("SBH_TEST_FS_STATS", r#"{"mounts":[]}"#)
        .env("INVOCATION_ID", "e2e-fake-unit")
        .output()
        .expect("run sbh daemon");
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("service manager") && stderr.contains("INVOCATION_ID"),
        "{stderr}"
    );
    assert!(
        !dir.path().join("data/state.json").exists(),
        "a refused daemon writes no state"
    );
}

/// A configured folder the system does not let the daemon list must not pass
/// for an empty one (bd-2ehh: a full external disk on a Mac was "nothing to
/// reclaim" for 26 days). A plain file stands in for it: listing one fails for
/// root as well, which every mode lets in.
#[test]
fn a_folder_the_daemon_cannot_read_is_reported_everywhere() {
    let dir = two_mount_scratch();
    let refused = dir.path().join("refused");
    fs::write(&refused, b"not a folder").unwrap();
    let mount = dir.path().to_path_buf();
    // Read-only means no ballast pool: the refused root is all there is.
    let table = injected_table(&[
        (&mount, 1_000_000_000_000, 110_000_000_000, true),
        (Path::new("/"), 1_000_000_000_000, 550_000_000_000, true),
    ]);
    let notify = dir.path().join("notify.jsonl");
    let scenario = ScenarioConfig {
        root_paths: vec![refused.clone()],
        notify_file: Some(notify.clone()),
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let state = run
        .wait_for_state(
            "the refused folder in state.json",
            Duration::from_secs(120),
            |state| {
                state["mount_controllers"]
                    .as_array()
                    .is_some_and(|controllers| {
                        controllers
                            .iter()
                            .any(|c| c["idle_reason"] == "roots_unreadable")
                    })
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let path = refused.to_string_lossy();
    assert_eq!(state["unreadable_roots"][0]["path"], path.as_ref());
    let controller = state["mount_controllers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["mount"] == mount.to_string_lossy().as_ref())
        .unwrap();
    assert_eq!(controller["state"], "observe_only", "{controller}");
    assert_eq!(controller["reclaim_capability"], "none", "{controller}");

    let cli = |args: &[&str]| {
        let output = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&run.config_path)
            .args(args)
            .env("SBH_TEST_MODE", "1")
            .env_remove("XPC_SERVICE_NAME")
            .env("SBH_TEST_FS_STATS", &table)
            .env("SBH_OUTPUT_FORMAT", "human")
            .output()
            .expect("run sbh");
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let human = cli(&["status"]);
    assert!(
        human.contains(&format!("WARNING: the daemon cannot read {path}")),
        "{human}"
    );
    let report: Value = serde_json::from_str(cli(&["--json", "status"]).trim()).unwrap();
    assert_eq!(
        report["daemon"]["unreadable_roots"][0]["path"],
        path.as_ref()
    );
    let report: Value =
        serde_json::from_str(cli(&["--json", "doctor", "--system"]).trim()).unwrap();
    assert!(
        report["system"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["id"] == "reclaim.root_access"
                && check["status"] == "FAIL"
                && check["message"]
                    .as_str()
                    .is_some_and(|message| message.contains(path.as_ref()))),
        "{report}"
    );

    run.wait_until("both notifications", Duration::from_secs(30), |_| {
        let sent = fs::read_to_string(&notify).unwrap_or_default();
        sent.contains("\"root_unreadable\"") && sent.contains("idle_reason=roots_unreadable")
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let stderr = run.stderr();
    assert_eq!(
        run.stderr_count(&format!("[SBH-DAEMON] cannot read {path}")),
        1,
        "said once: {stderr}"
    );
    assert!(!stderr.contains("nothing_to_reclaim"), "{stderr}");
    let status = run.stop();
    assert!(status.success(), "{status}");
    assert_log_conforms(&dir.path().join("data"));
}

/// The operator-host layout on a single-filesystem runner: `/` is Orange
/// with no root, no pool (read-only) and nothing sbh can act on, while the
/// fixture mount is Green with a configured root. The v0.5.1 daemon backed
/// off entirely in this layout. Now `/` must be observe-only
/// (idle_reason no_root_path_on_device) and the Green mount must keep its
/// maintenance cadence: a maintenance pass reclaims the stale Definite
/// target while the fresh target and the git project survive.
#[test]
#[allow(clippy::too_many_lines)]
fn injected_orange_mount_reclaims_only_the_stale_target() {
    if !common::sees_every_process() {
        return;
    }
    let dir = two_mount_scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 64 * 1024);
    // The daemon polls its configured roots plus `/`, so the rootless
    // pressured mount is `/` itself; the fixture directory is its own mount.
    // 1 TB volumes: 11% free is Orange yet far above the 32 GiB
    // special-location floor, so /tmp and friends stay quiet.
    let rootless = PathBuf::from("/");
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 550_000_000_000, false),
        (&rootless, 1_000_000_000_000, 110_000_000_000, true),
    ]);
    let notify = dir.path().join("notify.jsonl");
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root.clone()],
        // The stale fixture's mtimes are five hours old but its directory
        // was just created; one minute is the shortest honest gate.
        min_file_age_minutes: 1,
        maintenance_interval_secs: 5,
        notify_file: Some(notify.clone()),
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));

    // The first state write happens before the controllers exist; the next
    // one follows the 30 s state write interval, so allow several intervals.
    // One written while the ballast plan is still pending knows no reserve
    // yet (15 of 96 starts on vmi1149989).
    let state = run
        .wait_for_state(
            "per-mount controller states",
            Duration::from_secs(120),
            |state| {
                state["mount_controllers"]
                    .as_array()
                    .is_some_and(|controllers| {
                        controllers
                            .iter()
                            .any(|c| c["mount"] == rootless.to_string_lossy().as_ref())
                            && controllers.iter().any(|c| {
                                c["mount"] == fixture_mount.to_string_lossy().as_ref()
                                    && c["reserve_state"]["target_bytes"]
                                        .as_u64()
                                        .is_some_and(|bytes| bytes > 0)
                            })
                    })
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let controllers = state["mount_controllers"].as_array().unwrap();
    let rootless_state = controllers
        .iter()
        .find(|c| c["mount"] == rootless.to_string_lossy().as_ref())
        .unwrap();
    assert_eq!(rootless_state["state"], "observe_only", "{rootless_state}");
    assert_eq!(rootless_state["idle_reason"], "no_root_path_on_device");
    assert_eq!(rootless_state["level"], "orange");
    let fixture_state = controllers
        .iter()
        .find(|c| c["mount"] == fixture_mount.to_string_lossy().as_ref())
        .unwrap();
    assert_eq!(fixture_state["level"], "green", "{fixture_state}");
    assert_eq!(fixture_state["surface"], "configured", "{fixture_state}");
    assert_ne!(fixture_state["state"], "observe_only", "{fixture_state}");

    // Orange selects Aggressive scanning with healthy memory: twice the
    // configured 25%.
    let paced = run
        .wait_for_state(
            "the behavior mode's CPU pace",
            Duration::from_secs(120),
            |state| {
                state["cpu_budget"]["pct"]
                    .as_u64()
                    .is_some_and(|pct| pct != 25)
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(paced["cpu_budget"]["pct"], 50, "{}", paced["cpu_budget"]);

    // Loud degradation: the pressured mount with nothing to reclaim is
    // reported as such everywhere an operator or a script would look.
    assert_eq!(
        rootless_state["reclaim_capability"], "none",
        "{rootless_state}"
    );
    assert_eq!(
        fixture_state["reclaim_capability"], "configured",
        "{fixture_state}"
    );
    assert!(
        fixture_state["reserve_state"]["target_bytes"]
            .as_u64()
            .is_some_and(|b| b > 0),
        "{fixture_state}"
    );
    // `sbh check` applies the unprotected-pressure gate only with a fresh
    // rate bound to the mount's identity; until the daemon records one the
    // check fails open to the plain threshold.
    run.wait_for_state("a bound rate for /", Duration::from_secs(120), |state| {
        state["rates"]["/"]["observation"].is_object()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let cli = |args: &[&str]| {
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&run.config_path)
            .args(args)
            .env("SBH_TEST_MODE", "1")
            .env_remove("XPC_SERVICE_NAME")
            .env("SBH_TEST_FS_STATS", &table)
            .env("SBH_OUTPUT_FORMAT", "human")
            .output()
            .expect("run sbh")
    };
    // With the plain threshold below the mount's 11% the gate is the only
    // thing that can fail the check; at the default threshold the
    // threshold failure carries the same information.
    let gated = cli(&["--json", "check", "--target-free", "5", "/"]);
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&gated.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&gated.stdout)));
    assert_eq!(gated.status.code(), Some(1), "{payload}");
    assert_eq!(payload["reason"], "unprotected_pressure", "{payload}");
    assert_eq!(payload["reclaim_capability"], "none", "{payload}");
    let human = cli(&["check", "--target-free", "5", "/"]);
    assert_eq!(human.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&human.stdout).contains("nothing to reclaim there"),
        "{}",
        String::from_utf8_lossy(&human.stdout)
    );
    let below = cli(&["--json", "check", "/"]);
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&below.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&below.stdout)));
    assert_eq!(below.status.code(), Some(1), "{payload}");
    assert_eq!(payload["status"], "critical", "{payload}");
    assert_eq!(
        payload["unprotected"]["reason"], "unprotected_pressure",
        "{payload}"
    );
    let allowed = cli(&[
        "--json",
        "check",
        "--target-free",
        "5",
        "--allow-unprotected",
        "/",
    ]);
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&allowed.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&allowed.stdout)));
    assert_eq!(allowed.status.code(), Some(0), "{payload}");
    assert_eq!(payload["unprotected"]["allowed"], true, "{payload}");
    let doctor = cli(&["--json", "doctor", "--system"]);
    let report: Value = serde_json::from_str(String::from_utf8_lossy(&doctor.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&doctor.stdout)));
    let checks = report["system"]["checks"].as_array().unwrap();
    assert!(
        checks.iter().any(|c| c["id"] == "reclaim.capability"
            && c["status"] == "FAIL"
            && c["message"]
                .as_str()
                .is_some_and(|m| m.starts_with("/ is at orange"))),
        "{report}"
    );
    run.wait_until(
        "the reclaim_unavailable notification",
        Duration::from_secs(10),
        |_| {
            fs::read_to_string(&notify)
                .unwrap_or_default()
                .contains("\"reclaim_unavailable\"")
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        run.stderr_count("reclaim unavailable: pressure orange on /"),
        1,
        "once per epoch: {}",
        run.stderr()
    );

    // Keep the fresh target fresh while the stale one crosses the age gate.
    let stale_path = fixtures.stale_target.clone();
    run.wait_until(
        "deletion of the stale target",
        Duration::from_secs(150),
        |run| {
            fixtures.touch_fresh();
            run.deleted_paths().iter().any(|p| p == &stale_path)
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let deleted = run.deleted_paths();
    assert!(
        !deleted.iter().any(|p| p == &fixtures.fresh_target),
        "{deleted:?}"
    );
    let maintenance_scans = run
        .events_of("scan_complete")
        .iter()
        .filter(|event| {
            event
                .get("details")
                .and_then(Value::as_str)
                .is_some_and(|d| d.contains("reason=maintenance"))
        })
        .count();
    assert!(
        maintenance_scans >= 1,
        "the reclaim must come from a maintenance pass"
    );
    assert!(
        stale_path.with_file_name("Cargo.toml").is_file(),
        "only the stale project's target goes"
    );
    assert!(fixtures.fresh_target.exists());
    assert!(
        fixtures
            .project_target
            .parent()
            .unwrap()
            .join(".git")
            .exists(),
        "the git project root survives"
    );
    let (cpu_secs, wall_secs) = run.cpu_sample();
    let cpu = cpu_secs / wall_secs;
    let _ = writeln!(std::io::stderr(), "host-layout daemon cpu share: {cpu:.4}");
    let status = run.stop();
    assert!(status.success(), "{status}");
    let _ = fs::read_to_string(dir.path().join("daemon.stderr"))
        .map(|s| {
            assert!(s.contains("no_root_path_on_device"), "{s}");
            s
        })
        .unwrap();
    let _ = writeln!(std::io::stderr(), "deleted: {deleted:?}");
}

// ──────────────────── guarded candidates ────────────────────

/// Candidates that must survive a reclaim.
///
/// A Definite target with a file
/// held open by this process, a target under an active build lease held by
/// this process, and a symlink to a Definite target outside the root.
pub struct KeepFixtures {
    pub open_target: PathBuf,
    pub leased_target: PathBuf,
    pub link: PathBuf,
    pub link_dest: PathBuf,
    _open: fs::File,
    _lease: ActiveLease,
}

impl KeepFixtures {
    pub fn build(dir: &Path, root: &Path, stale_age: Duration) -> Self {
        let open_target = definite_target(&root.join("open-proj"), stale_age, 4096);
        let open = fs::File::open(
            open_target
                .join("debug")
                .join("deps")
                .join("libfixture.rlib"),
        )
        .unwrap();

        // A lease covers an immediate child of a configured root and is
        // taken before the target exists (it creates the directory), so the
        // leased target is `root/target` itself.
        let lease = ActiveLease::acquire(
            &[root.to_path_buf()],
            &root.join("target"),
            Duration::from_secs(600),
            1 << 30,
        )
        .expect("acquire an active lease");
        let leased_target = definite_target(root, stale_age, 4096);

        let link_dest = definite_target(&dir.join("outside-proj"), stale_age, 4096);
        let link_project = root.join("link-proj");
        fs::create_dir_all(&link_project).unwrap();
        let link = link_project.join("target");
        std::os::unix::fs::symlink(&link_dest, &link).unwrap();

        Self {
            open_target,
            leased_target,
            link,
            link_dest,
            _open: open,
            _lease: lease,
        }
    }

    /// Guarded candidates that are gone (empty when all survived).
    pub fn missing(&self) -> Vec<&Path> {
        let mut missing = Vec::new();
        if !self.open_target.exists() {
            missing.push(self.open_target.as_path());
        }
        if !self.leased_target.exists() {
            missing.push(self.leased_target.as_path());
        }
        if self.link.symlink_metadata().is_err() {
            missing.push(self.link.as_path());
        }
        if !self.link_dest.exists() {
            missing.push(self.link_dest.as_path());
        }
        missing
    }
}

// ──────────────────── privileged fixtures ────────────────────

fn sudo(args: &[&OsStr]) {
    let status = Command::new("sudo")
        .arg("-n")
        .args(args)
        .status()
        .expect("run sudo");
    assert!(
        status.success(),
        "sudo -n {:?} failed: this scenario needs passwordless sudo",
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    );
}

/// A real ext4 filesystem on a loop-mounted image file, owned by the test
/// user; unmounted on drop. Needs passwordless sudo.
struct LoopMount {
    path: PathBuf,
}

impl LoopMount {
    fn create(dir: &Path, size_mib: u64) -> Self {
        let image = dir.join("volume.img");
        fs::File::create(&image)
            .unwrap()
            .set_len(size_mib * 1024 * 1024)
            .unwrap();
        // No reserved blocks: `available` and `free` agree for an
        // unprivileged owner.
        let status = Command::new("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-m", "0"])
            .arg(&image)
            .status()
            .expect("run mke2fs");
        assert!(status.success(), "mke2fs failed");
        let path = dir.join("vol");
        fs::create_dir_all(&path).unwrap();
        sudo(&[
            OsStr::new("mount"),
            OsStr::new("-o"),
            OsStr::new("loop"),
            image.as_os_str(),
            path.as_os_str(),
        ]);
        let owner = format!("{}:{}", nix::unistd::getuid(), nix::unistd::getgid());
        sudo(&[OsStr::new("chown"), OsStr::new(&owner), path.as_os_str()]);
        Self { path }
    }

    fn remount(&self, mode: &str) {
        sudo(&[
            OsStr::new("mount"),
            OsStr::new("-o"),
            OsStr::new(&format!("remount,{mode}")),
            self.path.as_os_str(),
        ]);
    }

    /// `(total, available)` bytes as the daemon's own platform layer sees
    /// them.
    fn stats(&self) -> (u64, u64) {
        let platform = storage_ballast_helper::platform::pal::detect_platform().unwrap();
        let stats = platform.fs_stats(&self.path).unwrap();
        (stats.total_bytes, stats.available_bytes)
    }

    /// Write real bytes until approximately `target` bytes remain available.
    fn fill_to(&self, target: u64) {
        let (_, available) = self.stats();
        let mut remaining = available.saturating_sub(target);
        let mut file = fs::File::create(self.path.join("filler.bin")).unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        while remaining > 0 {
            let n = usize::try_from(remaining.min(chunk.len() as u64)).unwrap();
            file.write_all(&chunk[..n]).unwrap();
            remaining -= n as u64;
        }
        file.sync_all().unwrap();
    }
}

impl Drop for LoopMount {
    fn drop(&mut self) {
        let _ = Command::new("sudo")
            .args(["-n", "umount"])
            .arg(&self.path)
            .status();
    }
}

// ──────────────────── scenario table ────────────────────

/// A v1 pass may select the debug subtree first. Removing it changes the
/// parent's mtime, so the one-minute age gate starts again (bd-bm42).
/// Require timely progress and a separate receipt for the whole target.
fn wait_for_orange_target(run: &mut DaemonRun, fixtures: &Fixtures, engine: &str, target: &Path) {
    let debug = target.join("debug");
    let whole = |run: &DaemonRun| run.deleted_paths().iter().any(|p| p == target);
    run.wait_until("target reclamation", Duration::from_secs(60), |run| {
        fixtures.touch_fresh();
        run.deleted_paths()
            .iter()
            .any(|p| p == target || (engine == "v1" && p == &debug))
    })
    .unwrap_or_else(|e| panic!("[{engine}] {}: {e}", target.display()));
    if !whole(run) {
        assert!(!debug.exists(), "child receipt without removal");
        let gate = Instant::now() + Duration::from_secs(66);
        run.wait_until("parent age gate", Duration::from_secs(70), |run| {
            fixtures.touch_fresh();
            whole(run) || Instant::now() >= gate
        })
        .unwrap_or_else(|e| panic!("[{engine}] {}: {e}", target.display()));
        if !whole(run) {
            run.signal("-USR1");
            run.wait_until("parent deletion", Duration::from_secs(60), |run| {
                fixtures.touch_fresh();
                whole(run)
            })
            .unwrap_or_else(|e| panic!("[{engine}] {}: {e}", target.display()));
        }
    }
    assert!(!target.exists(), "{}", target.display());
}

/// Orange on the fixture mount: the pool file is released, the stale
/// Definite target is deleted once it clears the age gate, every guarded
/// sibling survives, and each deletion cites a recorded decision. Returns
/// the deleted paths relative to the root so the two engines can be
/// compared.
#[allow(clippy::too_many_lines)]
fn run_orange_reclaim(engine: &'static str) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;

    // This scenario needs the real active-lease budget. Keep it on build
    // scratch, even if a second filesystem exists but is a small tmpfs.
    let dir = scratch();
    let stale_age = Duration::from_hours(5);
    let fixtures = Fixtures::build(dir.path(), stale_age, 64 * 1024);
    let keep = KeepFixtures::build(dir.path(), &fixtures.root, stale_age);
    let created = Instant::now();
    let fixture_mount = dir.path().to_path_buf();
    // Green for the first 12 s, while the pool provisions at startup, then
    // 11% free of 1 TB: Orange, far above the special-location floor. The
    // provisioning floor refuses ballast that would leave a volume where it
    // is released (#38), so a pool provisioned at Orange would stay empty.
    let (root, root_total, root_free, root_ro) = quiet_root_mount();
    // Two spellings of one physical filesystem must have the same history.
    // A distinct root remains quiet. Neither layout grants a pool to /.
    let shared = fs::metadata(root).unwrap().dev() == fs::metadata(&fixture_mount).unwrap().dev();
    let series = [(12, 110_000_000_000)];
    let mut mounts = vec![
        mount_entry(&fixture_mount, root_total, root_free, false, &series),
        mount_entry(
            root,
            root_total,
            root_free,
            root_ro,
            if shared { &series } else { &[] },
        ),
    ];
    // The injected `/` covers `/dev/shm` as well. Without an entry of its own
    // the daemon takes the log mirror's place for a disk and turns the mirror
    // on, while the log writer sees the host's full swap and refuses (bd-d4tm).
    if Path::new("/dev/shm").is_dir() {
        mounts.push(
            r#"{"path":"/dev/shm","fs_type":"tmpfs","total":64000000000,"free":32000000000,"ram_backed":true}"#
                .to_string(),
        );
    }
    let table = table_of(&mounts);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root.clone()],
        min_file_age_minutes: 1,
        engine,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));

    run.wait_until("the ballast release", Duration::from_secs(45), |run| {
        !run.events_of("ballast_release").is_empty()
    })
    .unwrap_or_else(|e| panic!("[{engine}] {e}"));

    // The fixtures were born seconds ago, so the one-minute age gate holds
    // them through the first passes and the mount backs off idle. Once the
    // gate has passed, a forced scan (SIGUSR1) wakes it instead of waiting
    // out the backoff; the reclaim itself is the daemon's own decision.
    let gate = created + Duration::from_secs(66);
    let stale_path = fixtures.stale_target.clone();
    run.wait_until("the age gate", Duration::from_secs(70), |run| {
        fixtures.touch_fresh();
        Instant::now() >= gate || run.deleted_paths().iter().any(|p| p == &stale_path)
    })
    .unwrap_or_else(|e| panic!("[{engine}] {e}"));
    if !run.deleted_paths().iter().any(|p| p == &stale_path) {
        run.signal("-USR1");
    }
    wait_for_orange_target(&mut run, &fixtures, engine, &stale_path);
    wait_for_orange_target(&mut run, &fixtures, engine, &fixtures.project_target);

    // Every successful deletion cites a decision recorded for the same path.
    let decisions = run.events_of("decision");
    let delete_events: Vec<Value> = run
        .events_of("artifact_delete")
        .into_iter()
        .filter(|e| e.get("ok") != Some(&Value::Bool(false)))
        .collect();
    for delete in &delete_events {
        let id = delete["decision_id"]
            .as_str()
            .unwrap_or_else(|| panic!("[{engine}] artifact_delete without decision_id: {delete}"));
        assert!(
            decisions
                .iter()
                .any(|d| d["decision_id"] == id && d["path"] == delete["path"]),
            "[{engine}] no decision {id} recorded for {}",
            delete["path"]
        );
    }

    assert!(
        fixtures.fresh_target.exists(),
        "[{engine}] fresh target deleted"
    );
    assert!(
        fixtures
            .project_target
            .parent()
            .unwrap()
            .join(".git")
            .exists(),
        "[{engine}] the git project root survives"
    );
    let missing = keep.missing();
    assert!(
        missing.is_empty(),
        "[{engine}] guarded candidates deleted: {missing:?}"
    );
    let deleted = run.deleted_paths();
    for path in &deleted {
        assert!(
            path.starts_with(&fixtures.root),
            "[{engine}] deleted outside the root: {}",
            path.display()
        );
    }

    run.wait_for_state(
        "the fixture mount record",
        Duration::from_secs(60),
        |state| {
            state["mount_controllers"].as_array().is_some_and(|c| {
                c.iter()
                    .any(|c| c["mount"] == fixture_mount.to_string_lossy().as_ref())
            })
        },
    )
    .unwrap_or_else(|e| panic!("[{engine}] {e}"));
    let record = run.mount_record(&fixture_mount).unwrap();
    assert_eq!(record["surface"], "configured", "{record}");
    assert_eq!(record["level"], "orange", "{record}");
    // No recovery to the root's initial 50% can be reported for the fixture.
    for event in run.events_of("pressure_change") {
        let is_root = event["mount_point"] == "/";
        assert!(shared || !is_root, "[{engine}] {event}");
        if is_root || event["mount_point"] == fixture_mount.to_string_lossy().as_ref() {
            assert_eq!(event["free_pct"], 11.0, "[{engine}] {event}");
        }
    }
    assert!(
        record["state"] == "reclaim" || record["state"] == "idle",
        "[{engine}] {record}"
    );
    let state = run.state().unwrap();
    assert!(
        state["ballast"]["released"].as_u64().unwrap_or(0) >= 1,
        "[{engine}] {}",
        state["ballast"]
    );

    // bd-rc-master-ajg1.7.4: the daemon's own files sit on the fixture mount,
    // which is a scan root's mount at injected Orange: state.json says so,
    // the JSONL is mirrored to the RAM fallback while it stays pressured,
    // and the mirror carries this run's lines. A test host whose own RAM is
    // short (swap nearly full, or /dev/shm under a fifth free) keeps the
    // mirror off and says why instead (bd-ffjj). The latest logging line
    // decides: the RAM headroom check runs off the pressure loop (181e46b6),
    // so a pressured tick can report "RAM log headroom is unavailable" while
    // the observation is pending and mirror on a later tick.
    run.wait_until(
        "a settled logging placement in state.json",
        Duration::from_secs(40),
        |run| {
            mirror_settled(&latest_logging_line(run))
                || run
                    .state()
                    .and_then(|state| state.get("logging").cloned())
                    .is_some_and(|logging| logging["mirroring"] == Value::Bool(true))
        },
    )
    .unwrap_or_else(|e| panic!("[{engine}] {e}"));
    let ram_short = latest_logging_line(&run).contains("(not mirroring:");
    let state = run.state().unwrap();
    let logging = &state["logging"];
    assert_eq!(
        logging["on_monitored_fs"],
        Value::Bool(true),
        "[{engine}] {logging}"
    );
    assert_eq!(
        logging["level"],
        Value::String("orange".to_string()),
        "[{engine}] {logging}"
    );
    assert!(
        logging["paths"]
            .as_array()
            .is_some_and(|paths| paths.len() == 3),
        "[{engine}] {logging}"
    );
    assert!(
        run.stderr_count("logging.on_monitored_fs=true") >= 2,
        "{}",
        run.stderr()
    );
    if ram_short {
        assert_eq!(
            logging["mirroring"],
            Value::Bool(false),
            "[{engine}] {logging}"
        );
        eprintln!("[{engine}] this host's RAM is short, so the log mirror stayed off");
    } else {
        assert!(
            run.stderr_count("mirror_to_ram=true") >= 1,
            "{}",
            run.stderr()
        );
        let run_id = state["run_id"].as_str().unwrap().to_string();
        let mirror = storage_ballast_helper::logger::jsonl::ram_fallback_path();
        let mirrored = fs::read_to_string(&mirror).unwrap_or_default();
        assert!(
            mirrored
                .lines()
                .any(|line| line.contains(&run_id) && line.contains("artifact_delete")),
            "[{engine}] no mirrored artifact_delete line for run {run_id} in {}",
            mirror.display()
        );
    }

    let status = run.stop();
    assert!(status.success(), "[{engine}] {status}");
    let mut names: Vec<String> = deleted
        .iter()
        // A tree counts once: v1 walks into `target/` and may record
        // `target/debug` in an earlier batch than `target` itself, which is
        // the same reclaim as v2's single opaque root.
        .filter(|p| {
            !deleted
                .iter()
                .any(|other| other != *p && p.starts_with(other))
        })
        .map(|p| {
            p.strip_prefix(&fixtures.root)
                .unwrap()
                .display()
                .to_string()
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Scenario `orange-reclaim` on the default v2 engine.
#[test]
fn orange_reclaim_deletes_the_stale_target_and_keeps_the_guarded_siblings() {
    if !common::sees_every_process() {
        return;
    }
    let deleted = run_orange_reclaim("v2");
    assert!(
        deleted.iter().any(|n| n == "stale-proj/target"),
        "{deleted:?}"
    );
}

/// bd-1ouz: a user-scoped macOS daemon cannot see other users' processes, so
/// the v2 engine reclaims nothing, as v1 does: the stale target that
/// `orange_reclaim_deletes_the_stale_target_and_keeps_the_guarded_siblings`
/// deletes as root survives a forced pass at Orange here. Only a non-root
/// macOS run has the gap; elsewhere this skips and says so.
#[test]
fn a_user_scope_daemon_without_full_visibility_reclaims_nothing_in_v2() {
    if !common::other_users_hidden() {
        eprintln!("skipped: needs a non-root macOS run, where the visibility gap is real");
        return;
    }
    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 64 * 1024);
    let created = Instant::now();
    let table = injected_table(&[
        (dir.path(), 1_000_000_000_000, 110_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root.clone()],
        min_file_age_minutes: 1,
        engine: "v2",
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let gate = created + Duration::from_secs(66);
    run.wait_until("the age gate", Duration::from_secs(80), |_| {
        fixtures.touch_fresh();
        Instant::now() >= gate
    })
    .unwrap();
    let passes = run.stderr_count("[SBH-SCANNER] scan complete");
    run.signal("-USR1");
    run.wait_until(
        "a pass after the age gate",
        Duration::from_secs(60),
        |run| {
            fixtures.touch_fresh();
            run.stderr_count("[SBH-SCANNER] scan complete") > passes
        },
    )
    .unwrap();
    std::thread::sleep(Duration::from_secs(10));
    assert!(run.deleted_paths().is_empty(), "{:?}", run.deleted_paths());
    assert!(
        fixtures.stale_target.exists(),
        "the stale target was reclaimed"
    );
    // The pass ran at Orange and found nothing it may reclaim: the veto, not
    // the age gate or the pressure level, kept the target (with the gap
    // ignored, this same scenario deletes it).
    assert!(
        run.stderr_count("no reclaimable progress this pass") > 0,
        "{}",
        run.stderr()
    );
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Scenario `engines`: the v1 rollback engine reclaims exactly what v2
/// reclaims on the same fixtures (both daemons run concurrently).
#[test]
fn engine_v1_reclaims_the_same_set_as_v2_at_orange() {
    if !common::sees_every_process() {
        return;
    }
    let v2 = std::thread::spawn(|| run_orange_reclaim("v2"));
    let v1 = run_orange_reclaim("v1");
    let v2 = v2.join().expect("v2 run");
    assert_eq!(v1, v2, "engine parity");
    assert!(v1.iter().any(|n| n == "stale-proj/target"), "{v1:?}");
}

/// Scenario `red-ballast`: a pool of two on a mount that turns Red after
/// startup; both files are released, each logged once, before the scan
/// the same tick dispatches.
#[test]
#[allow(clippy::too_many_lines)]
fn red_pressure_releases_the_whole_pool_before_scanning() {
    let dir = scratch();
    let notify = dir.path().join("notify.jsonl");
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 4096);
    let fixture_mount = dir.path().to_path_buf();
    let (root, root_total, root_free, root_ro) = quiet_root_mount();
    // Green for the first 12 s (the pool provisions at startup), then 8%:
    // Red, between the 6% red floor and the 10% orange line.
    let table = table_of(&[
        mount_entry(
            &fixture_mount,
            1_000_000_000_000,
            500_000_000_000,
            false,
            &[(12, 80_000_000_000)],
        ),
        mount_entry(root, root_total, root_free, root_ro, &[]),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root],
        ballast_files: 2,
        notify_file: Some(notify.clone()),
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    run.wait_until(
        "two provisioned ballast files",
        Duration::from_secs(30),
        |run| run.events_of("ballast_provision").len() == 2,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    run.wait_until(
        "both ballast files released",
        Duration::from_secs(60),
        |run| run.events_of("ballast_release").len() >= 2,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    run.wait_until(
        "the scan after the release",
        Duration::from_secs(30),
        |run| {
            let events = run.events();
            let last_release = events.iter().rposition(|e| e["event"] == "ballast_release");
            last_release.is_some_and(|i| {
                events[i..]
                    .iter()
                    .any(|e| e["event"] == "scan_complete" && scan_reason(e) != Some("maintenance"))
            })
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let events = run.events();
    let releases: Vec<&Value> = events
        .iter()
        .filter(|e| e["event"] == "ballast_release")
        .collect();
    assert_eq!(releases.len(), 2, "each file released once: {releases:?}");
    assert_ne!(releases[0]["path"], releases[1]["path"], "{releases:?}");
    let second_release = events
        .iter()
        .rposition(|e| e["event"] == "ballast_release")
        .unwrap();
    let first_release = events
        .iter()
        .position(|e| e["event"] == "ballast_release")
        .unwrap();
    let scans_between = events[first_release..second_release]
        .iter()
        .filter(|e| e["event"] == "scan_complete")
        .count();
    assert_eq!(
        scans_between, 0,
        "ballast is released before any scan: {events:?}"
    );

    let state = run
        .wait_for_state(
            "red state with the pool released",
            Duration::from_secs(60),
            |state| state["ballast"]["released"] == 2,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(state["ballast"]["available"], 0, "{}", state["ballast"]);
    let record = run.mount_record(&fixture_mount).unwrap();
    assert_eq!(record["level"], "red", "{record}");

    let observed = wait_for_exhausted_reserve(&mut run, &fixture_mount, None);
    let reserve = reserve_for_mount(&observed, &fixture_mount).unwrap();
    assert_eq!(reserve["files_available"], 0, "{reserve}");
    assert_eq!(reserve["files_total"], 2, "{reserve}");
    run.wait_until(
        "exhausted reserve notification",
        Duration::from_secs(10),
        |_| {
            reserve_notifications(&notify, &fixture_mount)
                .last()
                .is_some_and(|event| event["reserve"]["state"] == "exhausted")
        },
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let notifications_at_exhaustion = reserve_notifications(&notify, &fixture_mount).len();
    // A completed follow-up observation proves the daemon kept evaluating
    // the empty pool; it must not repeat the exhausted-reserve notification.
    wait_for_exhausted_reserve(
        &mut run,
        &fixture_mount,
        Some(reserve["observed_at"].as_str().unwrap()),
    );

    // `sbh stats` counts the releases from the rows the daemon logged, and
    // the inventory table knows both files are gone.
    let stats_output = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&run.config_path)
        .args(["--json", "stats", "--window", "1h"])
        .env_remove("SBH_TEST_MODE")
        .output()
        .expect("run sbh stats");
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&stats_output.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&stats_output.stdout)));
    // `stats --json --window` reports the window inside `windows`.
    let window = payload["windows"]
        .as_array()
        .and_then(|w| w.first())
        .cloned()
        .unwrap_or_else(|| payload.clone());
    assert_eq!(window["ballast"]["files_released"], 2, "{payload}");
    assert_eq!(window["ballast"]["current_inventory"], 0, "{payload}");
    // The two releases and the next observation below the boundary all
    // belong to a single crossing after a flat, healthy start.
    let crossings = payload["forecast"]["crossings_by_day"].as_array().unwrap();
    assert_eq!(
        crossings.len(),
        1,
        "the quiet root never crossed: {payload}"
    );
    let row = crossings
        .iter()
        .find(|row| row["mount"].as_str() == fixture_mount.to_str())
        .unwrap_or_else(|| panic!("missing crossing for {fixture_mount:?} in {payload}"));
    assert_eq!(row["crossings"], 1, "{payload}");
    assert_eq!(row["without_forecast"], 1, "{payload}");
    assert_eq!(row["early_crossings"], 0, "{payload}");
    let human = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&run.config_path)
        .args(["stats", "--window", "90m"])
        .env_remove("SBH_TEST_MODE")
        .env("SBH_OUTPUT_FORMAT", "human")
        .output()
        .expect("run human sbh stats");
    assert!(human.status.success(), "{human:?}");
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(
        text.contains("Red crossings over 90 min (1 recorded"),
        "{text}"
    );
    assert!(text.contains("1 without a pending forecast"), "{text}");
    assert!(
        window["policy"]["transitions"].as_u64().is_some(),
        "{payload}"
    );

    let status = run.stop();
    assert!(status.success(), "{status}");
    assert_eq!(
        reserve_notifications(&notify, &fixture_mount).len(),
        notifications_at_exhaustion,
        "unchanged exhaustion must not generate repeated notifications"
    );
    assert_log_conforms(&dir.path().join("data"));
}

fn reserve_for_mount<'a>(state: &'a Value, mount: &Path) -> Option<&'a Value> {
    let wanted = mount.to_string_lossy();
    state["ballast_pools"]
        .as_array()?
        .iter()
        .find(|pool| pool["mount"] == wanted.as_ref())?
        .get("reserve")
}

fn reserve_notifications(path: &Path, mount: &Path) -> Vec<Value> {
    let wanted = mount.to_string_lossy();
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|event| {
            event["type"] == "ballast_reserve_changed" && event["mount"] == wanted.as_ref()
        })
        .collect()
}

/// Require fresh evidence from this process, and optionally a later completed
/// observation. Waiting for a new observed_at prevents a quiet/stalled daemon
/// from satisfying the notification-deduplication assertion vacuously.
fn wait_for_exhausted_reserve(run: &mut DaemonRun, mount: &Path, after: Option<&str>) -> Value {
    let pid = u64::from(run.child.id());
    run.wait_for_state(
        "this daemon's authoritative exhausted reserve observation",
        Duration::from_secs(65),
        |state| {
            state["pid"].as_u64() == Some(pid)
                && reserve_for_mount(state, mount).is_some_and(|reserve| {
                    reserve["state"] == "exhausted"
                        && reserve["inventory_authoritative"] == true
                        && reserve["releasable_bytes"] == 0
                        && reserve["observed_at"].as_str().is_some_and(|observed| {
                            !observed.is_empty() && after.is_none_or(|prior| observed != prior)
                        })
                })
        },
    )
    .unwrap_or_else(|error| panic!("{error}"))
}

/// Wait for this process's physical pool snapshot, not its predecessor's file.
fn wait_for_pool_history(run: &mut DaemonRun, mount: &Path, available: u64, credit: u64) {
    let pid = u64::from(run.child.id());
    let wanted = mount.display().to_string();
    run.wait_for_state(
        "this daemon's observed release inventory",
        Duration::from_secs(45),
        |state| {
            state["pid"].as_u64() == Some(pid)
                && state["ballast_pools"].as_array().is_some_and(|pools| {
                    pools.iter().any(|pool| {
                        pool["mount"] == wanted
                            && pool["available"].as_u64() == Some(available)
                            && pool["release_history"]["release_credit"].as_u64() == Some(credit)
                    })
                })
        },
    )
    .unwrap_or_else(|error| panic!("{error}"));
}

/// Expect exactly `count` releases in the log. The logger thread writes it, so
/// `state.json` can show a release a moment earlier: a busy host once had it
/// 15 ms before the log did.
fn expect_logged_releases(run: &mut DaemonRun, count: usize) {
    run.wait_until("the logged releases", Duration::from_secs(10), |run| {
        run.events_of("ballast_release").len() >= count
    })
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(run.events_of("ballast_release").len(), count);
}

/// When the release-credit fixtures' injected reading rises by the released
/// files' worth, standing in for the release itself. Red starts at t=12, and
/// a release reads its "free before" baseline when it runs, so the step must
/// come after that reading. At t=13, a loaded host that released at t=13
/// measured a zero delta, cut the release efficiency to 0.7 and released all
/// five files instead of three (bd-c0rp). The settle reads at least 5 s after
/// the release (t >= 17), so it sees a step at t=16 whenever the release runs
/// within four seconds of Red.
const RELEASE_EFFECT_SECS: u64 = 16;

#[test]
fn daemon_restart_retains_observed_credit_and_absent_history_releases_partial_reserve() {
    let dir = scratch();
    let scan_root = dir.path().join("scan-root");
    fs::create_dir(&scan_root).unwrap();
    let mount = dir.path();
    let (root, total, free, readonly) = quiet_root_mount();
    let after_release = 80_000_000_000 + 5 * 1_048_576;
    let first_pressure = table_of(&[
        mount_entry(
            mount,
            1_000_000_000_000,
            500_000_000_000,
            false,
            &[(12, 80_000_000_000), (RELEASE_EFFECT_SECS, after_release)],
        ),
        mount_entry(root, total, free, readonly, &[]),
    ]);
    let sustained_pressure = injected_table(&[
        (mount, 1_000_000_000_000, after_release, false),
        (root, total, free, readonly),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![scan_root],
        ballast_files: 5,
        // Stable Red requests three files without an urgency-all fallback.
        // Injected free space includes the first release before eta settles.
        extra_toml: "[pressure.controller]\nkp = 0.01\nki = 0.0\nkd = 0.0\nkf = 0.0\n[pressure.prediction]\nenabled = false\n".to_string(),
        ..ScenarioConfig::default()
    };
    let mut original = DaemonRun::spawn(dir.path(), &scenario, Some(&first_pressure));
    wait_for_pool_history(&mut original, mount, 2, 3);
    expect_logged_releases(&mut original, 3);
    assert!(original.stop().success());
    fs::copy(
        dir.path().join("daemon.stderr"),
        dir.path().join("first-daemon.stderr"),
    )
    .unwrap();
    fs::copy(
        dir.path().join("data/state.json"),
        dir.path().join("first-state.json"),
    )
    .unwrap();

    let mut restarted = DaemonRun::spawn(dir.path(), &scenario, Some(&sustained_pressure));
    wait_for_pool_history(&mut restarted, mount, 2, 3);
    restarted
        .wait_until(
            "eight seconds of sustained Red without extra release",
            Duration::from_secs(15),
            |run| run.wall_secs() >= 8.0,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(restarted.events_of("ballast_release").len(), 3);
    assert_eq!(ballast_files_in(&restarted.data_dir.join("ballast")), 2);
    assert!(restarted.stop().success());
    fs::copy(
        dir.path().join("daemon.stderr"),
        dir.path().join("restarted-daemon.stderr"),
    )
    .unwrap();

    // Preserve the checkpoint bytes while removing the observation input.
    // A configured shortfall cannot substitute for that missing evidence.
    let saved_state = dir.path().join("state-with-history.json");
    assert!(!saved_state.exists());
    fs::rename(dir.path().join("data/state.json"), &saved_state).unwrap();
    let mut unobserved = DaemonRun::spawn(dir.path(), &scenario, Some(&sustained_pressure));
    wait_for_pool_history(&mut unobserved, mount, 0, 2);
    expect_logged_releases(&mut unobserved, 5);
    assert_eq!(ballast_files_in(&unobserved.data_dir.join("ballast")), 0);
    assert!(saved_state.exists());
    assert!(unobserved.stop().success());
}

/// A mount on the same filesystem as the ballast pool's mount is folded onto
/// it. When that alias is the pressured mount, release credit must be kept
/// under the pool's own mount: the key the state file saves and a restart
/// restores. Keyed by the alias instead, each state write reset the credit
/// and a restart released the same shortfall again.
#[test]
fn alias_mount_release_credit_survives_state_writes_and_restart() {
    let dir = scratch();
    let keeper = dir.path();
    let alias = keeper.join("alias-mount");
    let scan_root = alias.join("scan-root");
    fs::create_dir_all(&scan_root).unwrap();
    let (root, total, free, readonly) = quiet_root_mount();
    let after_release = 80_000_000_000 + 5 * 1_048_576;
    // One filesystem seen at two mount points: both report the same space.
    let shared = |free: u64, series: &[(u64, u64)]| {
        [keeper, alias.as_path()].map(|mount| {
            mount_entry(mount, 1_000_000_000_000, free, false, series).replacen(
                '{',
                r#"{"device":"/dev/sbh-e2e-shared","#,
                1,
            )
        })
    };
    let [keeper_first, alias_first] = shared(
        500_000_000_000,
        &[(12, 80_000_000_000), (RELEASE_EFFECT_SECS, after_release)],
    );
    let first_pressure = table_of(&[
        keeper_first,
        alias_first,
        mount_entry(root, total, free, readonly, &[]),
    ]);
    let [keeper_sustained, alias_sustained] = shared(after_release, &[]);
    let sustained_pressure = table_of(&[
        keeper_sustained,
        alias_sustained,
        mount_entry(root, total, free, readonly, &[]),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![scan_root],
        ballast_files: 5,
        extra_toml: "[pressure.controller]\nkp = 0.01\nki = 0.0\nkd = 0.0\nkf = 0.0\n[pressure.prediction]\nenabled = false\n".to_string(),
        ..ScenarioConfig::default()
    };
    let mut original = DaemonRun::spawn(dir.path(), &scenario, Some(&first_pressure));
    wait_for_pool_history(&mut original, keeper, 2, 3);
    original
        .wait_until(
            "twenty seconds of Red on both mounts across several state writes",
            Duration::from_secs(30),
            |run| run.wall_secs() >= 20.0,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(original.events_of("ballast_release").len(), 3);
    assert!(original.stop().success());

    let mut restarted = DaemonRun::spawn(dir.path(), &scenario, Some(&sustained_pressure));
    wait_for_pool_history(&mut restarted, keeper, 2, 3);
    restarted
        .wait_until(
            "eight seconds of sustained Red without extra release",
            Duration::from_secs(15),
            |run| run.wall_secs() >= 8.0,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(restarted.events_of("ballast_release").len(), 3);
    assert_eq!(ballast_files_in(&restarted.data_dir.join("ballast")), 2);
    assert!(restarted.stop().success());
}

/// GitHub #41: Yellow pressure can coexist with an exhausted reserve, and
/// headroom above the floor need not be enough to allocate the next file.
/// Status and notifications must explain both facts without changing policy.
#[test]
#[allow(clippy::too_many_lines)]
fn yellow_exhausted_reserve_reports_floor_and_dry_run_through_status_and_restart() {
    let dir = scratch();
    let scan_root = dir.path().join("scan-root");
    fs::create_dir(&scan_root).unwrap();
    let mount = dir.path();
    let mount_key = mount.to_string_lossy().into_owned();
    // 15.1% is above the 15% floor, but another 1 MiB file would leave
    // 14.051424%. The observer must report the projected refusal accurately.
    let table = injected_table(&[(mount, 100_000_000, 15_100_000, false), quiet_root_mount()]);
    let notify = dir.path().join("notify.jsonl");
    let scenario = ScenarioConfig {
        root_paths: vec![scan_root],
        ballast_files: 10,
        ballast_file_bytes: 1_048_576,
        // Automatic provisioning stays enabled (bd-v6qn: disabled provisioning
        // never attempts a refill); the 15% floor refuses even the first file.
        ballast_toml: "auto_provision = true\nreplenish_cooldown_minutes = 0\n".into(),
        dry_run: true,
        notify_file: Some(notify.clone()),
        extra_toml: "[pressure.prediction]\nenabled = false\n".into(),
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let state = wait_for_exhausted_reserve(&mut run, mount, None);
    let reserve = reserve_for_mount(&state, mount).unwrap();
    assert_eq!(reserve["files_available"], 0, "{reserve}");
    assert_eq!(reserve["files_total"], 10, "{reserve}");
    assert_eq!(reserve["configured_bytes"], 10 * 1_048_576, "{reserve}");
    let headroom = &reserve["headroom"];
    assert_eq!(headroom["total_bytes"], 100_000_000, "{headroom}");
    assert_eq!(headroom["available_bytes"], 15_100_000, "{headroom}");
    assert_eq!(headroom["file_size_bytes"], 1_048_576, "{headroom}");
    assert_eq!(headroom["floor_pct"], 15.0, "{headroom}");
    assert_eq!(headroom["can_allocate"], false, "{headroom}");
    assert!(
        (headroom["free_pct_after"].as_f64().unwrap() - 14.051_424).abs() < 1e-9,
        "{headroom}"
    );
    let blockers = reserve["refill_blockers"].as_array().unwrap();
    for reason in ["safety_floor", "dry_run"] {
        assert!(blockers.iter().any(|value| value == reason), "{reserve}");
    }
    let record = run.mount_record(mount).unwrap();
    assert_eq!(record["level"], "yellow", "{record}");

    let status = |args: &[&str]| {
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&run.config_path)
            .arg("--no-color")
            .args(args)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", &table)
            .env("SBH_OUTPUT_FORMAT", "human")
            .env_remove("XPC_SERVICE_NAME")
            .env_remove("INVOCATION_ID")
            .env_remove("NOTIFY_SOCKET")
            .output()
            .expect("run ordinary sbh status")
    };
    let json_output = status(&["--json", "status"]);
    assert!(
        json_output.status.success(),
        "{}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let payload: Value = serde_json::from_slice(&json_output.stdout).unwrap();
    assert_eq!(payload["daemon_running"], true, "{payload}");
    assert_eq!(
        payload["daemon_pid"].as_u64(),
        Some(u64::from(run.child.id()))
    );
    assert_eq!(payload["pressure"]["overall"], "yellow", "{payload}");
    let reserves = &payload["ballast"]["reserves"];
    assert_eq!(reserves["source"], "daemon_observation", "{payload}");
    let reported = reserves["pools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pool| pool["mount_point"] == mount_key)
        .unwrap();
    assert_eq!(reported["state"], "exhausted", "{reported}");
    assert_eq!(reported["inventory_authoritative"], true, "{reported}");
    assert_eq!(reported["releasable_bytes"], 0, "{reported}");
    assert_eq!(reported["headroom"]["can_allocate"], false, "{reported}");
    let controller = payload["pressure"]["mount_controllers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|controller| controller["mount"] == mount_key)
        .unwrap();
    let controller_reserve = &controller["reserve_state"];
    assert_eq!(controller_reserve["state"], "exhausted", "{controller}");
    assert_eq!(controller_reserve["present_bytes"], 0, "{controller}");
    assert_eq!(
        controller_reserve["target_bytes"], reported["configured_bytes"],
        "{controller}"
    );
    assert_eq!(
        controller_reserve["inventory_authoritative"], true,
        "{controller}"
    );
    assert!(
        controller_reserve["horizon_minutes"].is_null(),
        "{controller}"
    );
    assert_eq!(controller_reserve["floor_limited"], true, "{controller}");
    for reason in ["safety_floor", "dry_run"] {
        assert!(
            reported["refill_blockers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == reason),
            "{reported}"
        );
    }
    let human_output = status(&["status"]);
    assert!(human_output.status.success());
    let human = String::from_utf8_lossy(&human_output.stdout);
    assert!(human.contains("Reserve WARNING: exhausted on"), "{human}");
    assert!(
        human.contains("Reserve Availability (daemon_observation):"),
        "{human}"
    );
    assert!(
        human.contains("no ballast reserve remains to release"),
        "{human}"
    );
    assert!(human.contains("safety floor 15.000%"), "{human}");
    assert!(human.contains("scanner dry-run is enabled"), "{human}");
    let control_table = human.split_once("Mount Control:").unwrap().1;
    assert!(
        control_table
            .lines()
            .any(|line| { line.contains(&mount_key) && line.contains("EXHAUSTED 0 B/") }),
        "{human}"
    );
    assert!(
        human.lines().any(|line| {
            line.contains(&mount_key) && line.contains("15.1%") && line.contains("YELLOW")
        }),
        "{human}"
    );

    let doctor_output = status(&["--json", "doctor", "--system"]);
    let doctor: Value = serde_json::from_slice(&doctor_output.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}: {}\n{}",
            String::from_utf8_lossy(&doctor_output.stdout),
            String::from_utf8_lossy(&doctor_output.stderr)
        )
    });
    assert!(
        doctor["system"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| {
                check["id"] == "reclaim.reserve"
                    && check["status"] == "FAIL"
                    && check["message"].as_str().is_some_and(|message| {
                        message.contains(&mount_key) && message.contains("exhausted")
                    })
            }),
        "{doctor}"
    );

    run.wait_until(
        "one exhausted reserve notification",
        Duration::from_secs(10),
        |_| !reserve_notifications(&notify, mount).is_empty(),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    wait_for_exhausted_reserve(
        &mut run,
        mount,
        Some(reserve["observed_at"].as_str().unwrap()),
    );
    assert_eq!(ballast_files_in(&run.data_dir.join("ballast")), 0);
    assert!(run.events_of("ballast_provision").is_empty());
    assert!(run.events_of("ballast_release").is_empty());
    assert!(run.stop().success());
    let events = reserve_notifications(&notify, mount);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["reserve"]["state"], "exhausted", "{events:?}");

    // Leave the preceding state file in place, but remove the dry-run veto.
    // The real refill path must now attempt maintenance and be stopped by
    // the safety floor, while reporting a fresh current-condition snapshot.
    let restart_scenario = ScenarioConfig {
        dry_run: false,
        ..scenario
    };
    let mut restarted = DaemonRun::spawn(dir.path(), &restart_scenario, Some(&table));
    let fresh = wait_for_exhausted_reserve(&mut restarted, mount, None);
    assert_ne!(fresh["run_id"], state["run_id"]);
    let current = reserve_for_mount(&fresh, mount).unwrap();
    assert_ne!(current["observed_at"], reserve["observed_at"]);
    assert_eq!(current["headroom"]["can_allocate"], false, "{current}");
    let floor_limited = restarted
        .wait_for_state(
            "an idle Yellow refill attempt stopped by the safety floor",
            // A first scan cut short, as when memory runs low, leaves the
            // mount busy until the next one, 90 s later by default.
            Duration::from_secs(180),
            |state| {
                state["mount_controllers"]
                    .as_array()
                    .is_some_and(|records| {
                        records.iter().any(|record| {
                            record["mount"] == mount_key
                                && record["level"] == "yellow"
                                && record["state"] == "idle"
                                && record["idle_reason"] == "nothing_to_reclaim"
                                && record["reserve_state"]["floor_limited"] == true
                        })
                    })
            },
        )
        .unwrap_or_else(|error| panic!("{error}"));
    let previous_observation = reserve_for_mount(&floor_limited, mount)
        .and_then(|snapshot| snapshot["observed_at"].as_str())
        .unwrap_or_else(|| current["observed_at"].as_str().unwrap());
    let after_attempt =
        wait_for_exhausted_reserve(&mut restarted, mount, Some(previous_observation));
    let verified = reserve_for_mount(&after_attempt, mount).unwrap();
    let blockers = verified["refill_blockers"].as_array().unwrap();
    assert!(
        blockers.iter().any(|reason| reason == "safety_floor"),
        "{verified}"
    );
    for absent in ["dry_run", "pressure_policy"] {
        assert!(blockers.iter().all(|reason| reason != absent), "{verified}");
    }
    let record = restarted.mount_record(mount).unwrap();
    assert_eq!(record["level"], "yellow", "{record}");
    assert_eq!(record["state"], "idle", "{record}");
    assert_eq!(record["idle_reason"], "nothing_to_reclaim", "{record}");
    assert_eq!(record["reserve_state"]["floor_limited"], true, "{record}");
    restarted
        .wait_until(
            "the restarted reserve notification",
            Duration::from_secs(10),
            |_| reserve_notifications(&notify, mount).len() >= 2,
        )
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(ballast_files_in(&restarted.data_dir.join("ballast")), 0);
    assert!(restarted.events_of("ballast_provision").is_empty());
    assert!(restarted.events_of("ballast_release").is_empty());
    assert!(restarted.stop().success());
    assert_eq!(reserve_notifications(&notify, mount).len(), 2);
}

/// bd-7spb: after a release a large volume can sit at Yellow for days with
/// nothing left to reclaim. Replenishing only after a Green cooldown left its
/// reserve empty for good; an idle Yellow mount now rebuilds it (provisioning
/// still keeps free space above the 15% floor, Yellow plus hysteresis, where
/// the default matrix does not release ballast).
///
/// The pool starts with automatic provisioning disabled, which never builds
/// it (bd-v6qn), so it is empty when the mount goes idle. Re-enabling it by a
/// reload hands the refill to the ordinary idle-Yellow path.
#[test]
fn an_idle_yellow_mount_rebuilds_an_empty_reserve() {
    let dir = scratch();
    let scan_root = dir.path().join("scan-root");
    fs::create_dir(&scan_root).unwrap();
    let mount = dir.path();
    // 1 TB at 16% free: Yellow (green 20, yellow 14), above the 15% floor.
    let table = injected_table(&[
        (mount, 1_000_000_000_000, 160_000_000_000, false),
        quiet_root_mount(),
    ]);
    let mut scenario = ScenarioConfig {
        root_paths: vec![scan_root],
        ballast_files: 3,
        // An empty pool from the start; the refill is all the daemon's doing.
        ballast_toml: "auto_provision = false\nreplenish_cooldown_minutes = 0\n".to_string(),
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let pool = run.data_dir.join("ballast");
    assert_eq!(
        ballast_files_in(&pool),
        0,
        "auto_provision = false starts empty"
    );
    run.wait_until(
        "the Yellow mount going idle",
        Duration::from_secs(60),
        |run| run.stderr().contains("idle -> ") || run.stderr().contains("reclaim -> idle"),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        ballast_files_in(&pool),
        0,
        "disabled automatic provisioning builds nothing while idle"
    );
    scenario.ballast_toml = "auto_provision = true\nreplenish_cooldown_minutes = 0\n".to_string();
    write_config(dir.path(), &scenario);
    run.signal("-HUP");
    run.wait_until("the config_reload event", Duration::from_secs(15), |run| {
        !run.events_of("config_reload").is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let scans_before = run.events_of("scan_complete").len();
    // The reload wakes the mount with no filesystem change at all. A Yellow
    // pass walks only roots with events, plus each root with no complete walk
    // under the new config; that one walk lets the mount park again. Before
    // bd-e4zs it stayed in reclaim and logged an empty skip every tick.
    // The refill comes on the idle mount's rescan schedule (90 s by default),
    // measured at about 89 s after the reload on macOS.
    run.wait_until(
        "a ballast file replenished at Yellow",
        Duration::from_secs(180),
        |_| ballast_files_in(&pool) >= 1,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        run.stderr().contains("idle -> ") || run.stderr().contains("reclaim -> idle"),
        "the mount went idle before refilling"
    );
    let empty_skips = run.events_of("scan_complete")[scans_before..]
        .iter()
        .filter(|event| scan_detail(event, "paths_scanned") == Some(0))
        .count();
    assert!(
        empty_skips < 10,
        "{empty_skips} empty skip passes after the wake (one per tick before bd-e4zs)"
    );
    assert!(run.stop().success());
}

/// bd-os02: a pass cut short in the priority pre-scan skipped the pass
/// accounting, so the empty-pass cooldown never armed and a large, busy root
/// was rescanned back to back at the CPU-budget ceiling with nothing to
/// reclaim. Such passes are now paced by `min_rescan_interval_secs`.
///
/// Since bd-6ydh the pre-scan stops at its share of the pass's CPU and the
/// walk spends the rest, so a budget-cut pass usually ends in the walk
/// (`(timed out)`) rather than in the pre-scan (`(timed out in the priority
/// pre-scan)`). Both kinds count: every budget-cut pass must be paced.
#[test]
fn prescan_timeouts_on_a_busy_root_are_paced_by_the_rescan_interval() {
    if common::other_users_hidden() {
        // Vetoed candidates never pay for a size probe, so the pre-scan has
        // nothing slow to time out on.
        eprintln!("skipped: this user cannot see every process");
        return;
    }
    let dir = scratch();
    let root = dir.path().join("busy-root");
    fs::create_dir(&root).unwrap();
    // Far more than one CPU-second of pre-scan can visit: like the test and
    // agent directories in a busy $TMPDIR, each entry has a small tree the
    // pre-scan's depth-2/3 sweep must read.
    for i in 0..8_000 {
        for j in 0..4 {
            for k in 0..3 {
                fs::create_dir_all(root.join(format!("d{i:05}/s{j}/t{k}"))).unwrap();
            }
        }
    }
    let table = injected_table(&[
        (dir.path(), 1_000_000_000_000, 500_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![root.clone()],
        maintenance_interval_secs: 3600,
        min_rescan_interval_secs: 20,
        duty_cycle_pct: 50,
        // As on mac-studio: the daemon CPU bucket, not the wall clock, cuts
        // each pass short inside the pre-scan.
        cpu_budget_pct: 25,
        telemetry_toml: "cpu_budget_burst_secs = 1.0\n".to_string(),
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    // Keep the root dirty, as agents writing to $TMPDIR do.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let stop = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut n = 0u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = fs::write(root.join("churn.txt"), n.to_string());
                n += 1;
                std::thread::sleep(Duration::from_millis(500));
            }
        })
    };
    let budget_cut_passes = |run: &DaemonRun| {
        run.stderr()
            .lines()
            .filter(|line| line.contains("scan complete:") && line.contains("(timed out"))
            .count()
    };
    // Generous: only the pacing after the first pass is under test. Under a
    // parallel e2e run this wait used to time out because the CPU budget
    // dropped the first maintenance request, and with no first pass there
    // was no event source to ask for another (bd-p18q).
    run.wait_until(
        "the first budget-cut pass",
        Duration::from_secs(180),
        |run| budget_cut_passes(run) >= 1,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let first = budget_cut_passes(&run);
    let window_start = run.wall_secs();
    run.wait_until("a 60 s window", Duration::from_secs(80), |run| {
        run.wall_secs() >= window_start + 60.0
    })
    .unwrap_or_else(|e| panic!("{e}"));
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    writer.join().unwrap();
    let in_window = budget_cut_passes(&run) - first;
    eprintln!("budget-cut passes in the 60 s window: {in_window}");
    // A 20 s interval allows at most four in 60 s. Unpaced, the passes are
    // limited only by the CPU bucket refilling one CPU-second (~6.5 s at 25%),
    // about nine in 60 s.
    assert!(
        in_window <= 4,
        "{in_window} budget-cut passes in 60 s; expected pacing by the 20 s interval"
    );
    assert!(run.stop().success());
}

/// Scenario `forced-scan`: SIGUSR1 at Green produces a forced
/// `scan_complete` within two seconds and deletes nothing behind the
/// default age gate.
#[test]
fn sigusr1_forces_a_green_scan_within_two_seconds() {
    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 4096);
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 500_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root],
        // Gate above the fixtures' 5 h mtimes: APFS moves the birth time back
        // with the mtime, so it cannot be relied on to keep them young.
        min_file_age_minutes: 6 * 60,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    run.wait_until("the daemon start event", Duration::from_secs(30), |run| {
        !run.events_of("daemon_start").is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    std::thread::sleep(Duration::from_secs(3));
    let forced = |run: &DaemonRun| {
        run.events_of("scan_complete")
            .iter()
            .filter(|e| scan_reason(e) == Some("forced"))
            .count()
    };
    let before = forced(&run);
    let sent = Instant::now();
    run.signal("-USR1");
    run.wait_until("a forced scan_complete", Duration::from_secs(10), |run| {
        forced(run) > before
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let latency = sent.elapsed();
    assert!(
        latency <= Duration::from_secs(2),
        "forced scan completed after {latency:?}"
    );
    assert_eq!(run.stderr_count("forced scan triggered (SIGUSR1)"), 1);
    assert!(run.deleted_paths().is_empty(), "{:?}", run.deleted_paths());
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// `key=<n>` from a `scan_complete` event's details.
fn scan_detail(event: &Value, key: &str) -> Option<u64> {
    event
        .get("details")?
        .as_str()?
        .split_whitespace()
        .find_map(|kv| kv.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
}

/// bd-rc-master-ajg1.8.8: at Green a filesystem event scopes the next pass
/// to the project it happened in. `proj-small` holds a handful of entries
/// and `proj-wide` a few hundred; after a file lands in `proj-small/src`,
/// the pass that reconciles it walks a fraction of what the forced full
/// pass over the root walked, and the event log names one dirty scan path.
#[cfg(target_os = "linux")]
#[test]
fn green_event_scopes_the_pass_to_the_changed_project() {
    let dir = scratch();
    let root = dir.path().join("root");
    let small = root.join("proj-small");
    let wide = root.join("proj-wide");
    fs::create_dir_all(small.join("src")).unwrap();
    fs::write(small.join("src").join("lib.rs"), b"fn a() {}\n").unwrap();
    // `paths_scanned` counts directories, so width comes from module dirs.
    for module in 0..400 {
        let module_dir = wide.join(format!("mod-{module:03}"));
        fs::create_dir_all(&module_dir).unwrap();
        fs::write(module_dir.join("mod.rs"), b"x").unwrap();
    }
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 500_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![root],
        min_rescan_interval_secs: 1,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    run.wait_until("the daemon start event", Duration::from_secs(30), |run| {
        !run.events_of("daemon_start").is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    std::thread::sleep(Duration::from_secs(3));

    // A forced pass walks the whole root: the baseline.
    let forced_passes = |run: &DaemonRun| {
        run.events_of("scan_complete")
            .into_iter()
            .filter(|e| scan_reason(e) == Some("forced"))
            .collect::<Vec<_>>()
    };
    run.signal("-USR1");
    run.wait_until("the forced full pass", Duration::from_secs(20), |run| {
        !forced_passes(run).is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let baseline = forced_passes(&run)
        .iter()
        .filter_map(|e| scan_detail(e, "paths_scanned"))
        .max()
        .unwrap_or(0);
    assert!(
        baseline >= 300,
        "full pass walked only {baseline} directories"
    );

    // One change inside the small project.
    let before = run.events_of("scan_complete").len();
    fs::write(small.join("src").join("new.rs"), b"fn b() {}\n").unwrap();
    let scoped_pass = |run: &DaemonRun| {
        run.events_of("scan_complete")
            .into_iter()
            .skip(before)
            .find(|e| {
                scan_reason(e) == Some("event")
                    && scan_detail(e, "event_dirty_roots") == Some(1)
                    && scan_detail(e, "paths_scanned").is_some_and(|n| n > 0)
            })
    };
    run.wait_until("an event-scoped pass", Duration::from_secs(120), |run| {
        scoped_pass(run).is_some()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let scoped = scoped_pass(&run).unwrap();
    let walked = scan_detail(&scoped, "paths_scanned").unwrap();
    assert!(
        walked * 4 < baseline,
        "event-scoped pass walked {walked} of the {baseline} the full pass walked: {scoped}"
    );
    assert!(
        run.events_of("info").iter().any(|e| {
            e["details"]
                .as_str()
                .is_some_and(|d| d.starts_with("scanner_events: dirty_roots=1 dirty_paths=1 "))
        }),
        "no scanner_events line with one dirty scan path: {:?}",
        run.events_of("info")
            .iter()
            .filter_map(|e| e["details"].as_str().map(str::to_string))
            .filter(|d| d.starts_with("scanner_events"))
            .collect::<Vec<_>>()
    );
    assert!(run.deleted_paths().is_empty(), "{:?}", run.deleted_paths());
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Scenario `quarantine` (Layer 7): the Green maintenance passes move the
/// two stale targets (the git project's included) into
/// `<root>/.sbh/quarantine/<decision-id>/` instead of removing them, the
/// held bytes reach `state.json`, and when the mount steps to Orange the
/// quarantine is drained on the tick, ahead of the scan it dispatches.
#[test]
#[allow(clippy::too_many_lines)]
fn green_quarantine_holds_the_stale_target_and_orange_drains_it_first() {
    if !common::sees_every_process() {
        return;
    }
    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 64 * 1024);
    let fixture_mount = dir.path().to_path_buf();
    // 1 TB volume at 50% free (Green) until t=200 s, then 11% (Orange).
    let (root, root_total, root_free, root_ro) = quiet_root_mount();
    let table = table_of(&[
        mount_entry(
            &fixture_mount,
            1_000_000_000_000,
            500_000_000_000,
            false,
            &[(200, 110_000_000_000)],
        ),
        mount_entry(root, root_total, root_free, root_ro, &[]),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root.clone()],
        min_file_age_minutes: 1,
        maintenance_interval_secs: 5,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let stale_path = fixtures.stale_target.to_string_lossy().to_string();
    let quarantined_event = |run: &DaemonRun| {
        run.events_of("artifact_delete")
            .into_iter()
            .find(|e| e["path"] == stale_path.as_str() && e["quarantined"] == Value::Bool(true))
    };
    run.wait_until(
        "the stale target quarantined at Green",
        Duration::from_secs(150),
        |run| {
            fixtures.touch_fresh();
            quarantined_event(run).is_some()
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let event = quarantined_event(&run).unwrap();
    assert_eq!(event["ok"], Value::Bool(true), "{event}");
    let decision_id = event["decision_id"]
        .as_str()
        .expect("decision id on the event")
        .to_string();
    let store = fixtures.root.join(".sbh").join("quarantine");
    assert!(
        store.join(".sbh-protect").exists(),
        "the quarantine root carries a protection marker"
    );
    let held_entry = store.join(&decision_id).join("target");
    assert!(
        held_entry.join("CACHEDIR.TAG").exists(),
        "held entry {} keeps its content",
        held_entry.display()
    );
    assert!(!fixtures.stale_target.exists(), "the original path is gone");
    let record: Value = serde_json::from_str(
        &fs::read_to_string(store.join(format!("{decision_id}.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(record["original_path"], stale_path.as_str(), "{record}");
    // The git project's own stale target is an artifact like any other; the
    // project root survives.
    let project_path = fixtures.project_target.to_string_lossy().to_string();
    run.wait_until(
        "the git project's stale target quarantined too",
        Duration::from_secs(60),
        |run| {
            fixtures.touch_fresh();
            run.events_of("artifact_delete").iter().any(|e| {
                e["path"] == project_path.as_str() && e["quarantined"] == Value::Bool(true)
            })
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        fixtures
            .project_target
            .parent()
            .unwrap()
            .join(".git")
            .exists(),
        "the git project root survives"
    );
    assert!(
        fixtures.fresh_target.exists(),
        "the fresh target is untouched"
    );
    assert_eq!(run.stderr_count("[SBH-QUARANTINE] held"), 2);

    // The minute sweep counts the held bytes and the next state write
    // reports them under the mount's reserve.
    let state = run
        .wait_for_state(
            "quarantined bytes in reserve_state",
            Duration::from_secs(120),
            |state| {
                fixtures.touch_fresh();
                state["mount_controllers"].as_array().is_some_and(|cs| {
                    cs.iter().any(|c| {
                        c["mount"] == fixture_mount.to_string_lossy().as_ref()
                            && c["reserve_state"]["quarantined_bytes"]
                                .as_u64()
                                .is_some_and(|b| b > 0)
                    })
                })
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        state["mount_controllers"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["level"] == "green"),
        "still Green while the reserve is reported: {state}"
    );

    // Orange: the tick drains the quarantine before its scan runs.
    run.wait_until(
        "the quarantine drained at Orange",
        Duration::from_secs(150),
        |run| {
            fixtures.touch_fresh();
            run.stderr_count("[SBH-QUARANTINE] quarantine under") >= 1
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(!held_entry.exists(), "the drained entry is gone for good");
    assert!(
        !store.join(format!("{decision_id}.json")).exists(),
        "its record is gone with it"
    );
    // The worker prints the stderr line before it hands the info event to the
    // logger thread, which writes JSONL asynchronously: wait for the event.
    let is_drain = |e: &Value| {
        e["details"]
            .as_str()
            .is_some_and(|d| d.starts_with("quarantine under") && d.contains("for pressure"))
    };
    run.wait_until(
        "the drain logged as an info event",
        Duration::from_secs(30),
        |run| run.events_of("info").iter().any(is_drain),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let drain = run
        .events_of("info")
        .into_iter()
        .find(is_drain)
        .expect("the drain is logged as an info event");
    assert!(
        drain["details"]
            .as_str()
            .unwrap()
            .contains("drained 2 entries"),
        "{drain}"
    );
    run.wait_until(
        "the Orange scan to complete",
        Duration::from_secs(60),
        |run| {
            run.events_of("scan_complete")
                .iter()
                .any(|e| scan_reason(e) == Some("orange_pressure"))
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let drain_ts = drain["ts"].as_str().unwrap().to_string();
    for scan in run
        .events_of("scan_complete")
        .iter()
        .filter(|e| scan_reason(e) == Some("orange_pressure"))
    {
        assert!(
            scan["ts"].as_str().unwrap() >= drain_ts.as_str(),
            "drain {drain_ts} must precede the Orange scan {scan}"
        );
    }
    for delete in run.events_of("artifact_delete") {
        if delete["quarantined"] == Value::Bool(true) {
            continue;
        }
        assert!(
            delete["ts"].as_str().unwrap() >= drain_ts.as_str(),
            "no removal before the drain: {delete}"
        );
    }
    assert_log_conforms(&run.data_dir);
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// bd-z1a5: what `sbh clean` holds in a folder the daemon does not watch is
/// drained when its filesystem runs short. Nothing used to empty such a
/// quarantine: on one server 10 GB stayed occupied.
#[test]
fn what_clean_held_outside_the_watched_folders_is_drained_at_orange() {
    if !common::sees_every_process() {
        return;
    }
    let dir = scratch();
    let base = dir.path().canonicalize().unwrap();
    let (watched, outside) = (base.join("watched"), base.join("outside"));
    fs::create_dir_all(&watched).unwrap();
    let target = definite_target(&outside.join("proj"), Duration::from_hours(72), 64 * 1024);
    write_manifest_beside(&target);
    // Green until t=100 s, which leaves time for the clean, then Orange.
    let (root, root_total, root_free, root_ro) = quiet_root_mount();
    let table = table_of(&[
        mount_entry(
            &base,
            1_000_000_000_000,
            500_000_000_000,
            false,
            &[(100, 110_000_000_000)],
        ),
        mount_entry(root, root_total, root_free, root_ro, &[]),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![watched],
        min_file_age_minutes: 0,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(&base, &scenario, Some(&table));
    run.wait_for_state("the first state", Duration::from_secs(60), |_| true)
        .unwrap_or_else(|e| panic!("{e}"));

    let clean = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&run.config_path)
        .arg("clean")
        .arg(&outside)
        .args(["--yes", "--min-score", "0", "--json"])
        // Not the sandbox of the sbh service installed on this host.
        .env("SBH_TEST_MODE", "1")
        .output()
        .expect("run sbh clean");
    assert!(clean.status.success(), "{clean:?}");
    let report: Value = String::from_utf8_lossy(&clean.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|value| value.get("quarantine").is_some())
        .unwrap_or_else(|| panic!("no report in {clean:?}"));
    assert_eq!(report["items_quarantined"], 1, "{report}");
    let store = outside.join(".sbh").join("quarantine");
    let outlook = &report["quarantine"]["stores"][0];
    assert_eq!(outlook["path"], store.to_string_lossy().as_ref());
    assert_eq!(outlook["emptied_by_service"], true, "{outlook}");
    let held = || {
        fs::read_dir(&store)
            .unwrap()
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|kind| kind == "json"))
            .count()
    };
    assert_eq!(held(), 1);

    run.wait_until(
        "the quarantine outside the watched folders drained at Orange",
        Duration::from_secs(200),
        |run| run.stderr_count("for pressure") >= 1 && held() == 0,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        run.wall_secs() >= 100.0,
        "a fresh entry stays while there is room: {}",
        run.stderr_tail()
    );
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Scenario `regret` (Q4): the fixture mount is Orange, so its stale
/// target is removed for good; recreating it while a process works under
/// the project directory is a `regret` outcome, which reaches the ledger,
/// `sbh explain`, and the next decision on that category as a lowered
/// regret calibration.
#[test]
#[allow(clippy::too_many_lines)]
fn recreating_a_deleted_target_under_a_live_process_is_labelled_regret() {
    if !common::sees_every_process() {
        return;
    }
    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 64 * 1024);
    let fixture_mount = dir.path().to_path_buf();
    // 1 TB volume at 11% free: Orange on the fixture mount itself, so the
    // scan is pressure-driven and the executor removes (no quarantine).
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 110_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root.clone()],
        min_file_age_minutes: 1,
        min_rescan_interval_secs: 5,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let stale_path = fixtures.stale_target.clone();
    // The first attempt comes after about 77 s. If its open-file check is
    // incomplete it is refused, and by then the next one is 80 s away.
    run.wait_until(
        "removal of the stale target at Orange",
        Duration::from_secs(300),
        |run| {
            fixtures.touch_fresh();
            run.events_of("artifact_delete").iter().any(|e| {
                e["path"] == stale_path.to_string_lossy().as_ref()
                    && e["quarantined"] != Value::Bool(true)
            })
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let deletion = run
        .events_of("artifact_delete")
        .into_iter()
        .find(|e| e["path"] == stale_path.to_string_lossy().as_ref())
        .unwrap();
    let decision_id = deletion["decision_id"].as_str().unwrap().to_string();
    assert!(!stale_path.exists());

    // The build comes back: the target is recreated while a process works
    // in the project directory.
    fs::create_dir_all(stale_path.join("debug")).unwrap();
    fs::write(stale_path.join("debug").join("fresh.rlib"), b"rebuilt").unwrap();
    let mut worker = Command::new("sleep")
        .arg("300")
        .current_dir(stale_path.parent().unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn a worker under the project");
    run.wait_until("the regret outcome", Duration::from_secs(30), |run| {
        fixtures.touch_fresh();
        run.events_of("decision_outcome").iter().any(|e| {
            e["decision_id"] == decision_id.as_str()
                && e["details"]
                    .as_str()
                    .is_some_and(|d| d.contains("outcome=regret"))
        })
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(run.stderr_count("[SBH-REGRET] decision="), 1);
    // The Orange batch was planned against the bytes needed to return to
    // Yellow, and the plan reached the ledger as a planner event.
    assert!(
        run.stderr()
            .contains("[SBH-PLANNER] level=orange target_bytes="),
        "{}",
        run.stderr()
    );
    assert!(
        run.events_of("info").iter().any(|e| {
            e["details"]
                .as_str()
                .is_some_and(|d| d.starts_with("planner level=orange") && d.contains(" json={"))
        }),
        "planner event missing"
    );
    assert!(
        run.stderr().contains("outcome=regret category=RustTarget"),
        "{}",
        run.stderr()
    );

    // The ledger and `sbh explain` carry the outcome.
    let explain = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&run.config_path)
        .args(["--json", "explain", "--id", &decision_id])
        .env("SBH_TEST_MODE", "1")
        .env_remove("XPC_SERVICE_NAME")
        .env("SBH_TEST_FS_STATS", &table)
        .output()
        .expect("run sbh explain");
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&explain.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&explain.stdout)));
    let outcomes = payload["decisions"][0]["outcomes"]
        .as_array()
        .unwrap_or_else(|| panic!("{payload}"));
    assert_eq!(outcomes.len(), 1, "{payload}");
    assert_eq!(outcomes[0]["outcome"], "regret", "{payload}");
    assert_eq!(outcomes[0]["category"], "RustTarget", "{payload}");

    // The threshold change: the regret puts the category's bound at 1, so
    // its calibration factor is 0 and the target is kept, not deleted. Age
    // the rebuilt target past the one-minute floor first, then force a scan
    // and ask `sbh explain --why-not` what the daemon would decide now.
    set_mtime_recursive(
        &stale_path,
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_hours(5)),
    );
    std::thread::sleep(Duration::from_secs(65));
    let forced_before = run
        .events_of("scan_complete")
        .iter()
        .filter(|e| scan_reason(e) == Some("forced"))
        .count();
    run.signal("-USR1");
    run.wait_until(
        "the forced scan after the regret",
        Duration::from_secs(60),
        |run| {
            fixtures.touch_fresh();
            run.events_of("scan_complete")
                .iter()
                .filter(|e| scan_reason(e) == Some("forced"))
                .count()
                > forced_before
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let why_not = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&run.config_path)
        .args(["--json", "explain", "--why-not"])
        .arg(&stale_path)
        .args(["--level", "2"])
        .env("SBH_TEST_MODE", "1")
        .env_remove("XPC_SERVICE_NAME")
        .env("SBH_TEST_FS_STATS", &table)
        .output()
        .expect("run sbh explain --why-not");
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&why_not.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&why_not.stdout)));
    let decision = &payload["decision"];
    assert!(
        decision["regret_calibration"]
            .as_f64()
            .is_some_and(|c| c < 1e-9),
        "{payload}"
    );
    assert_ne!(decision["action"], "delete", "{payload}");
    assert!(stale_path.exists(), "the recreated target survives");
    let _ = worker.kill();
    let _ = worker.wait();
    assert_log_conforms(&run.data_dir);
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Scenario `reload`: SIGHUP with a new root in the config file logs the
/// reload and the matrix, and the new root's stale target is reclaimed by
/// the next maintenance pass.
#[test]
fn sighup_reload_scans_the_new_root_and_relogs_the_matrix() {
    if !common::sees_every_process() {
        return;
    }
    let dir = scratch();
    let root_a = dir.path().join("root");
    fs::create_dir_all(&root_a).unwrap();
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 500_000_000_000, false),
        quiet_root_mount(),
    ]);
    let mut scenario = ScenarioConfig {
        root_paths: vec![root_a],
        min_file_age_minutes: 0,
        maintenance_interval_secs: 5,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    run.wait_until("the daemon start event", Duration::from_secs(30), |run| {
        !run.events_of("daemon_start").is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));

    // A second root with a stale Definite target exists only in the new config.
    let root_b = dir.path().join("root-b");
    let late_target = definite_target(&root_b.join("late-proj"), Duration::from_hours(5), 4096);
    write_manifest_beside(&late_target);
    scenario.root_paths.push(root_b);
    // A `[behavior]` change is what makes the daemon re-log its matrix.
    scenario.extra_toml = "[behavior]\nmemory_never_reduces_cleanup = false\n".to_string();
    write_config(dir.path(), &scenario);
    run.signal("-HUP");
    run.wait_until("the config_reload event", Duration::from_secs(15), |run| {
        !run.events_of("config_reload").is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        run.events_of("info").iter().any(|e| {
            e["details"]
                .as_str()
                .is_some_and(|d| d.starts_with("config_reload:"))
        }),
        "the behavior matrix is re-logged on reload"
    );
    assert_eq!(run.stderr_count("config reloaded successfully"), 1);
    run.wait_until(
        "deletion of the late target",
        Duration::from_secs(40),
        |run| run.deleted_paths().iter().any(|p| p == &late_target),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// The daemon's open descriptors whose target lies under `dir` (Linux /proc).
#[cfg(target_os = "linux")]
fn descriptors_under(pid: u32, dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let target = fs::read_link(entry.path()).ok()?;
            target
                .starts_with(dir)
                .then(|| (entry.file_name().to_string_lossy().into_owned(), target))
        })
        .collect()
}

/// bd-656i: a daemon must not keep a volume busy (EBUSY on eject) once it has
/// walked it. Completed directory pages keep names, not handles, so nothing
/// under a fully walked root stays open between passes. A reload that removes
/// the root must not leave any either. A paused partial enumeration under a
/// removed root is released by the reload: read_ahead's
/// `released_roots_drop_paused_reads_and_cached_names_but_not_checked_out_readers`.
#[cfg(target_os = "linux")]
#[test]
fn reload_that_removes_a_root_releases_its_descriptors() {
    let dir = scratch();
    let root_a = dir.path().join("root");
    fs::create_dir_all(&root_a).unwrap();
    let root_b = dir.path().join("root-b");
    for n in 0..64 {
        let project = root_b.join(format!("proj-{n:03}"));
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(project.join("src").join("main.rs"), "fn main() {}\n").unwrap();
    }
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 500_000_000_000, false),
        quiet_root_mount(),
    ]);
    let mut scenario = ScenarioConfig {
        root_paths: vec![root_a.clone(), root_b.clone()],
        min_file_age_minutes: 0,
        maintenance_interval_secs: 5,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let pid = run.child.id();
    run.wait_until("two scan passes", Duration::from_secs(60), |run| {
        run.events_of("scan_complete").len() >= 2
    })
    .unwrap_or_else(|e| panic!("{e}"));
    // A walk in flight holds the directories it is listing. Between passes a
    // fully walked root holds none: before the read-ahead released completed
    // pages, up to 16 stayed open for an hour after a walk and the volume
    // could not be ejected.
    run.wait_until(
        "no descriptor under root-b between passes",
        Duration::from_secs(30),
        |_| descriptors_under(pid, &root_b).is_empty(),
    )
    .unwrap_or_else(|e| panic!("{e}; open: {:?}", descriptors_under(pid, &root_b)));

    scenario.root_paths = vec![root_a];
    write_config(dir.path(), &scenario);
    run.signal("-HUP");
    run.wait_until("the config_reload event", Duration::from_secs(15), |run| {
        !run.events_of("config_reload").is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let passes = run.events_of("scan_complete").len();
    run.wait_until(
        "two passes after the reload",
        Duration::from_secs(60),
        |run| run.events_of("scan_complete").len() >= passes + 2,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let after = descriptors_under(pid, &root_b);
    assert!(
        after.is_empty(),
        "descriptors still open under the removed root: {after:?}"
    );
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Scenario `special-location-horizon`: the operator host's 5.5 TiB `/` at
/// 13.9% free carries /tmp; with no consumption its horizon is infinite,
/// so a minute of polling raises no special-location alert. The daemon's
/// CPU share over that idle minute is reported alongside.
#[test]
fn special_locations_stay_quiet_at_fourteen_percent_of_a_large_volume() {
    let dir = two_mount_scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 4096);
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 500_000_000_000, false),
        (Path::new("/"), 6_047_313_952_768, 840_576_639_434, true),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root],
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let root = PathBuf::from("/");
    run.wait_for_state("the root mount record", Duration::from_secs(120), |state| {
        state["mount_controllers"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c["mount"] == "/"))
    })
    .unwrap_or_else(|e| panic!("{e}"));
    run.wait_until("a minute of polling", Duration::from_secs(90), |run| {
        run.started.elapsed() >= Duration::from_secs(60)
    })
    .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(run.stderr_count("[SBH-SPECIAL]"), 0, "{}", run.stderr());
    let alerts: Vec<Value> = run
        .events()
        .into_iter()
        .filter(|e| serde_json::to_string(e).unwrap().contains("SBH-2001"))
        .collect();
    assert!(alerts.is_empty(), "{alerts:?}");
    let record = run.mount_record(&root).unwrap();
    assert_eq!(record["level"], "orange", "{record}");
    assert_eq!(record["idle_reason"], "no_root_path_on_device", "{record}");
    let (cpu_secs, wall_secs) = run.cpu_sample();
    let cpu = cpu_secs / wall_secs;
    let _ = writeln!(
        std::io::stderr(),
        "idle daemon cpu share: {cpu:.4} ({cpu_secs:.2} s over {wall_secs:.2} s)"
    );
    assert!(cpu < 0.02, "idle daemon used {cpu:.4} of a CPU");
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Scenario `partial-provision` (privileged): a real 128 MiB ext4 volume
/// takes three 4 MiB ballast files of the five configured. The fourth
/// would cross the default 15% floor.
#[test]
#[ignore = "needs passwordless sudo for a loop-mounted ext4 image; run with --ignored"]
fn partial_provision_stops_the_pool_at_the_headroom_floor() {
    let dir = scratch();
    let vol = LoopMount::create(dir.path(), 128);
    let root = vol.path.join("root");
    fs::create_dir_all(&root).unwrap();
    // ext4 metadata and journal sizes vary with mke2fs defaults. Start
    // halfway between the third and fourth files on the usable filesystem.
    let file_bytes = 4 * 1024 * 1024;
    let floor = (vol.stats().0 * 15).div_ceil(100);
    vol.fill_to(floor + 3 * file_bytes + file_bytes / 2);
    let available = vol.stats().1;
    assert!(
        (floor + 3 * file_bytes..floor + 4 * file_bytes).contains(&available),
        "bad fixture: {available} bytes available with floor {floor}"
    );
    let scenario = ScenarioConfig {
        root_paths: vec![root],
        ballast_files: 5,
        ballast_file_bytes: file_bytes,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, None);
    let volume = format!("volume={}", vol.path.display());
    let pool = vol.path.join(".sbh").join("ballast");
    run.wait_until(
        "the provision report and three file events for the volume",
        Duration::from_secs(60),
        |run| {
            run.stderr()
                .lines()
                .any(|l| l.contains(&volume) && l.contains("skipped_for_floor="))
                && pool_events(run, "ballast_provision", &pool).len() >= 3
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let report = run
        .stderr()
        .lines()
        .find(|l| l.contains(&volume) && l.contains("skipped_for_floor="))
        .unwrap()
        .to_string();
    assert!(report.contains("created=3 skipped_for_floor=2"), "{report}");
    assert_eq!(pool_events(&run, "ballast_provision", &pool).len(), 3);
    assert_eq!(ballast_files_in(&pool), 3);
    assert!(vol.stats().1 >= floor, "provisioning crossed the floor");
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Scenario `read-only` (privileged): a volume that turns read-only after
/// the pool exists parks its mount in Recovery on the first refused
/// deletion, with an error event and a notification; nothing is retried
/// while it stays read-only; after the remount the mount leaves Recovery
/// and every stale target is reclaimed.
#[test]
#[ignore = "needs passwordless sudo for a loop-mounted ext4 image; run with --ignored"]
fn read_only_volume_parks_deletions_in_recovery_until_remount() {
    let dir = scratch();
    let vol = LoopMount::create(dir.path(), 128);
    let root = vol.path.join("root");
    let targets: Vec<PathBuf> = ["a", "b", "c"]
        .iter()
        .map(|n| {
            definite_target(
                &root.join(format!("{n}-proj")),
                Duration::from_hours(5),
                4096,
            )
        })
        .collect();
    let notify = dir.path().join("notify.jsonl");
    let scenario = ScenarioConfig {
        root_paths: vec![root],
        min_file_age_minutes: 1,
        maintenance_interval_secs: 5,
        notify_file: Some(notify.clone()),
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, None);
    let pool = vol.path.join(".sbh").join("ballast");
    run.wait_until("the pool on the volume", Duration::from_secs(60), |run| {
        run.events_of("ballast_provision").iter().any(|e| {
            e["path"]
                .as_str()
                .is_some_and(|p| p.starts_with(&*pool.to_string_lossy()))
        })
    })
    .unwrap_or_else(|e| panic!("{e}"));

    vol.remount("ro");
    run.wait_until("the recovery incident", Duration::from_secs(120), |run| {
        run.stderr_count("[SBH-RECOVERY]") >= 1
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let entered = Instant::now();
    let attempts_at_entry = run.events_of("artifact_delete").len();
    assert!(run.deleted_paths().is_empty(), "{:?}", run.deleted_paths());
    assert!(
        run.events_of("error")
            .iter()
            .any(|e| e["error_code"] == "SBH-2004"),
        "{:?}",
        run.events_of("error")
    );
    run.wait_until("the notification", Duration::from_secs(10), |_| {
        fs::read_to_string(&notify)
            .unwrap_or_default()
            .contains("SBH-2004")
    })
    .unwrap_or_else(|e| panic!("{e}"));
    run.wait_for_state(
        "recovery in the state file",
        Duration::from_secs(90),
        |state| {
            state["mount_controllers"].as_array().is_some_and(|c| {
                c.iter().any(|c| {
                    c["mount"] == vol.path.to_string_lossy().as_ref() && c["state"] == "recovery"
                })
            })
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    // No retries while read-only: 45 s later there is still one incident
    // and no further deletion attempt.
    run.wait_until("the quiet window", Duration::from_secs(60), |_| {
        entered.elapsed() >= Duration::from_secs(45)
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(run.stderr_count("[SBH-RECOVERY]"), 1, "{}", run.stderr());
    assert_eq!(run.events_of("artifact_delete").len(), attempts_at_entry);
    assert!(run.deleted_paths().is_empty(), "{:?}", run.deleted_paths());

    vol.remount("rw");
    run.wait_until(
        "reclaim after the remount",
        Duration::from_secs(150),
        |run| {
            let deleted = run.deleted_paths();
            targets.iter().all(|t| deleted.contains(t))
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    run.wait_for_state(
        "recovery exit in the state file",
        Duration::from_secs(60),
        |state| {
            state["mount_controllers"].as_array().is_some_and(|c| {
                c.iter().any(|c| {
                    c["mount"] == vol.path.to_string_lossy().as_ref() && c["state"] != "recovery"
                })
            })
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// Write real bytes until the filesystem refuses (`ENOSPC`): the volume
/// then has zero bytes available, which no injected table can imitate.
fn fill_until_enospc(vol: &LoopMount) -> u64 {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(vol.path.join("filler.bin"))
        .unwrap();
    let chunk = vec![0xA5u8; 256 * 1024];
    let mut written = 0u64;
    loop {
        match file.write_all(&chunk) {
            Ok(()) => written += chunk.len() as u64,
            Err(error) => {
                assert_eq!(
                    error.raw_os_error(),
                    Some(libc::ENOSPC),
                    "expected ENOSPC after {written} bytes, got {error}"
                );
                break;
            }
        }
    }
    let _ = file.sync_all();
    written
}

/// Keep duplicate events visible, and never match a sibling pool by prefix.
fn pool_events(run: &DaemonRun, kind: &str, pool: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<_> = run
        .events_of(kind)
        .iter()
        .filter_map(|event| event["path"].as_str().map(PathBuf::from))
        .filter(|path| path.parent() == Some(pool))
        .collect();
    paths.sort_unstable();
    paths
}

/// Ballast files currently in `pool` (the directory may hold other files).
fn ballast_files_in(pool: &Path) -> usize {
    fs::read_dir(pool).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("SBH_BALLAST_FILE_")
            })
            .count()
    })
}

/// Write the volume to ENOSPC until the daemon has released every ballast
/// file: it polls every 500 ms and releases while the fill is still
/// running, so one ENOSPC is not the end. Returns `(bytes written, fills)`.
fn fill_until_pool_released(run: &mut DaemonRun, vol: &LoopMount, pool: &Path) -> (u64, usize) {
    let mut written = 0u64;
    let mut rounds = 0;
    loop {
        // The refused write is the proof of zero bytes free; by the time
        // stats are read the daemon may already have released a file.
        written += fill_until_enospc(vol);
        rounds += 1;
        if ballast_files_in(pool) == 0 {
            break;
        }
        assert!(
            rounds < 8,
            "pool still has {} files after {rounds} fills",
            ballast_files_in(pool)
        );
        // Let the daemon see zero bytes and act before the next fill.
        run.wait_until("a release after the fill", Duration::from_secs(60), |_| {
            ballast_files_in(pool) == 0 || vol.stats().1 >= 1024 * 1024
        })
        .unwrap_or_else(|e| panic!("{e}"));
    }
    // With the pool gone, one more fill leaves the volume full for real:
    // nothing but a concurrent target deletion (a few MiB) can free space
    // now, so less than one ballast file's worth may be available.
    written += fill_until_enospc(vol);
    rounds += 1;
    let (_, available_full) = vol.stats();
    assert!(
        available_full < 16 * 1024 * 1024,
        "the pool came back: {available_full} bytes available after {written} written"
    );
    (written, rounds)
}

/// Scenario `zero-free` (privileged, bd-rc-master-ajg1.11.3): a 512 MiB
/// ext4 volume with a provisioned four-file pool and a stale Definite target
/// is written to `ENOSPC`. The daemon, reading real statvfs, must classify
/// the mount Critical, release the whole pool, delete the stale target, and
/// keep rewriting `state.json` (which lives on the root filesystem) the whole
/// time; the volume ends above the Red threshold with the filler intact.
#[test]
#[ignore = "needs passwordless sudo for a loop-mounted ext4 image; run with --ignored"]
fn zero_free_volume_releases_the_pool_and_keeps_writing_state() {
    let dir = scratch();
    let vol = LoopMount::create(dir.path(), 512);
    let root = vol.path.join("root");
    let stale = definite_target(
        &root.join("stale-proj"),
        Duration::from_hours(5),
        8 * 1024 * 1024,
    );
    let scenario = ScenarioConfig {
        root_paths: vec![root],
        min_file_age_minutes: 1,
        maintenance_interval_secs: 5,
        // Birth time is real even with backdated mtimes. The startup and
        // Critical passes can both precede the one-minute age gate. Their
        // doubled backoff must leave time for a natural eligible pass
        // inside the 180 s deadline, without a forced scan (bd-1yt5).
        min_rescan_interval_secs: 35,
        ballast_files: 4,
        ballast_file_bytes: 16 * 1024 * 1024,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, None);
    let pool = vol.path.join(".sbh").join("ballast");
    run.wait_until("the four-file pool", Duration::from_secs(90), |run| {
        pool_events(run, "ballast_provision", &pool).len() >= 4
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let provisioned = pool_events(&run, "ballast_provision", &pool);
    assert_eq!(provisioned.len(), 4);
    assert_eq!(ballast_files_in(&pool), 4);
    assert!(provisioned.iter().all(|file| file.is_file()));
    assert!(provisioned.windows(2).all(|pair| pair[0] != pair[1]));
    let (total, available_before) = vol.stats();
    assert!(available_before > total / 5, "pool left the volume Green");

    // The daemon polls every 500 ms and releases ballast while the fill is
    // still running, so one ENOSPC is not the end: keep writing until the
    // pool is gone and the volume is full for real.
    let full_at = Instant::now();
    let state_at_full = run
        .state()
        .and_then(|s| s["last_updated"].as_str().map(str::to_string))
        .unwrap_or_default();
    let (written, rounds) = fill_until_pool_released(&mut run, &vol, &pool);
    // The worker removes files before the main loop consumes its completion
    // and the activity writer publishes the per-file release events.
    run.wait_until("four release events", Duration::from_secs(60), |run| {
        pool_events(run, "ballast_release", &pool).len() >= 4
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(pool_events(&run, "ballast_release", &pool), provisioned);
    println!("zero-free: {written} bytes to ENOSPC over {rounds} fills; pool released in full");

    // Then the stale target, once Critical/Red scanning reaches it.
    run.wait_until("the stale target", Duration::from_secs(180), |run| {
        run.deleted_paths().contains(&stale)
    })
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(!stale.exists(), "{}", stale.display());
    assert!(
        vol.path.join("filler.bin").exists(),
        "the filler is not a candidate"
    );

    // state.json kept moving through the incident (it is on the root FS).
    let final_state = run
        .wait_for_state("a fresh state write", Duration::from_secs(60), |snapshot| {
            snapshot["last_updated"]
                .as_str()
                .is_some_and(|t| t > state_at_full.as_str())
        })
        .unwrap_or_else(|e| panic!("{e}"));
    let levels: Vec<String> = run
        .events_of("pressure_change")
        .iter()
        .filter(|e| e["mount_point"] == vol.path.to_string_lossy().as_ref())
        .filter_map(|e| e["pressure"].as_str().map(str::to_string))
        .collect();
    assert!(
        levels
            .iter()
            .any(|l| l.ends_with("Critical") || l.ends_with("Red")),
        "no Red/Critical transition for the volume: {levels:?}"
    );
    let record = final_state["mount_controllers"]
        .as_array()
        .and_then(|c| {
            c.iter()
                .find(|c| c["mount"] == vol.path.to_string_lossy().as_ref())
                .cloned()
        })
        .unwrap_or_else(|| panic!("no controller record for the volume: {final_state}"));
    println!(
        "zero-free: {written} bytes to ENOSPC, incident {:.1}s, controller {} at the end, levels {levels:?}",
        full_at.elapsed().as_secs_f64(),
        record["state"]
    );

    // The stale target's bytes came back; the filler was never touched.
    let (total, available_after) = vol.stats();
    assert!(
        available_after >= 8 * 1024 * 1024,
        "the reclaimed target should free at least 8 MiB, available {available_after} of {total}"
    );
    let status = run.stop();
    assert!(status.success(), "{status}");
}

// ──────────────────── CPU budget (Q7) ────────────────────

/// A root with `projects` Definite cargo targets of `files` fresh files
/// each: expensive to walk, nothing to delete.
fn wide_fixture(dir: &Path, projects: usize, files: usize) -> PathBuf {
    let root = dir.join("root");
    for p in 0..projects {
        let target = definite_target(&root.join(format!("proj-{p:04}")), Duration::ZERO, 256);
        let deps = target.join("debug").join("deps");
        for f in 0..files {
            fs::write(deps.join(format!("lib{f:03}.rlib")), b"x").unwrap();
        }
    }
    root
}

/// One daemon over the wide fixture at Green with a one-second maintenance
/// interval on the full-walk v1 engine: `(cpu_secs, wall_secs, exceeded
/// lines, cpu_secs before daemon_start, run)`. The run goes on in `dir`,
/// which the caller keeps until it has stopped.
fn run_expensive_scanner(
    dir: &Path,
    cpu_budget_pct: u8,
    wall: Duration,
) -> (f64, f64, usize, f64, DaemonRun) {
    let root = wide_fixture(dir, 300, 40);
    let fixture_mount = dir.to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 500_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![root],
        engine: "v1",
        maintenance_interval_secs: 1,
        duty_cycle_pct: 100,
        cpu_budget_pct,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir, &scenario, Some(&table));
    run.wait_until("the daemon start event", Duration::from_secs(30), |run| {
        !run.events_of("daemon_start").is_empty()
    })
    .unwrap_or_else(|e| panic!("[budget {cpu_budget_pct}] {e}"));
    // CPU spent before the bucket exists is charged to the bound but not to
    // the budget; record it so an excess can be attributed (bd-skat).
    let startup_cpu = run.proc_cpu_secs();
    run.wait_until(
        "the measurement window",
        wall + Duration::from_secs(5),
        |run| run.wall_secs() >= wall.as_secs_f64(),
    )
    .unwrap_or_else(|e| panic!("[budget {cpu_budget_pct}] {e}"));
    let (cpu, elapsed) = run.cpu_sample();
    let exceeded = run.stderr_count("cpu budget exceeded");
    (cpu, elapsed, exceeded, startup_cpu, run)
}

/// bd-skat: one unexplained 10.84 s vs 9.75 s on a loaded host. Name where an
/// excess went: CPU before the bucket existed, a deficit not yet repaid when
/// the window closed, or neither.
fn budget_excess_evidence(run: &DaemonRun, startup_cpu: f64) -> String {
    let status = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&run.config_path)
        .args(["--json", "status"])
        .env_remove("SBH_TEST_MODE")
        .output()
        .expect("run sbh status");
    let budget = serde_json::from_str::<Value>(String::from_utf8_lossy(&status.stdout).trim())
        .map(|payload| payload["daemon"]["cpu_budget"].clone())
        .unwrap_or_default();
    let passes = run.events_of("scan_complete");
    let timed_out = passes
        .iter()
        .filter(|e| {
            e["details"]
                .as_str()
                .is_some_and(|d| d.contains("timed_out=true"))
        })
        .count();
    format!(
        "{startup_cpu:.2} s before daemon_start, budget at the end {budget}, {} passes \
         ({timed_out} cut short), load {}",
        passes.len(),
        fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    )
}

/// Scenario `cpu-budget`: with the per-pass duty cycle disabled and a
/// deliberately expensive scanner, the daemon-wide budget holds the
/// documented bound `pct/100 * wall + burst`; the same daemon without a
/// budget burns more; the deficit line appears at most once a minute; and
/// `sbh status --json` reports `daemon.cpu_budget`.
#[test]
fn cpu_budget_bounds_an_expensive_scanner_at_green() {
    let window = Duration::from_secs(75);
    // Declared before the runs, so that each folder goes after its daemon. A
    // run leaves 15,000 files, and sbh keeps a folder with a database in it:
    // 120 of them had piled up on ten build servers (bd-l6bs).
    let (dir, free_dir) = (scratch(), scratch());
    let (budgeted, unbudgeted) = std::thread::scope(|scope| {
        let unbudgeted = scope.spawn(|| run_expensive_scanner(free_dir.path(), 0, window));
        (
            run_expensive_scanner(dir.path(), 5, window),
            unbudgeted.join().expect("unbudgeted run"),
        )
    });
    let (cpu, wall, exceeded, startup_cpu, run) = budgeted;
    let (free_cpu, free_wall, free_exceeded, _, free_run) = unbudgeted;
    let _ = writeln!(
        std::io::stderr(),
        "cpu budget 5%: {cpu:.2} s over {wall:.1} s ({:.1}%), {startup_cpu:.2} s before \
         daemon_start, exceeded lines {exceeded}; \
         unbudgeted: {free_cpu:.2} s over {free_wall:.1} s ({:.1}%)",
        cpu / wall * 100.0,
        free_cpu / free_wall * 100.0
    );

    // The documented bound plus one second for startup and the protected
    // operations (state writes, ballast checks) that share the process.
    let bound = 0.05f64.mul_add(wall, 5.0 + 1.0);
    assert!(
        cpu <= bound,
        "{cpu:.2} s of CPU exceeds the bound {bound:.2} s: {}",
        budget_excess_evidence(&run, startup_cpu)
    );
    assert!(
        free_cpu > cpu,
        "the unbudgeted daemon ({free_cpu:.2} s) must burn more than the budgeted one ({cpu:.2} s), \
         or the scanner was not expensive enough to prove anything"
    );
    // The budget acted: passes were cut short as the bucket emptied (they
    // report as timed out), or the daemon went into deficit and said so.
    let cut_short = |run: &DaemonRun| {
        run.events_of("scan_complete")
            .iter()
            .filter(|e| {
                e["details"]
                    .as_str()
                    .is_some_and(|d| d.contains("timed_out=true"))
            })
            .count()
    };
    let deficit_warnings = run
        .events()
        .iter()
        .filter(|e| e["error_code"] == "SBH-3004" && e["severity"] == "warning")
        .count();
    let shortened = cut_short(&run);
    // Since 0.6.15 a discretionary pass also waits for a nearly full bucket
    // before it starts, so the budget can act by holding passes back
    // without ever cutting one short: once sacred globs were cached (0.6.16)
    // a pass on this fixture fits in one slice.
    let passes = run.events_of("scan_complete").len();
    let free_passes = free_run.events_of("scan_complete").len();
    let _ = writeln!(
        std::io::stderr(),
        "cpu budget 5%: {shortened} passes cut short, {deficit_warnings} deficit warnings, \
         {passes} passes vs {free_passes} unbudgeted"
    );
    assert!(
        shortened >= 1 || deficit_warnings >= 1 || passes < free_passes,
        "the budget never acted: no pass cut short, no deficit reported and as many \
         passes as without a budget ({passes} vs {free_passes})"
    );
    // A deficit is reported at most once a minute, on stderr and as an
    // activity warning; a daemon that never runs dry reports nothing.
    assert!(
        exceeded <= 3,
        "deficit line once per minute at most: {exceeded} in {wall:.0} s"
    );
    if exceeded >= 1 {
        assert!(
            deficit_warnings >= 1,
            "the deficit is also an activity warning"
        );
    }
    assert_eq!(
        free_exceeded, 0,
        "a disabled budget never reports a deficit"
    );
    assert_eq!(
        cut_short(&free_run),
        0,
        "without a budget no pass is cut short inside the 900 s scan budget"
    );

    let status = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&run.config_path)
        .args(["--json", "status"])
        .env_remove("SBH_TEST_MODE")
        .output()
        .expect("run sbh status");
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&status.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&status.stdout)));
    // Green paces at the configured 5% with healthy memory.
    assert_eq!(
        payload["daemon"]["cpu_budget"]["pct"], 5,
        "{}",
        payload["daemon"]
    );
    assert!(
        payload["daemon"]["cpu_budget"]["used_pct_1m"]
            .as_f64()
            .is_some(),
        "{}",
        payload["daemon"]
    );

    assert!(run.stop().success());
    assert!(free_run.stop().success());
}

// ──────────────────── forecast (check --predict) ────────────────────

/// Scenario `check-predict`: an injected mount that loses 25 GB every four
/// seconds gives the daemon a red horizon of a minute or two; `check
/// --predict 30` against the live daemon exits 1 with that forecast, and
/// `sbh status --json` carries the per-mount rates. Once the daemon is
/// gone and its state file has aged past the staleness threshold, the same
/// check exits 0 and reports the forecast as unknown instead of reusing
/// the stale number.
#[test]
#[allow(clippy::too_many_lines)]
fn check_predict_reads_the_daemon_forecast_and_refuses_stale_state() {
    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 4096);
    let fixture_mount = dir.path().to_path_buf();
    // 1 TB volume: 50% free, falling 0.8% every 4 s (2 GB/s) from t=4 s
    // down to 5.2% (below the 6% red) at t=224 s, then holding there. The
    // fall must outlast the 150 s wait below: once the mount is past red there
    // is no horizon left to publish, and under a loaded e2e run the old
    // series (red at ~70 s) passed red before the daemon's forecast had warmed
    // up (bd-zvmn).
    let series: Vec<(u64, u64)> = (1..=56)
        .map(|i| (i * 4, 500_000_000_000u64.saturating_sub(i * 8_000_000_000)))
        .collect();
    let (root, root_total, root_free, root_ro) = quiet_root_mount();
    let table = table_of(&[
        mount_entry(
            &fixture_mount,
            1_000_000_000_000,
            500_000_000_000,
            false,
            &series,
        ),
        mount_entry(root, root_total, root_free, root_ro, &[]),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root],
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let mount_key = fixture_mount.to_string_lossy().into_owned();
    let state = run
        .wait_for_state(
            "a red horizon in the rates",
            Duration::from_secs(150),
            |state| {
                state["rates"][&mount_key]["seconds_to_red"]
                    .as_f64()
                    .is_some()
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let horizon = state["rates"][&mount_key]["seconds_to_red"]
        .as_f64()
        .unwrap();
    let _ = writeln!(std::io::stderr(), "daemon forecast: red in {horizon:.0} s");
    assert!(horizon < 30.0 * 60.0, "{horizon}");

    let check = |args: &[&str]| {
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&run.config_path)
            .args(args)
            .env("SBH_TEST_MODE", "1")
            .env_remove("XPC_SERVICE_NAME")
            .env("SBH_TEST_FS_STATS", &table)
            .env("SBH_OUTPUT_FORMAT", "human")
            .output()
            .expect("run sbh check")
    };
    let path = fixture_mount.to_string_lossy().into_owned();
    let json = check(&["--json", "check", "--predict", "30", &path]);
    let payload: Value = serde_json::from_str(String::from_utf8_lossy(&json.stdout).trim())
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&json.stdout)));
    assert_eq!(json.status.code(), Some(1), "{payload}");
    assert_eq!(payload["status"], "warning", "{payload}");
    assert!(payload["seconds_to_red"].as_f64().is_some(), "{payload}");
    assert!(
        payload["forecast"]["confidence"].as_f64().is_some(),
        "{payload}"
    );
    assert_eq!(payload["exit_code"], 1);
    let human = check(&["check", "--predict", "30", &path]);
    assert_eq!(human.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&human.stdout).contains("predicted red in"),
        "{}",
        String::from_utf8_lossy(&human.stdout)
    );

    let status = check(&["--json", "status"]);
    let status_payload: Value =
        serde_json::from_str(String::from_utf8_lossy(&status.stdout).trim()).unwrap();
    let rates = &status_payload["rates"][&mount_key];
    assert!(
        rates["bytes_per_sec"].as_f64().is_some(),
        "{status_payload}"
    );
    assert!(rates["warming"].as_bool().is_some(), "{status_payload}");

    // Dead daemon, aged state: no forecast, no number, exit 0.
    assert!(run.stop().success());
    let state_path = dir.path().join("data/state.json");
    let old = SystemTime::now() - Duration::from_secs(600);
    filetime::set_file_mtime(&state_path, filetime::FileTime::from_system_time(old)).unwrap();
    let stale_check = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(dir.path().join("config.toml"))
        .args(["--json", "check", "--predict", "30", &path])
        .env("SBH_TEST_MODE", "1")
        .env_remove("XPC_SERVICE_NAME")
        .env("SBH_TEST_FS_STATS", &table)
        .output()
        .expect("run sbh check");
    let stale_payload: Value =
        serde_json::from_str(String::from_utf8_lossy(&stale_check.stdout).trim()).unwrap();
    assert_eq!(stale_check.status.code(), Some(0), "{stale_payload}");
    assert!(
        stale_payload["forecast"]
            .as_str()
            .is_some_and(|s| s.contains("stale")),
        "{stale_payload}"
    );
}

/// bd-8aeq: a configured root whose only `Delete` verdict is `unclear` must
/// not keep the daemon busy at Orange. Before the fix the scanner re-dispatched
/// the held-back record on every tick (574 zero-duration replay passes in five
/// minutes on the operator workstation) because the executor's certainty gate
/// was the only one and a replay counted as reclaim progress. Now the scanner
/// holds it, the pass is unproductive, and the empty-pass cooldown backs off.
/// A fixture base outside every temp root: inside one every recognized
/// artifact is `definite` by rule. The project's `target` is neither temp nor
/// source, unless the build itself runs from a temp root (a scratch worktree, a
/// remote worker), in which case the user cache directory stands in. Never the
/// `CARGO_TARGET_DIR` of this run: the cargo that started the tests names it, so
/// sbh keeps everything below it.
fn non_temp_scratch_base() -> PathBuf {
    [
        Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target")),
        std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(".cache").join("sbh-test-scratch")),
    ]
    .into_iter()
    .flatten()
    .find(|base| !storage_ballast_helper::scanner::scoring::is_volatile_temp_path(base))
    .expect("a scratch base outside every temp root")
}

#[test]
fn orange_pressure_with_only_unclear_candidates_backs_off_instead_of_replaying() {
    let scratch_base = non_temp_scratch_base();
    fs::create_dir_all(&scratch_base).unwrap();
    let dir = tempfile::tempdir_in(&scratch_base).unwrap();
    let root = dir.path().join("root");
    // `node_modules` beside a package manifest is an opaque candidate whose
    // certainty is `unclear` outside a temp root (no structural marker can
    // prove it); the Orange cell dispatches `likely` or better.
    let project = root.join("proj");
    let module = project.join("node_modules").join("left-pad");
    fs::create_dir_all(&module).unwrap();
    fs::create_dir(project.join("node_modules/.bin")).unwrap();
    fs::write(project.join("package.json"), "{\"name\":\"proj\"}\n").unwrap();
    fs::write(module.join("index.js"), vec![b'/'; 2 * 1024 * 1024]).unwrap();
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 110_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![root],
        min_file_age_minutes: 0,
        min_rescan_interval_secs: 5,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    run.wait_until("the first scan pass", Duration::from_secs(45), |run| {
        !run.events_of("scan_complete").is_empty()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let observed = Duration::from_secs(30);
    std::thread::sleep(observed);

    let passes = run.events_of("scan_complete").len();
    let stderr = run.stderr();
    assert!(
        run.deleted_paths().is_empty(),
        "nothing is deletable at Orange: {stderr}"
    );
    assert_eq!(
        run.stderr_count("policy engine approved"),
        0,
        "the executor never saw the unclear candidate: {stderr}"
    );
    assert!(
        run.stderr_count("held below likely") >= 1,
        "the scanner backs off with the held count in the line: {stderr}"
    );
    // Base cooldown 5 s doubling per empty pass: 0, 5, 15, 35 s. Leave room
    // for a maintenance or priority pass; the hot loop produced ~60 in 30 s.
    assert!(
        passes <= 6,
        "{passes} scan passes in {observed:?} is the replay hot loop: {stderr}"
    );
    assert!(module.join("index.js").exists());
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// bd-8aeq, second half: a pass that dispatches candidates the executor then
/// does not remove (dry-run here; observe mode and dampened or failed batches
/// behave the same) is not progress either. The post-fix capture on the
/// operator workstation showed a dry-run daemon re-dispatching the same
/// definite target every tick, 127 passes in five minutes. The scanner now
/// confirms a dispatching pass against the executor's reclaim counter and
/// paces an unconfirmed one like an empty pass.
#[test]
fn dry_run_orange_pressure_backs_off_after_the_first_dispatch() {
    if !common::sees_every_process() {
        return;
    }
    let scratch_base = non_temp_scratch_base();
    fs::create_dir_all(&scratch_base).unwrap();
    let dir = tempfile::tempdir_in(&scratch_base).unwrap();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 64 * 1024);
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 110_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root.clone()],
        min_file_age_minutes: 0,
        min_rescan_interval_secs: 5,
        dry_run: true,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    run.wait_until("the first dry-run batch", Duration::from_secs(45), |run| {
        run.stderr_count("dry-run would_delete=") >= 1
    })
    .unwrap_or_else(|e| panic!("{e}"));
    // Count only the passes after the first dispatch (#36): on a loaded host
    // the empty passes before it vary and say nothing about the pacing.
    let passes_before = run.events_of("scan_complete").len();
    let observed = Duration::from_secs(30);
    std::thread::sleep(observed);

    let passes = run.events_of("scan_complete").len() - passes_before;
    let stderr = run.stderr();
    assert!(
        run.deleted_paths().is_empty(),
        "dry-run removes nothing: {stderr}"
    );
    assert!(fixtures.stale_target.exists());
    // Each dispatch that reclaimed nothing grows the streak, even though the
    // pass that notices it dispatches again (#36: it stayed at 1).
    assert!(
        stderr.contains("pacing it as an empty pass (consecutive=2)"),
        "the empty-pass streak grows past one: {stderr}"
    );
    // Base cooldown 5 s doubling per unconfirmed pass: passes about 5 and 15 s
    // after the first; a streak stuck at one rescans every 5 s.
    assert!(
        passes <= 3,
        "{passes} scan passes in {observed:?} after the first dispatch: dry-run dispatches still count as progress: {stderr}"
    );
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// bd-rc-master-ajg1.7.3: the daemon writes `metrics.prom` beside
/// `state.json` with every state write, the text passes the exposition
/// rules, `sbh metrics` prints it verbatim, counters do not go backwards
/// across writes, and `[telemetry] metrics_enabled = false` leaves no file
/// behind, not even a stale one from an earlier run.
#[test]
#[allow(clippy::too_many_lines)]
fn metrics_export_is_written_with_state_and_validates() {
    use storage_ballast_helper::daemon::metrics::{metrics_file_path, validate_exposition};

    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 64 * 1024);
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 550_000_000_000, false),
        quiet_root_mount(),
    ]);
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root.clone()],
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let metrics_path = metrics_file_path(&run.state_path());
    run.wait_until("the metrics export", Duration::from_secs(30), |_| {
        metrics_path.exists()
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let first = fs::read_to_string(&metrics_path).unwrap();
    validate_exposition(&first).unwrap_or_else(|e| panic!("{e}\n{first}"));
    assert!(first.contains("sbh_up 1\n"), "{first}");
    assert!(
        first.contains("# TYPE sbh_scans_total counter\n"),
        "{first}"
    );
    assert!(
        first.contains(&format!("version=\"{}\"", env!("CARGO_PKG_VERSION"))),
        "{first}"
    );
    let scans_before = counter_value(&first, "sbh_scans_total");

    let config_path = run.config_path.clone();
    let cli = |args: &[&str]| {
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config_path)
            .args(args)
            .env("SBH_TEST_MODE", "1")
            .env_remove("XPC_SERVICE_NAME")
            .env("SBH_TEST_FS_STATS", &table)
            .output()
            .expect("run sbh")
    };
    // A piped stdout defaults to JSON; the collector wants the text.
    let printed = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&config_path)
        .arg("metrics")
        .env("SBH_TEST_MODE", "1")
        .env_remove("XPC_SERVICE_NAME")
        .env("SBH_TEST_FS_STATS", &table)
        .env("SBH_OUTPUT_FORMAT", "human")
        .output()
        .expect("run sbh metrics");
    assert_eq!(
        printed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&printed.stderr)
    );
    let stdout = String::from_utf8_lossy(&printed.stdout);
    validate_exposition(&stdout).unwrap_or_else(|e| panic!("{e}\n{stdout}"));
    assert!(stdout.contains("sbh_up 1\n"), "{stdout}");

    // A forced scan plus a status request (which forces a state write)
    // rewrite the export; the scan counter must not go backwards.
    assert_eq!(cli(&["daemon", "scan-now"]).status.code(), Some(0));
    run.wait_until("the forced scan", Duration::from_secs(30), |run| {
        run.events_of("scan_complete")
            .iter()
            .any(|event| scan_reason(event) == Some("forced"))
    })
    .unwrap_or_else(|e| panic!("{e}"));
    // The main loop books the completed scan on a later tick than the
    // scanner logs it, so keep forcing state writes until the counter shows.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut second = String::new();
    let mut scans_after = 0.0;
    while Instant::now() < deadline {
        assert_eq!(cli(&["--json", "status"]).status.code(), Some(0));
        second = fs::read_to_string(&metrics_path).unwrap();
        validate_exposition(&second).unwrap_or_else(|e| panic!("{e}\n{second}"));
        scans_after = counter_value(&second, "sbh_scans_total");
        if scans_after >= 1.0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        scans_after >= scans_before,
        "counters are monotonic: {scans_before} -> {scans_after}"
    );
    assert!(scans_after >= 1.0, "{second}");
    let first_started = run
        .state()
        .and_then(|state| state["started_at"].as_str().map(str::to_string))
        .expect("the first daemon wrote a state file");
    let status = run.stop();
    assert!(status.success(), "{status}");

    // Disabled: a stale export from the run above must not survive startup.
    assert!(
        metrics_path.exists(),
        "the stopped daemon leaves its last export"
    );
    let disabled = ScenarioConfig {
        root_paths: vec![fixtures.root],
        metrics_enabled: false,
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &disabled, Some(&table));
    // The old state file is still there, so wait for the new daemon's own
    // write (a different start time) before judging the export.
    run.wait_until(
        "a state write by the new daemon",
        Duration::from_secs(30),
        |run| {
            run.state()
                .is_some_and(|state| state["started_at"].as_str() != Some(first_started.as_str()))
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        !metrics_path.exists(),
        "metrics_enabled = false removes the stale export and writes none; config:\n{}\nstderr:\n{}",
        fs::read_to_string(&run.config_path).unwrap_or_default(),
        run.stderr()
    );
    let status = run.stop();
    assert!(status.success(), "{status}");
}

/// The value of an unlabelled sample in an exposition text.
fn counter_value(text: &str, name: &str) -> f64 {
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or_else(|| panic!("no sample {name} in\n{text}"))
}

/// bd-rc-master-ajg1.4.9: the control socket answers `ping` with the
/// daemon's identity, refuses a wrong token, queues a forced scan, moves
/// the policy mode and persists it, makes `status --json` report
/// `source = "socket"`, and stops the daemon cleanly with the socket gone.
#[test]
#[allow(clippy::too_many_lines)]
fn control_socket_serves_ping_scan_now_policy_and_shutdown() {
    use storage_ballast_helper::daemon::control::{control_socket_path, read_endpoint, request};
    use storage_ballast_helper::daemon::self_monitor::{DaemonLockProbe, probe_daemon_lock};

    let dir = scratch();
    let fixtures = Fixtures::build(dir.path(), Duration::from_hours(5), 64 * 1024);
    let fixture_mount = dir.path().to_path_buf();
    let table = injected_table(&[
        (&fixture_mount, 1_000_000_000_000, 550_000_000_000, false),
        quiet_root_mount(),
    ]);
    let watched = fixtures.root.to_string_lossy().into_owned();
    let scenario = ScenarioConfig {
        root_paths: vec![fixtures.root],
        ..ScenarioConfig::default()
    };
    let mut run = DaemonRun::spawn(dir.path(), &scenario, Some(&table));
    let state_path = run.state_path();
    run.wait_until("the control socket", Duration::from_secs(30), |_| {
        read_endpoint(&state_path).is_some_and(|endpoint| endpoint.socket.exists())
    })
    .unwrap_or_else(|e| panic!("{e}"));
    let endpoint = read_endpoint(&state_path).expect("daemon.lock carries the control endpoint");
    let socket = endpoint.socket.clone();
    let token = endpoint.token;
    assert_eq!(token.len(), 32, "{token}");
    assert_eq!(
        socket,
        control_socket_path(&state_path),
        "a short data directory binds the sibling path"
    );

    // ping: identity and a latency print (the design target is 50 ms on an
    // idle host; the gate is loose because CI hosts are not idle).
    let started = Instant::now();
    let ping = request(&socket, &token, "ping", &json!({})).unwrap();
    let latency = started.elapsed();
    assert!(ping.ok, "{ping:?}");
    assert_eq!(ping.result["version"], env!("CARGO_PKG_VERSION"));
    assert!(ping.result["pid"].as_u64().is_some_and(|pid| pid > 0));
    assert!(ping.result["policy_mode"].is_string(), "{ping:?}");
    assert!(
        latency < Duration::from_millis(500),
        "ping took {latency:?}"
    );
    let _ = writeln!(
        std::io::stderr(),
        "control socket ping latency: {latency:?}"
    );

    let refused = request(&socket, "not-the-token", "shutdown", &json!({})).unwrap();
    assert!(!refused.ok);
    assert_eq!(refused.error.as_ref().unwrap().code, "unauthorized");
    let unknown = request(&socket, &token, "explain", &json!({"id": "000000000000"})).unwrap();
    assert_eq!(
        unknown.error.as_ref().unwrap().code,
        "not_found",
        "{unknown:?}"
    );

    let config_path = run.config_path.clone();
    let cli = |args: &[&str]| {
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config_path)
            .args(args)
            .env("SBH_TEST_MODE", "1")
            .env_remove("XPC_SERVICE_NAME")
            .env("SBH_TEST_FS_STATS", &table)
            .output()
            .expect("run sbh")
    };
    let payload_of = |output: &std::process::Output| -> Value {
        serde_json::from_str(String::from_utf8_lossy(&output.stdout).trim())
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stdout)))
    };

    let ping_cli = cli(&["--json", "daemon", "ping"]);
    let payload = payload_of(&ping_cli);
    assert_eq!(ping_cli.status.code(), Some(0), "{payload}");
    assert_eq!(payload["ok"], true, "{payload}");
    assert_eq!(payload["result"]["version"], env!("CARGO_PKG_VERSION"));

    // scan-now: the next tick runs a forced scan.
    let before = run.events_of("scan_complete").len();
    let scan = cli(&["--json", "daemon", "scan-now"]);
    assert_eq!(
        scan.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    run.wait_until("the forced scan", Duration::from_secs(30), |run| {
        run.events_of("scan_complete")
            .iter()
            .skip(before)
            .any(|event| scan_reason(event) == Some("forced"))
    })
    .unwrap_or_else(|e| panic!("{e}"));

    // policy: status, then a persisted transition and back.
    let status = payload_of(&cli(&["--json", "policy", "status"]));
    let mode = status["result"]["mode"].as_str().unwrap().to_string();
    assert!(
        ["observe", "canary", "enforce"].contains(&mode.as_str()),
        "{status}"
    );
    let (step, back) = if mode == "enforce" {
        ("demote", "promote")
    } else {
        ("promote", "demote")
    };
    let moved = payload_of(&cli(&["--json", "policy", step]));
    assert_eq!(moved["ok"], true, "{moved}");
    assert_eq!(moved["result"]["changed"], true, "{moved}");
    let new_mode = moved["result"]["mode"].as_str().unwrap().to_string();
    assert_ne!(new_mode, mode, "{moved}");
    let config_text = fs::read_to_string(&config_path).unwrap();
    assert!(
        config_text.contains(&format!("initial_mode = \"{new_mode}\"")),
        "the mode is persisted: {config_text}"
    );
    assert!(
        moved["result"]["backup"]
            .as_str()
            .is_some_and(|backup| Path::new(backup).exists()),
        "a backup of the config precedes the rewrite: {moved}"
    );
    let restored = payload_of(&cli(&["--json", "policy", back]));
    assert_eq!(restored["result"]["mode"], mode, "{restored}");

    // status --json prefers the socket and says so.
    let status_cli = payload_of(&cli(&["--json", "status"]));
    assert_eq!(status_cli["source"], "socket", "{status_cli}");
    assert_eq!(status_cli["daemon_running"], true, "{status_cli}");

    // Whether catalog cleanup runs on a disk is for this daemon to say. The
    // configuration that asks it watches another folder and cannot know. The
    // daemon's own catalog cleanup stays off: the caches here are real ones.
    {
        let asking = config_path.with_file_name("asking.toml");
        let mut text = config_text;
        for (own, other) in [
            (watched.as_str(), "/sbh-watches-nothing"),
            (
                "catalog_roots_on_pressured_device = false",
                "catalog_roots_on_pressured_device = true",
            ),
        ] {
            assert!(text.contains(own), "{own}: {text}");
            text = text.replace(own, other);
        }
        fs::write(&asking, text).unwrap();
        let home = dir.path().canonicalize().unwrap().join("home");
        let cache = home.join(".cache/some-tool");
        fs::create_dir_all(&cache).unwrap();
        let expected = "not run here, since the daemon has a scan root on this disk";
        let mut last = Value::Null;
        run.wait_until("the daemon's answer", Duration::from_secs(60), |_| {
            let output = Command::new(common::sbh_bin_path())
                .arg("--config")
                .arg(&asking)
                .args(["--json", "explain", "--why-not"])
                .arg(&cache)
                .env("HOME", &home)
                .env("SBH_TEST_MODE", "1")
                .env_remove("XPC_SERVICE_NAME")
                .env("SBH_TEST_FS_STATS", &table)
                .output()
                .expect("run sbh");
            last = payload_of(&output)["catalog"].take();
            last.as_str()
                .is_some_and(|catalog| catalog.ends_with(expected))
        })
        .unwrap_or_else(|e| panic!("{e}: {last}"));
    }

    // shutdown: the daemon exits 0 by itself and unlinks the socket.
    let halt = cli(&["--json", "daemon", "shutdown"]);
    assert_eq!(
        halt.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&halt.stderr)
    );
    // `wait_until` treats an exited daemon as a failure; here the exit is
    // the point, so poll the socket and the lock directly.
    let deadline = Instant::now() + Duration::from_secs(20);
    while socket.exists() || !matches!(probe_daemon_lock(&state_path), DaemonLockProbe::Free) {
        assert!(
            Instant::now() < deadline,
            "the daemon did not stop within 20 s: {}",
            run.stderr()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let status = run.stop();
    assert!(status.success(), "{status}");

    let gone = cli(&["--json", "daemon", "ping"]);
    assert_ne!(gone.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&gone.stderr).contains("no running daemon"),
        "{}",
        String::from_utf8_lossy(&gone.stderr)
    );
}
