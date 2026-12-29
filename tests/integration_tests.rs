//! Integration tests: CLI smoke tests, full-pipeline scenarios, and
//! decision-plane e2e scenarios (bd-izu.7).

mod common;

use std::borrow::Cow;
use std::collections::HashSet;
#[cfg(target_os = "macos")]
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use proptest::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use storage_ballast_helper::ballast::manager::BallastManager;
use storage_ballast_helper::cli::{
    HostSpecifier, OfflineBundleArtifact, OfflineBundleManifest, RELEASE_REPOSITORY,
    ReleaseChannel, resolve_updater_artifact_contract,
};
use storage_ballast_helper::core::config::{BallastConfig, Config, ScoringConfig};
use storage_ballast_helper::core::hex_lower;
use storage_ballast_helper::daemon::notifications::{NotificationEvent, NotificationManager};
use storage_ballast_helper::daemon::policy::{
    ActiveMode, FallbackReason, PolicyConfig, PolicyEngine,
};
use storage_ballast_helper::monitor::ewma::DiskRateEstimator;
use storage_ballast_helper::monitor::guardrails::{
    AdaptiveGuard, CalibrationObservation, GuardDiagnostics, GuardStatus,
};
use storage_ballast_helper::monitor::pid::{
    PidConfig, PidPressureController, PressureLevel, PressureReading,
};
use storage_ballast_helper::monitor::predictive::{PredictiveActionPolicy, PredictiveConfig};
#[cfg(target_os = "macos")]
use storage_ballast_helper::platform::pal::Platform;
use storage_ballast_helper::platform::sacred_catalog::cross_platform_sacred_paths;
use storage_ballast_helper::platform::types::{SacredPath, SacredPathKind, SacredPathSource};
use storage_ballast_helper::scanner::decision_record::{
    DecisionRecordBuilder, ExplainLevel, PolicyMode, format_explain,
};
use storage_ballast_helper::scanner::deletion::{DeletionConfig, DeletionExecutor};
use storage_ballast_helper::scanner::patterns::{
    ArtifactCategory, ArtifactClassification, ArtifactPatternRegistry, StructuralSignals,
};
use storage_ballast_helper::scanner::protection::{
    ProtectionRegistry, SacredOverlapKind, find_sacred_overlaps,
};
use storage_ballast_helper::scanner::scoring::{
    ActiveReferenceSummary, CandidacyScore, CandidateInput, DecisionAction, DecisionOutcome,
    EvidenceLedger, EvidenceTerm, ScoreFactors, ScoringEngine,
};
use storage_ballast_helper::scanner::walker::{DirectoryWalker, WalkerConfig};

#[cfg(target_os = "macos")]
const MACOS_LIVE_CAPACITY_TOLERANCE_BYTES: u64 = 512 * 1_048_576;
#[cfg(target_os = "macos")]
const MACOS_LIVE_AVAILABLE_CAPACITY_TOLERANCE_RATIO: u64 = 400;

#[cfg(target_os = "macos")]
static MACOS_APFS_CAPACITY_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn help_command_prints_usage() {
    // This case checks the literal plain-text help contract. A worker's
    // inherited color policy must not insert ANSI spans inside the banner.
    let result = common::run_cli_case_with_env(
        "help_command_prints_usage",
        &["--help"],
        &[("NO_COLOR", "1")],
    );
    assert!(
        result.status.success(),
        "expected success; log: {}",
        result.log_path.display()
    );
    assert!(
        result.stdout.contains("Usage: sbh [OPTIONS] <COMMAND>"),
        "missing help banner; log: {}",
        result.log_path.display()
    );
    assert!(
        !result.stdout.contains('\u{1b}'),
        "NO_COLOR help must omit ANSI escapes; log: {}",
        result.log_path.display()
    );
}

#[test]
fn version_command_prints_version() {
    let result = common::run_cli_case("version_command_prints_version", &["--version"]);
    assert!(
        result.status.success(),
        "expected success; log: {}",
        result.log_path.display()
    );
    assert!(
        result.stdout.contains("storage_ballast_helper")
            || result.stdout.contains("sbh")
            || result.stderr.contains("storage_ballast_helper"),
        "missing version output; log: {}",
        result.log_path.display()
    );
}

#[test]
fn subcommand_help_flags_work() {
    // Verify that each subcommand accepts --help without crashing.
    let subcommands = [
        "install",
        "uninstall",
        "status",
        "stats",
        "scan",
        "clean",
        "ballast",
        "config",
        "daemon",
        "emergency",
        "protect",
        "unprotect",
        "lease",
        "tune",
        "check",
        "blame",
        "dashboard",
    ];

    for subcmd in subcommands {
        let case_name = format!("subcommand_{subcmd}_help");
        let result = common::run_cli_case(&case_name, &[subcmd, "--help"]);
        assert!(
            result.status.success(),
            "subcommand '{subcmd} --help' failed; log: {}",
            result.log_path.display()
        );
        assert!(
            result.stdout.contains("Usage") || result.stdout.contains("usage"),
            "subcommand '{subcmd} --help' missing usage info; log: {}",
            result.log_path.display()
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn check_predict_keeps_collapsed_bounds_conservative_without_claiming_zero_runway() {
    use storage_ballast_helper::core::config::PathsConfig;
    use storage_ballast_helper::scanner::walker::identity_for_path;

    const TOTAL_BYTES: u64 = 100_000_000_000;
    let fixture = tempfile::tempdir().unwrap();
    let mount = fs::canonicalize(fixture.path()).unwrap();
    let mount_key = mount.to_string_lossy().into_owned();
    let identity = identity_for_path(&mount, true).unwrap();
    let observation = || {
        serde_json::json!({
            "device_id": identity.device_id,
            "mount_inode": identity.inode,
            "total_bytes": TOTAL_BYTES,
            "observed_at_unix_ms": chrono::Utc::now().timestamp_millis() - 250,
        })
    };
    let config = Config::with_paths(PathsConfig {
        config_file: mount.join("config.toml"),
        ballast_dir: mount.join("ballast"),
        state_file: mount.join("state.json"),
        sqlite_db: mount.join("activity.sqlite3"),
        jsonl_log: mount.join("activity.jsonl"),
    });
    fs::write(&config.paths.config_file, toml::to_string(&config).unwrap()).unwrap();
    let table = serde_json::json!({
        "mounts": [{
            "path": &mount,
            "fs_type": "ext4",
            "total": TOTAL_BYTES,
            "free": 80_000_000_000_u64,
        }],
    })
    .to_string();
    let run = |json: bool| {
        let mut command = Command::new(common::sbh_bin_path());
        command
            .arg("--config")
            .arg(&config.paths.config_file)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", &table)
            .env("SBH_OUTPUT_FORMAT", "human");
        if json {
            command.arg("--json");
        }
        command
            .args(["check", "--predict", "30", "--target-free", "0"])
            .arg(&mount)
            .output()
            .unwrap()
    };
    for (point, lower, reported, unknown) in [
        (5182.0, 0.0, Some(0.0), true),
        (5182.0, 0.0, None, true),
        (5182.0, 1.0, Some(1.0), true),
        (5182.0, 1.0, None, true),
        (5182.0, 60.0, Some(60.0), false),
        (30.0, 30.0, Some(30.0), false),
        (0.0, 0.0, Some(0.0), false),
    ] {
        let rate = serde_json::json!({
            "observation": observation(),
            "bytes_per_sec": 1_538_757.0,
            "confidence": 0.71,
            "seconds_to_red": reported,
            "seconds_to_full": null,
            "forecast": {
                "tte_point_s": point,
                "tte_lo_s": lower,
                "coverage_empirical": 0.277,
            },
        });
        let rates = serde_json::Map::from_iter([(mount_key.clone(), rate)]);
        fs::write(
            &config.paths.state_file,
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 2, "last_updated": chrono::Utc::now().to_rfc3339(), "rates": rates
            }))
            .unwrap(),
        )
        .unwrap();

        let json = run(true);
        let payload: Value = serde_json::from_slice(&json.stdout).unwrap_or_else(|error| {
            panic!(
                "{error}: stdout={} stderr={}",
                String::from_utf8_lossy(&json.stdout),
                String::from_utf8_lossy(&json.stderr),
            )
        });
        assert_eq!(json.status.code(), Some(1), "{payload}");
        assert_eq!(payload["status"], "warning", "{payload}");
        assert_eq!(payload["runway_unknown"], unknown, "{payload}");
        assert_eq!(payload["forecast"]["runway_unknown"], unknown, "{payload}");
        let forecast = &payload["forecast"];
        let age = forecast["sample_age_seconds"].as_f64().unwrap();
        assert!(age >= 0.25, "{payload}");
        let lower = (lower - age).max(0.0);
        let point = (point - age).max(0.0);
        let eta = (!unknown).then_some(lower);
        for (actual, expected) in [
            (&payload["seconds_to_red_lower_bound"], Some(lower)),
            (&forecast["seconds_to_red_point"], Some(point)),
            (&forecast["seconds_to_red_lo"], Some(lower)),
            (&forecast["seconds_to_red"], eta),
            (&payload["seconds_to_red"], eta),
            (&payload["minutes_until_red"], eta.map(|s| s / 60.0)),
        ] {
            if let Some(seconds) = expected {
                assert!(
                    (actual.as_f64().unwrap() - seconds).abs() < 1e-8,
                    "{actual} differs from {seconds}: {payload}",
                );
            } else {
                assert!(actual.is_null(), "{payload}");
            }
        }

        let human = run(false);
        let stdout = String::from_utf8_lossy(&human.stdout);
        assert_eq!(human.status.code(), Some(1), "{stdout}");
        if unknown {
            assert!(stdout.contains("red runway unknown"), "{stdout}");
            assert!(!stdout.contains("predicted red in 0s"), "{stdout}");
            assert!(
                String::from_utf8_lossy(&human.stderr)
                    .contains("cannot establish the requested headroom window"),
            );
        } else {
            assert!(stdout.contains("predicted red in"), "{stdout}");
        }
    }

    // Atomic shutdown republishes the last forecast and controller levels.
    // Copying an old publication also makes its filesystem mtime look new.
    // Neither can gate a build that has ample live capacity.
    for (updated, stopped) in [
        (chrono::Utc::now(), Some(chrono::Utc::now())),
        (chrono::Utc::now() - chrono::Duration::hours(1), None),
    ] {
        let publication = serde_json::json!({
            "schema_version": 2,
            "last_updated": updated.to_rfc3339(),
            "stopped_at": stopped.map(|time| time.to_rfc3339()),
            "mount_controllers": [{
                "mount": mount_key, "state": "observe_only", "surface": "none",
                "level": "critical", "urgency": 1.0, "reclaim_capability": "none"
            }],
            "rates": { (mount_key.clone()): {
                "observation": observation(),
                "bytes_per_sec": 1_000.0, "confidence": 1.0, "seconds_to_red": 1.0
            } }
        });
        fs::write(
            &config.paths.state_file,
            serde_json::to_vec(&publication).unwrap(),
        )
        .unwrap();
        let output = run(true);
        let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(0), "{payload}");
        assert_eq!(payload["status"], "ok", "{payload}");
        assert!(payload["unprotected"].is_null(), "{payload}");
        assert!(
            payload["forecast"].as_str().unwrap().contains("unknown"),
            "{payload}"
        );
    }

    // An active legacy daemon can publish a fresh heartbeat without the
    // native observation needed to bind its rate to this filesystem.
    let legacy = serde_json::json!({
        "schema_version": 2,
        "last_updated": chrono::Utc::now().to_rfc3339(),
        "rates": { (mount_key): {
            "bytes_per_sec": 1_000.0, "confidence": 1.0, "seconds_to_red": 1.0
        } }
    });
    fs::write(
        &config.paths.state_file,
        serde_json::to_vec(&legacy).unwrap(),
    )
    .unwrap();
    let output = run(true);
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{payload}");
    assert_eq!(payload["status"], "ok", "{payload}");
    assert_eq!(
        payload["forecast"], "unknown (daemon rate lacks mount evidence)",
        "{payload}",
    );
}

/// bd-2k81: the daemon's unprotected-pressure verdict binds to the checked
/// mount only through its current rate for that mount. Without one it is
/// reported as unverified, with why, never as null, and it is not the exit-1
/// unprotected condition; bound to a current rate it still fails the check.
#[test]
#[allow(clippy::too_many_lines)]
fn check_reports_an_unbound_unprotected_verdict_as_unverified() {
    use storage_ballast_helper::core::config::PathsConfig;
    use storage_ballast_helper::daemon::self_monitor::DaemonLock;
    use storage_ballast_helper::scanner::walker::identity_for_path;

    const TOTAL_BYTES: u64 = 100_000_000_000;
    let fixture = tempfile::tempdir().unwrap();
    let mount = fs::canonicalize(fixture.path()).unwrap();
    let mount_key = mount.to_string_lossy().into_owned();
    let identity = identity_for_path(&mount, true).unwrap();
    let observation = |age: chrono::Duration| {
        serde_json::json!({
            "device_id": identity.device_id,
            "mount_inode": identity.inode,
            "total_bytes": TOTAL_BYTES,
            "observed_at_unix_ms": (chrono::Utc::now() - age).timestamp_millis(),
        })
    };
    let config = Config::with_paths(PathsConfig {
        config_file: mount.join("config.toml"),
        ballast_dir: mount.join("ballast"),
        state_file: mount.join("state.json"),
        sqlite_db: mount.join("activity.sqlite3"),
        jsonl_log: mount.join("activity.jsonl"),
    });
    fs::write(&config.paths.config_file, toml::to_string(&config).unwrap()).unwrap();
    let table = serde_json::json!({
        "mounts": [{
            "path": &mount,
            "fs_type": "ext4",
            "total": TOTAL_BYTES,
            "free": 80_000_000_000_u64,
        }],
    })
    .to_string();
    // A live daemon: this process holds the lock and publishes as its pid.
    let _lock = DaemonLock::acquire(&config.paths.state_file).unwrap();
    let publish = |rates: Value| {
        fs::write(
            &config.paths.state_file,
            serde_json::to_vec(&serde_json::json!({
                "schema_version": 2,
                "last_updated": chrono::Utc::now().to_rfc3339(),
                "pid": std::process::id(),
                "mount_controllers": [{
                    "mount": &mount_key, "state": "observe_only",
                    "idle_reason": "no_root_path_on_device", "surface": "none",
                    "level": "orange", "urgency": 0.9, "reclaim_capability": "none"
                }],
                "rates": rates,
            }))
            .unwrap(),
        )
        .unwrap();
    };
    let run = |json: bool| {
        let mut command = Command::new(common::sbh_bin_path());
        command
            .arg("--config")
            .arg(&config.paths.config_file)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", &table)
            .env("SBH_OUTPUT_FORMAT", "human");
        if json {
            command.arg("--json");
        }
        command
            .args(["check", "--target-free", "0"])
            .arg(&mount)
            .output()
            .unwrap()
    };
    let rate = |observation: Option<Value>| {
        let mut rate = serde_json::json!({ "bytes_per_sec": 0.0, "confidence": 1.0 });
        if let Some(observation) = observation {
            rate["observation"] = observation;
        }
        serde_json::json!({ (mount_key.clone()): rate })
    };

    for (rates, why) in [
        (serde_json::json!({}), "daemon has no rate for this mount"),
        (rate(None), "daemon rate lacks mount evidence"),
        (
            rate(Some(observation(chrono::Duration::hours(1)))),
            "filesystem observation expired or target mount changed",
        ),
    ] {
        publish(rates);
        let output = run(true);
        let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(0), "{payload}");
        assert_eq!(payload["status"], "ok", "{payload}");
        let unprotected = &payload["unprotected"];
        assert_eq!(unprotected["reason"], "unprotected_pressure", "{payload}");
        assert_eq!(unprotected["level"], "orange", "{payload}");
        assert_eq!(unprotected["reclaim_capability"], "none", "{payload}");
        assert_eq!(unprotected["verified"], false, "{payload}");
        assert_eq!(unprotected["why_unverified"], why, "{payload}");

        let human = run(false);
        let stderr = String::from_utf8_lossy(&human.stderr);
        assert_eq!(human.status.code(), Some(0), "{stderr}");
        assert!(stderr.contains(why), "{stderr}");
        assert!(stderr.contains("not treated as unprotected"), "{stderr}");
    }

    // Bound to a current rate, the same verdict is the exit-1 condition.
    publish(rate(Some(observation(chrono::Duration::milliseconds(250)))));
    let output = run(true);
    let payload: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{payload}");
    assert_eq!(payload["status"], "unprotected", "{payload}");
    assert_eq!(payload["unprotected"]["verified"], true, "{payload}");
    assert!(
        payload["unprotected"]["why_unverified"].is_null(),
        "{payload}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deleted_open_blame_finds_anonymous_allocations_without_daemon_config() {
    use std::io::Write as _;
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};

    let fixture = tempfile::tempdir().unwrap();
    let mut held = tempfile::tempfile_in(fixture.path()).unwrap();
    held.write_all(&[0x5a; 16_384]).unwrap();
    held.sync_all().unwrap();
    let duplicate = held.try_clone().unwrap();
    let before = held.metadata().unwrap();
    assert_eq!(before.nlink(), 0);
    assert!(before.blocks() > 0);
    let missing_config = fixture.path().join("missing-config.toml");

    let result = common::run_cli_case(
        "deleted_open_blame_finds_anonymous_allocations_without_daemon_config",
        &[
            "--config",
            missing_config.to_str().unwrap(),
            "--json",
            "blame",
            "--deleted-open",
            "--top",
            "4096",
            "--timeout-secs",
            "30",
        ],
    );
    assert!(
        matches!(result.status.code(), Some(0 | 4)),
        "stdout={} stderr={}",
        result.stdout,
        result.stderr,
    );
    let report: Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(report["schema"], "sbh.deleted_open.v2");
    assert_eq!(report["read_only"], true);
    assert_eq!(report["supported"], true);
    assert_eq!(report["exit_code"], result.status.code().unwrap());
    let matching: Vec<_> = report["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|file| file["device_id"] == before.dev() && file["inode"] == before.ino())
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "one allocation despite duplicate FDs: {report}"
    );
    assert_eq!(matching[0]["allocated_bytes"], before.blocks() * 512);
    assert_eq!(matching[0]["logical_bytes"], before.len());
    let holder = matching[0]["holders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|holder| holder["pid"] == std::process::id())
        .expect("the test process still holds the unlinked file");
    assert!(holder["descriptor_count"].as_u64().unwrap() >= 2);
    assert!(
        !holder["reference_target_bytes_hex"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert!(!missing_config.exists());
    let after = duplicate.metadata().unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(after.blocks(), before.blocks());
    let mut contents = [0; 16_384];
    duplicate.read_exact_at(&mut contents, 0).unwrap();
    assert_eq!(contents, [0x5a; 16_384]);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "subprocess fixture for deleted_open_blame_finds_an_unlinked_executable"]
fn deleted_open_executable_holder() {
    use std::io::Read as _;

    let Some(ready) = std::env::var_os("SBH_DELETED_EXECUTABLE_READY") else {
        return;
    };
    fs::write(ready, b"ready").unwrap();
    // The parent owns the other end of this pipe and a ChildGuard. No timer
    // can expire while a slow inspection is still observing the executable.
    let _ = std::io::stdin().read_exact(&mut [0]);
}

/// Spawn a just-copied executable. Another test thread's fork can still hold
/// the copy's write descriptor when this one execs it (ETXTBSY), so retry the
/// spawn briefly, like the protect fixture does.
#[cfg(target_os = "linux")]
fn spawn_copied_executable(command: &mut Command) -> Child {
    let mut attempts = 0;
    loop {
        match command.spawn() {
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 =>
            {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            result => return result.unwrap(),
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn deleted_open_blame_finds_an_unlinked_executable() {
    use std::os::unix::fs::MetadataExt as _;

    let fixture = tempfile::tempdir().unwrap();
    let executable = fixture.path().join("retained-executable");
    fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
    // ext4 can add a block for the file's extents when it writes the data out,
    // and the sizes below are compared exactly.
    fs::File::open(&executable).unwrap().sync_all().unwrap();
    let ready = fixture.path().join("ready");
    let mut child = ChildGuard::new(spawn_copied_executable(
        Command::new(&executable)
            .args(["--ignored", "--exact", "deleted_open_executable_holder"])
            .env("SBH_DELETED_EXECUTABLE_READY", &ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
    ));
    wait_for_file(&ready, Duration::from_secs(30), || {
        assert!(child.child.try_wait().unwrap().is_none());
    });
    let executable_reference = PathBuf::from(format!("/proc/{}/exe", child.child.id()));
    let before = fs::metadata(&executable).unwrap();
    let running = fs::metadata(&executable_reference).unwrap();
    assert_eq!((running.dev(), running.ino()), (before.dev(), before.ino()));
    assert!(before.nlink() > 0);
    assert!(before.blocks() > 0);
    let inspect = |name| {
        let result = common::run_cli_case(
            name,
            &[
                "--json",
                "blame",
                "--deleted-open",
                "--top",
                "4096",
                "--timeout-secs",
                "30",
            ],
        );
        assert!(
            matches!(result.status.code(), Some(0 | 4)),
            "stdout={} stderr={}",
            result.stdout,
            result.stderr,
        );
        serde_json::from_str::<Value>(&result.stdout).unwrap()
    };
    let linked = inspect("deleted_open_executable_before_unlink");
    assert!(
        linked["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|file| { file["device_id"] != before.dev() || file["inode"] != before.ino() })
    );
    fs::remove_file(&executable).unwrap();
    let report = inspect("deleted_open_blame_finds_an_unlinked_executable");
    assert_eq!(report["schema"], "sbh.deleted_open.v2");
    assert_eq!(report["read_only"], true);
    let matching: Vec<_> = report["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|file| file["device_id"] == before.dev() && file["inode"] == before.ino())
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "one retained executable allocation: {report}"
    );
    assert_eq!(matching[0]["allocated_bytes"], before.blocks() * 512);
    assert_eq!(matching[0]["logical_bytes"], before.len());
    let holder = matching[0]["holders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|holder| holder["pid"] == child.child.id())
        .expect("the child keeps its executable without an open descriptor");
    assert!(holder["fd"].is_null());
    assert_eq!(holder["descriptor_count"], 0);
    assert_eq!(holder["executable"], true);
    assert!(
        !holder["reference_target_bytes_hex"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    let after = fs::metadata(executable_reference).unwrap();
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert_eq!(after.nlink(), 0);
    assert_eq!(after.len(), before.len());
    assert_eq!(after.blocks(), before.blocks());
    assert!(child.child.try_wait().unwrap().is_none());
}

#[cfg(target_os = "linux")]
fn spawn_deleted_open_mapping_holder(
    data_path: &Path,
    ready_path: &Path,
    verified_path: &Path,
) -> Option<Child> {
    // Like the installer fixtures, use Python's standard library outside the
    // unsafe-free Rust crate. Calling libc directly avoids mmap.mmap's hidden
    // duplicate descriptor, which would let an FD-only collector pass.
    let result = Command::new("python3")
        .args([
            "-c",
            r"
import ctypes
import os
import sys

path, ready, verified = sys.argv[1:]
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mmap.restype = ctypes.c_void_p
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.munmap.restype = ctypes.c_int
length = os.stat(path).st_size
fd = os.open(path, os.O_RDONLY)
try:
    address = libc.mmap(None, length, 1, 2, fd, 0)  # PROT_READ, MAP_PRIVATE
    mapping_errno = ctypes.get_errno()
finally:
    os.close(fd)
if address == ctypes.c_void_p(-1).value:
    raise OSError(mapping_errno, os.strerror(mapping_errno))

def check_contents():
    assert ctypes.string_at(address, length) == b'\x5a' * length

def announce(destination, text):
    with open(destination + '.pending', 'w') as stream:
        stream.write(text)
    os.replace(destination + '.pending', destination)

try:
    check_contents()
    page_size = os.sysconf('SC_PAGE_SIZE')
    end = address + ((length + page_size - 1) // page_size) * page_size
    announce(ready, format(address, 'x') + '-' + format(end, 'x'))
    assert sys.stdin.buffer.read(1) == b'v'
    check_contents()
    announce(verified, 'unchanged')
    sys.stdin.buffer.read(1)
finally:
    assert libc.munmap(address, length) == 0
",
        ])
        .arg(data_path)
        .arg(ready_path)
        .arg(verified_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn();
    match result {
        Ok(child) => Some(child),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIP: python3 is unavailable for the native mmap-only fixture");
            None
        }
        Err(error) => panic!("spawn native mmap-only fixture: {error}"),
    }
}

#[cfg(target_os = "linux")]
fn assert_no_descriptor_for_inode(pid: u32, expected: &fs::Metadata) {
    use std::os::unix::fs::MetadataExt as _;

    for entry in fs::read_dir(format!("/proc/{pid}/fd")).unwrap() {
        match fs::metadata(entry.unwrap().path()) {
            Ok(metadata) => assert_ne!(
                (metadata.dev(), metadata.ino()),
                (expected.dev(), expected.ino()),
                "the fixture must retain this allocation through memory alone"
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("inspect fixture descriptor: {error}"),
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn cleanup_preserves_a_live_mapping_after_the_last_descriptor_closes() {
    use std::io::Write as _;
    use storage_ballast_helper::scanner::walker::identity_for_path;

    let fixture = tempfile::tempdir_in("/tmp").unwrap();
    let artifact = fixture.path().join("target");
    fs::create_dir(&artifact).unwrap();
    let data = artifact.join("build-output");
    fs::write(&data, [0x5a; 16_384]).unwrap();
    let ready = fixture.path().join("ready");
    let verified = fixture.path().join("verified");
    let Some(child) = spawn_deleted_open_mapping_holder(&data, &ready, &verified) else {
        return;
    };
    let mut child = ChildGuard::new(child);
    wait_for_file(&ready, Duration::from_secs(30), || {
        assert!(child.child.try_wait().unwrap().is_none());
    });
    assert_no_descriptor_for_inode(child.child.id(), &fs::metadata(&data).unwrap());

    let executor = DeletionExecutor::new(DeletionConfig::default(), None);
    let mut candidate = e2e_scored_candidate(DecisionAction::Delete, 0.95);
    candidate.path = artifact.clone();
    candidate.identity = Some(identity_for_path(&artifact, false).unwrap());
    let plan = executor.plan(vec![candidate]);
    let report = executor.execute(&plan, None);
    assert_eq!(report.items_deleted, 0, "{report:?}");
    // Restricted procfs can prevent a complete host scan. Both legitimate
    // outcomes preserve the file, and no unrelated skip may pass the fixture.
    assert!(
        ["file_open", "open_scan_incomplete"]
            .iter()
            .any(|reason| report.skipped_by_reason.get(*reason) == Some(&1)),
        "{report:?}"
    );
    assert!(data.is_file());
    child.child.stdin.as_mut().unwrap().write_all(b"v").unwrap();
    wait_for_file(&verified, Duration::from_secs(30), || {
        assert!(child.child.try_wait().unwrap().is_none());
    });
    assert_eq!(fs::read_to_string(verified).unwrap(), "unchanged");
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn deleted_open_blame_reports_an_unlinked_mapping_without_descriptors() {
    use std::io::Write as _;
    use std::os::unix::{ffi::OsStrExt as _, fs::MetadataExt as _};

    let fixture = tempfile::tempdir().unwrap();
    let data_path = fixture.path().join("retained-mapping");
    let ready = fixture.path().join("ready");
    let verified = fixture.path().join("verified");
    let before = {
        let mut file = fs::File::create(&data_path).unwrap();
        file.write_all(&[0x5a; 16_384]).unwrap();
        file.sync_all().unwrap();
        file.metadata().unwrap()
    };
    assert!(before.blocks() > 0);
    let Some(child) = spawn_deleted_open_mapping_holder(&data_path, &ready, &verified) else {
        return;
    };
    let mut child = ChildGuard::new(child);
    wait_for_file(&ready, Duration::from_secs(30), || {
        assert!(child.child.try_wait().unwrap().is_none());
    });
    let pid = child.child.id();
    assert_no_descriptor_for_inode(pid, &before);
    let range = fs::read_to_string(&ready).unwrap();
    let reference = PathBuf::from(format!("/proc/{pid}/map_files/{range}"));
    assert_eq!(fs::read_link(&reference).unwrap(), data_path);
    fs::remove_file(&data_path).unwrap();
    let target = fs::read_link(&reference).unwrap();
    let can_measure = match fs::metadata(&reference) {
        Ok(metadata) => {
            assert_eq!(
                (metadata.dev(), metadata.ino()),
                (before.dev(), before.ino())
            );
            assert_eq!(metadata.nlink(), 0);
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => false,
        Err(error) => panic!("inspect live mmap-only reference: {error}"),
    };
    let result = common::run_cli_case(
        "deleted_open_blame_reports_an_unlinked_mapping_without_descriptors",
        &[
            "--json",
            "blame",
            "--deleted-open",
            "--top",
            "16384",
            "--timeout-secs",
            "30",
        ],
    );
    assert!(
        matches!(result.status.code(), Some(0 | 4)),
        "stdout={} stderr={}",
        result.stdout,
        result.stderr,
    );
    let report: Value = serde_json::from_str(&result.stdout).unwrap();
    assert_eq!(report["schema"], "sbh.deleted_open.v2");
    assert_eq!(report["read_only"], true);
    assert_eq!(report["files_omitted"], 0);
    assert_eq!(report["unverified_mappings_omitted"], 0);
    let files = report["files"].as_array().unwrap();
    let matching: Vec<_> = files
        .iter()
        .filter(|file| file["device_id"] == before.dev() && file["inode"] == before.ino())
        .collect();
    let unverified: Vec<_> = report["unverified_mappings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|mapping| mapping["pid"] == pid && mapping["mapping_range"] == range)
        .collect();
    if can_measure {
        assert_eq!(matching.len(), 1, "one mmap-only allocation: {report}");
        assert_eq!(matching[0]["allocated_bytes"], before.blocks() * 512);
        assert_eq!(matching[0]["logical_bytes"], before.len());
        let holders = matching[0]["holders"].as_array().unwrap();
        assert_eq!(holders.len(), 1);
        assert_eq!(holders[0]["pid"], pid);
        assert!(holders[0]["fd"].is_null());
        assert_eq!(holders[0]["descriptor_count"], 0);
        assert!(holders[0]["mapping_count"].as_u64().unwrap() > 0);
        assert_eq!(holders[0]["executable"], false);
        assert_eq!(holders[0]["representative_mapping"], range);
        assert!(unverified.is_empty());
    } else {
        assert!(
            matching.is_empty(),
            "unverified mappings have no measured allocation"
        );
        assert_eq!(
            unverified.len(),
            1,
            "denied mapping must remain visible: {report}"
        );
        assert_eq!(unverified[0]["reason"], "mapping_inaccessible");
        assert_eq!(
            unverified[0]["target_bytes_hex"],
            hex_lower(target.as_os_str().as_bytes())
        );
        assert!(unverified[0].get("allocated_bytes").is_none());
        assert!(unverified[0].get("inode").is_none());
        assert_eq!(report["complete"], false);
        assert_eq!(result.status.code(), Some(4));
    }
    assert_eq!(
        report["observed_allocated_bytes"],
        files
            .iter()
            .map(|file| file["allocated_bytes"].as_u64().unwrap())
            .sum::<u64>(),
        "only verified files contribute to allocation totals"
    );
    child.child.stdin.as_mut().unwrap().write_all(b"v").unwrap();
    wait_for_file(&verified, Duration::from_secs(30), || {
        assert!(child.child.try_wait().unwrap().is_none());
    });
    assert_eq!(fs::read_to_string(&verified).unwrap(), "unchanged");
    assert_eq!(fs::read_link(&reference).unwrap(), target);
    assert_no_descriptor_for_inode(pid, &before);
    assert!(child.child.try_wait().unwrap().is_none());
}

#[cfg(unix)]
mod protect_cli_regressions {
    use super::{common, toml_path};
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
    use std::os::unix::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    use nix::unistd::{Gid, Uid, User, chown, getegid, geteuid};
    use serde_json::Value;
    use storage_ballast_helper::core::config::{Config, load_sacred_config};
    use storage_ballast_helper::scanner::protection::ProtectionRegistry;

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        binary: PathBuf,
        config: PathBuf,
        target: PathBuf,
        caller_uid: Uid,
        caller_gid: Gid,
    }

    fn mode(path: &Path, bits: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
    }

    fn ownership_and_mode(path: &Path) -> (u32, u32, u32) {
        let metadata = fs::metadata(path).unwrap();
        (metadata.uid(), metadata.gid(), metadata.mode())
    }

    impl Fixture {
        fn new() -> Self {
            // Drop credentials only in the child.
            let (user_id, group_id) = if geteuid().is_root() {
                User::from_name("nobody")
                    .unwrap()
                    .map_or((Uid::from_raw(65534), Gid::from_raw(65534)), |user| {
                        (user.uid, user.gid)
                    })
            } else {
                (geteuid(), getegid())
            };
            assert!(!user_id.is_root());
            let temp = tempfile::Builder::new()
                .prefix("sbh-protect-cli-")
                .tempdir_in("/tmp")
                .unwrap();
            let root = temp.path().canonicalize().unwrap();
            mode(&root, 0o755);
            let config = root.join("config/config.toml");
            let target = root.join("build");
            for directory in [&target, &root.join("home"), config.parent().unwrap()] {
                fs::create_dir(directory).unwrap();
                mode(directory, 0o755);
                if geteuid().is_root() {
                    chown(directory, Some(user_id), Some(group_id)).unwrap();
                }
            }
            fs::write(
                &config,
                format!(
                    "[scanner]\ninclude_user_temp_dir = false\nroot_paths = [\"{}\"]\nprotected_paths = []\nexcluded_paths = []\n",
                    toml_path(&target)
                ),
            )
            .unwrap();
            mode(&config, 0o644);
            let source = common::sbh_bin_path();
            let binary = root.join("sbh");
            if fs::metadata(&source).unwrap().mode() & 0o005 != 0o005
                || fs::hard_link(&source, &binary).is_err()
            {
                fs::copy(&source, &binary).unwrap();
                mode(&binary, 0o755);
            }
            Self {
                _temp: temp,
                root,
                binary,
                config,
                target,
                caller_uid: user_id,
                caller_gid: group_id,
            }
        }

        fn marker(&self) -> PathBuf {
            self.target.join(".sbh-protect")
        }

        fn sacred(&self) -> PathBuf {
            self.config.with_file_name("sacred.toml")
        }

        fn configure(&self, command: &mut Command, json: bool) {
            command
                .env_clear()
                .env("HOME", self.root.join("home"))
                .env("XDG_CONFIG_HOME", self.root.join("home/.config"))
                .env("XDG_DATA_HOME", self.root.join("home/.local/share"))
                .env("XDG_CACHE_HOME", self.root.join("home/.cache"))
                .env("PATH", "/usr/bin:/bin")
                .env("USER", "sbh-protect-regression")
                .env("SBH_OUTPUT_FORMAT", "human")
                .env("NO_COLOR", "1")
                .current_dir(&self.root)
                .stdin(Stdio::null())
                .arg("--config")
                .arg(&self.config)
                .arg("--no-color");
            if let Some(path) = std::env::var_os("LD_LIBRARY_PATH") {
                command.env("LD_LIBRARY_PATH", path);
            }
            if json {
                command.arg("--json");
            }
            if geteuid().is_root() {
                command
                    .gid(self.caller_gid.as_raw())
                    .uid(self.caller_uid.as_raw());
            }
        }

        fn run_at(&self, target: &Path, json: bool) -> Output {
            self.run_command(&["protect"], target, json)
        }

        fn run_command(&self, args: &[&str], target: &Path, json: bool) -> Output {
            // As root the fixture copies the binary. Another test thread's
            // fork can still hold that copy's write descriptor when this one
            // execs it (ETXTBSY), so retry the spawn briefly.
            let mut attempts = 0;
            loop {
                let mut command = Command::new(&self.binary);
                self.configure(&mut command, json);
                match command.args(args).arg(target).output() {
                    Err(error)
                        if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                            && attempts < 50 =>
                    {
                        attempts += 1;
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    result => return result.unwrap(),
                }
            }
        }

        fn run(&self, json: bool) -> Output {
            self.run_at(&self.target, json)
        }

        fn deny_directory_registration(&self) {
            let directory = self.config.parent().unwrap();
            if geteuid().is_root() {
                chown(directory, Some(Uid::from_raw(0)), Some(Gid::from_raw(0))).unwrap();
                mode(directory, 0o755);
            } else {
                mode(directory, 0o555);
            }
        }

        fn deny_file_registration(&self) {
            if geteuid().is_root() {
                chown(
                    &self.sacred(),
                    Some(Uid::from_raw(0)),
                    Some(Gid::from_raw(0)),
                )
                .unwrap();
                mode(&self.sacred(), 0o644);
            } else {
                mode(&self.sacred(), 0o444);
            }
        }

        fn allow_registration(&self) {
            for path in [self.config.parent().unwrap().to_path_buf(), self.sacred()] {
                if path.exists() {
                    if geteuid().is_root() {
                        chown(&path, Some(self.caller_uid), Some(self.caller_gid)).unwrap();
                    }
                    mode(&path, if path.is_dir() { 0o755 } else { 0o644 });
                }
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::set_permissions(
                self.config.parent().unwrap(),
                fs::Permissions::from_mode(0o755),
            );
            let _ = fs::set_permissions(&self.target, fs::Permissions::from_mode(0o755));
        }
    }

    fn report(output: &Output, exit_code: i32) -> Value {
        assert_eq!(
            output.status.code(),
            Some(exit_code),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("invalid protect JSON: {error}; {output:?}"));
        assert_eq!(report["command"], "protect");
        assert_eq!(report["action"], "create");
        assert_eq!(report["exit_code"], exit_code);
        assert_eq!(
            report["status"],
            match exit_code {
                0 => "success",
                4 => "partial_success",
                _ => "failed",
            }
        );
        for key in [
            "path",
            "marker",
            "sacred_config",
            "sacred_config_added",
            "marker_created",
            "marker_present",
            "sacred_config_registered",
            "sacred_config_error",
            "error",
        ] {
            assert!(report.get(key).is_some(), "missing {key}: {report}");
        }
        report
    }

    fn assert_success(report: &Value, created: bool, added: bool) {
        assert_eq!(report["marker_created"], created);
        assert_eq!(report["marker_present"], true);
        assert_eq!(report["sacred_config_added"], added);
        assert_eq!(report["sacred_config_registered"], true);
        assert!(report["sacred_config_error"].is_null());
        assert!(report["error"].is_null());
    }

    fn assert_registration_partial(fixture: &Fixture, report: &Value, created: bool) {
        assert_eq!(report["marker_created"], created);
        assert_eq!(report["marker_present"], true);
        assert_eq!(report["sacred_config_added"], false);
        assert!(report["sacred_config_registered"].is_null());
        let error = report["sacred_config_error"].as_str().unwrap();
        assert!(error.contains("SBH-3002"), "{error}");
        assert!(
            error.contains(fixture.sacred().to_str().unwrap()),
            "{error}"
        );
        assert_eq!(report["path"], fixture.target.to_str().unwrap());
        assert_eq!(report["marker"], fixture.marker().to_str().unwrap());
        assert_eq!(report["sacred_config"], fixture.sacred().to_str().unwrap());
    }

    fn assert_marker_only_protection(fixture: &Fixture) {
        let mut registry = ProtectionRegistry::marker_only();
        registry.discover_ancestor_markers(&fixture.target).unwrap();
        assert!(registry.is_protected(&fixture.target));
        assert!(registry.is_protected(&fixture.target.join("nested-artifacts")));
        assert!(
            registry
                .list_protections()
                .iter()
                .any(|entry| entry.path == fixture.target),
            "marker-only protection must include this directory"
        );
    }

    #[test]
    fn protect_writable_config_reports_registration_and_repeated_success() {
        let fixture = Fixture::new();
        let first = report(&fixture.run(true), 0);
        assert_success(&first, true, true);
        let marker = fs::read(fixture.marker()).unwrap();
        assert!(!marker.is_empty());
        let again = report(&fixture.run(true), 0);
        assert_success(&again, false, false);
        assert_eq!(fs::read(fixture.marker()).unwrap(), marker);
        let sacred = load_sacred_config(&fixture.sacred()).unwrap();
        let expected = fixture.target.to_string_lossy().into_owned();
        assert_eq!(sacred.protected_paths, vec![expected.clone()]);
        assert!(
            Config::load(Some(&fixture.config))
                .unwrap()
                .scanner
                .protected_paths
                .contains(&expected),
            "the daemon's config loader must consume the registration"
        );
    }

    #[test]
    fn protect_nonroot_reports_marker_when_system_directory_denies_registration() {
        let fixture = Fixture::new();
        fixture.deny_directory_registration();
        let directory_before = ownership_and_mode(fixture.config.parent().unwrap());
        let first = report(&fixture.run(true), 4);
        assert_registration_partial(&fixture, &first, true);
        assert_eq!(
            fs::metadata(fixture.marker()).unwrap().uid(),
            fixture.caller_uid.as_raw(),
            "marker owner must be non-root"
        );
        let marker = fs::read(fixture.marker()).unwrap();
        let again = report(&fixture.run(true), 4);
        assert_registration_partial(&fixture, &again, false);
        assert_eq!(fs::read(fixture.marker()).unwrap(), marker);
        assert!(!fixture.sacred().exists());
        assert_marker_only_protection(&fixture);
        assert_eq!(
            ownership_and_mode(fixture.config.parent().unwrap()),
            directory_before,
            "config permissions must be unchanged"
        );
    }

    #[test]
    fn protect_nonroot_preserves_readonly_sacred_file_and_retry_repairs_registration() {
        let fixture = Fixture::new();
        let original = "protected_paths = [\"/already-protected\"]\n";
        fs::write(fixture.sacred(), original).unwrap();
        // Writable parent: denial must come from the existing file's mode.
        fixture.deny_file_registration();
        let file_before = ownership_and_mode(&fixture.sacred());
        let partial = report(&fixture.run(true), 4);
        assert_registration_partial(&fixture, &partial, true);
        assert_eq!(fs::read_to_string(fixture.sacred()).unwrap(), original);
        assert_eq!(ownership_and_mode(&fixture.sacred()), file_before);
        let marker = fs::read(fixture.marker()).unwrap();

        fixture.allow_registration();
        let repaired = report(&fixture.run(true), 0);
        assert_success(&repaired, false, true);
        let repeated = report(&fixture.run(true), 0);
        assert_success(&repeated, false, false);
        assert_eq!(fs::read(fixture.marker()).unwrap(), marker);
        let sacred = load_sacred_config(&fixture.sacred()).unwrap();
        assert_eq!(sacred.protected_paths.len(), 2);
        assert!(
            sacred
                .protected_paths
                .contains(&"/already-protected".to_owned())
        );
        assert!(
            sacred
                .protected_paths
                .contains(&fixture.target.to_string_lossy().into_owned())
        );
    }

    #[test]
    fn protect_already_registered_readonly_system_config_needs_no_write() {
        let fixture = Fixture::new();
        let original = format!("protected_paths = [\"{}\"]\n", toml_path(&fixture.target));
        fs::write(fixture.sacred(), &original).unwrap();
        fixture.deny_directory_registration();
        fixture.deny_file_registration();
        let file_before = ownership_and_mode(&fixture.sacred());
        assert_success(&report(&fixture.run(true), 0), true, false);
        assert_success(&report(&fixture.run(true), 0), false, false);
        assert_eq!(fs::read_to_string(fixture.sacred()).unwrap(), original);
        assert_eq!(ownership_and_mode(&fixture.sacred()), file_before);
    }

    #[test]
    fn protect_preserves_existing_readonly_marker_metadata() {
        let fixture = Fixture::new();
        let original = "reason = \"long release build\"\nrelocatable = false\n";
        fs::write(fixture.marker(), original).unwrap();
        mode(&fixture.marker(), 0o444);
        let marker_before = ownership_and_mode(&fixture.marker());
        assert_success(&report(&fixture.run(true), 0), false, true);
        assert_success(&report(&fixture.run(true), 0), false, false);
        assert_eq!(fs::read_to_string(fixture.marker()).unwrap(), original);
        assert_eq!(ownership_and_mode(&fixture.marker()), marker_before);
    }

    #[test]
    fn protect_existing_symlink_marker_never_writes_through_it() {
        for destination_exists in [false, true] {
            let fixture = Fixture::new();
            let destination = fixture.root.join("marker-destination");
            if destination_exists {
                fs::write(&destination, "keep these bytes\n").unwrap();
                mode(&destination, 0o444);
            }
            symlink(&destination, fixture.marker()).unwrap();
            assert_success(&report(&fixture.run(true), 0), false, true);
            assert_eq!(fs::read_link(fixture.marker()).unwrap(), destination);
            assert_eq!(destination.exists(), destination_exists);
            if destination_exists {
                assert_eq!(
                    fs::read_to_string(&destination).unwrap(),
                    "keep these bytes\n"
                );
            }
        }
    }

    #[test]
    fn protect_human_partial_result_acknowledges_new_and_existing_markers() {
        let fixture = Fixture::new();
        fixture.deny_directory_registration();
        for marker_state in ["created", "already present"] {
            let output = fixture.run(false);
            assert_eq!(output.status.code(), Some(4), "{output:?}");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stdout.contains("Protected:"), "{stdout}");
            assert!(
                stdout.contains(fixture.target.to_str().unwrap()),
                "{stdout}"
            );
            assert!(stdout.contains(marker_state), "{stdout}");
            assert!(stderr.contains("marker"), "{stderr}");
            assert!(stderr.contains("registration"), "{stderr}");
            assert!(
                stderr.contains(fixture.sacred().to_str().unwrap()),
                "{stderr}"
            );
            assert!(stderr.contains("SBH-3002"), "{stderr}");
        }
    }

    #[test]
    fn protect_config_read_and_parse_failures_report_no_attempted_marker() {
        for unreadable in [false, true] {
            let fixture = Fixture::new();
            let original = if unreadable {
                "protected_paths = []\n"
            } else {
                "protected_paths = [\n"
            };
            fs::write(fixture.sacred(), original).unwrap();
            if unreadable {
                mode(&fixture.sacred(), 0o000);
            }
            let file_before = ownership_and_mode(&fixture.sacred());
            let failure = report(&fixture.run(true), 2);
            assert!(failure["marker_created"].is_null());
            assert!(failure["marker_present"].is_null());
            assert!(failure["sacred_config_registered"].is_null());
            assert!(
                failure["error"]
                    .as_str()
                    .is_some_and(|error| !error.is_empty())
            );
            assert!(!fixture.marker().exists());
            assert_eq!(ownership_and_mode(&fixture.sacred()), file_before);
            mode(&fixture.sacred(), 0o644);
            assert_eq!(fs::read_to_string(fixture.sacred()).unwrap(), original);
        }
    }

    #[test]
    fn protect_invalid_targets_keep_user_error_exit_code_and_do_not_register() {
        let fixture = Fixture::new();
        let file = fixture.root.join("ordinary-file");
        fs::write(&file, "keep\n").unwrap();
        for path in [fixture.root.join("missing"), file.clone()] {
            let failure = report(&fixture.run_at(&path, true), 1);
            assert!(failure["marker_created"].is_null());
            assert!(failure["marker_present"].is_null());
            assert!(failure["sacred_config_registered"].is_null());
            assert!(
                failure["error"]
                    .as_str()
                    .is_some_and(|error| !error.is_empty())
            );
            assert!(!fixture.sacred().exists());
        }
        assert_eq!(fs::read_to_string(file).unwrap(), "keep\n");
        assert!(!fixture.marker().exists());
    }

    #[test]
    fn protect_marker_permission_failure_reports_total_failure_without_registration() {
        let fixture = Fixture::new();
        mode(&fixture.target, 0o555);
        let failure = report(&fixture.run(true), 2);
        assert!(failure["marker_created"].is_null());
        assert_eq!(failure["marker_present"], false);
        assert!(failure["sacred_config_registered"].is_null());
        assert!(failure["sacred_config_error"].is_null());
        assert!(
            failure["error"]
                .as_str()
                .unwrap()
                .contains(fixture.marker().to_str().unwrap())
        );
        assert!(!fixture.marker().exists());
        assert!(!fixture.sacred().exists());
    }

    #[test]
    fn protect_failed_metadata_write_reports_the_empty_marker_left_in_place() {
        let fixture = Fixture::new();
        // Child-only EFBIG after open; ignore SIGXFSZ so sbh can report it.
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "ulimit -f 0; trap '' XFSZ; exec \"$@\"",
                "protect-metadata-write",
            ])
            .arg(&fixture.binary);
        fixture.configure(&mut command, true);
        command.arg("protect").arg(&fixture.target);
        // The shell, not this process, execs the copied binary, so run_at's
        // spawn retry cannot see a fork-held write descriptor (ETXTBSY): the
        // shell exits 126 before sbh runs. Retry that the same way.
        let mut attempts = 0;
        let output = loop {
            let output = command.output().unwrap();
            if output.status.code() == Some(126)
                && String::from_utf8_lossy(&output.stderr).contains("Text file busy")
                && attempts < 50
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
                continue;
            }
            break output;
        };
        let partial = report(&output, 4);
        assert!(partial["marker_created"].is_null());
        assert_eq!(partial["marker_present"], true);
        assert!(partial["sacred_config_registered"].is_null());
        assert!(partial["sacred_config_error"].is_null());
        assert!(
            partial["error"]
                .as_str()
                .unwrap()
                .contains(fixture.marker().to_str().unwrap())
        );
        assert_eq!(fs::metadata(fixture.marker()).unwrap().len(), 0);
        assert!(!fixture.sacred().exists());
        assert_marker_only_protection(&fixture);
        assert_success(&report(&fixture.run(true), 0), false, true);
    }

    /// A cargo target that only a look at the processes can keep.
    fn idle_build_output(output: &Path) {
        fs::create_dir_all(output.join("debug/deps")).unwrap();
        let tag = "Signature: 8a477f597d28d172789f06886806bc55\n";
        fs::write(output.join("CACHEDIR.TAG"), tag).unwrap();
        fs::write(output.join(".rustc_info.json"), "{}").unwrap();
        fs::write(output.join("debug/deps/app.rlib"), vec![7_u8; 262_144]).unwrap();
    }

    /// bd-f0yl: another user's process may be using any folder, so without root
    /// sbh keeps them all. `emergency` then only said "no cleanup candidates
    /// found" on a full disk, and `clean` said nothing at all.
    #[test]
    fn cleanup_without_root_says_why_it_kept_everything() {
        if !geteuid().is_root() && common::sees_every_process() {
            eprintln!("skipped: no process of another user here");
            return;
        }
        let mut fixture = Fixture::new();
        // New folders count as young, and no test can set back their ctime.
        let config = fs::read_to_string(&fixture.config).unwrap();
        fs::write(&fixture.config, config + "min_file_age_minutes = 0\n").unwrap();
        let place = common::tempdir_below_no_store();
        mode(place.path(), 0o755);
        let work = place.path().canonicalize().unwrap().join("work");
        let [plain, repos, empty] = ["plain", "repos", "empty"].map(|name| work.join(name));
        fs::create_dir_all(&empty).unwrap();
        let kept = [plain.join("cache"), repos.join("app/target")];
        for output in &kept {
            idle_build_output(output);
        }
        fs::create_dir(repos.join("app/src")).unwrap();
        fs::write(repos.join("app/Cargo.toml"), "[package]\nname = \"app\"\n").unwrap();
        fs::write(repos.join("app/src/main.rs"), "fn main() {}\n").unwrap();
        if geteuid().is_root() {
            let owner = format!("{}:{}", fixture.caller_uid, fixture.caller_gid);
            let mut chown = Command::new("chown");
            let status = chown.arg("-R").arg(owner).arg(&work).status();
            assert!(status.unwrap().success());
        }

        let receipts = fixture.root.join("home/receipts");
        let receipts = ["--receipt-dir", receipts.to_str().unwrap()];
        let clean = ["clean", "--yes", "--no-quarantine", "--min-score", "0"];
        // Whatever the free space of this host's disk.
        let emergency = ["emergency", "--yes", "--min-age", "0", "--target-free"];
        let unmet = [&emergency[..], &["100", "--force"], &receipts].concat();
        let met = [&emergency[..], &["0.0001"], &receipts].concat();
        let preview = ["clean", "--dry-run", "--min-score", "0"];
        let scan = ["scan", "--min-score", "0"];
        // One output on its own, one in a project: each has to be the reason.
        for (args, place, command, how) in [
            (&scan[..], &repos, "scan", "the same paths"),
            (&["scan", "--explain"], &plain, "scan", "the same paths"),
            (&clean, &plain, "clean --dry-run", "the same paths"),
            (&clean, &repos, "clean --dry-run", "the same paths"),
            (&preview, &plain, "clean --dry-run", "the same paths"),
            (&unmet, &plain, "emergency", "the same arguments"),
            (&unmet, &repos, "emergency", "the same arguments"),
        ] {
            let advice = format!("`sudo {} {command}`", fixture.binary.display());
            for (place, advised) in [(place, true), (&empty, false)] {
                let output = fixture.run_command(args, place, true);
                assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                let given = report["advice"].as_str().unwrap_or_default();
                let complete = given.contains(&advice) && given.contains(how);
                assert_eq!(complete, advised, "{args:?}: {report}");

                let output = fixture.run_command(args, place, false);
                assert_eq!(output.status.code(), Some(0), "{args:?}: {output:?}");
                let said = String::from_utf8_lossy(&output.stdout);
                assert_eq!(said.contains(&advice), advised, "{args:?}: {said}");
                let nothing = "candidates found, but sbh could not check every process.";
                let nothing = said.contains(nothing);
                assert_eq!(nothing, advised && command == "emergency", "{said}");
            }
        }
        // Plain `scan` offers the output without a look at the processes.
        let output = fixture.run_command(&scan, &plain, false);
        let said = String::from_utf8_lossy(&output.stdout);
        assert!(said.contains("(without root it keeps what it cannot check)"));
        assert!(kept.iter().all(|output| output.exists()));

        let output = fixture.run_command(&met, &work, true);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["recovery_goals"][0]["targets_met"], true, "{report}");
        assert_eq!(report["advice"], Value::Null, "{report}");

        // Nothing else keeps them: root sees every process and takes both.
        if !geteuid().is_root() {
            return;
        }
        fixture.caller_uid = Uid::from_raw(0);
        fixture.caller_gid = Gid::from_raw(0);
        common::repeat_while_spoiled(
            || {
                let output = fixture.run_command(&clean, &work, true);
                serde_json::from_slice::<Value>(&output.stdout).unwrap()
            },
            |report| report["advice"].is_string(),
        );
        assert!(!kept.iter().any(|output| output.exists()));
        assert!(repos.join("app/src/main.rs").exists());
    }
}

#[cfg(unix)]
#[test]
fn active_target_lease_cli_binds_lifetime_renewal_and_machine_status() {
    let fixture = tempfile::tempdir().expect("create active lease fixture");
    // Canonicalize: the lease exports the CANONICAL target path to the child
    // environment, and macOS tempdirs sit behind the /var -> /private/var
    // symlink, so lexical fixture paths would never compare equal.
    let fixture_path = fixture
        .path()
        .canonicalize()
        .expect("canonicalize active lease fixture");
    let scan_root = fixture_path.join("scan-root");
    fs::create_dir(&scan_root).expect("create scan root");
    let target = scan_root.join("leased-build");
    let config_path = fixture_path.join("sbh.toml");
    fs::write(
        &config_path,
        format!(
            "[scanner]\ninclude_user_temp_dir = false\nroot_paths = [\"{}\"]\n",
            toml_path(&scan_root)
        ),
    )
    .expect("write active lease config");
    let active_status_path = fixture_path.join("active-status.json");
    let renewal_path = fixture_path.join("renewal.json");
    let token_path = fixture_path.join("raw-token.test-only");
    let binary = common::sbh_bin_path();
    let script = r#"
set -eu
test "$CARGO_TARGET_DIR" = "$1"
test "$SBH_ACTIVE_LEASE_TARGET" = "$1"
printf '%s' "$SBH_ACTIVE_LEASE_TOKEN" > "$6"
"$2" --config "$3" --json lease status --target "$1" > "$4"
"$2" --config "$3" --json lease renew --extend 5m > "$5"
printf 'leased payload\n' > "$1/sentinel.txt"
"#;
    let args = [
        "--config",
        config_path.to_str().unwrap(),
        "lease",
        "run",
        "--target",
        target.to_str().unwrap(),
        "--max-bytes",
        "1M",
        "--ttl",
        "5m",
        "--",
        "sh",
        "-c",
        script,
        "active-lease-script",
        target.to_str().unwrap(),
        binary.to_str().unwrap(),
        config_path.to_str().unwrap(),
        active_status_path.to_str().unwrap(),
        renewal_path.to_str().unwrap(),
        token_path.to_str().unwrap(),
    ];
    let run = common::run_cli_case("active_target_lease_run", &args);
    assert_cli_success(&run, "active target lease run");
    assert_active_lease_lifecycle_evidence(
        &scan_root,
        &target,
        &active_status_path,
        &renewal_path,
        &token_path,
    );

    let after = common::run_cli_case(
        "active_target_lease_after_exit",
        &[
            "--config",
            config_path.to_str().unwrap(),
            "--json",
            "lease",
            "status",
            "--target",
            target.to_str().unwrap(),
        ],
    );
    assert_cli_success(&after, "active target lease post-exit status");
    let after_payload = parse_json_stdout(&after);
    assert_eq!(after_payload["active"].as_bool(), Some(false));
}

#[cfg(unix)]
fn assert_active_lease_lifecycle_evidence(
    scan_root: &Path,
    target: &Path,
    active_status_path: &Path,
    renewal_path: &Path,
    token_path: &Path,
) {
    let active: Value =
        serde_json::from_slice(&fs::read(active_status_path).expect("read active lease status"))
            .expect("parse active lease status");
    assert_eq!(active["active"].as_bool(), Some(true));
    assert_eq!(active["state"].as_str(), Some("active"));
    assert_eq!(
        active["metadata"]["contract_id"].as_str(),
        Some("sbh.active_target_lease.v1")
    );
    assert_eq!(active["metadata"]["target"].as_str(), target.to_str());

    let renewal: Value =
        serde_json::from_slice(&fs::read(renewal_path).expect("read active lease renewal"))
            .expect("parse active lease renewal");
    assert_eq!(renewal["action"].as_str(), Some("renew"));
    let renewed_expiry = renewal["expires_at_unix_seconds"]
        .as_u64()
        .expect("renewal response must contain a numeric expiry");
    let original_expiry = active["metadata"]["expires_at_unix_seconds"]
        .as_u64()
        .expect("active lease metadata must contain a numeric expiry");
    assert!(renewed_expiry > original_expiry);

    let raw_token = fs::read_to_string(token_path).expect("read inherited token witness");
    assert_eq!(raw_token.len(), 64, "renewal token should be 256 bits");
    let metadata_path = fs::read_dir(scan_root)
        .expect("read lease sidecars")
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.starts_with(".sbh-active-lease-") && name.ends_with(".json")
            })
        })
        .expect("active lease metadata sidecar");
    let metadata_bytes = fs::read_to_string(metadata_path).expect("read lease metadata sidecar");
    assert!(
        !metadata_bytes.contains(&raw_token),
        "durable metadata must store only the renewal token hash"
    );
    assert_eq!(
        fs::read_to_string(target.join("sentinel.txt")).unwrap(),
        "leased payload\n"
    );
}

#[cfg(unix)]
#[test]
fn active_target_lease_watchdog_cancels_an_over_quota_process_group() {
    let fixture = tempfile::tempdir().expect("create watchdog fixture");
    let scan_root = fixture.path().join("scan-root");
    fs::create_dir(&scan_root).expect("create watchdog scan root");
    let target = scan_root.join("bounded-build");
    let config_path = fixture.path().join("sbh.toml");
    fs::write(
        &config_path,
        format!(
            "[scanner]\ninclude_user_temp_dir = false\nroot_paths = [\"{}\"]\n",
            toml_path(&scan_root)
        ),
    )
    .expect("write watchdog config");
    let args = [
        "--config",
        config_path.to_str().unwrap(),
        "lease",
        "run",
        "--target",
        target.to_str().unwrap(),
        "--max-bytes",
        "8K",
        "--ttl",
        "5m",
        "--",
        "sh",
        "-c",
        "dd if=/dev/zero of=\"$1/payload.bin\" bs=1048576 count=1 2>/dev/null; sleep 30",
        "active-lease-over-quota",
        target.to_str().unwrap(),
    ];

    let started = Instant::now();
    let run = common::run_cli_case("active_target_lease_over_quota", &args);
    let elapsed = started.elapsed();
    assert!(
        !run.status.success(),
        "watchdog must terminate the over-quota command; log: {}",
        run.log_path.display()
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "watchdog did not terminate before the planted 30-second sleep; elapsed={elapsed:?}; log: {}",
        run.log_path.display()
    );
    assert!(
        run.stderr
            .contains("[SBH-ACTIVE-LEASE] cancelling process group")
            && run.stderr.contains("over quota"),
        "watchdog diagnostics must identify the exact fired bound; stderr={:?}; log: {}",
        run.stderr,
        run.log_path.display()
    );
    assert!(
        target.join("payload.bin").exists(),
        "watchdog may cancel the process but must not delete its target"
    );

    let after = common::run_cli_case(
        "active_target_lease_over_quota_after_exit",
        &[
            "--config",
            config_path.to_str().unwrap(),
            "--json",
            "lease",
            "status",
            "--target",
            target.to_str().unwrap(),
        ],
    );
    assert_cli_success(&after, "over-quota lease post-exit status");
    assert_eq!(parse_json_stdout(&after)["active"].as_bool(), Some(false));
}

#[cfg(unix)]
#[test]
fn active_target_lease_owner_crash_releases_lock_without_deleting_target() {
    let fixture = tempfile::tempdir().expect("create crash fixture");
    let scan_root = fixture.path().join("scan-root");
    fs::create_dir(&scan_root).expect("create crash scan root");
    let target = scan_root.join("crashed-build");
    let config_path = fixture.path().join("sbh.toml");
    fs::write(
        &config_path,
        format!(
            "[scanner]\ninclude_user_temp_dir = false\nroot_paths = [\"{}\"]\n",
            toml_path(&scan_root)
        ),
    )
    .expect("write crash config");
    let args = [
        "--config",
        config_path.to_str().unwrap(),
        "lease",
        "run",
        "--target",
        target.to_str().unwrap(),
        "--max-bytes",
        "1M",
        "--ttl",
        "5m",
        "--",
        "sh",
        "-c",
        "printf 'crash witness\\n' > \"$1/crash-witness\"; kill -KILL $$",
        "active-lease-owner-crash",
        target.to_str().unwrap(),
    ];

    let run = common::run_cli_case("active_target_lease_owner_crash", &args);
    assert!(
        !run.status.success(),
        "the planted owner crash must be observable; log: {}",
        run.log_path.display()
    );
    assert!(
        run.stderr.contains("[SBH-ACTIVE-LEASE] active target="),
        "the command must acquire the lease before crashing; stderr={:?}; log: {}",
        run.stderr,
        run.log_path.display()
    );
    assert_eq!(
        fs::read_to_string(target.join("crash-witness")).unwrap(),
        "crash witness\n",
        "the crash must happen after the leased process writes its target"
    );

    let after = common::run_cli_case(
        "active_target_lease_owner_crash_after_exit",
        &[
            "--config",
            config_path.to_str().unwrap(),
            "--json",
            "lease",
            "status",
            "--target",
            target.to_str().unwrap(),
        ],
    );
    assert_cli_success(&after, "crashed lease post-exit status");
    assert_eq!(parse_json_stdout(&after)["active"].as_bool(), Some(false));
    assert!(target.exists(), "owner death must never delete the target");
}

#[test]
fn macos_aware_help_text_is_visible() {
    let top = common::run_cli_case("macos_aware_top_help", &["--help"]);
    assert!(
        top.status.success(),
        "top-level --help failed; log: {}",
        top.log_path.display()
    );
    for fragment in [
        "Linux/macOS disk space guardian",
        "auto-detects Linux/systemd and macOS/launchd",
        "Full Disk Access diagnostics",
    ] {
        assert!(
            top.stdout.contains(fragment),
            "top-level --help missing platform fragment {fragment:?}; log: {}",
            top.log_path.display()
        );
    }

    let install = common::run_cli_case("macos_aware_install_help", &["install", "--help"]);
    assert!(
        install.status.success(),
        "install --help failed; log: {}",
        install.log_path.display()
    );
    for fragment in [
        "Omit --systemd/--launchd for auto-detection",
        "sbh doctor --pal to verify launchd",
        "Full Disk Access",
    ] {
        assert!(
            install.stdout.contains(fragment),
            "install --help missing platform fragment {fragment:?}; log: {}",
            install.log_path.display()
        );
    }

    let clean = common::run_cli_case("macos_aware_clean_help", &["clean", "--help"]);
    assert!(
        clean.status.success(),
        "clean --help failed; log: {}",
        clean.log_path.display()
    );
    assert!(
        clean.stdout.contains("Time Machine/APFS")
            && clean.stdout.contains("does not delete user paths"),
        "clean --help missing Time Machine/APFS safety copy; log: {}",
        clean.log_path.display()
    );
}

#[test]
fn release_doctor_json_failure_exits_nonzero_after_parseable_report() {
    let empty_path = tempfile::tempdir().expect("create empty PATH fixture");
    let path_value = empty_path.path().to_string_lossy().to_string();
    // On macOS the keychain tools run by absolute path. An empty home has no
    // keychain, so a signing identity on this host cannot pass a check.
    let result = common::run_cli_case_with_env(
        "release_doctor_json_failure_exits_nonzero_after_parseable_report",
        &["--json", "doctor", "--release"],
        &[("PATH", &path_value), ("HOME", &path_value)],
    );

    assert!(
        !result.status.success(),
        "release doctor should fail when external release credentials/tools are unavailable; log: {}",
        result.log_path.display()
    );
    assert!(
        result.stderr.contains("doctor checks failed"),
        "release doctor should explain the failing exit after printing JSON; stderr={:?}; log={}",
        result.stderr,
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "release doctor should print parseable JSON before failing: {err}; stdout={:?}; stderr={:?}; log={}",
            result.stdout,
            result.stderr,
            result.log_path.display()
        )
    });
    assert_eq!(payload["repository"].as_str(), Some(RELEASE_REPOSITORY));
    assert_eq!(payload["notary_profile"].as_str(), Some("sbh-notary"));
    assert_eq!(payload["ok"].as_bool(), Some(false));
    assert_eq!(payload["passed"].as_u64(), Some(0));
    // The three credential and tool checks fail. The two drift checks (latest
    // assets, tap version) only warn, because `gh` could not be started.
    assert_eq!(payload["warnings"].as_u64(), Some(2), "{payload}");
    assert_eq!(payload["failed"].as_u64(), Some(3), "{payload}");

    let checks = payload["checks"].as_array().unwrap_or_else(|| {
        panic!(
            "release doctor JSON missing checks array: {payload}; log={}",
            result.log_path.display()
        )
    });
    for check_id in [
        "release.developer_id_identity",
        "release.notary_profile",
        "release.homebrew_tap",
    ] {
        let status = checks
            .iter()
            .find(|check| check["id"].as_str() == Some(check_id))
            .and_then(|check| check["status"].as_str());
        assert_eq!(
            status,
            Some("FAIL"),
            "release doctor check {check_id} should fail under empty PATH; payload={payload}; log={}",
            result.log_path.display()
        );
    }

    // Releases never use GitHub Actions: no repository secrets are required.
    assert!(
        payload.get("required_github_secrets").is_none(),
        "release doctor must not ask for GitHub secrets; payload={payload}; log={}",
        result.log_path.display()
    );
    assert!(
        payload["setup_steps"]
            .as_array()
            .is_some_and(|steps| !steps.is_empty()),
        "release doctor should include non-secret setup steps; payload={payload}; log={}",
        result.log_path.display()
    );
}

fn install_ballast_fixture() -> (
    tempfile::TempDir,
    storage_ballast_helper::cli::install::InstallOptions,
    String,
) {
    use storage_ballast_helper::cli::install::InstallOptions;
    use storage_ballast_helper::platform::pal::Platform as _;

    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let mut config = Config::default();
    config.paths.config_file = directory.path().join("config.toml");
    config.paths.state_file = directory.path().join("data/state.json");
    config.paths.ballast_dir = directory.path().join("ballast");
    config.ballast.file_count = 2;
    config.ballast.file_size_bytes = 12_288;
    // The provision headroom gate follows the pressure thresholds, which these
    // byte floors lower to about 2% on any real volume: the tests exercise
    // placement and slot errors, not how full the build host happens to be.
    config.pressure.green_min_free_bytes = 4;
    config.pressure.yellow_min_free_bytes = 3;
    config.pressure.orange_min_free_bytes = 2;
    config.pressure.red_min_free_bytes = 1;
    let mount = storage_ballast_helper::platform::current()
        .mount_identity(directory.path())
        .unwrap();
    let opts = InstallOptions {
        ballast_count: config.ballast.file_count,
        ballast_size_bytes: config.ballast.file_size_bytes,
        ballast_path: None,
        preserve_existing_config: false,
        dry_run: false,
        config,
    };
    (directory, opts, mount.path.to_string_lossy().into_owned())
}

fn install_existing_reserve(path: &Path, count: usize, bytes: u64) -> Vec<(PathBuf, Vec<u8>)> {
    let config = BallastConfig {
        file_count: count,
        file_size_bytes: bytes,
        ..BallastConfig::default()
    };
    let mut manager = BallastManager::new(path.to_path_buf(), config).unwrap();
    manager.set_provision_floor(0.0);
    let report = manager.provision(None).unwrap();
    assert_eq!(report.files_created, count, "{report:?}");
    assert!(report.errors.is_empty(), "{report:?}");
    manager
        .inventory()
        .iter()
        .map(|file| (file.path.clone(), fs::read(&file.path).unwrap()))
        .collect()
}

#[test]
fn install_ballast_uses_the_volume_override_and_preserves_existing_reserve() {
    use storage_ballast_helper::cli::install::run_install_sequence;
    use storage_ballast_helper::core::config::BallastVolumeOverride;

    for existing in [false, true] {
        let (_directory, mut opts, mount) = install_ballast_fixture();
        opts.ballast_count = 1;
        opts.ballast_size_bytes = 4096;
        opts.config.ballast.overrides.insert(
            mount,
            BallastVolumeOverride {
                file_count: Some(3),
                file_size_bytes: Some(12_288),
                ..BallastVolumeOverride::default()
            },
        );
        let pool = opts.config.paths.ballast_dir.clone();
        let originals = if existing {
            install_existing_reserve(&pool, 3, 12_288)
        } else {
            Vec::new()
        };

        opts.dry_run = true;
        let preview = run_install_sequence(&opts);
        assert!(preview.success, "{preview:?}");
        assert!(preview.steps.iter().any(|step| {
            !step.done && step.description.starts_with("Provision ballast: 3 files")
        }));
        assert!(!opts.config.paths.config_file.exists());
        assert_eq!(pool.exists(), existing);

        opts.dry_run = false;
        let report = run_install_sequence(&opts);
        assert!(report.success, "{report:?}");
        assert_eq!(report.ballast_files_created, if existing { 0 } else { 3 });
        assert_eq!(report.ballast_bytes, if existing { 0 } else { 3 * 12_288 });
        for (path, bytes) in originals {
            assert_eq!(fs::read(path).unwrap(), bytes, "existing reserve changed");
        }
        for index in 1..=3 {
            assert_eq!(
                fs::metadata(pool.join(format!("SBH_BALLAST_FILE_{index:05}.dat")))
                    .unwrap()
                    .len(),
                12_288
            );
        }
        let persisted: Config =
            toml::from_str(&fs::read_to_string(&opts.config.paths.config_file).unwrap()).unwrap();
        assert_eq!(persisted.ballast.file_count, 1);
        assert_eq!(persisted.ballast.file_size_bytes, 4096);
        assert_eq!(persisted.ballast.overrides, opts.config.ballast.overrides);
    }
}

#[test]
fn install_ballast_skips_disabled_volumes_without_modifying_the_pool() {
    use storage_ballast_helper::cli::install::run_install_sequence;
    use storage_ballast_helper::core::config::BallastVolumeOverride;

    for existing in [false, true] {
        let (_directory, mut opts, mount) = install_ballast_fixture();
        opts.config.ballast.overrides.insert(
            mount,
            BallastVolumeOverride {
                enabled: false,
                ..BallastVolumeOverride::default()
            },
        );
        let pool = opts.config.paths.ballast_dir.clone();
        let originals = if existing {
            install_existing_reserve(&pool, 3, 12_288)
        } else {
            Vec::new()
        };
        for dry_run in [true, false] {
            opts.dry_run = dry_run;
            let report = run_install_sequence(&opts);
            assert!(report.success, "{report:?}");
            assert_eq!(report.ballast_files_created, 0);
            assert_eq!(report.ballast_bytes, 0);
            assert!(report.ballast_dir.is_none());
            assert!(report.steps.iter().any(|step| {
                step.done != dry_run
                    && step
                        .description
                        .contains("disabled via ballast volume override")
            }));
            assert_eq!(pool.exists(), existing);
            for (path, bytes) in &originals {
                assert_eq!(&fs::read(path).unwrap(), bytes);
            }
        }
    }
}

#[test]
fn install_ballast_reports_slot_errors_and_retains_completed_allocations() {
    use storage_ballast_helper::cli::install::{format_install_report, run_install_sequence};

    let (_directory, opts, _mount) = install_ballast_fixture();
    let pool = &opts.config.paths.ballast_dir;
    // A directory at a slot pathname must survive and make the native
    // allocator report an error, even when an earlier slot was completed.
    let occupied = pool.join("SBH_BALLAST_FILE_00002.dat");
    fs::create_dir_all(&occupied).unwrap();
    let retained = occupied.join("keep");
    fs::write(&retained, b"not ballast").unwrap();

    let report = run_install_sequence(&opts);
    assert!(!report.success, "{report:?}");
    assert_eq!(report.ballast_files_created, 1, "{report:?}");
    assert_eq!(report.ballast_bytes, 12_288);
    assert_eq!(report.ballast_dir.as_ref(), Some(pool));
    assert!(report.steps.iter().any(|step| {
        !step.done
            && step
                .error
                .as_ref()
                .is_some_and(|error| error.contains("file 2"))
    }));
    assert!(format_install_report(&report).contains("[FAIL]"));
    assert!(opts.config.paths.config_file.is_file());
    assert_eq!(fs::read(retained).unwrap(), b"not ballast");
    assert_eq!(
        fs::metadata(pool.join("SBH_BALLAST_FILE_00001.dat"))
            .unwrap()
            .len(),
        12_288
    );
}

#[test]
fn install_ballast_reports_headroom_deferral_without_claiming_a_full_reserve() {
    use storage_ballast_helper::cli::install::run_install_sequence;
    use storage_ballast_helper::daemon::policy::BehaviorPreset;

    let (_directory, mut opts, _mount) = install_ballast_fixture();
    let pool = opts.config.paths.ballast_dir.clone();
    let originals = install_existing_reserve(&pool, 1, 12_288);
    opts.config.behavior.preset = BehaviorPreset::V0_5;
    opts.config.pressure.green_min_free_pct = 99.0;
    opts.config.pressure.controller.hysteresis_pct = 1.0;
    opts.config.pressure.green_min_free_bytes = 0;
    opts.config.pressure.yellow_min_free_bytes = 0;
    opts.config.pressure.orange_min_free_bytes = 0;
    opts.config.pressure.red_min_free_bytes = 0;
    opts.config.validate().unwrap();

    let report = run_install_sequence(&opts);
    assert!(
        report.success,
        "a partial reserve is intentional: {report:?}"
    );
    assert_eq!(report.ballast_files_created, 0);
    assert_eq!(report.ballast_bytes, 0);
    assert!(report.steps.iter().any(|step| {
        step.done
            && step.error.is_none()
            && step
                .description
                .contains("deferred 1 files at the 100.0% free-space floor")
    }));
    for (path, bytes) in originals {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
    assert!(!pool.join("SBH_BALLAST_FILE_00002.dat").exists());
}

#[test]
fn install_auto_dry_run_json_is_single_payload() {
    let result = common::run_cli_case(
        "install_auto_dry_run_json_is_single_payload",
        &["--json", "install", "--auto", "--dry-run", "--from-source"],
    );

    assert!(
        result.status.success(),
        "install --auto --dry-run --json should succeed without building or writing; stderr={:?}; log={}",
        result.stderr,
        result.log_path.display()
    );
    let stdout = result.stdout.trim();
    assert_eq!(
        stdout.lines().count(),
        1,
        "JSON install dry-run must emit one machine-parseable payload, not a stream; stdout={stdout:?}; log={}",
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(stdout).unwrap_or_else(|err| {
        panic!(
            "install dry-run JSON should parse as one object: {err}; stdout={stdout:?}; stderr={:?}; log={}",
            result.stderr,
            result.log_path.display()
        )
    });
    assert_eq!(payload["command"].as_str(), Some("install"));
    assert_eq!(payload["auto"].as_bool(), Some(true));
    assert_eq!(payload["dry_run"].as_bool(), Some(true));
    assert_eq!(payload["from_source"].as_bool(), Some(true));
    assert_eq!(payload["success"].as_bool(), Some(true));
    assert_eq!(
        payload["wizard"]["answers"]["auto_mode"].as_bool(),
        Some(true)
    );
    assert_eq!(payload["wizard"]["config_written"].as_bool(), Some(false));
    assert_eq!(payload["install"]["dry_run"].as_bool(), Some(true));
    assert!(
        payload["release_install"].is_null(),
        "from-source dry-run should not perform release metadata checks"
    );
    assert!(
        payload["release_error"].is_null(),
        "successful from-source dry-run should not include a release error"
    );
}

#[test]
fn json_flag_accepted_by_status() {
    let result = common::run_cli_case("json_flag_accepted_by_status", &["status", "--json"]);
    // Status may succeed or fail depending on system state, but
    // it should produce some output (not crash).
    let combined = format!("{}{}", result.stdout, result.stderr);
    assert!(
        !combined.is_empty(),
        "status --json should produce output; log: {}",
        result.log_path.display()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn isolated_config_exercises_safe_operational_commands() {
    // On the build volume: `check` on a tmpfs path also requires a clean
    // host RAM-scratch assessment, which a busy tmpfs `/tmp` would fail.
    let temp =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("create isolated smoke fixture");
    let smoke_root = temp.path().join("smoke-root");
    let smoke_state = temp.path().join("smoke-state");
    let sample_target = smoke_root.join("sample_target").join("debug");
    let config_protected = smoke_root.join("config-protected");
    let marker_protected = smoke_root.join("protected");
    let ballast_dir = smoke_state.join("ballast");

    fs::create_dir_all(&sample_target).expect("create synthetic target directory");
    fs::create_dir_all(&config_protected).expect("create config-protected directory");
    fs::create_dir_all(&marker_protected).expect("create marker-protected directory");
    fs::create_dir_all(&ballast_dir).expect("create isolated ballast directory");

    let artifact = sample_target.join("object.o");
    fs::write(&artifact, b"payload\n").expect("write synthetic build artifact");

    let config_path = smoke_state.join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"[paths]
config_file = "{}"
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[scanner]
include_user_temp_dir = false
root_paths = ["{}"]
protected_paths = ["{}"]
min_file_age_minutes = 0
max_depth = 4
parallelism = 1
dry_run = true

[ballast]
file_count = 1
file_size_bytes = 1048576
"#,
            toml_path(&config_path),
            toml_path(&smoke_state.join("state.json")),
            toml_path(&smoke_state.join("activity.sqlite3")),
            toml_path(&smoke_state.join("activity.jsonl")),
            toml_path(&ballast_dir),
            toml_path(&smoke_root),
            toml_path(&config_protected),
        ),
    )
    .expect("write isolated smoke config");

    let config = config_path.to_string_lossy().into_owned();
    let root = smoke_root.to_string_lossy().into_owned();
    let protected = marker_protected.to_string_lossy().into_owned();
    let bin_dir = common::sbh_bin_path()
        .parent()
        .expect("integration binary should have parent dir")
        .to_string_lossy()
        .into_owned();

    let config_validate = run_owned_cli_case(
        "isolated_smoke_config_validate",
        &["--config", &config, "config", "validate"],
    );
    assert_cli_success(&config_validate, "isolated config validate");

    for (case_name, args, expected_command) in [
        (
            "isolated_smoke_status_sacred",
            vec!["--config", &config, "--json", "status", "--sacred"],
            "status",
        ),
        (
            "isolated_smoke_check",
            vec![
                "--config",
                &config,
                "--json",
                "check",
                &root,
                "--need",
                "1M",
                "--target-free",
                "0",
            ],
            "check",
        ),
        (
            "isolated_smoke_scan",
            vec![
                "--config",
                &config,
                "--json",
                "scan",
                &root,
                "--top",
                "5",
                "--min-score",
                "0.1",
                "--explain",
            ],
            "scan",
        ),
        (
            "isolated_smoke_clean_dry_run",
            vec![
                "--config",
                &config,
                "--json",
                "clean",
                &root,
                "--dry-run",
                "--yes",
                "--max-items",
                "2",
                "--min-score",
                "0.1",
            ],
            "clean",
        ),
        (
            "isolated_smoke_blame",
            vec![
                "--config", &config, "--json", "blame", "--top", "3", "--since", "1m",
            ],
            "blame",
        ),
        (
            "isolated_smoke_ballast_status",
            vec!["--config", &config, "--json", "ballast", "status"],
            "ballast status",
        ),
        (
            "isolated_smoke_tune",
            vec!["--config", &config, "--json", "tune"],
            "tune",
        ),
        (
            "isolated_smoke_setup_verify_dry_run",
            vec![
                "--config",
                &config,
                "--json",
                "setup",
                "--verify",
                "--dry-run",
                "--bin-dir",
                &bin_dir,
            ],
            "setup",
        ),
        (
            "isolated_smoke_protect_create",
            vec!["--config", &config, "--json", "protect", &protected],
            "protect",
        ),
        (
            "isolated_smoke_protect_list",
            vec!["--config", &config, "--json", "protect", "--list"],
            "protect",
        ),
    ] {
        let result = run_owned_cli_case(case_name, &args);
        assert_cli_success(&result, case_name);
        let payload = parse_json_stdout(&result);
        assert_eq!(
            payload["command"].as_str(),
            Some(expected_command),
            "{case_name} reported unexpected command payload: {payload}; log={}",
            result.log_path.display()
        );
    }

    // The counts are those of one folder only, so the typo has to be named.
    let typo = smoke_root.join("tpyo").to_string_lossy().into_owned();
    for args in [
        &["--config", &config, "--json", "scan", &root, &typo][..],
        &[
            "--config",
            &config,
            "--json",
            "clean",
            &root,
            &typo,
            "--dry-run",
        ],
    ] {
        let result = run_owned_cli_case("isolated_smoke_typo", args);
        assert_cli_success(&result, args[3]);
        parse_json_stdout(&result);
        let named = format!("skipping invalid path {typo}");
        assert!(result.stderr.contains(&named), "{}", result.stderr);
    }

    assert!(
        artifact.exists(),
        "clean --dry-run must not remove the synthetic artifact"
    );
}

/// Without an activity database `sbh tune` still reports kernel-writeback and
/// burst-reserve advice on hosts that need it (a vmi worker with
/// `vm.dirty_ratio=10`); the note that history-based advice is missing must
/// appear either way, not only when the list is empty.
#[test]
fn tune_without_activity_database_says_so() {
    let temp = tempfile::tempdir().expect("create tune fixture");
    let state = temp.path().join("state");
    fs::create_dir_all(state.join("ballast")).expect("create ballast directory");
    let config_path = state.join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"[paths]
config_file = "{}"
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"
"#,
            toml_path(&config_path),
            toml_path(&state.join("state.json")),
            toml_path(&state.join("missing-activity.sqlite3")),
            toml_path(&state.join("activity.jsonl")),
            toml_path(&state.join("ballast")),
        ),
    )
    .expect("write tune config");
    let config = config_path.to_string_lossy().into_owned();

    let human = run_owned_cli_case("tune_no_db_human", &["--config", &config, "tune"]);
    assert_cli_success(&human, "tune without activity database");
    assert!(
        human.stdout.contains("No activity database found"),
        "stdout={:?}; log={}",
        human.stdout,
        human.log_path.display()
    );

    let json = run_owned_cli_case("tune_no_db_json", &["--config", &config, "--json", "tune"]);
    assert_cli_success(&json, "tune --json without activity database");
    assert_eq!(parse_json_stdout(&json)["has_database"], Value::Bool(false));
    assert!(
        !state.join("missing-activity.sqlite3").exists(),
        "tune must not create the activity database"
    );
}

fn run_owned_cli_case(case_name: &str, args: &[&str]) -> common::CmdResult {
    common::run_cli_case(case_name, args)
}

fn assert_cli_success(result: &common::CmdResult, context: &str) {
    assert!(
        result.status.success(),
        "{context} failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );
}

fn parse_json_stdout(result: &common::CmdResult) -> Value {
    serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON stdout: {err}; stdout={:?}; stderr={:?}; log={}",
            result.stdout,
            result.stderr,
            result.log_path.display()
        )
    })
}

/// The daemon leaves the caches of a disk alone once a scan root is on it, and
/// the preview has to say so. `/dev/shm` is a disk without caches of its own.
#[test]
#[cfg(target_os = "linux")]
fn the_catalog_preview_names_the_scan_roots_on_that_disk() {
    let elsewhere = tempfile::tempdir().expect("create a root on another disk");
    let here = tempfile::tempdir_in("/dev/shm").expect("create a root in /dev/shm");
    let here = here.path().to_string_lossy();
    let elsewhere = elsewhere.path().to_string_lossy();
    let config = tempfile::NamedTempFile::new().expect("create a config");
    let config_path = config.path().to_string_lossy();

    // No daemon writes there, whatever this host runs.
    let state = format!("{elsewhere}/state.json");
    for (roots, expected, scans) in [
        (
            format!("\"{elsewhere}\", \"{here}\""),
            serde_json::json!([here]),
            format!("not run here, since scanner.root_paths has {here} on this disk"),
        ),
        (
            format!("\"{elsewhere}\", \"{here}/absent\""),
            serde_json::json!([]),
            "unknown here, since no running daemon says which disks it measures".to_string(),
        ),
    ] {
        fs::write(
            config.path(),
            format!("[paths]\nstate_file = \"{state}\"\n[scanner]\nroot_paths = [{roots}]\n"),
        )
        .expect("write the config");
        let preview = |json: &[&str]| {
            let mut args = vec!["--config", &*config_path];
            args.extend_from_slice(json);
            args.extend_from_slice(&["scan", "--catalog", "/dev/shm"]);
            let result = common::run_cli_case("the_catalog_preview_names_the_scan_roots", &args);
            assert!(result.status.success(), "{roots}: {}", result.stderr);
            result.stdout
        };
        let payload: Value = serde_json::from_str(preview(&["--json"]).trim()).expect("JSON");
        assert_eq!(payload["scan_roots_on_disk"], expected, "{roots}");
        assert_eq!(payload["scans"], scans, "{roots}");
        assert_eq!(payload["enabled"], true, "{roots}");
        let text = preview(&[]);
        assert!(text.contains(&scans), "{roots}: {text}");
    }
}

#[test]
#[cfg(target_os = "macos")]
#[allow(clippy::too_many_lines)]
fn scan_reports_home_trash_without_candidate() {
    let home = tempfile::tempdir().expect("create temp home");
    let home_path = home.path().canonicalize().expect("canonicalize temp home");
    let trash_entry = home_path.join(".Trash").join("old-session");
    fs::create_dir_all(&trash_entry).expect("create synthetic trash entry");
    fs::write(trash_entry.join("blob.bin"), vec![b'x'; 8192]).expect("write trash payload");

    let state_dir = home_path
        .join(".local")
        .join("share")
        .join("sbh-test-state");
    fs::create_dir_all(&state_dir).expect("create state directory");
    let config_path = home_path.join("sbh-test-config.toml");
    fs::write(
        &config_path,
        format!(
            "[paths]\nstate_file = \"{}\"\nsqlite_db = \"{}\"\njsonl_log = \"{}\"\nballast_dir = \"{}\"\n\n[scanner]\ninclude_user_temp_dir = false\nroot_paths = [\"{}\"]\n",
            state_dir.join("state.json").display(),
            state_dir.join("activity.sqlite3").display(),
            state_dir.join("activity.jsonl").display(),
            state_dir.join("ballast").display(),
            home_path.display(),
        ),
    )
    .expect("write scan test config");

    let home_str = home_path.to_string_lossy().to_string();
    let config_str = config_path.to_string_lossy().to_string();
    let result = common::run_cli_case_with_env(
        "scan_reports_home_trash_without_candidate",
        &[
            "--config",
            &config_str,
            "--json",
            "scan",
            &home_str,
            "--top",
            "10",
        ],
        &[("HOME", &home_str)],
    );
    assert!(
        result.status.success(),
        "sbh scan failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected scan JSON, parse failed: {err}; stdout={:?}; stderr={:?}; log={}",
            result.stdout,
            result.stderr,
            result.log_path.display()
        )
    });
    assert_eq!(
        payload["candidates_count"],
        0,
        "trash must not become a deletion candidate; payload={payload}; log={}",
        result.log_path.display()
    );
    assert_eq!(
        payload["total_reclaimable_bytes"],
        0,
        "report-only trash bytes must not count as reclaimable; payload={payload}; log={}",
        result.log_path.display()
    );
    assert!(
        payload["report_only_count"]
            .as_u64()
            .is_some_and(|count| count >= 1),
        "expected report-only trash entry; payload={payload}; log={}",
        result.log_path.display()
    );
    assert!(
        payload["report_only_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes >= 8192),
        "expected report-only byte total; payload={payload}; log={}",
        result.log_path.display()
    );

    let report_only = payload["report_only"]
        .as_array()
        .unwrap_or_else(|| panic!("scan JSON missing report_only array: {payload}"));
    let row = report_only
        .iter()
        .find(|row| row["pattern_name"].as_str() == Some("home-trash-report"))
        .unwrap_or_else(|| {
            panic!(
                "home-trash-report row missing from report_only entries; payload={payload}; log={}",
                result.log_path.display()
            )
        });
    assert_eq!(row["decision"].as_str(), Some("Keep"));
    assert!(
        row["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("/.Trash/old-session")),
        "unexpected report-only path: {row}"
    );
    assert!(
        row["veto_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("cleanup rule is report-only")),
        "missing report-only veto reason: {row}"
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn scan_reports_home_trash_without_candidate() {}

#[test]
fn scan_json_reports_v2_engine_and_opaque_pruning_metrics() {
    let tmp = tempfile::tempdir().expect("create scan metrics fixture");
    let root = tmp.path().join("project");
    let target = root.join("target");
    fs::create_dir_all(
        target
            .join("debug")
            .join("deps")
            .join("crate_000")
            .join("src"),
    )
    .expect("create synthetic target tree");
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n").expect("write Cargo.toml");
    fs::write(
        target
            .join("debug")
            .join("deps")
            .join("crate_000")
            .join("src")
            .join("lib.rs"),
        b"pub fn demo() {}\n",
    )
    .expect("write synthetic source");

    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).expect("create state directory");
    let config_path = tmp.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            "[paths]\nstate_file = \"{}\"\nsqlite_db = \"{}\"\njsonl_log = \"{}\"\nballast_dir = \"{}\"\n\n[scanner]\ninclude_user_temp_dir = false\nengine = \"v2\"\nroot_paths = [\"{}\"]\nmin_file_age_minutes = 0\n",
            state_dir.join("state.json").display(),
            state_dir.join("activity.sqlite3").display(),
            state_dir.join("activity.jsonl").display(),
            state_dir.join("ballast").display(),
            root.display(),
        ),
    )
    .expect("write scan metrics config");

    let config_str = config_path.to_string_lossy().to_string();
    let root_str = root.to_string_lossy().to_string();
    let result = common::run_cli_case(
        "scan_json_reports_v2_engine_and_opaque_pruning_metrics",
        &["--config", &config_str, "--json", "scan", &root_str],
    );
    assert_cli_success(&result, "v2 scan metrics");

    let payload = parse_json_stdout(&result);
    assert_eq!(payload["scanner_engine"].as_str(), Some("v2"));
    assert_eq!(
        payload["scanner_dispatch"].as_str(),
        Some("v2_opaque_pruning_walker")
    );
    assert_eq!(payload["opaque_pruning"].as_bool(), Some(true));
    assert_eq!(payload["opaque_pruned_dirs"].as_u64(), Some(1));
    assert!(
        payload
            .get("process_cpu_micros")
            .is_some_and(|value| value.is_null() || value.as_u64().is_some()),
        "scan JSON should include a nullable process_cpu_micros field for A/B artifacts; payload={payload}"
    );
    assert!(
        payload["scanned_entries"]
            .as_u64()
            .is_some_and(|entries| entries < 10),
        "v2 scan should report an opaque root without descending; payload={payload}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_status_json_matches_diskutil_apfs_capacity() {
    let _capacity_guard = MACOS_APFS_CAPACITY_TEST_LOCK
        .lock()
        .expect("APFS capacity test lock should not be poisoned");

    let result = common::run_cli_case(
        "macos_status_json_matches_diskutil_apfs_capacity",
        &["status", "--json"],
    );
    assert!(
        result.status.success(),
        "status --json failed; stderr={:?}; log={}",
        result.stderr,
        result.log_path.display()
    );
    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected status JSON, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    let mounts = payload["pressure"]["mounts"].as_array().unwrap_or_else(|| {
        panic!(
            "status JSON missing pressure.mounts array; payload={payload}; log={}",
            result.log_path.display()
        )
    });
    let data_mount = mounts
        .iter()
        .find(|mount| mount["is_primary"].as_bool() == Some(true))
        .or_else(|| {
            mounts.iter().find(|mount| {
                mount["path"]
                    .as_str()
                    .is_some_and(|path| path == "/System/Volumes/Data")
            })
        })
        .unwrap_or_else(|| {
            panic!(
                "status JSON did not include primary APFS Data mount; payload={payload}; log={}",
                result.log_path.display()
            )
        });

    let container_id = data_mount["container_id"]
        .as_str()
        .expect("primary APFS mount should report container_id");
    let (diskutil_total, diskutil_available) =
        diskutil_container_capacity(container_id, &format!("status_mount={data_mount}"));

    assert_eq!(data_mount["free_excludes_purgeable"], true);
    assert_eq!(data_mount["is_primary"], true);
    assert_eq!(data_mount["volume_role"].as_str(), Some("Data"));

    assert_json_bytes_close(
        data_mount,
        "container_total",
        diskutil_total,
        MACOS_LIVE_CAPACITY_TOLERANCE_BYTES,
    );
    assert_json_bytes_close(
        data_mount,
        "total",
        diskutil_total,
        MACOS_LIVE_CAPACITY_TOLERANCE_BYTES,
    );
    assert_json_bytes_close(
        data_mount,
        "container_available",
        diskutil_available,
        macos_live_available_capacity_tolerance(data_mount),
    );
    assert_json_bytes_close(
        data_mount,
        "free",
        diskutil_available,
        macos_live_available_capacity_tolerance(data_mount),
    );

    let apfs = &data_mount["platform"]["darwin"]["apfs"];
    assert_eq!(apfs["container_id"].as_str(), Some(container_id));
    assert_eq!(apfs["volume_role"].as_str(), Some("Data"));
    assert_eq!(apfs["free_excludes_purgeable"], true);
    assert_json_bytes_close(
        apfs,
        "container_total_bytes",
        diskutil_total,
        MACOS_LIVE_CAPACITY_TOLERANCE_BYTES,
    );
    assert_json_bytes_close(
        apfs,
        "container_available_bytes",
        diskutil_available,
        macos_live_available_capacity_tolerance(data_mount),
    );
}

#[cfg(target_os = "macos")]
fn assert_json_bytes_close(mount: &Value, key: &'static str, expected: u64, tolerance: u64) {
    let actual = mount[key]
        .as_u64()
        .unwrap_or_else(|| panic!("status mount field {key} should be a u64: {mount}"));
    let delta = actual.abs_diff(expected);
    assert!(
        delta <= tolerance,
        "{key} mismatch exceeded tolerance: status={actual} diskutil={expected} delta={delta} tolerance={tolerance}; status_mount={mount}"
    );
}

#[cfg(target_os = "macos")]
fn macos_live_available_capacity_tolerance(payload: &Value) -> u64 {
    let total = payload["container_total"]
        .as_u64()
        .or_else(|| payload["container_total_bytes"].as_u64())
        .unwrap_or(0);
    MACOS_LIVE_CAPACITY_TOLERANCE_BYTES.max(total / MACOS_LIVE_AVAILABLE_CAPACITY_TOLERANCE_RATIO)
}

#[cfg(target_os = "macos")]
fn diskutil_container_capacity(container_id: &str, context: &str) -> (u64, u64) {
    let diskutil = std::process::Command::new("/usr/sbin/diskutil")
        .args(["apfs", "list", "-plist"])
        .output()
        .expect("diskutil should execute on macOS");
    assert!(
        diskutil.status.success(),
        "diskutil apfs list -plist failed: status={} stderr={}",
        diskutil.status,
        String::from_utf8_lossy(&diskutil.stderr)
    );
    let inventory =
        storage_ballast_helper::platform::macos::sys::parse_apfs_inventory(&diskutil.stdout)
            .expect("diskutil APFS plist should parse");
    let container = inventory
        .containers
        .iter()
        .find(|container| container.container_id == container_id)
        .unwrap_or_else(|| {
            panic!("container_id {container_id:?} not found in diskutil inventory; {context}")
        });
    let total = container
        .capacity_total_bytes
        .expect("diskutil container should include total capacity");
    let available = container
        .capacity_available_bytes
        .expect("diskutil container should include available capacity");
    (total, available)
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macos_status_json_matches_diskutil_apfs_capacity() {}

#[cfg(target_os = "macos")]
#[test]
fn macos_check_json_matches_diskutil_apfs_capacity() {
    let _capacity_guard = MACOS_APFS_CAPACITY_TEST_LOCK
        .lock()
        .expect("APFS capacity test lock should not be poisoned");

    let result = common::run_cli_case(
        "macos_check_json_matches_diskutil_apfs_capacity",
        &["--json", "check", "--target-free", "0", "/"],
    );
    assert!(
        result.status.success(),
        "check --json failed; stderr={:?}; log={}",
        result.stderr,
        result.log_path.display()
    );
    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected check JSON, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });

    let container_id = payload["container_id"]
        .as_str()
        .expect("check JSON should report APFS container_id for /");
    let (diskutil_total, diskutil_available) =
        diskutil_container_capacity(container_id, &format!("payload={payload}"));

    assert_eq!(payload["command"].as_str(), Some("check"));
    assert_eq!(payload["status"].as_str(), Some("ok"));
    assert_json_bytes_close(
        &payload,
        "container_total_bytes",
        diskutil_total,
        MACOS_LIVE_CAPACITY_TOLERANCE_BYTES,
    );
    assert_json_bytes_close(
        &payload,
        "total_bytes",
        diskutil_total,
        MACOS_LIVE_CAPACITY_TOLERANCE_BYTES,
    );
    assert_json_bytes_close(
        &payload,
        "container_available_bytes",
        diskutil_available,
        macos_live_available_capacity_tolerance(&payload),
    );
    assert_json_bytes_close(
        &payload,
        "free_bytes",
        diskutil_available,
        macos_live_available_capacity_tolerance(&payload),
    );

    let apfs = &payload["platform"]["darwin"]["apfs"];
    assert_eq!(apfs["container_id"].as_str(), Some(container_id));
    assert_eq!(apfs["free_excludes_purgeable"], true);
    assert_json_bytes_close(
        apfs,
        "container_total_bytes",
        diskutil_total,
        MACOS_LIVE_CAPACITY_TOLERANCE_BYTES,
    );
    assert_json_bytes_close(
        apfs,
        "container_available_bytes",
        diskutil_available,
        macos_live_available_capacity_tolerance(&payload),
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macos_check_json_matches_diskutil_apfs_capacity() {}

#[cfg(target_os = "macos")]
#[test]
fn macos_apfs_ballast_preallocates_and_releases_space() {
    const BALLAST_BYTES: u64 = 1024 * 1024 * 1024;
    const MIN_AVAILABLE_BYTES: u64 = 3 * BALLAST_BYTES;
    const RECOVERY_FLOOR_BYTES: u64 = BALLAST_BYTES / 2;

    if std::env::var_os("CI").is_none() && std::env::var_os("SBH_RUN_APFS_BALLAST_TEST").is_none() {
        eprintln!(
            "skipping APFS ballast integration test outside CI; set SBH_RUN_APFS_BALLAST_TEST=1 to run locally"
        );
        return;
    }
    let _capacity_guard = MACOS_APFS_CAPACITY_TEST_LOCK
        .lock()
        .expect("APFS capacity test lock should not be poisoned");

    let platform = storage_ballast_helper::platform::current();
    let dir = tempfile::Builder::new()
        .prefix("sbh-apfs-ballast-")
        .tempdir()
        .expect("create APFS ballast test directory");
    let Some(before_provision) =
        apfs_ballast_start_available_or_skip(&platform, dir.path(), MIN_AVAILABLE_BYTES)
    else {
        return;
    };

    let mut manager = BallastManager::new(
        dir.path().to_path_buf(),
        BallastConfig {
            file_count: 1,
            file_size_bytes: BALLAST_BYTES,
            replenish_cooldown_minutes: 0,
            auto_provision: true,
            overrides: std::collections::BTreeMap::new(),
        },
    )
    .expect("create ballast manager");
    // The byte check above gates this test; the percentage floor would make
    // it depend on how full the volume is.
    manager.set_provision_floor(0.0);
    let provision = manager
        .provision(None)
        .expect("provision 1 GiB APFS ballast");
    assert_eq!(provision.files_created, 1);
    assert!(
        provision.errors.is_empty(),
        "provision errors: {:?}",
        provision.errors
    );

    let ballast_path = dir.path().join("SBH_BALLAST_FILE_00001.dat");
    assert_eq!(
        fs::metadata(&ballast_path)
            .expect("ballast file metadata")
            .len(),
        BALLAST_BYTES
    );
    let allocated_bytes = platform
        .file_block_count(&ballast_path)
        .expect("read ballast block count")
        .checked_mul(512)
        .expect("block count should not overflow");
    assert!(
        allocated_bytes >= BALLAST_BYTES,
        "APFS ballast file is underallocated: allocated={allocated_bytes} expected={BALLAST_BYTES}"
    );

    let after_provision = platform
        .capacity(dir.path())
        .expect("read capacity after provision")
        .available_bytes;
    let release = manager.release(1).expect("release APFS ballast");
    assert_eq!(release.files_released, 1);
    assert_eq!(release.bytes_freed, BALLAST_BYTES);
    assert!(
        release.errors.is_empty(),
        "release errors: {:?}",
        release.errors
    );
    assert!(
        !ballast_path.exists(),
        "released APFS ballast file should be removed"
    );

    assert_apfs_available_bytes_recovers(
        &platform,
        dir.path(),
        before_provision,
        after_provision,
        allocated_bytes,
        RECOVERY_FLOOR_BYTES,
        &release.warnings,
    );
}

#[cfg(target_os = "macos")]
fn apfs_ballast_start_available_or_skip(
    platform: &impl Platform,
    path: &Path,
    min_available_bytes: u64,
) -> Option<u64> {
    let capacity = platform
        .capacity(path)
        .expect("read capacity for APFS ballast tempdir");
    if !capacity.fs_type.eq_ignore_ascii_case("apfs") {
        eprintln!(
            "skipping APFS ballast integration test on non-APFS filesystem {} at {}",
            capacity.fs_type,
            capacity.mount_point.display()
        );
        return None;
    }
    if capacity.available_bytes < min_available_bytes {
        eprintln!(
            "skipping APFS ballast integration test: {} available bytes is below {} byte safety floor",
            capacity.available_bytes, min_available_bytes
        );
        return None;
    }
    let snapshots = match platform.local_time_machine_snapshots(&capacity.mount_point) {
        Ok(snapshots) => snapshots,
        Err(error) => {
            eprintln!(
                "skipping APFS ballast integration test because local snapshot inspection failed on {}: {error}",
                capacity.mount_point.display()
            );
            return None;
        }
    };
    if !snapshots.is_empty() {
        eprintln!(
            "skipping APFS ballast integration test because {} local Time Machine snapshots are present on {}",
            snapshots.len(),
            capacity.mount_point.display()
        );
        return None;
    }
    Some(capacity.available_bytes)
}

#[cfg(target_os = "macos")]
fn assert_apfs_available_bytes_recovers(
    platform: &impl Platform,
    path: &Path,
    before_provision: u64,
    after_provision: u64,
    allocated_bytes: u64,
    recovery_floor_bytes: u64,
    release_warnings: &[String],
) {
    let allocation_visible =
        before_provision.saturating_sub(after_provision) >= recovery_floor_bytes;
    if !allocation_visible {
        eprintln!(
            "APFS available bytes did not visibly decrease after preallocating ballast; before={before_provision} after_provision={after_provision} allocated_bytes={allocated_bytes}. Skipping free-space recovery subcheck."
        );
        return;
    }

    let target_available = after_provision.saturating_add(recovery_floor_bytes);
    let after_release = wait_for_available_bytes_at_least(
        platform,
        path,
        target_available,
        Duration::from_secs(10),
    )
    .unwrap_or_else(|| {
        platform
            .capacity(path)
            .expect("read final APFS capacity")
            .available_bytes
    });
    assert!(
        after_release >= target_available,
        "APFS free space did not recover after ballast release: after_provision={after_provision} after_release={after_release} target={target_available} release_warnings={release_warnings:?}"
    );
}

#[cfg(target_os = "macos")]
fn wait_for_available_bytes_at_least(
    platform: &impl Platform,
    path: &Path,
    target_available: u64,
    timeout: Duration,
) -> Option<u64> {
    let deadline = Instant::now() + timeout;
    loop {
        let available = platform.capacity(path).ok()?.available_bytes;
        if available >= target_available {
            return Some(available);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macos_apfs_ballast_preallocates_and_releases_space() {}

#[cfg(target_os = "macos")]
#[test]
fn macos_synthetic_writer_surfaces_in_blame_top_rows() {
    const MIN_VISIBLE_WRITER_BYTES: u64 = 90 * 1_048_576;
    const WRITER_MIB: u64 = 112;

    let perl = Path::new("/usr/bin/perl");
    if !perl.exists() {
        eprintln!("skipping sbh blame writer test because /usr/bin/perl is unavailable");
        return;
    }

    let dir = tempfile::Builder::new()
        .prefix("sbh_blame_test_")
        .tempdir_in("/private/tmp")
        .expect("create blame test directory in /private/tmp");
    let data_path = dir.path().join("writer.bin");
    let ready_path = dir.path().join("writer.ready");
    let config_path = dir.path().join("config.toml");
    let state_dir = dir.path().join("state");
    fs::create_dir(&state_dir).expect("create blame state dir");
    fs::create_dir(state_dir.join("ballast")).expect("create blame ballast dir");
    fs::write(
        &config_path,
        format!(
            "[paths]\nstate_file = \"{}\"\nsqlite_db = \"{}\"\njsonl_log = \"{}\"\nballast_dir = \"{}\"\n\n[scanner]\ninclude_user_temp_dir = false\nroot_paths = [\"{}\"]\n",
            state_dir.join("state.json").display(),
            state_dir.join("activity.sqlite3").display(),
            state_dir.join("activity.jsonl").display(),
            state_dir.join("ballast").display(),
            dir.path().display(),
        ),
    )
    .expect("write blame test config");

    let mut writer = ChildGuard::new(spawn_blame_writer(
        perl,
        &data_path,
        &ready_path,
        WRITER_MIB,
    ));
    wait_for_file(&ready_path, Duration::from_secs(15), || {
        if let Ok(Some(status)) = writer.child.try_wait() {
            panic!("synthetic writer exited before ready marker: {status}");
        }
    });

    let config = config_path
        .to_str()
        .expect("config path should be valid UTF-8");
    let result = common::run_cli_case(
        "macos_synthetic_writer_surfaces_in_blame_top_rows",
        &[
            "--config", config, "--json", "blame", "--top", "10", "--since", "1m",
        ],
    );
    assert!(
        result.status.success(),
        "sbh blame failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected blame JSON, parse failed: {err}; stdout={:?}; stderr={:?}; log={}",
            result.stdout,
            result.stderr,
            result.log_path.display()
        )
    });
    let rows = payload["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("blame JSON missing rows array: {payload}"));
    let writer_pid = i64::from(writer.child.id());
    let row = rows
        .iter()
        .find(|row| row["pid"].as_i64() == Some(writer_pid))
        .unwrap_or_else(|| {
            panic!(
                "synthetic writer pid {writer_pid} missing from blame rows; payload={payload}; log={}",
                result.log_path.display()
            )
        });
    let written = row["recent_bytes_written"]
        .as_u64()
        .unwrap_or_else(|| panic!("writer row missing recent_bytes_written: {row}"));
    assert!(
        written >= MIN_VISIBLE_WRITER_BYTES,
        "writer row under-reported writes: written={written} expected_at_least={MIN_VISIBLE_WRITER_BYTES}; row={row}; payload={payload}"
    );
    let open_files = row["open_files"]
        .as_array()
        .unwrap_or_else(|| panic!("writer row missing open_files array: {row}"));
    assert!(
        open_files.iter().any(|path| path
            .as_str()
            .is_some_and(|path| path == data_path.to_string_lossy())),
        "writer row did not report open test file {}; row={row}; payload={payload}",
        data_path.display()
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macos_synthetic_writer_surfaces_in_blame_top_rows() {}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(target_os = "macos")]
fn spawn_blame_writer(perl: &Path, data_path: &Path, ready_path: &Path, writer_mib: u64) -> Child {
    Command::new(perl)
        .arg("-MIO::Handle")
        .arg("-e")
        .arg(
            r#"
my ($data_path, $ready_path, $mib) = @ARGV;
open(my $fh, ">", $data_path) or die "open data: $!";
binmode($fh) or die "binmode data: $!";
my $buf = "\0" x 1048576;
for (my $i = 0; $i < $mib; $i++) {
    print {$fh} $buf or die "write data: $!";
}
$fh->flush();
open(my $ready, ">", $ready_path) or die "open ready: $!";
print {$ready} "ready\n" or die "write ready: $!";
close($ready) or die "close ready: $!";
sleep 30;
"#,
        )
        .arg(data_path)
        .arg(ready_path)
        .arg(writer_mib.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn synthetic blame writer")
}

#[cfg(unix)]
fn wait_for_file(path: &Path, timeout: Duration, mut poll: impl FnMut()) {
    let deadline = Instant::now() + timeout;
    while !path.exists() {
        poll();
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn daemon_exits_nonzero_when_rss_hard_cap_exceeded() {
    let dir = tempfile::tempdir().expect("create rss hard cap test dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir(&scan_root).expect("create scan root");
    fs::create_dir(&state_dir).expect("create state dir");
    fs::create_dir(&ballast_dir).expect("create ballast dir");

    let config_path = dir.path().join("config.toml");
    let stderr_path = dir.path().join("daemon.stderr");
    write_rss_hard_cap_test_config(&config_path, &scan_root, &state_dir, &ballast_dir);

    let stderr = fs::File::create(&stderr_path).expect("create daemon stderr log");
    let mut daemon = ChildGuard::new(
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config_path)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .expect("spawn daemon with tiny RSS hard cap"),
    );

    let status = wait_for_child_exit(&mut daemon.child, Duration::from_secs(10));
    assert!(
        !status.success(),
        "RSS hard cap breach should exit nonzero, got {status}"
    );

    let stderr = fs::read_to_string(&stderr_path).expect("read daemon stderr");
    assert!(
        stderr.contains("RSS") && stderr.contains("hard limit"),
        "daemon stderr should explain RSS hard limit breach; stderr:\n{stderr}"
    );

    let state_path = state_dir.join("state.json");
    // The daemon waits a second for this write, and says so when a busy disk
    // took longer.
    let state = storage_ballast_helper::daemon::self_monitor::SelfMonitor::read_state(&state_path)
        .unwrap_or_else(|error| panic!("hard cap exit should persist state: {error}; {stderr}"));
    assert!(
        state.memory_rss_bytes > 1,
        "state should contain fatal RSS sample, got {}",
        state.memory_rss_bytes
    );
}

fn write_liveness_daemon_config(
    config_path: &Path,
    scan_root: &Path,
    state_dir: &Path,
    ballast_dir: &Path,
) {
    let state_file = state_dir.join("state.json");
    let sqlite_db = state_dir.join("activity.sqlite3");
    let jsonl_log = state_dir.join("activity.jsonl");
    let config = format!(
        r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[pressure]
poll_interval_ms = 100

[pressure.prediction]
enabled = false

[scanner]
include_user_temp_dir = false
rch_staging_bases = []
root_paths = ["{}"]
min_file_age_minutes = 60
max_depth = 1
parallelism = 1
dry_run = true

[ballast]
file_count = 1
file_size_bytes = 4096

[notifications]
enabled = false
"#,
        toml_path(&state_file),
        toml_path(&sqlite_db),
        toml_path(&jsonl_log),
        toml_path(ballast_dir),
        toml_path(scan_root),
    );
    fs::write(config_path, config).expect("write liveness daemon config");
}

fn status_liveness(config_path: &Path) -> serde_json::Value {
    let output = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(config_path)
        .arg("--json")
        .arg("status")
        .stdin(Stdio::null())
        .output()
        .expect("run sbh status --json");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .unwrap_or_else(|| panic!("status printed no JSON line; stdout:\n{stdout}"));
    serde_json::from_str(line).expect("parse status JSON")
}

/// Opt-in live check (`SBH_NET_TESTS=1`): the updater's asset contract must
/// resolve the *published* layout of a real release. v0.5.1 was hand-published
/// with raw `sbh_<os>_<arch>` binaries and one `SHA256SUMS`; the previous
/// updater guessed a tarball name for it and got HTTP 404.
#[test]
fn updater_resolves_the_live_release_asset_layout() {
    use storage_ballast_helper::cli::update::fetch_release_asset_names;
    use storage_ballast_helper::cli::{HostSpecifier, ReleaseAssetLayout, ReleaseChannel};

    if std::env::var_os("SBH_NET_TESTS").is_none() {
        eprintln!("skipping: set SBH_NET_TESTS=1 to run the live release-asset check");
        return;
    }

    let host = HostSpecifier::detect().expect("detect host");
    let contract = storage_ballast_helper::cli::resolve_updater_artifact_contract(
        host,
        ReleaseChannel::Stable,
        Some("v0.5.1"),
    )
    .expect("resolve contract");
    let names = fetch_release_asset_names(&contract, "v0.5.1").expect("list release assets");
    let resolved = contract
        .resolve_release_asset("v0.5.1", &names)
        .unwrap_or_else(|| panic!("no resolvable asset for this host in {names:?}"));
    assert_eq!(resolved.layout, ReleaseAssetLayout::RawBinary);

    let url = contract.asset_url_for_tag_and_name("v0.5.1", &resolved.asset_name);
    let status = Command::new("curl")
        .args([
            "-sIL",
            "-A",
            storage_ballast_helper::core::HTTP_USER_AGENT,
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            &url,
        ])
        .output()
        .expect("curl HEAD");
    assert_eq!(
        String::from_utf8_lossy(&status.stdout).trim(),
        "200",
        "resolved asset must exist: {url}"
    );
}

/// `sbh status` must decide daemon liveness from the daemon's lock, not from
/// process command lines: before this test existed, any shell whose argv
/// mentioned "sbh" and "daemon" made `daemon_running` true for days after the
/// daemon had been stopped.
#[cfg(unix)]
#[test]
fn status_reports_daemon_liveness_from_lock_not_from_lookalike_processes() {
    let dir = tempfile::tempdir().expect("create liveness test dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir(&scan_root).expect("create scan root");
    fs::create_dir(&state_dir).expect("create state dir");
    fs::create_dir(&ballast_dir).expect("create ballast dir");
    let config_path = dir.path().join("config.toml");
    write_liveness_daemon_config(&config_path, &scan_root, &state_dir, &ballast_dir);

    // A decoy whose command line contains both words the old heuristic
    // matched. It runs for the whole test.
    let _decoy = ChildGuard::new(
        Command::new("sh")
            .arg("-c")
            .arg("sleep 60 # sbh daemon lookalike")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn decoy process"),
    );

    // 1. No daemon has ever run here: not running, no lock, no state.
    let before = status_liveness(&config_path);
    assert_eq!(before["daemon_running"], serde_json::Value::Bool(false));
    assert_eq!(before["daemon_state_reason"], "no_lock_no_state");

    // 2. A real daemon: running, decided by the held lock, pid reported.
    let stderr_path = dir.path().join("daemon.stderr");
    let stderr = fs::File::create(&stderr_path).expect("create daemon stderr log");
    let mut daemon = ChildGuard::new(
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config_path)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .expect("spawn daemon"),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let running = loop {
        let status = status_liveness(&config_path);
        if status["daemon_running"] == serde_json::Value::Bool(true) {
            break status;
        }
        assert!(
            daemon.child.try_wait().expect("poll daemon").is_none(),
            "daemon exited early; stderr:\n{}",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
        assert!(
            Instant::now() < deadline,
            "daemon never reported running; last status: {status}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(running["daemon_state_reason"], "lock_held");
    assert_eq!(
        running["daemon_pid"].as_u64(),
        Some(u64::from(daemon.child.id())),
        "status must report the lock owner's pid"
    );
    assert!(
        state_dir.join("daemon.lock").exists(),
        "daemon must create the lock next to state.json"
    );
    // The lock is taken before the first state.json write; wait for the
    // state file so the post-kill check below exercises "fresh state, no
    // lock holder" rather than "no state at all".
    let state_file = state_dir.join("state.json");
    wait_for_file(&state_file, Duration::from_secs(15), || {
        assert!(
            daemon.child.try_wait().expect("poll daemon").is_none(),
            "daemon exited before writing state.json; stderr:\n{}",
            fs::read_to_string(&stderr_path).unwrap_or_default()
        );
    });

    // 3. Kill it (SIGKILL: no orderly shutdown, state.json stays fresh).
    daemon.child.kill().expect("kill daemon");
    daemon.child.wait().expect("reap daemon");
    let after = status_liveness(&config_path);
    assert_eq!(
        after["daemon_running"],
        serde_json::Value::Bool(false),
        "a killed daemon must not read as running while a lookalike process exists; status: {after}"
    );
    assert_eq!(after["daemon_state_reason"], "lock_released");
    assert_eq!(after["state_stale"], serde_json::Value::Bool(false));
}

/// Migration actions from a `bootstrap --json` report whose target lives
/// under `root`. Host-level footprints (`/etc/sbh`, `/usr/local/bin/sbh`)
/// are outside the fixture and deliberately ignored.
fn bootstrap_actions_under(report: &serde_json::Value, root: &Path) -> Vec<serde_json::Value> {
    report["actions"]
        .as_array()
        .expect("report.actions is an array")
        .iter()
        .filter(|action| {
            action["target"]
                .as_str()
                .is_some_and(|target| Path::new(target).starts_with(root))
        })
        .cloned()
        .collect()
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn bootstrap_repairs_an_isolated_home_footprint_with_backups() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().expect("temp home");
    let home_path = home.path();
    let local_bin = home_path.join(".local").join("bin");
    let data_dir = home_path.join(".local").join("share").join("sbh");
    let config_home = home_path.join(".config");
    fs::create_dir_all(&local_bin).expect("create .local/bin");
    fs::create_dir_all(&data_dir).expect("create data dir");
    fs::create_dir_all(&config_home).expect("create .config");

    // Planted defects: a stale PATH line, duplicate PATH lines, a
    // non-executable binary, and a data dir without state.json.
    let stale_dir = home_path.join("old-install").join("bin");
    let bashrc = home_path.join(".bashrc");
    let stale_line = format!("export PATH=\"{}:$PATH\"  # sbh", stale_dir.display());
    fs::write(
        &bashrc,
        format!("# shell rc\n{stale_line}\nalias ll='ls -l'\n"),
    )
    .expect("write .bashrc");
    let zshrc = home_path.join(".zshrc");
    let good_line = format!("export PATH=\"{}:$PATH\"  # sbh", local_bin.display());
    fs::write(&zshrc, format!("{good_line}\n{good_line}\n")).expect("write .zshrc");
    let binary = local_bin.join("sbh");
    fs::write(&binary, "#!/bin/sh\nexit 0\n").expect("write fake binary");
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let state_file = data_dir.join("state.json");
    assert!(!state_file.exists());

    let home_env = home_path.to_string_lossy().to_string();
    let config_env = config_home.to_string_lossy().to_string();
    let data_env = home_path
        .join(".local")
        .join("share")
        .to_string_lossy()
        .to_string();
    // Units live in the fixture too: run as root on a build worker, bootstrap
    // otherwise found and "repaired" the host's real system unit.
    let unit_dir = home_path.join("systemd-units");
    fs::create_dir_all(&unit_dir).expect("create fixture unit dir");
    let unit_dir_env = unit_dir.to_string_lossy().to_string();
    let env = [
        ("HOME", home_env.as_str()),
        ("XDG_CONFIG_HOME", config_env.as_str()),
        ("XDG_DATA_HOME", data_env.as_str()),
        ("SBH_TEST_MODE", "1"),
        ("SBH_SYSTEMD_UNIT_DIR", unit_dir_env.as_str()),
    ];
    let planted = [
        "stale-path-entry",
        "duplicate-path-entries",
        "binary-permissions",
        "missing-state-file",
    ];

    // 1) Dry run: every planted defect is planned, nothing is touched.
    let dry = common::run_cli_case_with_env(
        "bootstrap_dry_run_json",
        &["bootstrap", "--dry-run", "--json"],
        &env,
    );
    assert_cli_success(&dry, "bootstrap --dry-run --json");
    let dry_json = parse_json_stdout(&dry);
    assert_eq!(dry_json["command"], "bootstrap");
    assert_eq!(dry_json["dry_run"], serde_json::Value::Bool(true));
    let planned_actions = bootstrap_actions_under(&dry_json["report"], home_path);
    let planned_reasons: Vec<&str> = planned_actions
        .iter()
        .filter_map(|action| action["reason"].as_str())
        .collect();
    for reason in planted {
        assert!(
            planned_reasons.contains(&reason),
            "dry run must plan {reason}; planned: {planned_reasons:?}\n{}",
            dry.stdout
        );
    }
    assert!(
        planned_actions
            .iter()
            .all(|action| action["applied"] == serde_json::Value::Bool(false)),
        "dry run never applies"
    );
    assert_eq!(
        fs::metadata(&binary).unwrap().permissions().mode() & 0o111,
        0,
        "dry run must not chmod"
    );
    assert!(fs::read_to_string(&bashrc).unwrap().contains(&stale_line));
    assert!(!state_file.exists(), "dry run must not create state.json");

    // 2) Apply: every fixture action succeeds, mutated files get backups.
    let apply =
        common::run_cli_case_with_env("bootstrap_apply_json", &["bootstrap", "--json"], &env);
    assert_cli_success(&apply, "bootstrap --json");
    let apply_json = parse_json_stdout(&apply);
    let applied_actions = bootstrap_actions_under(&apply_json["report"], home_path);
    assert!(
        applied_actions.len() >= planted.len(),
        "expected at least {} fixture actions, got {applied_actions:?}",
        planted.len()
    );
    for action in &applied_actions {
        assert_eq!(
            action["applied"],
            serde_json::Value::Bool(true),
            "fixture action not applied: {action}"
        );
        assert!(action["error"].is_null(), "fixture action failed: {action}");
    }
    for kind in ["RemoveProfileLine", "DeduplicateProfile", "FixPermissions"] {
        let action = applied_actions
            .iter()
            .find(|action| action["kind"] == kind)
            .unwrap_or_else(|| panic!("no {kind} action in {applied_actions:?}"));
        let backup = action["backup_path"]
            .as_str()
            .unwrap_or_else(|| panic!("{kind} must record a backup: {action}"));
        assert!(
            Path::new(backup).is_file(),
            "{kind} backup must exist on disk: {backup}"
        );
    }
    let bashrc_backup = applied_actions
        .iter()
        .find(|action| action["kind"] == "RemoveProfileLine")
        .and_then(|action| action["backup_path"].as_str())
        .map(PathBuf::from)
        .expect("bashrc backup path");
    assert!(
        fs::read_to_string(&bashrc_backup)
            .unwrap()
            .contains(&stale_line),
        "backup preserves the pre-repair .bashrc"
    );

    let repaired_bashrc = fs::read_to_string(&bashrc).unwrap();
    assert!(
        !repaired_bashrc.contains(&stale_line),
        "stale PATH line removed: {repaired_bashrc}"
    );
    assert!(
        repaired_bashrc.contains("alias ll='ls -l'"),
        "unrelated lines survive: {repaired_bashrc}"
    );
    let repaired_zshrc = fs::read_to_string(&zshrc).unwrap();
    assert_eq!(
        repaired_zshrc
            .lines()
            .filter(|line| line.contains("# sbh"))
            .count(),
        1,
        "duplicate PATH lines collapsed to one: {repaired_zshrc}"
    );
    assert_ne!(
        fs::metadata(&binary).unwrap().permissions().mode() & 0o111,
        0,
        "binary is executable after repair"
    );
    assert!(state_file.is_file(), "state.json initialized");

    // 3) Second pass: nothing under the fixture home is left to repair.
    let again = common::run_cli_case_with_env(
        "bootstrap_second_pass_json",
        &["bootstrap", "--dry-run", "--json"],
        &env,
    );
    assert_cli_success(&again, "bootstrap --dry-run --json (second pass)");
    let again_json = parse_json_stdout(&again);
    let remaining = bootstrap_actions_under(&again_json["report"], home_path);
    assert!(
        remaining.is_empty(),
        "second pass must plan nothing under the fixture: {remaining:?}"
    );
    assert_ne!(
        again_json["report"]["health"], "Broken",
        "repaired fixture must not read as Broken: {}",
        again.stdout
    );

    // 4) doctor --env reports the same scan read-only.
    let doctor =
        common::run_cli_case_with_env("doctor_env_json", &["doctor", "--env", "--json"], &env);
    assert_cli_success(&doctor, "doctor --env --json");
    let doctor_json = parse_json_stdout(&doctor);
    let checks = doctor_json["env"]["checks"]
        .as_array()
        .expect("doctor --env emits env.checks");
    assert!(
        checks.iter().any(|check| check["id"] == "env.health"),
        "doctor --env includes the summary check: {checks:?}"
    );
}

/// `sbh uninstall --user --dry-run --json` plans the isolated home's
/// user-scope footprint plus the loaded config's paths, unloads nothing and
/// removes nothing; a data-removing mode without `--yes` is refused before
/// anything is touched.
#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn uninstall_dry_run_json_plans_the_user_footprint_and_changes_nothing() {
    let home = tempfile::tempdir().expect("temp home");
    let home_path = home.path();
    let local_bin = home_path.join(".local").join("bin");
    fs::create_dir_all(&local_bin).expect("create .local/bin");
    let binary = local_bin.join("sbh");
    fs::write(&binary, "#!/bin/sh\nexit 0\n").expect("write fake binary");
    let unit_dir = home_path.join(".config").join("systemd").join("user");
    fs::create_dir_all(&unit_dir).expect("create user unit dir");
    let unit = unit_dir.join("sbh.service");
    fs::write(&unit, "[Unit]\nDescription=sbh\n").expect("write unit");

    let scan_root = home_path.join("scan-root");
    let state_dir = home_path.join("state");
    let ballast_dir = home_path.join("ballast");
    fs::create_dir_all(&scan_root).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&ballast_dir).unwrap();
    fs::write(state_dir.join("state.json"), "{}").unwrap();
    fs::write(ballast_dir.join("ballast-0.bin"), [0u8; 512]).unwrap();
    let config_path = home_path.join("config.toml");
    write_liveness_daemon_config(&config_path, &scan_root, &state_dir, &ballast_dir);
    let config_arg = config_path.to_string_lossy().to_string();
    let home_env = home_path.to_string_lossy().to_string();
    let env = [("HOME", home_env.as_str())];

    // Conservative dry run: binary + unit planned, data kept, nothing touched.
    let dry = common::run_cli_case_with_env(
        "uninstall_user_dry_run_json",
        &[
            "--config",
            &config_arg,
            "uninstall",
            "--user",
            "--dry-run",
            "--json",
        ],
        &env,
    );
    assert_cli_success(&dry, "uninstall --user --dry-run --json");
    let payload = parse_json_stdout(&dry);
    assert_eq!(payload["action"], "uninstall");
    assert_eq!(payload["service_type"], "systemd");
    assert_eq!(payload["scope"], "user");
    assert_eq!(payload["dry_run"], serde_json::Value::Bool(true));
    assert_eq!(payload["success"], serde_json::Value::Bool(true));
    assert_eq!(
        payload["unit_path"],
        serde_json::json!(unit.to_string_lossy())
    );
    let cleanup = &payload["cleanup"];
    assert_eq!(cleanup["mode"], "Conservative");
    assert_eq!(cleanup["dry_run"], serde_json::Value::Bool(true));
    let actions = cleanup["actions"].as_array().expect("cleanup.actions");
    let planned: Vec<(&str, &str)> = actions
        .iter()
        .map(|action| {
            (
                action["category"].as_str().unwrap_or(""),
                action["path"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert!(
        planned.contains(&("Binary", binary.to_str().unwrap())),
        "plan removes the user binary: {planned:?}"
    );
    assert!(
        planned.contains(&("SystemdUnit", unit.to_str().unwrap())),
        "plan removes the user unit: {planned:?}"
    );
    for (_, path) in &planned {
        assert!(
            Path::new(path).starts_with(home_path),
            "user scope planned outside the fixture home: {path}"
        );
    }
    let kept: Vec<&str> = cleanup["kept"]
        .as_array()
        .expect("cleanup.kept")
        .iter()
        .filter_map(|item| item["category"].as_str())
        .collect();
    assert!(
        kept.contains(&"StateFile"),
        "conservative keeps state: {kept:?}"
    );
    assert!(
        kept.contains(&"BallastPool"),
        "conservative keeps ballast: {kept:?}"
    );
    assert!(binary.exists() && unit.exists(), "dry run removes nothing");

    // Purge dry run: state and ballast move from kept to actions.
    let purge = common::run_cli_case_with_env(
        "uninstall_user_purge_dry_run_json",
        &[
            "--config",
            &config_arg,
            "uninstall",
            "--user",
            "--purge",
            "--dry-run",
            "--json",
        ],
        &env,
    );
    assert_cli_success(&purge, "uninstall --user --purge --dry-run --json");
    let purge_payload = parse_json_stdout(&purge);
    assert_eq!(purge_payload["cleanup"]["mode"], "Purge");
    let purge_categories: Vec<&str> = purge_payload["cleanup"]["actions"]
        .as_array()
        .expect("actions")
        .iter()
        .filter_map(|action| action["category"].as_str())
        .collect();
    for category in ["StateFile", "BallastPool", "Binary", "SystemdUnit"] {
        assert!(
            purge_categories.contains(&category),
            "purge plans {category}: {purge_categories:?}"
        );
    }
    assert!(
        purge_payload["cleanup"]["kept"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    // A data-removing mode without --yes is refused up front (stdout is not
    // a terminal here); the fixture is untouched.
    let refused = common::run_cli_case_with_env(
        "uninstall_user_purge_without_yes",
        &[
            "--config",
            &config_arg,
            "uninstall",
            "--user",
            "--purge",
            "--json",
        ],
        &env,
    );
    assert!(
        !refused.status.success(),
        "purge without --yes must fail in non-interactive mode; stdout={:?}",
        refused.stdout
    );
    let refusal = parse_json_stdout(&refused);
    assert_eq!(refusal["error"], "non_interactive_without_yes");
    assert!(binary.exists(), "refused purge must not remove the binary");
    assert!(unit.exists(), "refused purge must not remove the unit");
    assert!(
        state_dir.join("state.json").exists(),
        "refused purge must not remove state"
    );
    assert!(
        ballast_dir.join("ballast-0.bin").exists(),
        "refused purge must not remove ballast"
    );
}

/// Base directory for a test that wants its fixture on the real system temp
/// filesystem.
///
/// macOS's `/tmp` is a symlink to `/private/tmp` and these tests assert on the
/// paths sbh reports, so they want the resolved one. Existence is not enough to
/// pick it: a Linux rch worker can carry a root-owned `/private/tmp` (left
/// behind by a synced macOS path) that the test user cannot write, which failed
/// these two tests on hz4 with `PermissionDenied`. Probe for writability.
#[cfg(target_os = "linux")]
fn system_temp_base() -> &'static str {
    let writable = tempfile::Builder::new()
        .prefix("sbh-tmp-probe-")
        .tempdir_in("/private/tmp")
        .is_ok();
    if writable { "/private/tmp" } else { "/tmp" }
}

/// On macOS `/private/tmp` is the real directory `/tmp` symlinks to, so it is
/// already the canonical form these tests compare against. Without this arm
/// the crate's test target does not build on the Mac at all:
/// `clean_quarantines_at_green_and_undo_restores_the_target` is not gated to
/// Linux but calls this helper.
#[cfg(not(target_os = "linux"))]
fn system_temp_base() -> &'static str {
    "/private/tmp"
}

/// `sbh clean --dry-run` records its decisions in the ledger and `sbh explain`
/// reads them back by `--last`, `--id` (every level) and `--path`; an unknown
/// id fails with a hint listing recent ids.
#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn clean_plans_the_larger_target_first_and_reports_the_plan() {
    let base = system_temp_base();
    let dir = tempfile::Builder::new()
        .prefix("sbh-planner-")
        .tempdir_in(base)
        .expect("temp dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&ballast_dir).unwrap();
    let small_root = scan_root.join("small");
    let large_root = scan_root.join("large");
    fs::create_dir_all(&small_root).unwrap();
    fs::create_dir_all(&large_root).unwrap();
    let scan_root = scan_root.canonicalize().unwrap();
    common::create_fake_rust_target(&small_root, Duration::from_hours(72));
    let large = common::create_fake_rust_target(&large_root, Duration::from_hours(72));
    // The large target carries 6 MiB more than the small one.
    fs::write(
        large.join("debug").join("deps").join("big.rlib"),
        vec![0u8; 6 << 20],
    )
    .unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[scanner]
include_user_temp_dir = false
root_paths = ["{}"]
min_file_age_minutes = 0
max_depth = 8
parallelism = 1

[ballast]
file_count = 1
file_size_bytes = 4096

[notifications]
enabled = false

[scoring.batch_risk_budget_by_level]
critical = 1.0
"#,
            toml_path(&state_dir.join("state.json")),
            toml_path(&state_dir.join("activity.sqlite3")),
            toml_path(&state_dir.join("activity.jsonl")),
            toml_path(&ballast_dir),
            toml_path(&scan_root),
        ),
    )
    .expect("write config");
    let config_arg = config_path.to_string_lossy().to_string();
    let root_arg = scan_root.to_string_lossy().to_string();
    let clean = common::run_cli_case(
        "clean_dry_run_plans_the_batch",
        &[
            "--config",
            &config_arg,
            "clean",
            &root_arg,
            "--dry-run",
            "--min-score",
            "0",
            "--json",
        ],
    );
    assert_cli_success(&clean, "clean --dry-run --json");
    assert!(
        clean.stderr.contains("[SBH-PLANNER] level="),
        "stderr={}",
        clean.stderr
    );
    let report: Value = clean
        .stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|v| v.get("plan").is_some())
        .unwrap_or_else(|| panic!("no plan in {}", clean.stdout));
    let plan = &report["plan"];
    let chosen = plan["chosen"].as_array().expect("chosen array");
    assert!(chosen.len() >= 2, "{plan}");
    assert_eq!(chosen[0]["rank"], 1, "{plan}");
    assert!(
        chosen[0]["path"]
            .as_str()
            .is_some_and(|p| p.contains("/large/")),
        "the larger target at the same posterior goes first: {plan}"
    );
    assert!(
        chosen[0]["bytes"].as_u64() > chosen[1]["bytes"].as_u64(),
        "{plan}"
    );
    assert!(
        chosen[0]["decision_id"]
            .as_str()
            .is_some_and(|id| id.len() == 12),
        "{plan}"
    );
    assert!(
        plan["risk_used"].as_f64().is_some_and(|r| r > 0.0),
        "{plan}"
    );
    assert!(
        plan["risk_used"].as_f64() <= plan["risk_budget"].as_f64(),
        "{plan}"
    );
    // The dry run acts in the planner's order.
    let candidates = report["candidates"].as_array().unwrap();
    assert!(
        candidates[0]["path"]
            .as_str()
            .is_some_and(|p| p.contains("/large/")),
        "{report}"
    );
    // The plan is quoted by explain.
    let id = chosen[0]["decision_id"].as_str().unwrap();
    let explain = common::run_cli_case(
        "explain_quotes_the_plan",
        &["--config", &config_arg, "explain", "--id", id, "--json"],
    );
    assert_cli_success(&explain, "explain --id");
    let payload: Value = explain
        .stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|v| v.get("decisions").is_some())
        .unwrap_or_else(|| panic!("no explain payload in {}", explain.stdout));
    let plans = payload["decisions"][0]["plans"]
        .as_array()
        .unwrap_or_else(|| panic!("{payload}"));
    assert!(
        plans
            .iter()
            .any(|p| p.as_str().is_some_and(|t| t.starts_with("chosen 1st:"))),
        "{payload}"
    );
}

/// bd-10yj: `sbh clean` classifies what the walk hands it as `sbh scan` and
/// the daemon do, with the walker's opaque verdict first. A Go build cache
/// under an arbitrary name is recognized only by its structure (`trim.txt`
/// and two-hex shard dirs); `scan` nominated it while `clean`, classifying
/// every entry by name, never considered it. An hfdt-style store's own
/// `target/` (no cargo markers) stays out of both.
#[cfg(target_os = "linux")]
#[test]
fn clean_and_scan_agree_on_what_the_walker_classifies_by_structure() {
    let base = system_temp_base();
    let dir = tempfile::Builder::new()
        .prefix("sbh-walk-class-")
        .tempdir_in(base)
        .expect("temp dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    build_walk_classification_fixture(&scan_root);
    let scan_root = scan_root.canonicalize().unwrap();
    // The second cache stays in use even on a host with full visibility.
    let busy = scan_root.join("ci-gocache-2");
    let _reader = fs::File::open(busy.join("a1/obj-d")).unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[scanner]
include_user_temp_dir = false
root_paths = ["{}"]
min_file_age_minutes = 0
max_depth = 8
parallelism = 1

[notifications]
enabled = false
"#,
            toml_path(&state_dir.join("state.json")),
            toml_path(&state_dir.join("activity.sqlite3")),
            toml_path(&state_dir.join("activity.jsonl")),
            toml_path(&state_dir.join("ballast")),
            toml_path(&scan_root),
        ),
    )
    .expect("write config");
    let config_arg = config_path.to_string_lossy().to_string();
    let root_arg = scan_root.to_string_lossy().to_string();

    let clean = common::run_cli_case(
        "clean_dry_run_classifies_as_the_walk",
        &[
            "--config",
            &config_arg,
            "clean",
            &root_arg,
            "--dry-run",
            "--min-score",
            "0",
            "--json",
        ],
    );
    assert_cli_success(&clean, "clean --dry-run --json");

    // Scoring vetoes must remain explainable even when no candidate is
    // admitted. The walk only descends into the store's unclassified target.
    let last = common::run_cli_case(
        "explain_after_walk_classified_clean",
        &["--config", &config_arg, "explain", "--last", "50", "--json"],
    );
    assert_cli_success(&last, "explain --last 50 --json");
    let history = parse_json_stdout(&last);
    let decisions = history["decisions"].as_array().expect("decision history");
    let held = decisions
        .iter()
        .find(|d| d["path"].as_str().is_some_and(|p| Path::new(p) == busy))
        .expect("clean must record the busy cache decision");
    assert_eq!(held["policy_mode"], "dry_run");
    assert_eq!(held["vetoed"], true, "{held}");
    assert!(held["veto_reason"].as_str().is_some_and(|s| !s.is_empty()));
    let recorded: Vec<_> = decisions
        .iter()
        .filter_map(|d| d["path"].as_str())
        .collect();
    assert!(
        recorded.iter().any(|p| p.ends_with("ci-gocache-1")),
        "clean scored the Go build cache as scan does: {recorded:?}"
    );
    assert!(
        !recorded.iter().any(|p| p.ends_with("store-a/target")),
        "the store's own target was scored as a cargo target: {recorded:?}"
    );

    assert_walk_cache_plan(&clean.stdout, &scan_root, &busy);
}

#[cfg(target_os = "linux")]
fn assert_walk_cache_plan(stdout: &str, scan_root: &Path, busy: &Path) {
    let chosen: Vec<String> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find(|v| v.get("plan").is_some())
        .and_then(|report| report["plan"]["chosen"].as_array().cloned())
        .expect("clean must report its chosen set even when it is empty")
        .iter()
        .filter_map(|c| c["path"].as_str().map(str::to_string))
        .collect();
    assert!(
        !chosen.iter().any(|path| Path::new(path) == busy),
        "{chosen:?}"
    );
    let cache_path = scan_root.join("ci-gocache-1").to_string_lossy().to_string();
    if !common::sees_every_process() {
        assert!(
            !chosen.contains(&cache_path),
            "partial visibility: {chosen:?}"
        );
        return;
    }
    assert!(
        chosen.contains(&cache_path),
        "clean must nominate the Go build cache scan nominates: {chosen:?}\n{stdout}"
    );
}

/// The fixture contains two Go build caches with arbitrary names, an hfdt
/// store with an unmarked `target/`, and a Cargo target beside its manifest.
/// All mtimes are 72 hours old.
#[cfg(target_os = "linux")]
fn build_walk_classification_fixture(scan_root: &Path) {
    for name in ["ci-gocache-1", "ci-gocache-2"] {
        let cache = scan_root.join(name);
        fs::create_dir_all(cache.join("a1")).unwrap();
        fs::create_dir_all(cache.join("ff")).unwrap();
        fs::write(cache.join("trim.txt"), "go build cache\n").unwrap();
        fs::write(cache.join("a1").join("obj-d"), vec![7u8; 1 << 20]).unwrap();
    }
    let store = scan_root.join("store-a");
    fs::create_dir_all(store.join("target/doctor-undo/10726d")).unwrap();
    fs::write(store.join("hfdt.sqlite"), b"SQLite format 3\0").unwrap();
    fs::write(
        store.join("target/doctor-undo/10726d/page.bin"),
        vec![7u8; 1 << 20],
    )
    .unwrap();
    let project = scan_root.join("proj");
    common::create_fake_rust_target(&project, Duration::from_hours(72));
    fs::write(project.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
    let idle = filetime::FileTime::from_system_time(
        std::time::SystemTime::now() - Duration::from_hours(72),
    );
    for entry in walkdir_all(scan_root) {
        let _ = filetime::set_file_mtime(&entry, idle);
    }
}

/// Every path under `root`, directories included.
#[cfg(target_os = "linux")]
fn walkdir_all(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![root.to_path_buf()];
    let mut index = 0;
    while index < out.len() {
        if let Ok(entries) = fs::read_dir(&out[index]) {
            out.extend(entries.flatten().map(|entry| entry.path()));
        }
        index += 1;
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn clean_quarantines_at_green_and_undo_restores_the_target() {
    if !common::sees_every_process() {
        return;
    }
    // Outside the hardcoded source-tree roots (a remote worker's temp dir
    // can sit under the project) and canonical, as `clean` reports paths.
    let base = system_temp_base();
    let dir = tempfile::Builder::new()
        .prefix("sbh-quarantine-")
        .tempdir_in(base)
        .expect("temp dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir_all(&scan_root).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&ballast_dir).unwrap();
    let scan_root = scan_root.canonicalize().unwrap();
    common::create_fake_rust_target(&scan_root, Duration::from_hours(72));
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[scanner]
include_user_temp_dir = false
root_paths = ["{}"]
min_file_age_minutes = 0
max_depth = 8
parallelism = 1

[ballast]
file_count = 1
file_size_bytes = 4096

[notifications]
enabled = false
"#,
            toml_path(&state_dir.join("state.json")),
            toml_path(&state_dir.join("activity.sqlite3")),
            toml_path(&state_dir.join("activity.jsonl")),
            toml_path(&ballast_dir),
            toml_path(&scan_root),
        ),
    )
    .expect("write config");
    let config_arg = config_path.to_string_lossy().to_string();
    let root_arg = scan_root.to_string_lossy().to_string();
    let report_line = |stdout: &str, key: &str| -> Value {
        stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|v| v.get(key).is_some())
            .unwrap_or_else(|| panic!("no JSON line with {key:?} in {stdout:?}"))
    };

    // Layer 7: a manual clean at Green quarantines instead of removing.
    let clean = common::run_cli_case(
        "clean_quarantines_the_target",
        &[
            "--config",
            &config_arg,
            "clean",
            &root_arg,
            "--yes",
            "--target-free",
            "100",
            "--min-score",
            "0",
            "--json",
        ],
    );
    assert_cli_success(&clean, "clean --yes --json");
    let report = report_line(&clean.stdout, "items_quarantined");
    let goal = &report["recovery_goals"][0];
    assert_eq!(goal["required"], false);
    assert_eq!(goal["targets_met"], false);
    assert_eq!(goal["issue"], Value::Null);
    assert_eq!(report["exit_code"], 0);
    assert_eq!(report["items_deleted"], 1, "{report}");
    assert_eq!(report["items_quarantined"], 1, "{report}");
    assert_eq!(
        report["bytes_freed"], 0,
        "quarantine frees nothing: {report}"
    );
    assert_eq!(report["quarantine_unavailable"], 0, "{report}");
    // The engine names the artifact it acted on (the fake target's `debug`
    // tree); everything below follows that path.
    let target = PathBuf::from(
        report["candidates"][0]["path"]
            .as_str()
            .unwrap_or_else(|| panic!("candidate path in {report}")),
    );
    assert!(target.starts_with(&scan_root), "{}", target.display());
    let entry_name = target.file_name().unwrap().to_os_string();
    assert!(!target.exists(), "the target left its original path");
    assert!(
        clean.stderr.contains("[SBH-QUARANTINE] held"),
        "stderr={}",
        clean.stderr
    );
    let store = scan_root.join(".sbh").join("quarantine");
    assert!(store.join(".sbh-protect").exists());

    let list = common::run_cli_case(
        "undo_list_shows_the_held_entry",
        &["--config", &config_arg, "undo", "--list", "--json"],
    );
    assert_cli_success(&list, "undo --list --json");
    let listing = report_line(&list.stdout, "held");
    let held = listing["held"].as_array().expect("held array");
    assert_eq!(held.len(), 1, "{listing}");
    assert_eq!(held[0]["original_path"], target.to_string_lossy().as_ref());
    let decision_id = held[0]["decision_id"].as_str().unwrap().to_string();
    let held_entry = store.join(&decision_id).join(&entry_name);
    assert!(held_entry.is_dir(), "held entry keeps its content");
    let held_files = fs::read_dir(&held_entry).unwrap().count();
    assert!(held_files > 0, "{}", held_entry.display());

    // A second clean finds nothing: the quarantine is never re-scored.
    let again = common::run_cli_case(
        "clean_ignores_the_quarantine",
        &[
            "--config",
            &config_arg,
            "clean",
            &root_arg,
            "--yes",
            "--min-score",
            "0",
            "--json",
        ],
    );
    assert_cli_success(&again, "second clean");
    assert!(
        held_entry.is_dir(),
        "the held entry survives a rescan; stdout={}",
        again.stdout
    );
    let rescan = report_line(&again.stdout, "candidates_count");
    for candidate in rescan["candidates"].as_array().into_iter().flatten() {
        let path = candidate["path"].as_str().unwrap();
        assert!(
            !path.starts_with(store.to_string_lossy().as_ref()),
            "the quarantine is never scored: {candidate}"
        );
    }

    let undo = common::run_cli_case(
        "undo_restores_the_target",
        &["--config", &config_arg, "undo", &decision_id, "--json"],
    );
    assert_cli_success(&undo, "undo <decision-id>");
    let restored = report_line(&undo.stdout, "restored");
    assert_eq!(
        restored["restored"][0]["restored_to"],
        target.to_string_lossy().as_ref(),
        "{restored}"
    );
    assert_eq!(
        fs::read_dir(&target).unwrap().count(),
        held_files,
        "the target is back with its content"
    );
    assert!(!store.join(format!("{decision_id}.json")).exists());
    assert!(
        undo.stderr.contains("[SBH-UNDO] restored"),
        "{}",
        undo.stderr
    );
    let twice = common::run_cli_case(
        "undo_refuses_a_restored_id",
        &["--config", &config_arg, "undo", &decision_id, "--json"],
    );
    assert!(
        !twice.status.success(),
        "a restored id cannot be restored again"
    );

    // --no-quarantine removes for good.
    let unlink = common::run_cli_case(
        "clean_no_quarantine_removes",
        &[
            "--config",
            &config_arg,
            "clean",
            &root_arg,
            "--yes",
            "--no-quarantine",
            "--min-score",
            "0",
            "--json",
        ],
    );
    assert_cli_success(&unlink, "clean --no-quarantine");
    let report = report_line(&unlink.stdout, "items_quarantined");
    assert_eq!(report["items_deleted"], 1, "{report}");
    assert_eq!(report["items_quarantined"], 0, "{report}");
    assert!(
        report["bytes_freed"].as_u64().is_some_and(|b| b > 0),
        "{report}"
    );
    assert!(!target.exists());
    let empty = common::run_cli_case(
        "undo_list_is_empty_after_unlink",
        &["--config", &config_arg, "undo", "--list", "--json"],
    );
    assert_cli_success(&empty, "undo --list after --no-quarantine");
    let still_held = report_line(&empty.stdout, "held");
    assert!(
        still_held["held"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["original_path"] != target.to_string_lossy().as_ref()),
        "nothing held for a path removed for good: {still_held}"
    );
}

/// bd-z1a5: `sbh clean PATH` on a folder the config does not watch. Its
/// quarantine used to be invisible to `status` and `undo --list`, and nothing
/// said that its space would never come back.
#[test]
#[allow(clippy::too_many_lines)]
fn clean_outside_the_watched_folders_stays_visible_and_says_who_empties_it() {
    if !common::sees_every_process() {
        return;
    }
    let dir = tempfile::Builder::new()
        .prefix("sbh-outside-")
        .tempdir_in(system_temp_base())
        .expect("temp dir");
    let base = dir.path().canonicalize().unwrap();
    let (watched, outside, state_dir) = (
        base.join("watched"),
        base.join("outside"),
        base.join("state"),
    );
    for folder in [&watched, &outside, &state_dir, &base.join("ballast")] {
        fs::create_dir_all(folder).unwrap();
    }
    common::create_fake_rust_target(&outside, Duration::from_hours(72));
    let config_path = base.join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[scanner]
include_user_temp_dir = false
root_paths = ["{}"]
min_file_age_minutes = 0
max_depth = 8
parallelism = 1

[ballast]
file_count = 1
file_size_bytes = 4096

[notifications]
enabled = false
"#,
            toml_path(&state_dir.join("state.json")),
            toml_path(&state_dir.join("activity.sqlite3")),
            toml_path(&state_dir.join("activity.jsonl")),
            toml_path(&base.join("ballast")),
            toml_path(&watched),
        ),
    )
    .expect("write config");
    let config_arg = config_path.to_string_lossy().to_string();
    let outside_arg = outside.to_string_lossy().to_string();
    let report = |case: &str, args: &[&str], key: &str| -> Value {
        let result = common::run_cli_case(case, &[&["--config", &config_arg], args].concat());
        assert_cli_success(&result, case);
        result
            .stdout
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|value| value.get(key).is_some())
            .unwrap_or_else(|| panic!("no JSON line with {key:?} in {:?}", result.stdout))
    };
    let clean_args = ["clean", &outside_arg, "--yes", "--min-score", "0"];

    let planned = common::run_cli_case(
        "clean_outside_dry_run_text",
        &[&["--config", &config_arg], &clean_args[..], &["--dry-run"]].concat(),
    );
    assert_cli_success(&planned, "clean --dry-run");
    let store = outside.join(".sbh").join("quarantine");
    assert!(
        planned.stdout.contains(&format!(
            "The space under {} stays occupied: no sbh service is running.",
            store.display()
        )),
        "{}",
        planned.stdout
    );
    assert!(!store.exists(), "a dry run holds nothing");

    let cleaned = report(
        "clean_outside_json",
        &[&clean_args[..], &["--json"]].concat(),
        "items_quarantined",
    );
    assert_eq!(cleaned["items_quarantined"], 1, "{cleaned}");
    let outlook = &cleaned["quarantine"];
    assert_eq!(outlook["expires_after_hours"], 24, "{outlook}");
    assert_eq!(outlook["stores"].as_array().unwrap().len(), 1, "{outlook}");
    assert_eq!(
        outlook["stores"][0]["path"],
        store.to_string_lossy().as_ref()
    );
    assert_eq!(outlook["stores"][0]["emptied_by_service"], false);
    assert_eq!(outlook["stores"][0]["reason"], "no sbh service is running");

    let status = report(
        "status_names_the_outside_store",
        &["status", "--json"],
        "quarantine",
    );
    let found = &status["quarantine"]["outside_watched_folders"];
    assert_eq!(found.as_array().unwrap().len(), 1, "{found}");
    assert_eq!(found[0]["path"], store.to_string_lossy().as_ref());
    assert_eq!(found[0]["entries"], 1, "{found}");
    assert_eq!(found[0]["left_alone_entries"], 0, "{found}");

    let listing = report("undo_list_finds_it", &["undo", "--list", "--json"], "held");
    let held = listing["held"].as_array().unwrap();
    assert_eq!(held.len(), 1, "{listing}");
    let original = PathBuf::from(held[0]["original_path"].as_str().unwrap());
    assert!(original.starts_with(&outside) && !original.exists());

    let restored = report(
        "undo_all_since_restores_it",
        &["undo", "--all-since", "1h", "--json"],
        "restored",
    );
    assert_eq!(restored["restored"].as_array().unwrap().len(), 1);
    assert!(original.is_dir(), "{}", original.display());
    let status = report("status_after_undo", &["status", "--json"], "quarantine");
    assert_eq!(
        status["quarantine"]["outside_watched_folders"],
        serde_json::json!([])
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn explain_reads_back_decisions_recorded_by_clean_dry_run() {
    if common::other_users_hidden() {
        // Every candidate is vetoed there, so clean records no decision.
        eprintln!("skipped: this user cannot see every process");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir_all(&scan_root).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&ballast_dir).unwrap();
    // A directory's age includes its birth time, so a fixture created now can
    // never look old; the config below disables the age floor and the clean
    // runs with --min-score 0 so the target is scored (and recorded) either way.
    let target = common::create_fake_rust_target(&scan_root, Duration::from_hours(72));
    // Beside its manifest: clean classifies as the walk does (bd-10yj), and
    // the walk takes a target whole there or under a temp root, which this
    // tempdir is not where TMPDIR points elsewhere (trj: /scratch/tmp).
    fs::write(scan_root.join("Cargo.toml"), "[package]\nname = \"p\"\n").unwrap();
    let config_path = dir.path().join("config.toml");
    fs::write(
        &config_path,
        format!(
            r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[scanner]
include_user_temp_dir = false
root_paths = ["{}"]
min_file_age_minutes = 0
max_depth = 8
parallelism = 1

[ballast]
file_count = 1
file_size_bytes = 4096

[notifications]
enabled = false
"#,
            toml_path(&state_dir.join("state.json")),
            toml_path(&state_dir.join("activity.sqlite3")),
            toml_path(&state_dir.join("activity.jsonl")),
            toml_path(&ballast_dir),
            toml_path(&scan_root),
        ),
    )
    .expect("write config");
    let config_arg = config_path.to_string_lossy().to_string();
    let root_arg = scan_root.to_string_lossy().to_string();
    // `explain` also lists emergency receipts from the user's home.
    let home = dir.path().join("home").to_string_lossy().to_string();
    let env = [("HOME", home.as_str()), ("XDG_STATE_HOME", home.as_str())];
    let run = |name: &str, args: &[&str]| common::run_cli_case_with_env(name, args, &env);

    // Nothing recorded yet: explain fails with the empty-ledger hint. Root
    // also sees the host's own receipts in /var/lib/sbh/emergency; if there
    // are any, they are all it may show.
    let empty = run(
        "explain_before_any_decision",
        &["--config", &config_arg, "explain", "--last", "1", "--json"],
    );
    assert!(
        !empty.status.success() || parse_json_stdout(&empty)["source"] == "emergency_receipt",
        "no ledger yet must fail: {}",
        empty.stdout
    );

    let clean = run(
        "clean_dry_run_records_decisions",
        &[
            "--config",
            &config_arg,
            "clean",
            &root_arg,
            "--dry-run",
            "--min-score",
            "0",
            "--json",
        ],
    );
    assert_cli_success(&clean, "clean --dry-run --json");
    assert!(
        state_dir.join("activity.sqlite3").exists(),
        "clean records its plan in the ledger; stdout={}",
        clean.stdout
    );

    let last = run(
        "explain_last_json",
        &["--config", &config_arg, "explain", "--last", "50", "--json"],
    );
    assert_cli_success(&last, "explain --last 50 --json");
    let payload = parse_json_stdout(&last);
    assert_eq!(payload["command"], "explain");
    let decisions = payload["decisions"].as_array().expect("decisions array");
    // clean canonicalizes its scan roots (resolve_scan_roots), so on macOS
    // the recorded path carries the /private/var prefix of the tempdir.
    // Accept either spelling of the same tree.
    let target_canonical = target.canonicalize().unwrap_or_else(|_| target.clone());
    let decision = decisions
        .iter()
        .find(|d| {
            d["path"]
                .as_str()
                .is_some_and(|p| Path::new(p) == target || Path::new(p) == target_canonical)
        })
        .unwrap_or_else(|| panic!("no decision for {}: {decisions:?}", target.display()));
    // Listed together with receipts, each record names its own source.
    let source = if payload["source"] == "mixed" {
        &decision["source"]
    } else {
        &payload["source"]
    };
    assert_eq!(source, "sqlite");
    let id = decision["id"].as_str().expect("decision id").to_string();
    assert_eq!(id.len(), 12, "stable ids are 12 hex chars: {id}");
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(decision["policy_mode"], "dry_run");

    // Every level renders for that id, human and JSON.
    for level in ["0", "1", "2", "3"] {
        let by_id = run(
            "explain_by_id_json",
            &[
                "--config",
                &config_arg,
                "explain",
                "--id",
                &id,
                "--level",
                level,
                "--json",
            ],
        );
        assert_cli_success(&by_id, "explain --id --json");
        let by_id_json = parse_json_stdout(&by_id);
        assert_eq!(by_id_json["count"], 1);
        assert_eq!(by_id_json["decisions"][0]["id"], serde_json::json!(id));
        assert!(
            by_id_json["records_with_id"]
                .as_u64()
                .is_some_and(|n| n >= 1)
        );
        let human = run(
            "explain_by_id_human",
            &[
                "--config",
                &config_arg,
                "explain",
                "--id",
                &id,
                "--level",
                level,
            ],
        );
        assert_cli_success(&human, "explain --id (human)");
        assert!(
            human.stdout.contains(&format!("Decision {id}")),
            "human output names the id at level {level}: {}",
            human.stdout
        );
        assert!(human.stdout.contains(&target.to_string_lossy().to_string()));
    }

    let by_path = run(
        "explain_by_path_json",
        &[
            "--config",
            &config_arg,
            "explain",
            "--path",
            &target.to_string_lossy(),
            "--json",
        ],
    );
    assert_cli_success(&by_path, "explain --path --json");
    assert_eq!(
        parse_json_stdout(&by_path)["decisions"][0]["id"],
        serde_json::json!(id)
    );

    // Unknown id: exit 1 with a hint that lists recent ids.
    let unknown = run(
        "explain_unknown_id",
        &[
            "--config",
            &config_arg,
            "explain",
            "--id",
            "000000000000",
            "--json",
        ],
    );
    assert!(!unknown.status.success(), "unknown id must fail");
    assert_eq!(unknown.status.code(), Some(1), "user error exit code");
    let refusal = parse_json_stdout(&unknown);
    assert_eq!(refusal["error"], "no_matching_decision");
    let recent: Vec<String> = refusal["recent_ids"]
        .as_array()
        .expect("recent_ids")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    assert!(
        !recent.is_empty() && recent.iter().all(|r| r.len() == 12),
        "hint lists recent ids: {refusal}"
    );
    assert!(
        unknown.stderr.contains("recent ids:") && recent.iter().all(|r| unknown.stderr.contains(r)),
        "human error carries the hint: {}",
        unknown.stderr
    );
}

/// `config path` and `config validate` resolve through one function, `config
/// path` says why, and `log` explains a missing/unreadable log instead of
/// failing bare.
#[test]
fn config_path_and_validate_agree_and_log_explains_missing_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config_path = dir.path().join("config.toml");
    let missing_log = dir.path().join("nolog").join("activity.jsonl");
    fs::write(
        &config_path,
        format!(
            "[paths]\njsonl_log = \"{}\"\n\n[notifications]\nenabled = false\n",
            toml_path(&missing_log)
        ),
    )
    .expect("write config");
    let config_arg = config_path.to_string_lossy().to_string();

    // --config: explicit source, and validate names the same file.
    let path = common::run_cli_case(
        "config_path_explicit_json",
        &["--config", &config_arg, "config", "path", "--json"],
    );
    assert_cli_success(&path, "config path --json");
    let path_json = parse_json_stdout(&path);
    assert_eq!(path_json["command"], "config path");
    assert_eq!(path_json["source"], "explicit");
    assert_eq!(path_json["exists"], serde_json::Value::Bool(true));
    assert_eq!(path_json["path"], serde_json::json!(config_arg));
    assert!(
        path_json["reason"]
            .as_str()
            .is_some_and(|r| r.contains("--config"))
    );
    let validate = common::run_cli_case(
        "config_validate_explicit_json",
        &["--config", &config_arg, "config", "validate", "--json"],
    );
    assert_cli_success(&validate, "config validate --json");
    let validate_json = parse_json_stdout(&validate);
    assert_eq!(validate_json["valid"], serde_json::Value::Bool(true));
    assert_eq!(
        validate_json["path"], path_json["path"],
        "validate and path must name the same file"
    );
    let human = common::run_cli_case(
        "config_path_explicit_human",
        &["--config", &config_arg, "config", "path"],
    );
    assert_cli_success(&human, "config path");
    assert!(
        human.stdout.contains("Source: --config"),
        "human output explains the source: {}",
        human.stdout
    );

    // SBH_CONFIG: env source.
    let env_path = common::run_cli_case_with_env(
        "config_path_env_json",
        &["config", "path", "--json"],
        &[("SBH_CONFIG", config_arg.as_str())],
    );
    assert_cli_success(&env_path, "config path --json (SBH_CONFIG)");
    let env_json = parse_json_stdout(&env_path);
    assert_eq!(env_json["source"], "env");
    assert_eq!(env_json["path"], serde_json::json!(config_arg));

    // A named file that does not exist: path reports it, validate refuses.
    let missing_cfg = dir.path().join("missing.toml");
    let missing_arg = missing_cfg.to_string_lossy().to_string();
    let missing = common::run_cli_case(
        "config_path_missing_json",
        &["--config", &missing_arg, "config", "path", "--json"],
    );
    assert_cli_success(&missing, "config path --json (missing)");
    let missing_json = parse_json_stdout(&missing);
    assert_eq!(missing_json["exists"], serde_json::Value::Bool(false));
    assert_eq!(missing_json["source"], "explicit");
    let invalid = common::run_cli_case(
        "config_validate_missing",
        &["--config", &missing_arg, "config", "validate", "--json"],
    );
    assert!(
        !invalid.status.success(),
        "validate must fail for a missing --config"
    );

    // log: the configured log does not exist -> structured refusal naming it.
    let log = common::run_cli_case(
        "log_missing_json",
        &["--config", &config_arg, "log", "--json"],
    );
    assert!(
        !log.status.success(),
        "log must fail when the file is missing"
    );
    let log_json = parse_json_stdout(&log);
    assert_eq!(log_json["command"], "log");
    assert_eq!(log_json["error"], "no_log_file");
    assert_eq!(
        log_json["log_path"],
        serde_json::json!(missing_log.to_string_lossy())
    );
    assert!(
        log.stderr.contains("log file not found"),
        "human error names the problem: {}",
        log.stderr
    );
}

#[test]
fn log_tail_preserves_json_records_and_honors_human_output() {
    let fixture = tempfile::tempdir().unwrap();
    let config_path = fixture.path().join("config.toml");
    let log_path = fixture.path().join("activity.jsonl");
    fs::write(
        &config_path,
        format!("[paths]\njsonl_log = {:?}\n", log_path.to_str().unwrap()),
    )
    .unwrap();
    fs::write(
        &log_path,
        "{\"ts\":\"first\",\"event\":\"scan\",\"bytes\":1}\n\
         {\"event\":\"pressure\"}\n\
         {\"ts\":\"second\",\"event\":\"scan\",\"bytes\":2}\n\
         broken { record\n",
    )
    .unwrap();
    let config_arg = config_path.to_str().unwrap();
    let json = common::run_cli_case(
        "log_tail_filtered_json",
        &[
            "--config", config_arg, "log", "--tail", "2", "--type", "SCAN", "--json",
        ],
    );
    assert_cli_success(&json, "log --json");
    let records: Vec<Value> = json
        .stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["bytes"], 1);
    assert_eq!(records[1]["bytes"], 2);
    let human = common::run_cli_case(
        "log_tail_filtered_human",
        &[
            "--config", config_arg, "log", "--tail", "1", "--type", "scan",
        ],
    );
    assert_cli_success(&human, "log in human mode");
    assert_eq!(human.stdout.trim(), "second  scan");
    let damaged = common::run_cli_case(
        "log_tail_damaged_json",
        &["--config", config_arg, "log", "--tail", "1", "--json"],
    );
    assert_cli_success(&damaged, "log of damaged JSONL");
    let record = parse_json_stdout(&damaged);
    assert_eq!(record["event"], "invalid_log_line");
    assert_eq!(record["raw"], "broken { record");
}

#[test]
fn log_follow_streams_json_after_rename_and_copytruncate_rotation() {
    use std::io::{BufRead, BufReader};
    use std::sync::mpsc;

    let fixture = tempfile::tempdir().unwrap();
    let config_path = fixture.path().join("config.toml");
    let log_path = fixture.path().join("activity.jsonl");
    fs::write(
        &config_path,
        format!("[paths]\njsonl_log = {:?}\n", log_path.to_str().unwrap()),
    )
    .unwrap();
    fs::write(&log_path, "{\"event\":\"ready\"}\n").unwrap();
    let child = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(&config_path)
        .args(["log", "--json", "--follow", "--tail", "1"])
        .env("SBH_OUTPUT_FORMAT", "human")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child = ChildGuard::new(child);
    let stdout = child.child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    let output_reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let next = || -> Value {
        let line = receiver
            .recv_timeout(Duration::from_secs(15))
            .expect("a complete log record should reach the pipe promptly")
            .unwrap();
        serde_json::from_str(&line).expect("--json must emit JSONL during follow")
    };
    assert_eq!(next()["event"], "ready");

    fs::rename(&log_path, fixture.path().join("activity.jsonl.1")).unwrap();
    fs::write(&log_path, "{\"event\":\"renamed\",\"bytes\":42}\n").unwrap();
    let renamed = next();
    assert_eq!(renamed["event"], "renamed");
    assert_eq!(renamed["bytes"], 42);

    // Rewrite the same inode to a size beyond the old cursor between polls;
    // an EOF-size check alone silently skips the beginning of this generation.
    fs::write(
        &log_path,
        "{\"event\":\"copytruncate\",\"message\":\"new generation longer than the old cursor\"}\n",
    )
    .unwrap();
    assert_eq!(next()["event"], "copytruncate");
    drop(child);
    output_reader.join().unwrap();
}

/// Unknown config keys are reported with a did-you-mean, ignored by default,
/// fatal under `--strict` or `[core] strict_config`, and stop the daemon.
#[test]
#[allow(clippy::too_many_lines)]
fn config_validate_reports_unknown_keys_and_strict_mode_refuses_them() {
    let dir = tempfile::tempdir().expect("temp dir");
    let lenient = dir.path().join("lenient.toml");
    fs::write(
        &lenient,
        "[scanner]\nparalellism = 2\nmax_depth = 4\n\n[scoring.weights]\nlocation = 0.25\n",
    )
    .unwrap();
    let lenient_arg = lenient.to_string_lossy().to_string();

    let validate = common::run_cli_case(
        "config_validate_unknown_keys_json",
        &["--config", &lenient_arg, "config", "validate", "--json"],
    );
    assert_cli_success(&validate, "config validate --json (lenient)");
    let payload = parse_json_stdout(&validate);
    assert_eq!(payload["valid"], serde_json::Value::Bool(true));
    assert_eq!(payload["strict"], serde_json::Value::Bool(false));
    let unknown = payload["unknown_keys"].as_array().expect("unknown_keys");
    let paths: Vec<&str> = unknown.iter().filter_map(|k| k["path"].as_str()).collect();
    assert!(paths.contains(&"scanner.paralellism"), "{paths:?}");
    assert!(paths.contains(&"scoring.weights"), "{paths:?}");
    let typo = unknown
        .iter()
        .find(|k| k["path"] == "scanner.paralellism")
        .expect("typo entry");
    assert_eq!(typo["suggestion"], "did you mean `parallelism`?");

    let human = common::run_cli_case(
        "config_validate_unknown_keys_human",
        &["--config", &lenient_arg, "config", "validate"],
    );
    assert_cli_success(&human, "config validate (lenient)");
    assert!(
        human
            .stdout
            .contains("unknown config key `scanner.paralellism`")
            && human.stdout.contains("did you mean `parallelism`?")
            && human.stdout.contains("[scoring] location_weight"),
        "human output lists keys with hints: {}",
        human.stdout
    );

    let strict = common::run_cli_case(
        "config_validate_strict_json",
        &[
            "--config",
            &lenient_arg,
            "config",
            "validate",
            "--strict",
            "--json",
        ],
    );
    assert!(
        !strict.status.success(),
        "--strict must fail on unknown keys"
    );
    assert_eq!(strict.status.code(), Some(1));
    assert_eq!(
        parse_json_stdout(&strict)["valid"],
        serde_json::Value::Bool(false)
    );

    // A clean file passes --strict.
    let clean = dir.path().join("clean.toml");
    fs::write(&clean, "[scanner]\nparallelism = 2\n").unwrap();
    let clean_arg = clean.to_string_lossy().to_string();
    let strict_ok = common::run_cli_case(
        "config_validate_strict_clean",
        &[
            "--config", &clean_arg, "config", "validate", "--strict", "--json",
        ],
    );
    assert_cli_success(&strict_ok, "config validate --strict (clean)");
    assert!(
        parse_json_stdout(&strict_ok)["unknown_keys"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    // [core] strict_config = true: validate fails and the daemon refuses to start.
    let strict_cfg = dir.path().join("strict.toml");
    fs::write(
        &strict_cfg,
        "[core]\nstrict_config = true\n\n[scanner]\nparalellism = 2\n",
    )
    .unwrap();
    let strict_arg = strict_cfg.to_string_lossy().to_string();
    let by_config = common::run_cli_case(
        "config_validate_strict_config_key",
        &["--config", &strict_arg, "config", "validate", "--json"],
    );
    assert!(!by_config.status.success());
    assert_eq!(
        parse_json_stdout(&by_config)["strict"],
        serde_json::Value::Bool(true)
    );
    let daemon = common::run_cli_case(
        "daemon_refuses_unknown_keys",
        &["--config", &strict_arg, "daemon"],
    );
    assert!(
        !daemon.status.success(),
        "daemon must refuse under strict_config; stdout={} stderr={}",
        daemon.stdout,
        daemon.stderr
    );
    assert!(
        daemon.stderr.contains("refusing to start")
            && daemon.stderr.contains("scanner.paralellism"),
        "daemon names the offending key: {}",
        daemon.stderr
    );
}

/// `ballast status` is read-only: it does not create the pool directory,
/// reports orphaned ballast files instead of deleting them, and lists every
/// volume the daemon would manage.
#[test]
fn ballast_status_is_read_only_and_reports_orphans_and_volumes() {
    let dir = tempfile::tempdir().expect("temp dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir_all(&scan_root).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    let config_path = dir.path().join("config.toml");
    write_liveness_daemon_config(&config_path, &scan_root, &state_dir, &ballast_dir);
    let config_arg = config_path.to_string_lossy().to_string();

    // Pool dir absent: status must not create it.
    let absent = common::run_cli_case(
        "ballast_status_absent_pool",
        &["--config", &config_arg, "ballast", "status", "--json"],
    );
    assert_cli_success(&absent, "ballast status --json (absent pool)");
    assert!(
        !ballast_dir.exists(),
        "status must not create the pool directory"
    );
    let payload = parse_json_stdout(&absent);
    assert_eq!(payload["health"], "empty");
    assert_eq!(payload["available_count"], 0);

    // An orphan (index 9 with file_count 1) survives status and is reported.
    fs::create_dir_all(&ballast_dir).unwrap();
    let orphan = ballast_dir.join("SBH_BALLAST_FILE_00009.dat");
    fs::write(&orphan, b"stale").unwrap();
    let status = common::run_cli_case(
        "ballast_status_orphan",
        &["--config", &config_arg, "ballast", "status", "--json"],
    );
    assert_cli_success(&status, "ballast status --json (orphan)");
    assert!(orphan.exists(), "status must not prune orphans");
    let payload = parse_json_stdout(&status);
    assert_eq!(
        payload["orphans"],
        serde_json::json!([orphan.to_string_lossy()]),
        "orphan is reported: {payload}"
    );
    let volumes = payload["volumes"].as_array().expect("volumes array");
    assert!(
        volumes
            .iter()
            .any(|v| v["ballast_dir"] == serde_json::json!(ballast_dir.to_string_lossy())),
        "the configured pool's volume is listed: {volumes:?}"
    );
    for volume in volumes {
        if volume["skipped"] == serde_json::Value::Bool(false) {
            let pool_dir = PathBuf::from(volume["ballast_dir"].as_str().unwrap());
            assert!(
                pool_dir == ballast_dir || !pool_dir.starts_with(dir.path()),
                "enumeration created nothing under the fixture: {}",
                pool_dir.display()
            );
        }
    }
    let human = common::run_cli_case(
        "ballast_status_orphan_human",
        &["--config", &config_arg, "ballast", "status"],
    );
    assert_cli_success(&human, "ballast status (orphan)");
    assert!(
        human.stdout.contains("Orphans (1 file(s)") && human.stdout.contains("Volumes ("),
        "human output lists orphans and volumes: {}",
        human.stdout
    );
}

/// Whether this process can drive a user service manager (`systemd-run
/// --user`). CI containers and rch workers usually cannot; the notify test
/// skips there and says so.
#[cfg(target_os = "linux")]
fn user_systemd_available() -> bool {
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        return false;
    }
    let state = Command::new("systemctl")
        .args(["--user", "is-system-running"])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default();
    matches!(state.as_str(), "running" | "degraded")
}

#[cfg(target_os = "linux")]
fn systemctl_user_show(unit: &str, property: &str) -> String {
    Command::new("systemctl")
        .args(["--user", "show", "--value", "-p", property, unit])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn user_unit_journal(unit: &str) -> String {
    Command::new("journalctl")
        .args(["--user", "--no-pager", "-o", "cat", "-u", unit])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).to_string())
        .unwrap_or_default()
}

/// Stops the transient unit even when an assertion fails mid-test.
#[cfg(target_os = "linux")]
struct SystemdUserUnitGuard {
    unit: String,
}

#[cfg(target_os = "linux")]
impl Drop for SystemdUserUnitGuard {
    fn drop(&mut self) {
        let _ = Command::new("systemctl")
            .args(["--user", "stop", &self.unit])
            .output();
        let _ = Command::new("systemctl")
            .args(["--user", "reset-failed", &self.unit])
            .output();
    }
}

/// The real systemd proof for the generated unit's `Type=notify` contract:
/// `systemd-run` only returns success once the daemon has sent `READY=1`
/// (a daemon that never notifies fails the start job at `TimeoutStartSec`),
/// `WatchdogSec` stays satisfied by `WATCHDOG=1` heartbeats, the running
/// unit's MainPID is the pid holding the daemon lock, and `systemctl stop`
/// ends with `Result=success` and exit status 0 (`STOPPING=1` + orderly
/// shutdown). Skips where no user service manager is reachable.
/// `doctor --service` against a fixture unit directory shaped like this
/// host's hand-written unit (Type=simple, no hardening, a kill-switch
/// drop-in), then `service reinstall-unit` repairs it in place: backup
/// beside the unit, drop-ins kept, and with `--purge-dropins` moved aside.
#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn doctor_service_reports_unit_drift_and_reinstall_unit_repairs_it() {
    let dir = tempfile::tempdir().expect("temp dir");
    let unit_dir = dir.path().join("units");
    let dropin_dir = unit_dir.join("sbh.service.d");
    fs::create_dir_all(&dropin_dir).unwrap();
    let kill_switch = dir.path().join("HOTLOOP_DISABLED");
    fs::write(&kill_switch, b"").unwrap();
    let hand_written = format!(
        "[Unit]\nDescription=Storage Ballast Helper daemon\nAfter=network.target\n\n[Service]\nType=simple\nExecStart={} daemon --config /etc/sbh/config.toml\nRestart=always\nRestartSec=10\nTimeoutStopSec=30\nUMask=0022\n\n[Install]\nWantedBy=default.target\n",
        common::sbh_bin_path().display()
    );
    let unit_path = unit_dir.join("sbh.service");
    fs::write(&unit_path, &hand_written).unwrap();
    fs::write(
        dropin_dir.join("10-scanner-v2.conf"),
        "[Service]\nEnvironment=SBH_SCANNER_ENGINE=v2\n",
    )
    .unwrap();
    fs::write(
        dropin_dir.join("zz-hotloop-disabled.conf"),
        format!("[Unit]\nConditionPathExists=!{}\n", kill_switch.display()),
    )
    .unwrap();
    let unit_dir_arg = unit_dir.to_string_lossy().to_string();
    let env: [(&str, &str); 2] = [
        ("SBH_TEST_MODE", "1"),
        ("SBH_SYSTEMD_UNIT_DIR", &unit_dir_arg),
    ];
    let check = |payload: &serde_json::Value, id: &str| -> (String, String) {
        let checks = payload["service"]["checks"]
            .as_array()
            .expect("service.checks");
        let check = checks
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("no check {id}: {payload}"));
        (
            check["status"].as_str().unwrap().to_string(),
            check["message"].as_str().unwrap().to_string(),
        )
    };

    // The hand-written unit fails on hardening and on the active gate.
    let before = common::run_cli_case_with_env(
        "doctor_service_drift",
        &["--json", "doctor", "--service", "--user"],
        &env,
    );
    assert_eq!(
        before.status.code(),
        Some(1),
        "drift is a FAIL: {}",
        before.stderr
    );
    let payload = parse_json_stdout(&before);
    assert_eq!(check(&payload, "service-unit-present").0, "PASS");
    let (status, message) = check(&payload, "service-unit-hardening");
    assert_eq!(status, "FAIL", "{payload}");
    // User-scope units are Type=simple on both sides; the priority and
    // hardening directives are what the hand-written unit lacks.
    assert!(message.contains("Service/Nice"), "{message}");
    assert!(message.contains("Service/NoNewPrivileges"), "{message}");
    assert!(message.contains("Service/Restart"), "{message}");
    assert_eq!(
        check(&payload, "service-unit-execstart").0,
        "PASS",
        "{payload}"
    );
    let (status, message) = check(&payload, "service-unit-gates");
    assert_eq!(status, "FAIL", "{payload}");
    assert!(message.contains("HOTLOOP_DISABLED"), "{message}");
    assert!(message.contains("zz-hotloop-disabled.conf"), "{message}");
    assert_eq!(
        check(&payload, "service-unit-dropins").0,
        "WARN",
        "{payload}"
    );

    // Reinstall keeps the drop-ins and the gate, so the gate still fails.
    let reinstall = common::run_cli_case_with_env(
        "service_reinstall_unit",
        &["--json", "service", "--systemd", "--user", "reinstall-unit"],
        &env,
    );
    assert_cli_success(&reinstall, "service reinstall-unit");
    let payload = parse_json_stdout(&reinstall);
    assert_eq!(payload["changed"], true);
    assert_eq!(
        payload["daemon_reloaded"], false,
        "skipped under the test override"
    );
    let backup = PathBuf::from(payload["backup_path"].as_str().expect("backup path"));
    assert_eq!(fs::read_to_string(&backup).unwrap(), hand_written);
    let rewritten = fs::read_to_string(&unit_path).unwrap();
    assert!(rewritten.contains("NoNewPrivileges=true"), "{rewritten}");
    assert!(rewritten.contains("Nice=19"), "{rewritten}");
    assert!(
        rewritten.contains(" daemon --config /etc/sbh/config.toml\n"),
        "the unit's --config survives the repair: {rewritten}"
    );
    assert_eq!(
        payload["dropins_kept"].as_array().unwrap().len(),
        2,
        "{payload}"
    );
    assert_eq!(
        payload["drift_after"], "FAIL",
        "the gate remains: {payload}"
    );

    let after = common::run_cli_case_with_env(
        "doctor_service_after_reinstall",
        &["--json", "doctor", "--service", "--user"],
        &env,
    );
    let payload = parse_json_stdout(&after);
    assert_eq!(
        check(&payload, "service-unit-hardening").0,
        "PASS",
        "{payload}"
    );
    assert_eq!(check(&payload, "service-unit-gates").0, "FAIL", "{payload}");

    // Purging moves the drop-ins aside (never deletes them); the unit is clean.
    let purge = common::run_cli_case_with_env(
        "service_reinstall_unit_purge",
        &[
            "--json",
            "service",
            "--systemd",
            "--user",
            "reinstall-unit",
            "--purge-dropins",
        ],
        &env,
    );
    assert_cli_success(&purge, "service reinstall-unit --purge-dropins");
    let payload = parse_json_stdout(&purge);
    let moved = payload["dropins_moved"].as_array().unwrap();
    assert_eq!(moved.len(), 2, "{payload}");
    for entry in moved {
        assert!(!Path::new(entry["from"].as_str().unwrap()).exists());
        assert!(Path::new(entry["to"].as_str().unwrap()).exists(), "{entry}");
    }
    assert_eq!(payload["drift_after"], "PASS", "{payload}");

    let clean = common::run_cli_case_with_env(
        "doctor_service_clean",
        &["--json", "doctor", "--service", "--user"],
        &env,
    );
    assert_cli_success(&clean, "doctor --service after purge");
    let payload = parse_json_stdout(&clean);
    for id in [
        "service-unit-present",
        "service-unit-hardening",
        "service-unit-execstart",
        "service-unit-gates",
        "service-unit-dropins",
        "service-unit-other",
    ] {
        assert_eq!(check(&payload, id).0, "PASS", "{id}: {payload}");
    }
}

#[cfg(target_os = "linux")]
#[test]
#[allow(clippy::too_many_lines)]
fn systemd_notify_unit_reaches_active_stays_alive_and_stops_cleanly() {
    if !user_systemd_available() {
        eprintln!("skip: no user systemd manager reachable (systemctl --user is-system-running)");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir_all(&scan_root).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&ballast_dir).unwrap();
    let config_path = dir.path().join("config.toml");
    write_liveness_daemon_config(&config_path, &scan_root, &state_dir, &ballast_dir);

    let unit = format!("sbh-e2e-notify-{}", std::process::id());
    let _guard = SystemdUserUnitGuard { unit: unit.clone() };
    let bin = common::sbh_bin_path();

    // Start job: blocks until READY=1 arrives or TimeoutStartSec expires.
    let started_at = Instant::now();
    let start = Command::new("systemd-run")
        .args([
            "--user",
            "--collect",
            "--unit",
            &unit,
            "-p",
            "Type=notify",
            "-p",
            "NotifyAccess=main",
            "-p",
            "TimeoutStartSec=20",
            "-p",
            "WatchdogSec=4",
            "-p",
            "TimeoutStopSec=30",
        ])
        .arg(&bin)
        .arg("--config")
        .arg(&config_path)
        .arg("daemon")
        .output()
        .expect("run systemd-run");
    assert!(
        start.status.success(),
        "start job must complete on READY=1 within TimeoutStartSec; systemd-run: {}\njournal:\n{}",
        String::from_utf8_lossy(&start.stderr),
        user_unit_journal(&unit)
    );
    let start_elapsed = started_at.elapsed();
    assert!(
        start_elapsed < Duration::from_secs(20),
        "READY=1 must arrive before the start timeout, took {start_elapsed:?}"
    );
    assert_eq!(systemctl_user_show(&unit, "ActiveState"), "active");
    assert_eq!(systemctl_user_show(&unit, "SubState"), "running");
    assert_eq!(systemctl_user_show(&unit, "NotifyAccess"), "main");

    // The unit's main pid is the daemon holding the lock next to state.json.
    let main_pid: u64 = systemctl_user_show(&unit, "MainPID")
        .parse()
        .expect("MainPID");
    let deadline = Instant::now() + Duration::from_secs(10);
    let liveness = loop {
        let liveness = status_liveness(&config_path);
        if liveness["daemon_running"] == serde_json::Value::Bool(true) || Instant::now() > deadline
        {
            break liveness;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(liveness["daemon_state_reason"], "lock_held", "{liveness}");
    assert_eq!(
        liveness["daemon_pid"].as_u64(),
        Some(main_pid),
        "{liveness}"
    );

    // Watchdog: heartbeats at WatchdogSec/2 keep the timestamp advancing and
    // the unit alive well past WatchdogSec.
    let first_ping: u64 = systemctl_user_show(&unit, "WatchdogTimestampMonotonic")
        .parse()
        .unwrap_or(0);
    std::thread::sleep(Duration::from_secs(9));
    let later_ping: u64 = systemctl_user_show(&unit, "WatchdogTimestampMonotonic")
        .parse()
        .unwrap_or(0);
    assert!(
        later_ping > first_ping,
        "WATCHDOG=1 heartbeats must advance WatchdogTimestampMonotonic ({first_ping} -> {later_ping}); journal:\n{}",
        user_unit_journal(&unit)
    );
    assert_eq!(
        systemctl_user_show(&unit, "ActiveState"),
        "active",
        "unit killed by the watchdog; journal:\n{}",
        user_unit_journal(&unit)
    );
    assert_eq!(systemctl_user_show(&unit, "NRestarts"), "0");

    // Orderly stop: STOPPING=1 then exit 0 well inside TimeoutStopSec.
    let stop_at = Instant::now();
    let stop = Command::new("systemctl")
        .args(["--user", "stop", &unit])
        .output()
        .expect("systemctl stop");
    let stop_elapsed = stop_at.elapsed();
    assert!(
        stop.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert!(
        stop_elapsed < Duration::from_secs(30),
        "stop must complete inside TimeoutStopSec, took {stop_elapsed:?}"
    );
    // With --collect the unit is garbage-collected after stopping; whatever
    // is left to inspect must not say it failed.
    let result = systemctl_user_show(&unit, "Result");
    assert!(
        result.is_empty() || result == "success",
        "unit result after stop: {result}; journal:\n{}",
        user_unit_journal(&unit)
    );
    let after = status_liveness(&config_path);
    assert_eq!(
        after["daemon_running"],
        serde_json::Value::Bool(false),
        "{after}"
    );
    assert!(
        !state_dir.join("daemon.lock").exists() || after["daemon_state_reason"] == "lock_released",
        "lock must be released after an orderly stop: {after}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_foreground_daemon_idle_energy_budget() {
    const SAMPLE_DURATION: Duration = Duration::from_mins(1);
    const STARTUP_GRACE: Duration = Duration::from_secs(3);
    const MAX_IDLE_RSS_BYTES: u64 = 50 * 1_048_576;
    const MAX_IDLE_WAKEUPS_PER_SEC: u64 = 100;

    if should_skip_energy_impact_test() {
        return;
    }

    let dir = tempfile::Builder::new()
        .prefix("sbh_energy_test_")
        .tempdir_in("/private/tmp")
        .expect("create energy test directory");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir(&scan_root).expect("create scan root");
    fs::create_dir(&state_dir).expect("create state dir");
    fs::create_dir(&ballast_dir).expect("create ballast dir");

    let config_path = dir.path().join("config.toml");
    let stderr_path = dir.path().join("daemon.stderr");
    write_energy_test_config(&config_path, &scan_root, &state_dir, &ballast_dir);

    let mut daemon = ChildGuard::new(spawn_energy_test_daemon(&config_path, &stderr_path));
    std::thread::sleep(STARTUP_GRACE);
    assert_child_still_running(&mut daemon.child, "energy daemon exited during startup");

    let baseline = daemon_energy_sample(daemon.child.id());
    let started_at = Instant::now();
    std::thread::sleep(SAMPLE_DURATION);
    assert_child_still_running(
        &mut daemon.child,
        "energy daemon exited before sample completed",
    );
    let elapsed = started_at.elapsed();
    let final_sample = daemon_energy_sample(daemon.child.id());

    let wakeups_delta = final_sample
        .idle_wakeups
        .saturating_sub(baseline.idle_wakeups);
    let elapsed_secs = elapsed.as_secs().max(1);
    let allowed_wakeups = MAX_IDLE_WAKEUPS_PER_SEC.saturating_mul(elapsed_secs);
    assert!(
        wakeups_delta <= allowed_wakeups,
        "idle daemon exceeded wakeup budget: delta={wakeups_delta} elapsed_secs={elapsed_secs} allowed={allowed_wakeups} baseline={baseline:?} final={final_sample:?}"
    );
    assert!(
        final_sample.rss_bytes <= MAX_IDLE_RSS_BYTES,
        "idle daemon exceeded RSS budget: rss={} max={} baseline={baseline:?} final={final_sample:?}",
        final_sample.rss_bytes,
        MAX_IDLE_RSS_BYTES
    );

    send_signal(daemon.child.id(), "TERM");
    let status = wait_for_child_exit(&mut daemon.child, Duration::from_secs(5));
    assert!(
        status.success(),
        "energy daemon SIGTERM should exit cleanly, got {status}"
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macos_foreground_daemon_idle_energy_budget() {}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct DaemonEnergySample {
    rss_bytes: u64,
    idle_wakeups: u64,
}

#[cfg(target_os = "macos")]
fn should_skip_energy_impact_test() -> bool {
    if env::var_os("SBH_SLOW_CI_RUNNER").is_some() {
        eprintln!("skipping energy impact test on runner marked SBH_SLOW_CI_RUNNER");
        return true;
    }
    if env::var_os("SBH_SKIP_ENERGY_IMPACT_TEST").is_some() {
        eprintln!("skipping energy impact test because SBH_SKIP_ENERGY_IMPACT_TEST is set");
        return true;
    }
    if env::var("SBH_RUN_ENERGY_IMPACT_TEST").as_deref() == Ok("1") {
        return false;
    }
    eprintln!(
        "skipping energy impact test; set SBH_RUN_ENERGY_IMPACT_TEST=1 to run the 60s release-binary budget check"
    );
    true
}

#[cfg(target_os = "macos")]
fn daemon_energy_sample(pid: u32) -> DaemonEnergySample {
    let pid = i32::try_from(pid).expect("child pid should fit i32");
    let task = storage_ballast_helper::platform::macos::libproc::proc_pidinfo_task(pid)
        .expect("read daemon task info");
    let rusage = storage_ballast_helper::platform::macos::libproc::proc_pid_rusage_v4_safe(pid)
        .expect("read daemon rusage info");
    DaemonEnergySample {
        rss_bytes: task.pti_resident_size,
        idle_wakeups: rusage
            .ri_pkg_idle_wkups
            .saturating_add(rusage.ri_interrupt_wkups),
    }
}

#[cfg(target_os = "macos")]
fn spawn_energy_test_daemon(config_path: &Path, stderr_path: &Path) -> Child {
    let bin_path =
        env::var_os("SBH_ENERGY_TEST_BIN").map_or_else(common::sbh_bin_path, PathBuf::from);
    let stderr = fs::File::create(stderr_path).expect("create daemon stderr log");
    Command::new(bin_path)
        .arg("--config")
        .arg(config_path)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("spawn foreground daemon for energy test")
}

#[cfg(target_os = "macos")]
fn write_energy_test_config(
    config_path: &Path,
    scan_root: &Path,
    state_dir: &Path,
    ballast_dir: &Path,
) {
    let state_file = state_dir.join("state.json");
    let sqlite_db = state_dir.join("activity.sqlite3");
    let jsonl_log = state_dir.join("activity.jsonl");
    let config = format!(
        r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[pressure]
poll_interval_ms = 15000

[scanner]
include_user_temp_dir = false
rch_staging_bases = []
root_paths = ["{}"]
min_file_age_minutes = 60
max_depth = 1
parallelism = 1
dry_run = true

[ballast]
file_count = 1
file_size_bytes = 4096
"#,
        toml_path(&state_file),
        toml_path(&sqlite_db),
        toml_path(&jsonl_log),
        toml_path(ballast_dir),
        toml_path(scan_root),
    );
    fs::write(config_path, config).expect("write daemon energy test config");
}

#[cfg(target_os = "macos")]
#[test]
fn macos_foreground_daemon_handles_term_hup_and_siginfo() {
    let dir = tempfile::Builder::new()
        .prefix("sbh_signal_test_")
        .tempdir_in("/private/tmp")
        .expect("create signal test directory");
    let scan_root = dir.path().join("scan-root");
    let state_dir = dir.path().join("state");
    let ballast_dir = dir.path().join("ballast");
    fs::create_dir(&scan_root).expect("create scan root");
    fs::create_dir(&state_dir).expect("create state dir");
    fs::create_dir(&ballast_dir).expect("create ballast dir");

    let config_path = dir.path().join("config.toml");
    let stderr_path = dir.path().join("daemon.stderr");
    write_signal_test_config(&config_path, &scan_root, &state_dir, &ballast_dir, 5);

    let mut daemon = ChildGuard::new(spawn_signal_test_daemon(&config_path, &stderr_path));
    std::thread::sleep(Duration::from_secs(3));
    assert_child_still_running(&mut daemon.child, "daemon exited during startup");

    write_signal_test_config(&config_path, &scan_root, &state_dir, &ballast_dir, 6);
    send_signal(daemon.child.id(), "HUP");
    wait_for_stderr_contains(
        &stderr_path,
        "config reloaded successfully",
        Duration::from_secs(20),
        &mut daemon.child,
    );

    send_signal(daemon.child.id(), "INFO");
    let status_dump =
        wait_for_siginfo_status_dump(&stderr_path, Duration::from_secs(15), &mut daemon.child);
    assert!(
        status_dump["pressure"]["causing_mount"]
            .as_str()
            .is_some_and(|mount| !mount.is_empty())
    );
    assert!(status_dump["pressure"]["overall"].is_string());
    assert!(
        status_dump["threads"]
            .as_array()
            .is_some_and(|rows| rows.len() >= 2)
    );

    send_signal(daemon.child.id(), "TERM");
    let status = wait_for_child_exit(&mut daemon.child, Duration::from_secs(5));
    assert!(
        status.success(),
        "SIGTERM should exit cleanly, got {status}"
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macos_foreground_daemon_handles_term_hup_and_siginfo() {}

#[cfg(target_os = "macos")]
#[test]
fn macos_launchd_user_service_lifecycle_bootstrap_kickstart_bootout() {
    if env::var("SBH_RUN_LAUNCHD_LIFECYCLE_TEST").as_deref() != Ok("1") {
        eprintln!("skipping launchd lifecycle test; set SBH_RUN_LAUNCHD_LIFECYCLE_TEST=1");
        return;
    }

    let dir = tempfile::Builder::new()
        .prefix("sbh_launchd_lifecycle_")
        .tempdir_in("/private/tmp")
        .expect("create launchd lifecycle test directory");
    let home = dir.path().join("home");
    let config_dir = dir.path().join("config");
    fs::create_dir(&home).expect("create launchd test home");
    fs::create_dir(&config_dir).expect("create launchd test config dir");

    let config_path = config_dir.join("config.toml");
    let label = launchd_test_label();
    let env_overrides = launchd_env_overrides(&home, &config_path, &label);
    let bin_path = launchd_test_bin_path();
    let offline_bundle = write_launchd_offline_bundle(dir.path(), &bin_path);
    let _guard =
        LaunchdLifecycleGuard::new(bin_path.clone(), config_path.clone(), env_overrides.clone());

    run_launchd_config_reset(&bin_path, &config_path, &env_overrides);
    run_launchd_install(&bin_path, &config_path, &offline_bundle, &env_overrides);
    let target =
        launchd_status_target_after_install(&bin_path, &config_path, &label, &env_overrides);
    assert_launchctl_live(&target);
    run_launchd_uninstall(&bin_path, &config_path, &env_overrides);
    wait_for_launchctl_absent(&target, Duration::from_secs(10));
}

#[cfg(not(target_os = "macos"))]
#[test]
fn macos_launchd_user_service_lifecycle_bootstrap_kickstart_bootout() {}

#[cfg(target_os = "macos")]
struct LaunchdLifecycleGuard {
    bin_path: PathBuf,
    config_path: PathBuf,
    env_overrides: Vec<(String, String)>,
}

#[cfg(target_os = "macos")]
impl LaunchdLifecycleGuard {
    fn new(bin_path: PathBuf, config_path: PathBuf, env_overrides: Vec<(String, String)>) -> Self {
        Self {
            bin_path,
            config_path,
            env_overrides,
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for LaunchdLifecycleGuard {
    fn drop(&mut self) {
        let mut command = Command::new(&self.bin_path);
        command
            .arg("--config")
            .arg(&self.config_path)
            .args(["uninstall", "--launchd", "--scope", "user"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (key, value) in &self.env_overrides {
            command.env(key, value);
        }
        let _ = command.status();
    }
}

#[cfg(target_os = "macos")]
fn launchd_test_label() -> String {
    format!(
        "com.dicklesworthstone.sbh.test.{}.{}",
        std::process::id(),
        now_millis()
    )
}

#[cfg(target_os = "macos")]
fn launchd_env_overrides(home: &Path, config_path: &Path, label: &str) -> Vec<(String, String)> {
    vec![
        ("HOME".to_string(), home.to_string_lossy().into_owned()),
        (
            "SBH_CONFIG_PATH".to_string(),
            config_path.to_string_lossy().into_owned(),
        ),
        (
            "SBH_CONFIG".to_string(),
            config_path.to_string_lossy().into_owned(),
        ),
        ("SBH_LAUNCHD_LABEL".to_string(), label.to_string()),
        ("RUST_LOG".to_string(), "info".to_string()),
    ]
}

#[cfg(target_os = "macos")]
fn launchd_test_bin_path() -> PathBuf {
    env::var_os("SBH_LAUNCHD_TEST_BIN").map_or_else(common::sbh_bin_path, PathBuf::from)
}

#[cfg(target_os = "macos")]
fn run_launchd_config_reset(
    bin_path: &Path,
    config_path: &Path,
    env_overrides: &[(String, String)],
) {
    let result = run_launchd_sbh_case(
        "macos_launchd_config_reset",
        bin_path,
        &[
            "--config".to_string(),
            config_path.to_string_lossy().into_owned(),
            "config".to_string(),
            "reset".to_string(),
        ],
        env_overrides,
    );
    assert!(
        result.status.success(),
        "config reset failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );
    let result = run_launchd_sbh_case(
        "macos_launchd_disable_ballast",
        bin_path,
        &[
            "--config".to_string(),
            config_path.to_string_lossy().into_owned(),
            "config".to_string(),
            "set".to_string(),
            "ballast.auto_provision".to_string(),
            "false".to_string(),
        ],
        env_overrides,
    );
    assert!(
        result.status.success(),
        "disabling ballast failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );
}

#[cfg(target_os = "macos")]
fn run_launchd_install(
    bin_path: &Path,
    config_path: &Path,
    offline_bundle: &Path,
    env_overrides: &[(String, String)],
) {
    let result = run_launchd_sbh_case(
        "macos_launchd_install_user_service",
        bin_path,
        &[
            "--config".to_string(),
            config_path.to_string_lossy().into_owned(),
            "install".to_string(),
            "--launchd".to_string(),
            "--scope".to_string(),
            "user".to_string(),
            "--no-verify".to_string(),
            "--offline".to_string(),
            offline_bundle.to_string_lossy().into_owned(),
        ],
        env_overrides,
    );
    assert!(
        result.status.success(),
        "launchd install failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );
}

#[cfg(target_os = "macos")]
fn launchd_status_target_after_install(
    bin_path: &Path,
    config_path: &Path,
    label: &str,
    env_overrides: &[(String, String)],
) -> String {
    let result = run_launchd_sbh_case(
        "macos_launchd_status_after_install",
        bin_path,
        &[
            "--config".to_string(),
            config_path.to_string_lossy().into_owned(),
            "--json".to_string(),
            "service".to_string(),
            "--launchd".to_string(),
            "--scope".to_string(),
            "user".to_string(),
            "status".to_string(),
        ],
        env_overrides,
    );
    assert!(
        result.status.success(),
        "launchd status failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );
    let status_payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected launchd status JSON, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    assert_eq!(status_payload["service_type"], "launchd");
    assert_eq!(status_payload["scope"], "user");
    assert_eq!(status_payload["loaded"], true);
    let target = status_payload["target"]
        .as_str()
        .unwrap_or_else(|| panic!("launchd status missing target: {status_payload}"));
    assert!(
        target.ends_with(label),
        "launchd target {target:?} did not include unique label {label:?}"
    );
    let plist_path = status_payload["plist_path"]
        .as_str()
        .unwrap_or_else(|| panic!("launchd status missing plist_path: {status_payload}"));
    assert!(
        plist_path.contains("Library/LaunchAgents")
            && plist_path.ends_with(&format!("{label}.plist")),
        "unexpected launchd plist path: {plist_path}"
    );
    target.to_string()
}

#[cfg(target_os = "macos")]
fn assert_launchctl_live(target: &str) {
    let print = Command::new("launchctl")
        .args(["print", target])
        .output()
        .expect("run launchctl print after install");
    assert!(
        print.status.success(),
        "launchctl print {target} failed after install; stdout={:?}; stderr={:?}",
        String::from_utf8_lossy(&print.stdout),
        String::from_utf8_lossy(&print.stderr)
    );
    let print_stdout = String::from_utf8_lossy(&print.stdout);
    assert!(
        print_stdout.contains("state = running")
            || print_stdout.contains("state = spawn scheduled"),
        "launchctl print did not report a live launchd lifecycle state; stdout={print_stdout:?}"
    );
}

#[cfg(target_os = "macos")]
fn run_launchd_uninstall(bin_path: &Path, config_path: &Path, env_overrides: &[(String, String)]) {
    let result = run_launchd_sbh_case(
        "macos_launchd_uninstall_user_service",
        bin_path,
        &[
            "--config".to_string(),
            config_path.to_string_lossy().into_owned(),
            "uninstall".to_string(),
            "--launchd".to_string(),
            "--scope".to_string(),
            "user".to_string(),
        ],
        env_overrides,
    );
    assert!(
        result.status.success(),
        "launchd uninstall failed; stdout={:?}; stderr={:?}; log={}",
        result.stdout,
        result.stderr,
        result.log_path.display()
    );
}

#[cfg(target_os = "macos")]
fn run_launchd_sbh_case(
    case_name: &str,
    bin_path: &Path,
    args: &[String],
    env_overrides: &[(String, String)],
) -> common::CmdResult {
    let root = std::env::temp_dir().join("sbh-test-logs");
    fs::create_dir_all(&root).expect("create temp test log dir");
    let log_path = root.join(format!("{case_name}-{}.log", now_millis()));

    let mut command = Command::new(bin_path);
    command
        .args(args)
        .env("SBH_TEST_VERBOSE", "1")
        .env("RUST_BACKTRACE", "1");
    for (key, value) in env_overrides {
        command.env(key, value);
    }

    let output = command.output().expect("execute sbh launchd command");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let log_content = format!(
        "case={case_name}\nbin={}\nargs={args:?}\nenv_overrides={env_overrides:?}\nstatus={}\n----- stdout -----\n{stdout}\n----- stderr -----\n{stderr}\n",
        bin_path.display(),
        output.status
    );
    fs::write(&log_path, log_content).expect("write launchd test log");

    common::CmdResult {
        status: output.status,
        stdout,
        stderr,
        log_path,
    }
}

#[cfg(target_os = "macos")]
fn write_launchd_offline_bundle(root: &Path, bin_path: &Path) -> PathBuf {
    let contract = resolve_updater_artifact_contract(
        HostSpecifier::detect().expect("detect host"),
        ReleaseChannel::Stable,
        Some("9.9.9"),
    )
    .expect("resolve current host updater artifact contract");
    let bundle_dir = root.join("offline-bundle");
    let stage_dir = bundle_dir.join("stage");
    fs::create_dir(&bundle_dir).expect("create offline bundle dir");
    fs::create_dir(&stage_dir).expect("create offline bundle stage dir");

    let staged_binary = stage_dir.join("sbh");
    fs::copy(bin_path, &staged_binary).unwrap_or_else(|err| {
        panic!(
            "copy launchd test binary {} to {} failed: {err}",
            bin_path.display(),
            staged_binary.display()
        )
    });

    let archive_name = contract.asset_name();
    let archive_path = bundle_dir.join(&archive_name);
    let tar_status = Command::new("tar")
        .arg("cJf")
        .arg(&archive_path)
        .arg("-C")
        .arg(&stage_dir)
        .arg("sbh")
        .status()
        .expect("create launchd offline tarball");
    assert!(
        tar_status.success(),
        "tar failed while creating launchd offline tarball at {}: {tar_status}",
        archive_path.display()
    );

    let checksum_name = contract.checksum_name();
    let checksum_path = bundle_dir.join(&checksum_name);
    let checksum = sha256_file_hex(&archive_path);
    fs::write(&checksum_path, format!("{checksum}  {archive_name}\n"))
        .expect("write launchd offline checksum");

    let manifest = OfflineBundleManifest {
        version: "1".to_string(),
        repository: RELEASE_REPOSITORY.to_string(),
        release_tag: "v9.9.9".to_string(),
        artifacts: vec![OfflineBundleArtifact {
            target: contract.target.triple.to_string(),
            archive: archive_name,
            checksum: checksum_name,
            sigstore_bundle: None,
        }],
    };
    let manifest_path = bundle_dir.join("bundle-manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).expect("serialize launchd offline manifest"),
    )
    .expect("write launchd offline manifest");
    manifest_path
}

#[cfg(target_os = "macos")]
fn wait_for_launchctl_absent(target: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let output = Command::new("launchctl")
            .args(["print", target])
            .output()
            .expect("run launchctl print while waiting for bootout");
        if !output.status.success() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "launchd service remained loaded after uninstall; stdout={:?}; stderr={:?}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(target_os = "macos")]
fn sha256_file_hex(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_else(|err| {
        panic!("read {} for sha256 failed: {err}", path.display());
    });
    hex_lower(Sha256::digest(&bytes))
}

fn write_rss_hard_cap_test_config(
    config_path: &Path,
    scan_root: &Path,
    state_dir: &Path,
    ballast_dir: &Path,
) {
    let state_file = state_dir.join("state.json");
    let sqlite_db = state_dir.join("activity.sqlite3");
    let jsonl_log = state_dir.join("activity.jsonl");
    let config = format!(
        r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[pressure]
green_min_free_pct = 0.01
yellow_min_free_pct = 0.005
orange_min_free_pct = 0.002
red_min_free_pct = 0.001
poll_interval_ms = 100

[pressure.prediction]
enabled = false

[scanner]
include_user_temp_dir = false
rch_staging_bases = []
root_paths = ["{}"]
min_file_age_minutes = 60
max_depth = 1
parallelism = 1
dry_run = true

[telemetry]
daemon_rss_warning_bytes = 1
daemon_rss_hard_limit_bytes = 1

[ballast]
file_count = 1
file_size_bytes = 4096
"#,
        toml_path(&state_file),
        toml_path(&sqlite_db),
        toml_path(&jsonl_log),
        toml_path(ballast_dir),
        toml_path(scan_root),
    );
    fs::write(config_path, config).expect("write daemon RSS hard cap test config");
}

#[cfg(target_os = "macos")]
fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis())
}

#[cfg(target_os = "macos")]
fn write_signal_test_config(
    config_path: &Path,
    scan_root: &Path,
    state_dir: &Path,
    ballast_dir: &Path,
    min_file_age_minutes: u64,
) {
    let state_file = state_dir.join("state.json");
    let sqlite_db = state_dir.join("activity.sqlite3");
    let jsonl_log = state_dir.join("activity.jsonl");
    let config = format!(
        r#"[paths]
state_file = "{}"
sqlite_db = "{}"
jsonl_log = "{}"
ballast_dir = "{}"

[pressure]
green_min_free_pct = 0.01
yellow_min_free_pct = 0.005
orange_min_free_pct = 0.002
red_min_free_pct = 0.001
poll_interval_ms = 100

[pressure.prediction]
enabled = false

[scanner]
include_user_temp_dir = false
root_paths = ["{}"]
min_file_age_minutes = {}
max_depth = 2
parallelism = 1
dry_run = true

[ballast]
file_count = 1
file_size_bytes = 4096
"#,
        toml_path(&state_file),
        toml_path(&sqlite_db),
        toml_path(&jsonl_log),
        toml_path(ballast_dir),
        toml_path(scan_root),
        min_file_age_minutes,
    );
    fs::write(config_path, config).expect("write daemon signal test config");
}

fn toml_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn spawn_signal_test_daemon(config_path: &Path, stderr_path: &Path) -> Child {
    let stderr = fs::File::create(stderr_path).expect("create daemon stderr log");
    Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(config_path)
        .arg("daemon")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .expect("spawn foreground daemon")
}

#[cfg(target_os = "macos")]
fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .arg(pid.to_string())
        .status()
        .expect("run kill command");
    assert!(status.success(), "kill -{signal} {pid} failed: {status}");
}

#[cfg(target_os = "macos")]
fn assert_child_still_running(child: &mut Child, context: &str) {
    if let Ok(Some(status)) = child.try_wait() {
        panic!("{context}: {status}");
    }
}

#[cfg(target_os = "macos")]
fn wait_for_stderr_contains(
    stderr_path: &Path,
    needle: &str,
    timeout: Duration,
    child: &mut Child,
) -> String {
    wait_for_file_contains(stderr_path, needle, timeout, child)
}

#[cfg(target_os = "macos")]
fn wait_for_siginfo_status_dump(stderr_path: &Path, timeout: Duration, child: &mut Child) -> Value {
    let deadline = Instant::now() + timeout;
    loop {
        let content = fs::read_to_string(stderr_path).unwrap_or_default();
        if let Some(payload) = content
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|payload| payload["event"] == "siginfo_status")
        {
            return payload;
        }
        assert_child_still_running(
            child,
            "daemon exited before SIGINFO status JSON was complete",
        );
        assert!(
            Instant::now() < deadline,
            "timed out waiting for parseable SIGINFO status JSON in {}; content:\n{content}",
            stderr_path.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(target_os = "macos")]
fn wait_for_file_contains(
    path: &Path,
    needle: &str,
    timeout: Duration,
    child: &mut Child,
) -> String {
    let deadline = Instant::now() + timeout;
    loop {
        let content = fs::read_to_string(path).unwrap_or_default();
        if content.contains(needle) {
            return content;
        }
        assert_child_still_running(child, "daemon exited before expected file output");
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {needle:?} in {}; content:\n{content}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_for_child_exit(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("poll daemon child status") {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for child exit"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn completions_command_generates_shell_script() {
    let result = common::run_cli_case(
        "completions_command_generates_shell_script",
        &["completions", "bash"],
    );
    assert!(
        result.status.success(),
        "expected success; log: {}",
        result.log_path.display()
    );
    assert!(
        result.stdout.contains("sbh"),
        "expected completion script contents; log: {}",
        result.log_path.display()
    );
}

#[test]
fn synthetic_mac_tree_fixture_has_expected_shape() {
    let tree = common::SyntheticMacTree::new();

    assert!(tree.root().join("Users").join("operator").is_dir());
    assert!(tree.private_tmp.ends_with(Path::new("private/tmp")));
    assert_eq!(tree.reclaimable_paths.len(), 5);
    assert_eq!(tree.sacred_paths.len(), 4);

    for path in &tree.reclaimable_paths {
        assert!(
            path.exists(),
            "reclaimable fixture path should exist: {}",
            path.display()
        );
        assert!(
            path.starts_with(tree.root()),
            "reclaimable fixture path must stay under temp root: {}",
            path.display()
        );
    }

    for path in &tree.sacred_paths {
        assert!(
            path.exists(),
            "sacred fixture path should exist: {}",
            path.display()
        );
        assert!(
            path.starts_with(&tree.user_home),
            "sacred fixture path must stay under synthetic home: {}",
            path.display()
        );
    }

    assert!(
        tree.library_caches
            .join("com.anthropic.claude")
            .join("Cache")
            .join("data_0")
            .is_file()
    );
    assert!(
        tree.xcode_derived_data
            .join("Build")
            .join("Intermediates.noindex")
            .is_dir()
    );
    assert!(
        tree.frankenterm_trash
            .join(".cargo-rch-goldenplateau")
            .is_dir()
    );
}

fn synthetic_cleanup_candidate(path: &Path) -> CandidateInput {
    CandidateInput {
        path: path.to_path_buf(),
        size_bytes: 5 * 1_073_741_824,
        age: Duration::from_hours(336),
        classification: ArtifactClassification {
            pattern_name: Cow::Borrowed("synthetic-high-confidence-artifact"),
            category: ArtifactCategory::RustTarget,
            name_confidence: 0.95,
            structural_confidence: 0.95,
            combined_confidence: 0.95,
        },
        signals: StructuralSignals {
            has_incremental: true,
            has_deps: true,
            has_build: true,
            has_fingerprint: true,
            mostly_object_files: true,
            ..StructuralSignals::default()
        },
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    }
}

fn assert_sacred_keep(score: &CandidacyScore, expected_reason_fragment: &str) {
    assert!(score.vetoed);
    assert!(score.total_score.abs() <= f64::EPSILON);
    assert_eq!(score.decision.action, DecisionAction::Keep);

    let reason = score
        .veto_reason
        .as_deref()
        .expect("sacred overlap veto should include a reason");
    assert!(
        reason.contains("sacred path overlap"),
        "unexpected veto reason: {reason}"
    );
    assert!(
        reason.contains(expected_reason_fragment),
        "veto reason did not include {expected_reason_fragment:?}: {reason}"
    );
}

fn synthetic_messages_catalog(tree: &common::SyntheticMacTree) -> Vec<SacredPath> {
    vec![SacredPath {
        pattern: tree
            .user_home
            .join("Library")
            .join("Messages")
            .to_string_lossy()
            .to_string(),
        kind: SacredPathKind::ExactMatch,
        reason: "Messages history is user data".to_string(),
        source: SacredPathSource::Builtin,
    }]
}

fn synthetic_photos_catalog(tree: &common::SyntheticMacTree) -> Vec<SacredPath> {
    vec![SacredPath {
        pattern: tree
            .user_home
            .join("Pictures")
            .join("*.photoslibrary")
            .to_string_lossy()
            .to_string(),
        kind: SacredPathKind::GlobMatch,
        reason: "Photos libraries are user data".to_string(),
        source: SacredPathSource::Builtin,
    }]
}

#[test]
fn sacred_overlap_exact_match_keeps_candidate() {
    let tree = common::SyntheticMacTree::new();
    let candidate = tree.user_home.join("Library").join("Messages");
    let catalog = synthetic_messages_catalog(&tree);
    let overlaps = find_sacred_overlaps(&candidate, &catalog).expect("find sacred overlaps");

    assert!(
        overlaps
            .iter()
            .any(|overlap| overlap.kind == SacredOverlapKind::ExactMatch)
    );

    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);
    let input = synthetic_cleanup_candidate(&candidate);
    let score = engine.score_candidate_with_sacred_overlaps(&input, 0.95, &overlaps);

    assert_sacred_keep(&score, "Messages history");
}

#[test]
fn sacred_overlap_child_of_photos_library_keeps_candidate() {
    let tree = common::SyntheticMacTree::new();
    let candidate = tree
        .user_home
        .join("Pictures")
        .join("Photos Library.photoslibrary")
        .join("database")
        .join("Photos.sqlite");
    let catalog = synthetic_photos_catalog(&tree);
    let overlaps = find_sacred_overlaps(&candidate, &catalog).expect("find sacred overlaps");

    assert!(
        overlaps
            .iter()
            .any(|overlap| overlap.kind == SacredOverlapKind::ChildOfSacred)
    );

    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);
    let input = synthetic_cleanup_candidate(&candidate);
    let score = engine.score_candidate_with_sacred_overlaps(&input, 0.95, &overlaps);

    assert_sacred_keep(&score, "Photos libraries");
}

#[test]
fn sacred_overlap_parent_of_messages_keeps_candidate() {
    let tree = common::SyntheticMacTree::new();
    let candidate = tree.user_home.join("Library");
    let catalog = synthetic_messages_catalog(&tree);
    let overlaps = find_sacred_overlaps(&candidate, &catalog).expect("find sacred overlaps");

    assert!(
        overlaps
            .iter()
            .any(|overlap| overlap.kind == SacredOverlapKind::ParentOfSacred)
    );

    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);
    let input = synthetic_cleanup_candidate(&candidate);
    let score = engine.score_candidate_with_sacred_overlaps(&input, 0.95, &overlaps);

    assert_sacred_keep(&score, "Messages history");
}

#[test]
fn sacred_overlap_stowaway_beads_inside_trash_keeps_candidate() {
    let tree = common::SyntheticMacTree::new();
    let candidate = tree.private_tmp.join("agent-trash-20260507");
    fs::create_dir_all(candidate.join("nested").join(".beads")).expect("create beads stowaway");
    fs::write(
        candidate.join("nested").join(".beads").join("beads.db"),
        b"synthetic beads state",
    )
    .expect("write beads stowaway");

    let overlaps =
        find_sacred_overlaps(&candidate, cross_platform_sacred_paths()).expect("find overlaps");

    assert!(overlaps.iter().any(|overlap| {
        overlap.kind == SacredOverlapKind::ContainsSacred && overlap.pattern == ".beads/"
    }));

    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);
    let input = synthetic_cleanup_candidate(&candidate);
    let score = engine.score_candidate_with_sacred_overlaps(&input, 0.95, &overlaps);

    assert_sacred_keep(&score, ".beads/");
}

#[test]
fn mac_bundle_extension_refuse_list_keeps_old_large_candidates() {
    let tree = common::SyntheticMacTree::new();
    let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);

    for (name, extension) in [
        ("Photos Library", "photoslibrary"),
        ("Cut", "fcpbundle"),
        ("Movie", "imovielibrary"),
        ("Runner", "app"),
        ("RenderKit", "framework"),
        ("Editor", "bundle"),
        ("Codec", "plugin"),
        ("Driver", "kext"),
        ("Lightroom Catalog", "lrcat"),
        ("Lightroom Library", "lrlibrary"),
        ("Aperture Library", "aplibrary"),
    ] {
        let candidate = tree.private_tmp.join(format!("{name}.{extension}"));
        fs::create_dir_all(&candidate).expect("create synthetic bundle candidate");

        let input = synthetic_cleanup_candidate(&candidate);
        let score = engine.score_candidate(&input, 1.0);

        assert!(score.vetoed, ".{extension} candidate should be kept");
        assert_eq!(score.decision.action, DecisionAction::Keep);
        let expected_reason = format!("protected bundle/project extension .{extension}");
        assert_eq!(score.veto_reason.as_deref(), Some(expected_reason.as_str()));
    }

    let nested_candidate = tree
        .private_tmp
        .join("Runner.app")
        .join("Contents")
        .join("MacOS")
        .join("cache-target");
    fs::create_dir_all(&nested_candidate).expect("create synthetic nested app candidate");

    let input = synthetic_cleanup_candidate(&nested_candidate);
    let score = engine.score_candidate(&input, 1.0);

    assert!(score.vetoed, "candidate inside .app should be kept");
    assert_eq!(
        score.veto_reason.as_deref(),
        Some("protected bundle/project extension .app")
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn mac_sacred_paths_are_vetoed_by_exclusion_overlap(
        size_mib in 1_u64..4096,
        age_hours in 1_u64..720,
    ) {
        let tree = common::SyntheticMacTree::new();
        let registry = ArtifactPatternRegistry::default();
        let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);

        for path in &tree.sacred_paths {
            let rel_path = path
                .strip_prefix(&tree.user_home)
                .expect("synthetic sacred path should be under home");
            let logical_path = PathBuf::from("/Users/operator").join(rel_path);
            let input = CandidateInput {
                path: logical_path.clone(),
                size_bytes: size_mib.saturating_mul(1_048_576),
                age: Duration::from_hours(age_hours),
                classification: registry.classify(&logical_path, StructuralSignals::default()),
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: true,
            };

            let score = engine.score_candidate(&input, 1.0);
            prop_assert!(score.vetoed, "sacred path was not vetoed: {}", logical_path.display());
            prop_assert!(
                score.total_score.abs() <= f64::EPSILON,
                "vetoed sacred path kept a non-zero score: {}",
                score.total_score
            );
            prop_assert_eq!(score.decision.action, DecisionAction::Keep);
            prop_assert_eq!(score.veto_reason.as_deref(), Some("matched user exclusion"));
        }
    }

    #[test]
    fn mac_artifact_structure_drives_confidence_factors(
        has_fingerprint in any::<bool>(),
        has_incremental in any::<bool>(),
        has_deps in any::<bool>(),
        has_build in any::<bool>(),
        mostly_object_files in any::<bool>(),
        size_mib in 1_u64..4096,
        age_hours in 24_u64..720,
    ) {
        let path = PathBuf::from("/private/tmp/ft-cod7-target");
        let signals = StructuralSignals {
            has_incremental,
            has_deps,
            has_build,
            has_fingerprint,
            has_git: false,
            has_cargo_toml: false,
            has_package_swift: false,
            mostly_object_files,
            has_cachedir_tag: false,
            has_pyvenv_cfg: false,
        };
        let registry = ArtifactPatternRegistry::default();
        let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);
        let classification = registry.classify(&path, signals);
        let score = engine.score_candidate(
            &CandidateInput {
                path: path.clone(),
                size_bytes: size_mib.saturating_mul(1_048_576),
                age: Duration::from_hours(age_hours),
                classification,
                signals,
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            },
            0.75,
        );

        prop_assert!(!score.vetoed, "non-open synthetic artifact was vetoed: {}", path.display());
        if has_fingerprint || has_incremental {
            prop_assert!(score.factors.structure >= 0.95);
        } else if has_deps && has_build {
            prop_assert!(score.factors.structure >= 0.85);
        } else if mostly_object_files {
            prop_assert!(score.factors.structure >= 0.90);
        } else {
            prop_assert!(
                (score.factors.structure - 0.40).abs() <= f64::EPSILON,
                "unexpected baseline structure factor: {}",
                score.factors.structure
            );
        }
        prop_assert!(score.classification.combined_confidence >= 0.0);
        prop_assert!(score.classification.combined_confidence <= 1.0);
    }
}

fn create_offline_update_bundle(bundle_root: &Path, release_tag: &str) -> (PathBuf, String) {
    let host = HostSpecifier::detect().expect("detect host");
    let contract =
        resolve_updater_artifact_contract(host, ReleaseChannel::Stable, Some(release_tag))
            .expect("resolve updater contract");
    let archive_name = contract.asset_name();
    let checksum_name = contract.checksum_name();

    let archive_bytes = b"integration-offline-update-bundle";
    fs::write(bundle_root.join(&archive_name), archive_bytes).expect("write bundle archive");
    let checksum_hex = hex_lower(Sha256::digest(archive_bytes));
    fs::write(
        bundle_root.join(&checksum_name),
        format!("{checksum_hex}  {archive_name}\n"),
    )
    .expect("write bundle checksum");

    let manifest = OfflineBundleManifest {
        version: String::from("1"),
        repository: RELEASE_REPOSITORY.to_string(),
        release_tag: release_tag.to_string(),
        artifacts: vec![OfflineBundleArtifact {
            target: contract.target.triple.to_string(),
            archive: archive_name,
            checksum: checksum_name,
            sigstore_bundle: None,
        }],
    };
    let manifest_path = bundle_root.join("bundle-manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).expect("serialize bundle manifest"),
    )
    .expect("write bundle manifest");

    let expected_tag = format!("v{}", release_tag.trim_start_matches('v'));
    (manifest_path, expected_tag)
}

#[test]
fn update_check_with_pinned_future_version_reports_available_json() {
    let result = common::run_cli_case(
        "update_check_with_pinned_future_version_reports_available_json",
        &["update", "--check", "--version", "v99.99.99", "--json"],
    );
    assert!(
        result.status.success(),
        "expected success; log: {}",
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });

    assert_eq!(
        payload["check_only"],
        true,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["update_available"],
        true,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["target_version"],
        "v99.99.99",
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["success"],
        true,
        "log: {}",
        result.log_path.display()
    );
}

#[test]
fn update_check_with_current_version_reports_up_to_date_json() {
    let current = format!("v{}", env!("CARGO_PKG_VERSION"));
    let result = common::run_cli_case(
        "update_check_with_current_version_reports_up_to_date_json",
        &["update", "--check", "--version", &current, "--json"],
    );
    assert!(
        result.status.success(),
        "expected success; log: {}",
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });

    assert_eq!(
        payload["check_only"],
        true,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["target_version"],
        current,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["update_available"],
        false,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["success"],
        true,
        "log: {}",
        result.log_path.display()
    );
}

#[test]
fn update_dry_run_with_pinned_version_emits_plan_steps_json() {
    let result = common::run_cli_case(
        "update_dry_run_with_pinned_version_emits_plan_steps_json",
        &["update", "--version", "v99.99.99", "--dry-run", "--json"],
    );
    assert!(
        result.status.success(),
        "expected success; log: {}",
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });

    assert_eq!(
        payload["dry_run"],
        true,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["update_available"],
        true,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["applied"],
        false,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["success"],
        true,
        "log: {}",
        result.log_path.display()
    );

    let steps = payload["steps"]
        .as_array()
        .unwrap_or_else(|| panic!("expected steps array; log: {}", result.log_path.display()));
    let has_plan_step = steps.iter().any(|step| {
        step.get("description")
            .and_then(Value::as_str)
            .is_some_and(|desc| desc.contains("Would download"))
    });
    assert!(
        has_plan_step,
        "expected dry-run plan step; log: {}",
        result.log_path.display()
    );
}

#[test]
fn update_system_and_user_flags_conflict_in_cli_integration() {
    let result = common::run_cli_case(
        "update_system_and_user_flags_conflict_in_cli_integration",
        &["update", "--system", "--user"],
    );
    assert!(
        !result.status.success(),
        "expected failure; log: {}",
        result.log_path.display()
    );
    assert!(
        result.stderr.contains("cannot be used with") || result.stderr.contains("conflicts with"),
        "expected clap conflict error; stderr={:?}; log={}",
        result.stderr,
        result.log_path.display()
    );
}

#[test]
fn update_check_uses_fresh_cache_when_offline_and_path_disabled() {
    let home = tempfile::tempdir().expect("create temp home");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be after unix epoch")
        .as_secs();
    let cache_entry = serde_json::json!({
        "target_tag": "v99.88.77",
        "artifact_url": "https://example.invalid/sbh-x86_64-unknown-linux-gnu.tar.xz",
        "fetched_at_unix_secs": now_secs,
    });
    for cache_path in [
        home.path().join(".local/share/sbh/update-metadata.json"),
        home.path()
            .join("Library/Application Support/sbh/update-metadata.json"),
    ] {
        let cache_parent = cache_path
            .parent()
            .expect("cache path should have parent directory");
        fs::create_dir_all(cache_parent).expect("create cache parent directory");
        fs::write(
            &cache_path,
            serde_json::to_vec_pretty(&cache_entry).expect("serialize cache entry"),
        )
        .expect("write cache file");
    }

    let config_path = home.path().join(".config/sbh/config.toml");
    let config_parent = config_path
        .parent()
        .expect("config path should have parent directory");
    fs::create_dir_all(config_parent).expect("create config parent directory");
    fs::write(&config_path, "").expect("write isolated config file");

    let home_str = home.path().to_string_lossy().to_string();
    let config_str = config_path.to_string_lossy().to_string();
    let result = common::run_cli_case_with_env(
        "update_check_uses_fresh_cache_when_offline_and_path_disabled",
        &["update", "--check", "--json"],
        &[
            ("HOME", &home_str),
            ("PATH", ""),
            ("SBH_CONFIG", &config_str),
        ],
    );
    assert!(
        result.status.success(),
        "expected success; stderr={:?}; log: {}",
        result.stderr,
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    assert_eq!(
        payload["success"],
        true,
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["target_version"],
        "v99.88.77",
        "log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["update_available"],
        true,
        "log: {}",
        result.log_path.display()
    );
    let used_cache = payload["steps"].as_array().is_some_and(|steps| {
        steps.iter().any(|step| {
            step.get("description")
                .and_then(Value::as_str)
                .is_some_and(|desc| desc.contains("Loaded update metadata from cache"))
        })
    });
    assert!(
        used_cache,
        "expected cache-hit step in update report; log: {}",
        result.log_path.display()
    );
}

#[test]
fn update_check_with_offline_bundle_manifest_reports_target_json() {
    let home = tempfile::tempdir().expect("create temp home");
    let bundle = tempfile::tempdir().expect("create temp bundle dir");
    let (manifest_path, expected_tag) = create_offline_update_bundle(bundle.path(), "99.77.55");

    let home_str = home.path().to_string_lossy().to_string();
    let manifest_path_str = manifest_path.to_string_lossy().to_string();
    let result = common::run_cli_case_with_env(
        "update_check_with_offline_bundle_manifest_reports_target_json",
        &[
            "update",
            "--check",
            "--offline",
            &manifest_path_str,
            "--json",
        ],
        &[("HOME", &home_str), ("PATH", "")],
    );
    assert!(
        result.status.success(),
        "expected success; stderr={:?}; log: {}",
        result.stderr,
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    assert_eq!(
        payload["success"],
        true,
        "expected success=true; log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["check_only"],
        true,
        "expected check_only=true; log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["target_version"],
        expected_tag,
        "unexpected target_version; log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["update_available"],
        true,
        "expected update_available=true; log: {}",
        result.log_path.display()
    );

    let resolved_bundle_artifact = payload["steps"].as_array().is_some_and(|steps| {
        steps.iter().any(|step| {
            step.get("description")
                .and_then(Value::as_str)
                .is_some_and(|desc| desc.contains("Resolved offline bundle artifact"))
        })
    });
    assert!(
        resolved_bundle_artifact,
        "expected bundle artifact resolution step; log: {}",
        result.log_path.display()
    );

    let loaded_bundle_metadata = payload["steps"].as_array().is_some_and(|steps| {
        steps.iter().any(|step| {
            step.get("description")
                .and_then(Value::as_str)
                .is_some_and(|desc| desc.contains("Loaded update metadata from offline bundle"))
        })
    });
    assert!(
        loaded_bundle_metadata,
        "expected offline bundle metadata source step; log: {}",
        result.log_path.display()
    );
}

#[test]
fn update_check_with_offline_bundle_and_pinned_tag_mismatch_fails_json() {
    let home = tempfile::tempdir().expect("create temp home");
    let bundle = tempfile::tempdir().expect("create temp bundle dir");
    let (manifest_path, expected_tag) = create_offline_update_bundle(bundle.path(), "9.9.9");

    let home_str = home.path().to_string_lossy().to_string();
    let manifest_path_str = manifest_path.to_string_lossy().to_string();
    let result = common::run_cli_case_with_env(
        "update_check_with_offline_bundle_and_pinned_tag_mismatch_fails_json",
        &[
            "update",
            "--check",
            "--offline",
            &manifest_path_str,
            "--version",
            "1.0.0",
            "--json",
        ],
        &[("HOME", &home_str), ("PATH", "")],
    );
    assert!(
        !result.status.success(),
        "expected failure due to pinned tag mismatch; log: {}",
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    assert_eq!(
        payload["success"],
        false,
        "expected success=false; log: {}",
        result.log_path.display()
    );

    let mismatch_error = payload["steps"]
        .as_array()
        .and_then(|steps| {
            steps.iter().find_map(|step| {
                let is_resolve_step = step
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|desc| desc.contains("Resolve target version"));
                if is_resolve_step {
                    step.get("error")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                } else {
                    None
                }
            })
        })
        .unwrap_or_default();
    assert!(
        mismatch_error.contains("offline bundle tag mismatch"),
        "expected mismatch diagnostic, got {:?}; log: {}",
        mismatch_error,
        result.log_path.display()
    );
    assert!(
        mismatch_error.contains(&expected_tag),
        "expected mismatch to reference bundle tag {:?}; got {:?}; log: {}",
        expected_tag,
        mismatch_error,
        result.log_path.display()
    );
}

#[test]
fn update_check_with_stale_cache_fails_offline_when_network_is_required() {
    let home = tempfile::tempdir().expect("create temp home");
    let config_path = home.path().join(".config/sbh/config.toml");
    let config_parent = config_path
        .parent()
        .expect("config path should have parent directory");
    fs::create_dir_all(config_parent).expect("create config parent directory");
    fs::write(&config_path, "").expect("write isolated config file");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be after unix epoch")
        .as_secs();
    let stale_cache_entry = serde_json::json!({
        "target_tag": "v1.2.3",
        "artifact_url": "https://example.invalid/sbh-x86_64-unknown-linux-gnu.tar.xz",
        "fetched_at_unix_secs": now_secs.saturating_sub(7_200),
    });

    for cache_path in [
        home.path().join(".local/share/sbh/update-metadata.json"),
        home.path()
            .join("Library/Application Support/sbh/update-metadata.json"),
    ] {
        let cache_parent = cache_path
            .parent()
            .expect("cache path should have parent directory");
        fs::create_dir_all(cache_parent).expect("create cache parent directory");
        fs::write(
            &cache_path,
            serde_json::to_vec_pretty(&stale_cache_entry).expect("serialize stale cache entry"),
        )
        .expect("write stale cache file");
    }

    let home_str = home.path().to_string_lossy().to_string();
    let config_str = config_path.to_string_lossy().to_string();
    let result = common::run_cli_case_with_env(
        "update_check_with_stale_cache_fails_offline_when_network_is_required",
        &["update", "--check", "--json"],
        &[
            ("HOME", &home_str),
            ("PATH", ""),
            ("SBH_CONFIG", &config_str),
        ],
    );
    assert!(
        !result.status.success(),
        "expected failure; log: {}",
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    assert_eq!(
        payload["success"],
        false,
        "log: {}",
        result.log_path.display()
    );
    let resolve_step_err = payload["steps"]
        .as_array()
        .and_then(|steps| {
            steps.iter().find_map(|step| {
                let is_resolve_step = step
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|desc| desc.contains("Resolve target version"));
                if is_resolve_step {
                    step.get("error")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                } else {
                    None
                }
            })
        })
        .unwrap_or_default();
    assert!(
        resolve_step_err.contains("curl")
            || resolve_step_err.contains("GitHub API")
            || resolve_step_err.contains("failed"),
        "expected network-resolution error for stale cache path; got {:?}; log: {}",
        resolve_step_err,
        result.log_path.display()
    );
}

#[test]
fn update_list_backups_with_isolated_home_reports_empty_json_inventory() {
    let home = tempfile::tempdir().expect("create temp home");
    let home_str = home.path().to_string_lossy().to_string();

    let result = common::run_cli_case_with_env(
        "update_list_backups_with_isolated_home_reports_empty_json_inventory",
        &["update", "--list-backups", "--json"],
        &[("HOME", &home_str), ("PATH", "")],
    );
    assert!(
        result.status.success(),
        "expected success; stderr={:?}; log: {}",
        result.stderr,
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    let backups = payload["backups"]
        .as_array()
        .unwrap_or_else(|| panic!("expected backups array; log: {}", result.log_path.display()));
    assert!(
        backups.is_empty(),
        "expected empty inventory in isolated home; log: {}",
        result.log_path.display()
    );
    let backup_dir = payload["backup_dir"].as_str().unwrap_or_default();
    assert!(
        backup_dir.contains(".local/share/sbh/backups"),
        "expected canonical backup dir path; got {:?}; log: {}",
        backup_dir,
        result.log_path.display()
    );
}

#[cfg(unix)]
#[test]
fn update_rollback_previews_preserve_isolated_binary_and_backups() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use storage_ballast_helper::cli::update::BackupStore;

    let fixture = tempfile::tempdir().expect("create rollback preview fixture");
    // current_exe resolves /var aliases on macOS; use the same spelling.
    let root = fixture.path().canonicalize().unwrap();
    let home = root.join("home");
    let binary = root.join("bin/sbh");
    let commands = root.join("commands");
    for directory in [home.as_path(), binary.parent().unwrap(), commands.as_path()] {
        fs::create_dir_all(directory).unwrap();
    }
    let store = BackupStore::open(home.join(".local/share/sbh/backups"));
    for (version, contents) in [("older", b"older binary"), ("newer", b"newer binary")] {
        fs::write(&binary, contents).unwrap();
        store.create(&binary, version).unwrap();
    }
    let backups = store.list();
    assert_eq!(backups.len(), 2);
    // The updater targets current_exe().parent(), not HOME/.local/bin.
    // A regressed preview must only be able to replace this disposable copy.
    fs::copy(common::sbh_bin_path(), &binary).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let before = fs::metadata(&binary).unwrap();
    let digest = hex_lower(Sha256::digest(fs::read(&binary).unwrap()));
    let service_calls = root.join("service-calls");
    for program in ["systemctl", "busctl", "launchctl"] {
        let trap = commands.join(program);
        fs::write(
            &trap,
            b"#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> \"$SBH_TEST_ROLLBACK_SERVICE_CALLS\"\nexit 91\n",
        )
        .unwrap();
        fs::set_permissions(&trap, fs::Permissions::from_mode(0o755)).unwrap();
    }

    for preview in ["--dry-run", "--check"] {
        for explicit in [false, true] {
            let selected = if explicit { &backups[1] } else { &backups[0] };
            let mut command = Command::new(&binary);
            command
                .env_clear()
                .current_dir(&root)
                .env("HOME", &home)
                .env("XDG_CONFIG_HOME", home.join(".config"))
                .env("XDG_DATA_HOME", home.join(".local/share"))
                .env("XDG_CACHE_HOME", home.join(".cache"))
                .env("XDG_RUNTIME_DIR", &root)
                .env("PATH", &commands)
                .env("SBH_TEST_ROLLBACK_SERVICE_CALLS", &service_calls)
                .args(["--json", "update", "--rollback"]);
            if explicit {
                command.arg(&selected.id);
            }
            let output = command
                .args([preview, "--prune", "0"])
                .output()
                .expect("run copied sbh rollback preview");
            assert!(
                output.status.success(),
                "{preview}, explicit={explicit}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["success"], true);
            assert_eq!(report["applied"], false);
            assert_eq!(report["dry_run"], preview == "--dry-run");
            assert_eq!(report["check_only"], preview == "--check");
            assert!(report["service_restart"].is_null());
            assert_eq!(report["snapshot_id"], selected.id.as_str());
            assert_eq!(report["restored_version"], selected.version.as_str());
            assert_eq!(report["install_path"], binary.to_str().unwrap());
            let after = fs::metadata(&binary).unwrap();
            assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
            assert_eq!(
                hex_lower(Sha256::digest(fs::read(&binary).unwrap())),
                digest
            );
            assert_eq!(store.list().len(), backups.len());
            for backup in &backups {
                assert!(
                    backup.path.is_file(),
                    "preview removed backup {}",
                    backup.id
                );
            }
            assert!(!service_calls.exists(), "preview queried a service manager");
        }
    }
}

#[test]
fn update_prune_with_isolated_home_reports_zero_removed_json() {
    let home = tempfile::tempdir().expect("create temp home");
    let home_str = home.path().to_string_lossy().to_string();

    let result = common::run_cli_case_with_env(
        "update_prune_with_isolated_home_reports_zero_removed_json",
        &["update", "--prune", "3", "--json"],
        &[("HOME", &home_str), ("PATH", "")],
    );
    assert!(
        result.status.success(),
        "expected success; stderr={:?}; log: {}",
        result.stderr,
        result.log_path.display()
    );

    let payload: Value = serde_json::from_str(result.stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON output, parse failed: {err}; stdout={:?}; log={}",
            result.stdout,
            result.log_path.display()
        )
    });
    assert_eq!(
        payload["kept"],
        0,
        "expected zero kept in empty isolated store; log: {}",
        result.log_path.display()
    );
    assert_eq!(
        payload["removed"],
        0,
        "expected zero removed in empty isolated store; log: {}",
        result.log_path.display()
    );
    let removed_ids = payload["removed_ids"].as_array().unwrap_or_else(|| {
        panic!(
            "expected removed_ids array in prune output; log: {}",
            result.log_path.display()
        )
    });
    assert!(
        removed_ids.is_empty(),
        "expected no removed ids; log: {}",
        result.log_path.display()
    );
}

// ══════════════════════════════════════════════════════════════════
// Pipeline integration tests
// ══════════════════════════════════════════════════════════════════

// ── Scenario 1: Green pressure → no deletions ────────────────────

#[test]
fn green_pressure_no_deletions() {
    let env = common::TestEnvironment::new();
    // Create some files that look like normal project files.
    env.create_file(
        "project/src/main.rs",
        b"fn main() {}",
        Duration::from_hours(1),
    );
    env.create_file("project/Cargo.toml", b"[package]", Duration::from_hours(1));

    let cfg = Config::default();
    let scoring = ScoringEngine::from_config(&cfg.scoring, cfg.scanner.min_file_age_minutes);

    let input = CandidateInput {
        path: env.root().join("project/src/main.rs"),
        size_bytes: 12,
        age: Duration::from_hours(1),
        classification: ArtifactClassification::unknown(),
        signals: StructuralSignals::default(),
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    };

    let score = scoring.score_candidate(&input, 0.0); // Green: urgency=0
    // Unknown classification + low urgency → should NOT recommend deletion.
    assert_ne!(
        score.decision.action,
        DecisionAction::Delete,
        "green pressure should not delete unknown files"
    );
}

// ── Scenario 2: Pressure buildup with controller escalation ──────

#[test]
fn pressure_escalation_through_levels() {
    let mut pid = PidPressureController::new(
        &PidConfig {
            kp: 0.25,
            ki: 0.08,
            kd: 0.02,
            integral_cap: 100.0,
            target_free_pct: 18.0,
            hysteresis_pct: 1.0,
            thresholds: [20.0, 14.0, 10.0, 6.0],
            ..PidConfig::default()
        },
        Duration::from_secs(2),
    );
    let t0 = Instant::now();

    // Simulate declining free space over time.
    let readings = [
        (50, PressureLevel::Green),  // 50% free  (green  ≥ 20%)
        (15, PressureLevel::Yellow), // 15% free  (yellow ≥ 14%, < 20%)
        (11, PressureLevel::Orange), // 11% free  (orange ≥ 10%, < 14%)
        (7, PressureLevel::Red),     //  7% free  (red    ≥  6%, < 10%)
    ];

    for (i, (free_pct, expected_level)) in readings.iter().enumerate() {
        let r = pid.update(
            PressureReading {
                free_bytes: *free_pct,
                total_bytes: 100,
                mount: PathBuf::from("/"),
            },
            None,
            t0 + Duration::from_secs(i as u64),
        );
        assert_eq!(
            r.level, *expected_level,
            "at step {i}: expected {expected_level:?}, got {:?}",
            r.level
        );
    }
}

// ── Scenario 3: Ballast provision, release, verify, replenish ────

#[test]
fn ballast_lifecycle() {
    let tmpdir = tempfile::tempdir().expect("create temp dir");
    let ballast_dir = tmpdir.path().join("ballast");

    let config = BallastConfig {
        file_count: 3,
        file_size_bytes: 4096,
        replenish_cooldown_minutes: 0,
        auto_provision: true,
        ..BallastConfig::default()
    };

    let mut manager = BallastManager::new(ballast_dir, config).expect("create manager");
    // Not a floor test: do not depend on how full the host running it is.
    manager.set_provision_floor(0.0);

    // Provision.
    let prov = manager.provision(None).expect("provision");
    assert_eq!(prov.files_created, 3, "should create 3 ballast files");
    assert_eq!(manager.available_count(), 3);
    assert!(manager.releasable_bytes() > 0);

    // Verify integrity.
    let verify = manager.verify().unwrap();
    assert_eq!(verify.files_ok, 3);
    assert_eq!(verify.files_corrupted, 0);

    // Release 2.
    let release = manager.release(2).expect("release");
    assert_eq!(release.files_released, 2);
    assert_eq!(manager.available_count(), 1);

    // Replenish.
    let replenish = manager.replenish(None).expect("replenish");
    assert_eq!(
        replenish.files_created, 2,
        "should recreate 2 released files"
    );
    assert_eq!(manager.available_count(), 3);
}

// ── Scenario 4: Walker discovers entries in temp directory ────────

#[test]
fn walker_discovers_entries_in_tree() {
    let env = common::TestEnvironment::new();
    env.create_file("a/file1.txt", b"hello", Duration::from_hours(1));
    env.create_file("a/b/file2.txt", b"world", Duration::from_hours(2));
    env.create_dir("empty_dir");

    let config = WalkerConfig {
        root_paths: vec![env.root().to_path_buf()],
        max_depth: 5,
        follow_symlinks: false,
        cross_devices: false,
        parallelism: 1,
        excluded_paths: HashSet::new(),
        opaque_pruning: false,
    };

    let protection = ProtectionRegistry::new(None).expect("create protection");
    let walker = DirectoryWalker::new(config, protection);
    let entries = walker.walk().expect("walk should succeed");

    // Walker discovers directories as deletion candidates.
    let paths: Vec<String> = entries
        .iter()
        .map(|e| e.path.to_string_lossy().to_string())
        .collect();
    assert!(!entries.is_empty(), "should discover at least some entries");
    // Directory "a" should be discovered.
    assert!(
        paths.iter().any(|p| p.ends_with("/a")),
        "should discover directory 'a' in {paths:?}",
    );
}

// ── Scenario 5: Scoring pipeline ranks artifacts above source ─────

#[test]
fn scoring_pipeline_ranks_artifacts_above_source() {
    let cfg = Config::default();
    let scoring = ScoringEngine::from_config(&cfg.scoring, cfg.scanner.min_file_age_minutes);

    // High-confidence Rust target artifact with strong structural signals.
    let target_input = CandidateInput {
        path: PathBuf::from("/tmp/project/target"),
        size_bytes: 500_000_000,      // 500 MB
        age: Duration::from_hours(4), // 4 hours
        classification: ArtifactClassification {
            pattern_name: "cargo-target".into(),
            category: ArtifactCategory::RustTarget,
            name_confidence: 0.9,
            structural_confidence: 0.95,
            combined_confidence: 0.9,
        },
        signals: StructuralSignals {
            has_incremental: true,
            has_deps: true,
            has_build: true,
            has_fingerprint: true,
            ..Default::default()
        },
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    };

    // Unknown source file — should not be recommended for deletion.
    let source_input = CandidateInput {
        path: PathBuf::from("/tmp/project/src/main.rs"),
        size_bytes: 500,
        age: Duration::from_hours(1), // 1 hour
        classification: ArtifactClassification::unknown(),
        signals: StructuralSignals::default(),
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    };

    let urgency = 0.8;
    let target_score = scoring.score_candidate(&target_input, urgency);
    let source_score = scoring.score_candidate(&source_input, urgency);

    assert!(
        !target_score.vetoed,
        "target should not be vetoed: {:?}",
        target_score.veto_reason
    );
    assert!(
        target_score.total_score > source_score.total_score,
        "target ({:.3}) should score higher than source ({:.3})",
        target_score.total_score,
        source_score.total_score,
    );
    assert!(
        target_score.total_score > 0.5,
        "target should have substantial score: {:.3}",
        target_score.total_score,
    );
}

// ── Scenario 6: Dry-run deletion pipeline ────────────────────────

#[test]
fn dry_run_deletes_nothing() {
    let env = common::TestEnvironment::new();
    let artifact = env.create_file(
        "target/debug/deps/libfoo.rlib",
        &vec![0u8; 1024],
        Duration::from_hours(24),
    );

    let cfg = Config::default();
    let scoring = ScoringEngine::from_config(&cfg.scoring, cfg.scanner.min_file_age_minutes);
    let registry = ArtifactPatternRegistry::default();

    let class = registry.classify(
        &artifact,
        StructuralSignals {
            has_deps: true,
            ..Default::default()
        },
    );

    let candidate = CandidateInput {
        path: artifact.clone(),
        size_bytes: 1024,
        age: Duration::from_hours(24),
        classification: class,
        signals: StructuralSignals {
            has_deps: true,
            ..Default::default()
        },
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    };

    let scored = scoring.score_candidate(&candidate, 0.9);
    let executor = DeletionExecutor::new(
        DeletionConfig {
            max_batch_size: 10,
            dry_run: true,
            min_score: 0.0,
            circuit_breaker_threshold: 3,
            circuit_breaker_cooldown: Duration::from_secs(1),
            check_open_files: false,
            require_identity: false,
            include_review: false,
            ..DeletionConfig::default()
        },
        None,
    );

    let plan = executor.plan(vec![scored]);
    let report = executor.execute(&plan, None);

    assert!(report.dry_run, "should be dry run");
    assert_eq!(
        report.items_deleted, 0,
        "dry-run must not report real deletions"
    );
    assert_eq!(
        report.bytes_freed, 0,
        "dry-run must not report real bytes freed"
    );
    // File should still exist.
    assert!(artifact.exists(), "dry-run should not delete the file");
}

// ── Scenario 7: EWMA + Predictive action pipeline ───────────────

#[test]
fn predictive_pipeline_detects_imminent_danger() {
    let mut estimator = DiskRateEstimator::new(0.4, 0.1, 0.8, 3);
    let policy = PredictiveActionPolicy::new(PredictiveConfig {
        enabled: true,
        action_horizon_minutes: 30.0,
        warning_horizon_minutes: 60.0,
        min_confidence: 0.3,
        min_samples: 3,
        imminent_danger_minutes: 5.0,
        critical_danger_minutes: 2.0,
        burst_min_confidence: 0.85,
    });

    let t0 = Instant::now();
    let total = 100_000_u64;

    // Seed.
    let _ = estimator.update(50_000, t0, total / 10);
    // Rapid consumption: 10k bytes/sec.
    let _ = estimator.update(40_000, t0 + Duration::from_secs(1), total / 10);
    let _ = estimator.update(30_000, t0 + Duration::from_secs(2), total / 10);
    let estimate = estimator.update(20_000, t0 + Duration::from_secs(3), total / 10);

    let current_free_pct = 20.0;
    let action = policy.evaluate(&estimate, current_free_pct, PathBuf::from("/data"));

    // With rapid consumption, should detect at least a warning or worse.
    assert!(
        action.severity() >= 1,
        "expected warning or higher, got severity {}",
        action.severity()
    );
}

// ── Scenario 8: Notification manager fires events ────────────────

#[test]
fn notification_manager_handles_events_without_panic() {
    // Create a disabled notification manager (no actual channels).
    let mut manager = NotificationManager::disabled();
    assert!(!manager.is_enabled());

    // Fire all event types — should not panic.
    manager.notify(&NotificationEvent::PressureChanged {
        from: "Green".to_string(),
        to: "Yellow".to_string(),
        mount: "/data".to_string(),
        free_pct: 12.0,
    });
    manager.notify(&NotificationEvent::CleanupCompleted {
        items_deleted: 5,
        bytes_freed: 1_000_000,
        freed_basis: storage_ballast_helper::scanner::deletion::FreedBasis::Observed,
        mount: "/data".to_string(),
    });
    manager.notify(&NotificationEvent::BallastReleased {
        mount: "/data".to_string(),
        files_released: 2,
        bytes_freed: 2_000_000_000,
    });
    manager.notify(&NotificationEvent::Error {
        code: "SBH-3900".to_string(),
        message: "test error".to_string(),
    });
}

// ── Scenario 9: Config roundtrip (TOML → load → validate) ───────

#[test]
fn config_toml_roundtrip() {
    let tmpdir = tempfile::tempdir().expect("create temp dir");
    let config_path = tmpdir.path().join("sbh-test.toml");

    let toml_content = r"
[pressure]
green_min_free_pct = 25.0
yellow_min_free_pct = 18.0
orange_min_free_pct = 12.0
red_min_free_pct = 7.0
poll_interval_ms = 2000

[scanner]
include_user_temp_dir = false
max_depth = 8
parallelism = 2
dry_run = true

[ballast]
file_count = 5
file_size_bytes = 536870912
";

    std::fs::write(&config_path, toml_content).expect("write toml");
    let cfg = Config::load(Some(&config_path)).expect("load config");

    assert!((cfg.pressure.green_min_free_pct - 25.0).abs() < f64::EPSILON);
    assert!((cfg.pressure.yellow_min_free_pct - 18.0).abs() < f64::EPSILON);
    assert_eq!(cfg.scanner.max_depth, 8);
    assert!(cfg.scanner.dry_run);
    assert_eq!(cfg.ballast.file_count, 5);
}

// ── Scenario 10: Pattern registry classifies known artifacts ─────

#[test]
fn pattern_registry_classifies_rust_target() {
    let registry = ArtifactPatternRegistry::default();

    let signals = StructuralSignals {
        has_incremental: true,
        has_deps: true,
        has_build: true,
        has_fingerprint: true,
        ..Default::default()
    };

    let class = registry.classify(std::path::Path::new("/data/projects/myapp/target"), signals);
    assert_eq!(class.category, ArtifactCategory::RustTarget);
    assert!(class.combined_confidence > 0.5);
}

#[test]
fn pattern_registry_classifies_node_modules() {
    let registry = ArtifactPatternRegistry::default();
    let class = registry.classify(
        std::path::Path::new("/data/projects/webapp/node_modules"),
        StructuralSignals::default(),
    );
    assert_eq!(class.category, ArtifactCategory::NodeModules);
}

// ── Scenario 11: Walker respects protection markers ──────────────

#[test]
fn walker_skips_protected_directories() {
    let env = common::TestEnvironment::new();
    env.create_file("unprotected/file.txt", b"data", Duration::from_hours(1));
    env.create_file("protected/.sbh-protect", b"{}", Duration::from_hours(1));
    env.create_file("protected/secret.txt", b"keep", Duration::from_hours(1));

    let config = WalkerConfig {
        root_paths: vec![env.root().to_path_buf()],
        max_depth: 5,
        follow_symlinks: false,
        cross_devices: false,
        parallelism: 1,
        excluded_paths: HashSet::new(),
        opaque_pruning: false,
    };

    let protection = ProtectionRegistry::new(None).expect("create protection");
    let walker = DirectoryWalker::new(config, protection);
    let entries = walker.walk().expect("walk should succeed");

    let paths: Vec<String> = entries
        .iter()
        .map(|e| e.path.to_string_lossy().to_string())
        .collect();

    // The file inside protected/ should not appear in results.
    assert!(
        !paths.iter().any(|p| p.contains("secret.txt")),
        "protected directory contents should be skipped: {paths:?}",
    );
}

// ── Scenario 12: Batch scoring ranks by score descending ─────────

#[test]
fn batch_scoring_ranks_correctly() {
    let cfg = Config::default();
    let scoring = ScoringEngine::from_config(&cfg.scoring, cfg.scanner.min_file_age_minutes);

    let candidates = vec![
        CandidateInput {
            path: PathBuf::from("/tmp/project/target"),
            size_bytes: 500_000_000,
            age: Duration::from_hours(4), // 4 hours
            classification: ArtifactClassification {
                pattern_name: "cargo-target".into(),
                category: ArtifactCategory::RustTarget,
                name_confidence: 0.9,
                structural_confidence: 0.95,
                combined_confidence: 0.9,
            },
            signals: StructuralSignals {
                has_incremental: true,
                has_deps: true,
                has_build: true,
                has_fingerprint: true,
                ..Default::default()
            },
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        },
        CandidateInput {
            path: PathBuf::from("/tmp/project/notes.txt"),
            size_bytes: 100,
            age: Duration::from_hours(2), // 2 hours
            classification: ArtifactClassification::unknown(),
            signals: StructuralSignals::default(),
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        },
    ];

    let ranked = scoring.score_batch(&candidates, 0.7);
    assert_eq!(ranked.len(), 2);
    assert!(
        ranked[0].total_score >= ranked[1].total_score,
        "batch should be sorted by score descending: {:.3} >= {:.3}",
        ranked[0].total_score,
        ranked[1].total_score,
    );
    // The high-confidence artifact should rank higher.
    assert!(
        ranked[0].total_score > ranked[1].total_score,
        "artifact ({:.3}) should score strictly above unknown ({:.3})",
        ranked[0].total_score,
        ranked[1].total_score,
    );
}

// ════════════════════════════════════════════════════════════════════════════
// Decision-Plane E2E Scenarios (bd-izu.7)
//
// Six scenarios exercising shadow, canary, enforce, and fallback behavior
// under realistic pressure and failure modes. Each scenario:
// - Is deterministic under fixed seeds and fixture inputs
// - Emits trace_id, decision_id, policy mode, guard status
// - Asserts fallback triggers and reasons
// - Verifies no unintended deletions in shadow mode
// ════════════════════════════════════════════════════════════════════════════

// ── helpers ─────────────────────────────────────────────────────────────────

fn e2e_scoring_engine() -> ScoringEngine {
    ScoringEngine::from_config(&ScoringConfig::default(), 30)
}

fn e2e_candidate(path: &str, size_gb: u64, age_hours: u64, confidence: f64) -> CandidateInput {
    CandidateInput {
        path: PathBuf::from(path),
        size_bytes: size_gb * 1_073_741_824,
        age: Duration::from_secs(age_hours * 3600),
        classification: ArtifactClassification {
            pattern_name: ".target*".into(),
            category: ArtifactCategory::RustTarget,
            name_confidence: confidence,
            structural_confidence: confidence * 0.9,
            combined_confidence: confidence,
        },
        signals: StructuralSignals {
            has_incremental: true,
            has_deps: true,
            has_build: true,
            has_fingerprint: confidence > 0.5,
            has_git: false,
            has_cargo_toml: false,
            has_package_swift: false,
            mostly_object_files: true,
            has_cachedir_tag: false,
            has_pyvenv_cfg: false,
        },
        active_references: ActiveReferenceSummary::default(),
        is_open: false,
        excluded: false,
    }
}

fn e2e_good_observations(count: usize) -> Vec<CalibrationObservation> {
    (0..count)
        .map(|i| {
            let idx = f64::from(u32::try_from(i).expect("index fits in u32"));
            CalibrationObservation {
                predicted_rate: idx.mul_add(10.0, 1000.0),
                actual_rate: idx.mul_add(10.0, 1050.0),
                predicted_tte: 90.0 + idx,
                actual_tte: 85.0 + idx,
                burst_outlier: false,
            }
        })
        .collect()
}

fn e2e_bad_observations(count: usize, error_factor: f64) -> Vec<CalibrationObservation> {
    (0..count)
        .map(|i| {
            let idx = f64::from(u32::try_from(i).expect("index fits in u32"));
            let predicted_rate = idx.mul_add(10.0, 1000.0);
            CalibrationObservation {
                predicted_rate,
                actual_rate: predicted_rate * error_factor,
                predicted_tte: 100.0,
                actual_tte: 30.0,
                burst_outlier: false,
            }
        })
        .collect()
}

#[allow(dead_code)]
fn e2e_scored_candidate(action: DecisionAction, score: f64) -> CandidacyScore {
    CandidacyScore {
        path: PathBuf::from("/data/projects/test/.target_opus"),
        identity: None,
        total_score: score,
        factors: ScoreFactors {
            location: 0.85,
            name: 0.90,
            age: 1.0,
            size: 0.70,
            structure: 0.95,
            pressure_multiplier: 1.5,
        },
        vetoed: false,
        veto_reason: None,
        classification: ArtifactClassification {
            pattern_name: ".target*".into(),
            category: ArtifactCategory::RustTarget,
            name_confidence: 0.9,
            structural_confidence: 0.95,
            combined_confidence: 0.92,
        },
        size_bytes: 3_000_000_000,
        age: Duration::from_hours(5),
        decision: DecisionOutcome {
            action,
            posterior_abandoned: 0.87,
            expected_loss_keep: 8.7,
            expected_loss_delete: 1.3,
            calibration_score: 0.82,
            fallback_active: false,
            certainty: storage_ballast_helper::scanner::scoring::ArtifactCertainty::Definite,
            posterior_floor_applied: false,
            regret_calibration: 1.0,
            category_suspended: false,
        },
        ledger: EvidenceLedger {
            terms: vec![EvidenceTerm {
                name: "location",
                weight: 0.25,
                value: 0.85,
                contribution: 0.2125,
            }],
            summary: "test".to_string(),
        },
    }
}

/// Build a pass-status guard diagnostics.
fn passing_guard_diag() -> GuardDiagnostics {
    GuardDiagnostics {
        status: GuardStatus::Pass,
        observation_count: 20,
        median_rate_error: 0.05,
        conservative_fraction: 0.95,
        e_process_value: 0.3,
        e_process_alarm: false,
        consecutive_clean: 5,
        forecast: None,
        reason: "all metrics within bounds".to_string(),
    }
}

/// Build a failing-status guard diagnostics.
fn failing_guard_diag() -> GuardDiagnostics {
    GuardDiagnostics {
        status: GuardStatus::Fail,
        observation_count: 20,
        median_rate_error: 0.35,
        conservative_fraction: 0.4,
        e_process_value: 2.5,
        e_process_alarm: true,
        consecutive_clean: 0,
        forecast: None,
        reason: "e-process alarm tripped".to_string(),
    }
}

// ── Scenario 1: Burst growth with safe shadow recommendations ───────────

#[test]
fn e2e_scenario_1_burst_growth_shadow_safe() {
    // Setup: scoring engine + policy in observe mode + guard.
    let scoring = e2e_scoring_engine();
    let mut policy = PolicyEngine::new(PolicyConfig {
        initial_mode: ActiveMode::Observe,
        observe_min_interval_secs: 0,
        ..PolicyConfig::default()
    });
    let mut guard = AdaptiveGuard::with_defaults();

    // Phase 1: Feed good calibration data.
    for obs in e2e_good_observations(10) {
        guard.observe(obs);
    }

    // Phase 2: Score a burst of high-confidence candidates.
    let candidates: Vec<CandidateInput> = (0_u64..10)
        .map(|i| {
            e2e_candidate(
                &format!("/data/projects/agent_{i}/.target_opus"),
                2 + i,
                48 + i * 12,
                0.9,
            )
        })
        .collect();

    let scored = scoring.score_batch(&candidates, 0.8);
    assert!(!scored.is_empty(), "should score at least some candidates");

    // Phase 3: Evaluate in observe (shadow) mode.
    // Pass None for guard to isolate shadow-mode behavior from guard triggers.
    let decision = policy.evaluate(&scored, None);

    // In shadow/observe mode, NO deletions should be approved.
    assert!(
        decision.approved_for_deletion.is_empty(),
        "observe mode must not approve deletions, got {} approved",
        decision.approved_for_deletion.len()
    );
    assert_eq!(policy.mode(), ActiveMode::Observe);

    // Phase 4: Verify decision records contain recommendations.
    let mut builder = DecisionRecordBuilder::new();
    for candidate in &scored {
        let record = builder.build(candidate, PolicyMode::Shadow, None, None, None);
        assert_ne!(record.trace_id, "");
        assert!(record.decision_id > 0);
        // Trace should show observe mode.
        assert_eq!(record.policy_mode, PolicyMode::Shadow);
    }

    // Phase 5: Verify explain output is non-empty.
    let sample = builder.build(&scored[0], PolicyMode::Shadow, None, None, None);
    let explanation = format_explain(&sample, ExplainLevel::L3);
    assert!(
        !explanation.is_empty(),
        "explain output should be non-empty"
    );
}

// ── Scenario 2: Canary pass with bounded impact and trace capture ───────

#[test]
fn e2e_scenario_2_canary_bounded_impact() {
    let scoring = e2e_scoring_engine();
    let config = PolicyConfig {
        max_canary_deletes_per_hour: 3,
        initial_mode: ActiveMode::Observe,
        observe_min_interval_secs: 0,
        ..PolicyConfig::default()
    };
    let mut policy = PolicyEngine::new(config);
    let mut guard = AdaptiveGuard::with_defaults();

    // Warmup: feed good observations and promote to canary.
    for obs in e2e_good_observations(15) {
        guard.observe(obs);
    }
    let passing = passing_guard_diag();
    policy.observe_window(&passing);
    policy.promote(); // observe → canary
    assert_eq!(policy.mode(), ActiveMode::Canary);

    // Score candidates.
    let candidates: Vec<CandidateInput> = (0_u64..8)
        .map(|i| e2e_candidate(&format!("/data/projects/proj_{i}/target"), 1 + i, 72, 0.85))
        .collect();

    let scored = scoring.score_batch(&candidates, 0.7);

    // Evaluate in canary mode.
    let diag = guard.diagnostics();
    let decision = policy.evaluate(&scored, Some(&diag));

    // Canary should approve at most canary_delete_cap_per_hour.
    assert!(
        decision.approved_for_deletion.len() <= 3,
        "canary should cap at 3, got {}",
        decision.approved_for_deletion.len()
    );

    // Build trace records and verify canary policy mode.
    let mut builder = DecisionRecordBuilder::new();
    for candidate in &scored {
        let record = builder.build(candidate, PolicyMode::Canary, None, None, None);
        assert_eq!(record.policy_mode, PolicyMode::Canary);
        // Each trace_id should be unique and sequential.
        assert!(record.trace_id.starts_with("sbh-"));
    }
}

// ── Scenario 3: Calibration drift causing guard fail and fallback ────────

#[test]
fn e2e_scenario_3_calibration_drift_stays_operational() {
    let scoring = e2e_scoring_engine();
    let config = PolicyConfig {
        calibration_breach_windows: 3,
        initial_mode: ActiveMode::Observe,
        observe_min_interval_secs: 0,
        ..PolicyConfig::default()
    };
    let mut policy = PolicyEngine::new(config);
    policy.bypass_startup_grace();
    let mut guard = AdaptiveGuard::with_defaults();

    // Phase 1: Warmup with good data and promote to enforce.
    for obs in e2e_good_observations(15) {
        guard.observe(obs);
    }
    let passing = passing_guard_diag();
    policy.observe_window(&passing);
    policy.promote(); // observe → canary
    policy.observe_window(&passing);
    policy.promote(); // canary → enforce
    assert_eq!(policy.mode(), ActiveMode::Enforce);

    // Phase 2: Inject bad calibration causing drift.
    for obs in e2e_bad_observations(20, 3.0) {
        guard.observe(obs);
    }

    // Phase 3: Feed failing guard diagnostics.
    // CalibrationBreach is advisory-only — engine stays in Enforce.
    let failing = failing_guard_diag();
    for _ in 0..4 {
        policy.observe_window(&failing);
    }

    // Phase 4: Engine should STAY in Enforce (CalibrationBreach is advisory).
    assert_eq!(policy.mode(), ActiveMode::Enforce);

    // Deletions should still be approved.
    let candidates = vec![e2e_candidate("/data/projects/drift/target", 5, 96, 0.9)];
    let scored = scoring.score_batch(&candidates, 0.9);
    let diag = guard.diagnostics();
    let decision = policy.evaluate(&scored, Some(&diag));
    assert!(
        !decision.approved_for_deletion.is_empty(),
        "advisory-only calibration breach must not block deletions"
    );
}

// ── Scenario 4: Index corruption causing full-scan fallback ─────────────

#[test]
fn e2e_scenario_4_index_corruption_full_scan() {
    // This scenario verifies that when the Merkle scan index is corrupted
    // or unavailable, the system falls back to a full scan and still
    // produces valid scoring results.
    let scoring = e2e_scoring_engine();
    let _policy = PolicyEngine::new(PolicyConfig {
        initial_mode: ActiveMode::Observe,
        observe_min_interval_secs: 0,
        ..PolicyConfig::default()
    });

    // Simulate a full scan by scoring candidates directly (no incremental index).
    let candidates: Vec<CandidateInput> = vec![
        e2e_candidate("/data/projects/p1/target", 3, 48, 0.9),
        // A name the executor's source-tree floor accepts under
        // /data/projects (it refuses `.target_agent`, so the scorer vetoes it).
        e2e_candidate("/data/projects/p2/target-agent", 2, 72, 0.85),
        e2e_candidate("/data/projects/p3/build", 1, 24, 0.3),
    ];

    // Full scan scoring should work identically to incremental.
    let scored = scoring.score_batch(&candidates, 0.5);
    assert_eq!(scored.len(), 3, "full scan should score all candidates");

    // Scores should be deterministic.
    let scored_again = scoring.score_batch(&candidates, 0.5);
    for (a, b) in scored.iter().zip(scored_again.iter()) {
        assert!(
            (a.total_score - b.total_score).abs() < f64::EPSILON,
            "full scan must be deterministic: {:.6} vs {:.6}",
            a.total_score,
            b.total_score,
        );
    }

    // Decision records should capture the full-scan context.
    let mut builder = DecisionRecordBuilder::new();
    for candidate in &scored {
        let record = builder.build(candidate, PolicyMode::Shadow, None, None, None);
        assert_ne!(record.trace_id, "");
        // Explain should contain factor contributions.
        let explain = format_explain(&record, ExplainLevel::L2);
        assert!(
            explain.contains("location") || explain.contains("factor"),
            "detailed explain should mention factors"
        );
    }
}

// ── Scenario 5: Injected IO/serializer faults causing safe degradation ──

#[test]
fn e2e_scenario_5_fault_injection_safe_degradation() {
    let scoring = e2e_scoring_engine();
    let mut policy = PolicyEngine::new(PolicyConfig {
        initial_mode: ActiveMode::Observe,
        observe_min_interval_secs: 0,
        ..PolicyConfig::default()
    });
    let mut guard = AdaptiveGuard::with_defaults();

    // Warmup to enforce mode.
    for obs in e2e_good_observations(15) {
        guard.observe(obs);
    }
    let passing = passing_guard_diag();
    policy.observe_window(&passing);
    policy.promote(); // observe → canary
    policy.observe_window(&passing);
    policy.promote(); // canary → enforce
    assert_eq!(policy.mode(), ActiveMode::Enforce);

    // Simulate kill-switch activation (IO fault response).
    policy.enter_fallback(FallbackReason::KillSwitch);

    // Evaluate — must block all actions.
    let candidates = vec![e2e_candidate("/data/projects/fault/target", 5, 96, 0.9)];
    let scored = scoring.score_batch(&candidates, 1.0);
    let diag = guard.diagnostics();
    let decision = policy.evaluate(&scored, Some(&diag));

    assert!(
        decision.approved_for_deletion.is_empty(),
        "kill-switch fallback must block all deletions"
    );
    assert_eq!(policy.mode(), ActiveMode::FallbackSafe);
    assert!(
        matches!(policy.fallback_reason(), Some(FallbackReason::KillSwitch)),
        "fallback reason must be KillSwitch"
    );

    // Simulate serializer fault — enter fallback again.
    let mut policy2 = PolicyEngine::new(PolicyConfig {
        initial_mode: ActiveMode::Observe,
        observe_min_interval_secs: 0,
        ..PolicyConfig::default()
    });
    policy2.enter_fallback(FallbackReason::SerializationFailure);
    let decision2 = policy2.evaluate(&scored, Some(&diag));
    assert!(
        decision2.approved_for_deletion.is_empty(),
        "serializer failure fallback must block all deletions"
    );
}

// ── Scenario 6: Progressive recovery from fallback after clean windows ──

#[test]
fn e2e_scenario_6_progressive_recovery() {
    let scoring = e2e_scoring_engine();
    let config = PolicyConfig {
        recovery_clean_windows: 3,
        initial_mode: ActiveMode::Observe,
        min_fallback_secs: 0,
        observe_min_interval_secs: 0,
        ..PolicyConfig::default()
    };
    let mut policy = PolicyEngine::new(config);
    let mut guard = AdaptiveGuard::with_defaults();

    // Phase 1: Warmup to enforce, then enter fallback.
    for obs in e2e_good_observations(15) {
        guard.observe(obs);
    }
    let passing = passing_guard_diag();
    policy.observe_window(&passing);
    policy.promote(); // observe → canary
    policy.observe_window(&passing);
    policy.promote(); // canary → enforce
    policy.enter_fallback(FallbackReason::GuardrailDrift);
    assert_eq!(policy.mode(), ActiveMode::FallbackSafe);

    // Phase 2: Feed clean windows to trigger recovery.
    for _ in 0..4 {
        policy.observe_window(&passing);
    }

    // Phase 3: The policy should have recovered from fallback.
    // Recovery caps at Canary (mandatory canary gate) rather than restoring
    // directly to Enforce, so the system must re-prove itself before enforce.
    let mode = policy.mode();
    assert_eq!(
        mode,
        ActiveMode::Canary,
        "after recovery should return to Canary (mandatory canary gate), got {mode:?}",
    );

    // Fallback reason should be cleared after recovery.
    assert!(
        policy.fallback_reason().is_none(),
        "fallback reason should be cleared after recovery"
    );

    // Verify that evaluate works normally post-recovery (in canary mode).
    let candidates = vec![e2e_candidate("/data/projects/recovery/target", 3, 72, 0.85)];
    let scored = scoring.score_batch(&candidates, 0.5);
    let _decision = policy.evaluate(&scored, None);

    // In canary mode, limited deletions may be approved (unlike fallback).
    // The key assertion: we are no longer in FallbackSafe.
    assert_ne!(
        policy.mode(),
        ActiveMode::FallbackSafe,
        "should remain out of fallback after clean evaluation"
    );

    // An explicit promote returns to Enforce.
    policy.promote();
    assert_eq!(policy.mode(), ActiveMode::Enforce);

    // Phase 4: Verify the full lifecycle is traceable.
    let mut builder = DecisionRecordBuilder::new();
    let record = builder.build(&scored[0], PolicyMode::Shadow, None, None, None);
    let explanation = format_explain(&record, ExplainLevel::L3);
    assert_ne!(explanation, "");
}
