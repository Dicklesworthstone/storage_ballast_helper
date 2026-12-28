//! Exit-code and stream contract (C-EXIT, bd-rc-master-ajg1.4.4), asserted
//! against the built binary: 0 ok, 1 user error or pressure condition,
//! 2 runtime/IO failure, 4 partial success; human reports on stdout,
//! diagnostics on stderr; `--json` reports carry `exit_code`.

mod common;

use common::tempdir_below_no_store;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Run the binary in human output mode (stdout is a pipe here, which would
/// otherwise select JSON); `--json` in `args` still wins. Its home is beside
/// the config.
fn sbh(config: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(common::sbh_bin_path());
    common::home_in(&mut command, config.parent().unwrap())
        .arg("--config")
        .arg(config)
        .args(args)
        .env_remove("SBH_TEST_MODE")
        .env("SBH_OUTPUT_FORMAT", "human")
        .output()
        .expect("run sbh")
}

/// A config whose paths live under `dir`, so no host state is read or
/// written.
fn config_in(dir: &Path) -> std::path::PathBuf {
    let data = dir.join("data");
    fs::create_dir_all(&data).unwrap();
    let config = format!(
        "[paths]\nballast_dir = {:?}\njsonl_log = {:?}\nsqlite_db = {:?}\nstate_file = {:?}\n\
         [scanner]\ninclude_user_temp_dir = false\nroot_paths = [{:?}]\nmin_file_age_minutes = 0\n[notifications]\nenabled = false\n",
        data.join("ballast").display().to_string(),
        data.join("activity.jsonl").display().to_string(),
        data.join("activity.sqlite3").display().to_string(),
        data.join("state.json").display().to_string(),
        dir.join("root").display().to_string(),
    );
    let path = dir.join("config.toml");
    fs::write(&path, config).unwrap();
    fs::create_dir_all(dir.join("root")).unwrap();
    path
}

/// A directory on the build volume. `check` on a tmpfs or ramfs path also
/// requires a clean host RAM-scratch assessment (bd-paeg), so a threshold
/// test on a tempdir under a busy tmpfs `/tmp` would test the host instead.
fn disk_tempdir() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[cfg(unix)]
fn verified_ballast_fixture(root: &Path, count: usize) -> PathBuf {
    use storage_ballast_helper::ballast::manager::BallastManager;
    use storage_ballast_helper::core::config::BallastConfig;

    let pool = root.join("verified-reserve");
    let config = BallastConfig {
        file_count: count,
        file_size_bytes: 12_288,
        ..BallastConfig::default()
    };
    let mut manager = BallastManager::new(pool.clone(), config).unwrap();
    manager.set_provision_floor(0.0);
    assert_eq!(manager.provision(None).unwrap().files_created, count);
    pool
}

#[cfg(unix)]
fn ballast_doctor_finding(output: &Output) -> serde_json::Value {
    // Other system checks depend on the host; the reserve finding must still
    // be present in a complete diagnostic report, even if another check fails.
    assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    report["system"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["id"] == "ballast.reserve")
        .expect("ballast reserve diagnostic")
        .clone()
}

#[cfg(unix)]
#[test]
fn configured_ballast_status_and_doctor_use_native_volume_targets_read_only() {
    use std::os::unix::fs::{MetadataExt, symlink};
    use storage_ballast_helper::core::config::{BallastVolumeOverride, Config};
    use storage_ballast_helper::platform::pal::Platform;

    // One file satisfies the global default but leaves two native-volume
    // slots missing. A different global file size must not change that view.
    for (present, global_size) in [(1, 12_288), (1, 8192), (3, 8192)] {
        let dir = disk_tempdir();
        let pool = verified_ballast_fixture(dir.path(), present);
        let alias = dir.path().join("selected-reserve");
        symlink(&pool, &alias).unwrap();
        let mount = storage_ballast_helper::platform::current()
            .mount_identity(&pool)
            .unwrap();
        let path = config_in(dir.path());
        let mut config = Config::load(Some(&path)).unwrap();
        config.paths.ballast_dir = alias;
        config.ballast.file_count = 1;
        config.ballast.file_size_bytes = global_size;
        config.ballast.overrides.insert(
            mount.path.display().to_string(),
            BallastVolumeOverride {
                file_count: Some(3),
                file_size_bytes: Some(12_288),
                ..BallastVolumeOverride::default()
            },
        );
        let encoded = toml::to_string(&config).unwrap();
        fs::write(&path, &encoded).unwrap();
        let existing: Vec<_> = (1..=present)
            .map(|index| {
                let slot = pool.join(format!("SBH_BALLAST_FILE_{index:05}.dat"));
                let bytes = fs::read(&slot).unwrap();
                let inode = fs::metadata(&slot).unwrap().ino();
                (slot, bytes, inode)
            })
            .collect();
        let entries_before = fs::read_dir(&pool).unwrap().count();

        let output = sbh(&path, &["--json", "status"]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let ballast = &report["ballast"];
        assert_eq!(ballast["mount_point"], serde_json::json!(mount.path));
        assert_eq!(ballast["file_count"], 3);
        assert_eq!(ballast["file_size_bytes"], 12_288);
        assert_eq!(ballast["total_pool_bytes"], 36_864);
        assert_eq!(ballast["available_count"], present);
        assert_eq!(ballast["releasable_bytes"], present * 12_288);
        assert_eq!(ballast["missing_count"], 3 - present);
        assert_eq!(ballast["authoritative"], true);
        let health = if present == 3 { "ok" } else { "degraded" };
        assert_eq!(ballast["health"], health);
        assert!(ballast["error"].is_null());

        let human = sbh(&path, &["status"]);
        assert_eq!(human.status.code(), Some(0), "{human:?}");
        let rendered = stdout(&human);
        assert!(rendered.contains("Configured: 3 files x"), "{rendered}");
        assert!(
            rendered.contains(&format!("Health: {health}")),
            "{rendered}"
        );
        let finding = ballast_doctor_finding(&sbh(&path, &["--json", "doctor", "--system"]));
        assert_eq!(
            finding["status"],
            if present == 3 { "PASS" } else { "WARN" }
        );
        assert!(
            finding["message"]
                .as_str()
                .unwrap()
                .contains(&format!("{present} of 3 configured files present")),
            "{finding}"
        );

        for (slot, bytes, inode) in existing {
            assert_eq!(fs::read(&slot).unwrap(), bytes);
            assert_eq!(fs::metadata(slot).unwrap().ino(), inode);
        }
        assert_eq!(fs::read_dir(&pool).unwrap().count(), entries_before);
        assert_eq!(fs::read_to_string(&path).unwrap(), encoded);
        assert!(!config.paths.sqlite_db.exists());
    }
}

/// A dead network disk hangs whoever asks it, so `status` names one it did
/// not ask instead of leaving it out in silence (bd-edku).
#[test]
fn status_names_the_network_disks_it_did_not_ask() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let share = dir.path().join("share");
    let run = |json: bool| {
        let mut command = Command::new(common::sbh_bin_path());
        command.arg("--config").arg(&config);
        if json {
            command.arg("--json");
        }
        let mounts = serde_json::json!({"mounts": [
            {"path": dir.path(), "fs_type": "ext4", "total": 1000, "free": 900},
            {"path": &share, "fs_type": "nfs4", "total": 1000, "free": 10},
        ]});
        command
            .arg("status")
            .env("SBH_TEST_MODE", "1")
            .env("SBH_OUTPUT_FORMAT", "human")
            .env("SBH_TEST_FS_STATS", mounts.to_string())
            .output()
            .unwrap()
    };
    let output = run(true);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let paths = |rows: &serde_json::Value| -> Vec<String> {
        let rows = rows.as_array().unwrap().iter();
        rows.map(|row| row["path"].as_str().unwrap().to_owned())
            .collect()
    };
    let share = share.display().to_string();
    let pressure = &report["pressure"];
    assert!(paths(&pressure["not_asked"]).contains(&share), "{pressure}");
    assert!(!paths(&pressure["mounts"]).contains(&share), "{pressure}");
    assert!(!paths(&pressure["inode_mounts"]).contains(&share));
    assert!(paths(&pressure["mounts"]).contains(&dir.path().display().to_string()));
    let human = run(false);
    assert!(
        stdout(&human).contains(&format!("  {share} (nfs4)")),
        "{human:?}"
    );
}

/// Scans keep off other disks below a watched folder, and so do the commands
/// that look there for protections: a dead one hangs them all (bd-edku).
#[test]
fn protections_are_looked_up_on_another_disk_only_when_scans_go_there() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let around = dir.path().join("root").canonicalize().unwrap().join("a");
    // Looking for a marker in its top folder is enough to hang on a dead disk.
    let [kept, builds] = ["kept", "builds"].map(|name| around.join(name));
    fs::create_dir_all(&kept).unwrap();
    fs::write(kept.join(".sbh-protect"), "").unwrap();
    fs::create_dir_all(builds.join("target/debug/deps")).unwrap();
    fs::create_dir_all(builds.join("target/debug/incremental")).unwrap();
    fs::write(builds.join("target/.rustc_info.json"), "{}").unwrap();
    let mounts = serde_json::json!({"mounts": [
        {"path": dir.path(), "fs_type": "ext4", "total": 1000, "free": 900},
        {"path": &kept, "fs_type": "nfs4", "total": 1000, "free": 10},
        {"path": &builds, "fs_type": "nfs4", "total": 1000, "free": 10},
    ]});
    let settings = fs::read_to_string(&config).unwrap();
    for cross_devices in [false, true] {
        let scanner = format!("[scanner]\ncross_devices = {cross_devices}\n");
        fs::write(&config, settings.replace("[scanner]\n", &scanner)).unwrap();
        let run = |args: &[&str]| -> serde_json::Value {
            let mut command = Command::new(common::sbh_bin_path());
            let output = common::home_in(&mut command, dir.path())
                .arg("--config")
                .arg(&config)
                .arg("--json")
                .args(args)
                .env("SBH_TEST_MODE", "1")
                .env("SBH_TEST_FS_STATS", mounts.to_string())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            serde_json::from_slice(&output.stdout).unwrap()
        };
        let listed = run(&["protect", "--list"]);
        let mut sources = listed["protections"].as_array().unwrap().iter();
        assert_eq!(
            sources.any(|entry| entry["source"] == "marker"),
            cross_devices,
            "{listed}"
        );
        let sacred = run(&["status", "--sacred"]);
        assert_eq!(sacred["marker_count"], u64::from(cross_devices));
        let candidates = sacred["scan_candidate_count"].as_u64().unwrap();
        assert_eq!(candidates > 0, cross_devices, "{sacred}");
        let explained = run(&["explain", "--why-not", around.to_str().unwrap()]);
        let verdict = explained["verdict"].as_str().unwrap();
        assert_eq!(
            verdict.contains("another disk"),
            !cross_devices,
            "{verdict}"
        );
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_status_and_doctor_explain_blocked_growth_without_provision_advice() {
    use storage_ballast_helper::core::config::{BallastVolumeOverride, Config};
    use storage_ballast_helper::platform::pal::Platform;

    for (enabled, fs_type) in [(false, None), (true, Some("nfs"))] {
        for present in [0, 1] {
            let dir = disk_tempdir();
            let pool = if present == 0 {
                dir.path().join("missing-parent").join("reserve")
            } else {
                verified_ballast_fixture(dir.path(), present)
            };
            let mount_path = if fs_type.is_some() {
                dir.path().to_path_buf()
            } else {
                storage_ballast_helper::platform::current()
                    .mount_identity(dir.path())
                    .unwrap()
                    .path
            };
            let path = config_in(dir.path());
            let mut config = Config::load(Some(&path)).unwrap();
            config.paths.ballast_dir = pool.clone();
            config.ballast.file_count = 1;
            config.ballast.file_size_bytes = 12_288;
            config.ballast.overrides.insert(
                mount_path.display().to_string(),
                BallastVolumeOverride {
                    enabled,
                    file_count: Some(3),
                    file_size_bytes: Some(12_288),
                },
            );
            fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            let slot = pool.join("SBH_BALLAST_FILE_00001.dat");
            let before = (present != 0).then(|| fs::read(&slot).unwrap());
            let run = |args: &[&str]| {
                let mut command = Command::new(common::sbh_bin_path());
                command
                    .arg("--config")
                    .arg(&path)
                    .args(args)
                    .env_remove("SBH_TEST_MODE")
                    .env("SBH_OUTPUT_FORMAT", "human");
                if let Some(fs_type) = fs_type {
                    let table = serde_json::json!({"mounts": [{
                        "path": dir.path(),
                        "fs_type": fs_type,
                        "ram_backed": false,
                        "total": 1_000_000,
                        "free": 900_000,
                    }]});
                    command
                        .env("SBH_TEST_MODE", "1")
                        .env("SBH_TEST_FS_STATS", table.to_string());
                }
                command.output().expect("run reserve diagnostics")
            };

            let output = run(&["--json", "status"]);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["ballast"]["enabled"], enabled);
            assert_eq!(report["ballast"]["file_count"], 3);
            assert_eq!(report["ballast"]["available_count"], present);
            assert_eq!(report["ballast"]["missing_count"], 3 - present);
            assert_eq!(report["ballast"]["authoritative"], true);
            let reason = if enabled { "unsupported" } else { "disabled" };
            let human = run(&["status"]);
            assert_eq!(human.status.code(), Some(0), "{human:?}");
            assert!(
                stdout(&human).contains(&format!("Growth: {reason}")),
                "{human:?}"
            );
            let finding = ballast_doctor_finding(&run(&["--json", "doctor", "--system"]));
            assert_eq!(finding["status"], "WARN");
            assert!(
                finding["message"].as_str().unwrap().contains(reason),
                "{finding}"
            );
            assert!(finding["remediation"].is_null(), "{finding}");
            assert!(!finding.to_string().contains("sbh ballast provision"));
            assert!(!finding.to_string().contains("sbh ballast replenish"));
            if let Some(before) = before {
                assert_eq!(fs::read(&slot).unwrap(), before);
                assert!(!pool.join("SBH_BALLAST_FILE_00002.dat").exists());
            } else {
                assert!(!dir.path().join("missing-parent").exists());
            }
            assert!(!config.paths.sqlite_db.exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_status_and_doctor_keep_unknown_ownership_explicit() {
    use storage_ballast_helper::core::config::Config;

    let dir = disk_tempdir();
    let file = dir.path().join("not-a-directory");
    fs::write(&file, b"unrelated operator data").unwrap();
    let path = config_in(dir.path());
    let mut config = Config::load(Some(&path)).unwrap();
    config.paths.ballast_dir = file.join("reserve");
    config.ballast.file_count = 3;
    config.ballast.file_size_bytes = 12_288;
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

    let output = sbh(&path, &["--json", "status"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let ballast = &report["ballast"];
    assert_eq!(ballast["health"], "indeterminate");
    assert_eq!(ballast["authoritative"], false);
    assert!(ballast["error"].is_string());
    for field in [
        "mount_point",
        "enabled",
        "filesystem",
        "file_count",
        "file_size_bytes",
        "total_pool_bytes",
        "available_count",
        "releasable_bytes",
        "missing_count",
        "unreadable_count",
    ] {
        assert!(ballast[field].is_null(), "{field}: {ballast}");
    }
    assert!(!report["pressure"]["mounts"].as_array().unwrap().is_empty());
    assert!(report["ram_scratch"].is_object());
    let human = sbh(&path, &["status"]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    assert!(stdout(&human).contains("Configured and releasable counts are unknown."));

    let finding = ballast_doctor_finding(&sbh(&path, &["--json", "doctor", "--system"]));
    assert_eq!(finding["status"], "WARN");
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("reserve state is unknown")
    );
    assert!(!finding.to_string().contains("sbh ballast provision"));
    assert!(!finding.to_string().contains("sbh ballast replenish"));
    assert_eq!(fs::read(&file).unwrap(), b"unrelated operator data");
    assert!(!config.paths.sqlite_db.exists());
}

#[cfg(unix)]
#[test]
fn configured_ballast_commands_preserve_native_volume_overrides() {
    use std::os::unix::fs::{MetadataExt, symlink};
    use storage_ballast_helper::core::config::{BallastVolumeOverride, Config};
    use storage_ballast_helper::platform::pal::Platform;

    let dir = disk_tempdir();
    let pool = verified_ballast_fixture(dir.path(), 3);
    let alias = dir.path().join("selected-reserve");
    symlink(&pool, &alias).unwrap();
    let mount = storage_ballast_helper::platform::current()
        .mount_identity(&pool)
        .unwrap();
    let path = config_in(dir.path());
    let mut config = Config::load(Some(&path)).unwrap();
    config.paths.ballast_dir = alias;
    config.ballast.file_count = 1;
    config.ballast.file_size_bytes = 8192;
    // Automatic provisioning is independent of explicit operator requests.
    config.ballast.auto_provision = false;
    config.ballast.overrides.insert(
        mount.path.display().to_string(),
        BallastVolumeOverride {
            file_count: Some(3),
            file_size_bytes: Some(12_288),
            ..BallastVolumeOverride::default()
        },
    );
    fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
    let existing: Vec<_> = (1..=3)
        .map(|index| {
            let slot = pool.join(format!("SBH_BALLAST_FILE_{index:05}.dat"));
            let bytes = fs::read(&slot).unwrap();
            let inode = fs::metadata(&slot).unwrap().ino();
            (slot, bytes, inode)
        })
        .collect();

    let status = sbh(&path, &["--json", "ballast", "status"]);
    assert_eq!(status.status.code(), Some(0), "{status:?}");
    let status: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status["configured_count"], 3);
    assert_eq!(status["configured_size_bytes"], 12_288);
    assert_eq!(status["total_pool_bytes"], 36_864);
    assert_eq!(status["missing_count"], 0);
    assert!(status["orphans"].as_array().unwrap().is_empty());
    assert!(
        status["files"]
            .as_array()
            .unwrap()
            .iter()
            .all(|slot| slot["integrity_ok"] == true)
    );

    for command in ["verify", "provision", "replenish"] {
        let output = sbh(&path, &["--json", "ballast", command]);
        assert_eq!(output.status.code(), Some(0), "{command}: {output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        if command == "verify" {
            assert_eq!(report["files_ok"], 3);
            assert_eq!(report["files_corrupted"], 0);
            assert_eq!(report["files_missing"], 0);
        } else {
            assert_eq!(report["files_created"], 0);
            assert_eq!(report["files_skipped"], 3);
        }
        for (slot, bytes, inode) in &existing {
            assert_eq!(
                fs::read(slot).unwrap(),
                *bytes,
                "{command} changed a valid slot"
            );
            assert_eq!(fs::metadata(slot).unwrap().ino(), *inode);
        }
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_disabled_volume_refuses_growth_but_allows_reserve_release() {
    use storage_ballast_helper::core::config::{BallastVolumeOverride, Config};
    use storage_ballast_helper::platform::pal::Platform;

    for existing in [false, true] {
        let dir = disk_tempdir();
        let pool = if existing {
            verified_ballast_fixture(dir.path(), 2)
        } else {
            dir.path().join("missing-parent").join("ballast")
        };
        let mount = storage_ballast_helper::platform::current()
            .mount_identity(dir.path())
            .unwrap();
        let path = config_in(dir.path());
        let mut config = Config::load(Some(&path)).unwrap();
        config.paths.ballast_dir = pool.clone();
        config.ballast.file_count = 1;
        config.ballast.file_size_bytes = 8192;
        config.ballast.overrides.insert(
            mount.path.display().to_string(),
            BallastVolumeOverride {
                enabled: false,
                file_count: Some(2),
                file_size_bytes: Some(12_288),
            },
        );
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        for command in ["provision", "replenish"] {
            let output = sbh(&path, &["--json", "ballast", command]);
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["reason"], "volume_disabled");
            assert_eq!(report["files_created"], 0);
            assert_eq!(report["exit_code"], 1);
            assert_eq!(pool.exists(), existing);
        }
        let output = sbh(&path, &["--json", "ballast", "status"]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(status["enabled"], false);
        assert_eq!(status["configured_count"], 2);
        assert_eq!(status["available_count"], if existing { 2 } else { 0 });
        if existing {
            let output = sbh(&path, &["--json", "ballast", "release", "2"]);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["files_released"], 2);
            assert_eq!(report["remaining"], 0);
        } else {
            assert!(!dir.path().join("missing-parent").exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_unsupported_filesystems_refuse_growth_and_preserve_release() {
    use storage_ballast_helper::core::config::Config;

    for fs_type in ["tmpfs", "ramfs", "nfs", "nfs4"] {
        for existing in [false, true] {
            let dir = disk_tempdir();
            let pool = if existing {
                verified_ballast_fixture(dir.path(), 1)
            } else {
                dir.path().join("missing-parent").join("ballast")
            };
            let path = config_in(dir.path());
            let mut config = Config::load(Some(&path)).unwrap();
            config.paths.ballast_dir = pool.clone();
            config.ballast.file_count = 1;
            config.ballast.file_size_bytes = 12_288;
            fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            let table = serde_json::json!({"mounts": [{
                "path": dir.path(),
                "fs_type": fs_type,
                "ram_backed": matches!(fs_type, "tmpfs" | "ramfs"),
                "total": 1_000_000,
                "free": 900_000,
            }]});
            let run = |args: &[&str]| {
                Command::new(common::sbh_bin_path())
                    .arg("--config")
                    .arg(&path)
                    .arg("--json")
                    .args(args)
                    .env("SBH_TEST_MODE", "1")
                    .env("SBH_TEST_FS_STATS", table.to_string())
                    .output()
                    .expect("run ballast with injected filesystem type")
            };
            for command in ["provision", "replenish"] {
                let output = run(&["ballast", command]);
                assert_eq!(output.status.code(), Some(1), "{fs_type}: {output:?}");
                let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["reason"], "filesystem_unsupported");
                assert_eq!(report["filesystem"], fs_type);
                assert_eq!(report["files_created"], 0);
                assert_eq!(report["exit_code"], 1);
                assert_eq!(pool.exists(), existing);
            }
            let output = run(&["ballast", "status"]);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["available_count"], usize::from(existing));
            if existing {
                let output = run(&["ballast", "release", "1"]);
                assert_eq!(output.status.code(), Some(0), "{output:?}");
                let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["files_released"], 1);
            } else {
                assert!(!dir.path().join("missing-parent").exists());
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_verify_fails_for_missing_or_corrupt_reserve() {
    use storage_ballast_helper::core::config::Config;

    for (present, corrupt, expected) in [(2, false, 0), (1, false, 4), (0, false, 4), (2, true, 4)]
    {
        for json in [false, true] {
            let dir = disk_tempdir();
            let pool = verified_ballast_fixture(dir.path(), present);
            if corrupt {
                fs::write(pool.join("SBH_BALLAST_FILE_00001.dat"), b"broken reserve").unwrap();
            }
            let path = config_in(dir.path());
            let mut config = Config::load(Some(&path)).unwrap();
            config.paths.ballast_dir = pool;
            config.ballast.file_count = 2;
            config.ballast.file_size_bytes = 12_288;
            fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            let mut args = vec!["ballast", "verify"];
            if json {
                args.push("--json");
            }
            let output = sbh(&path, &args);
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            if json {
                let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["files_missing"], 2 - present);
                assert_eq!(report["files_corrupted"], usize::from(corrupt));
                assert_eq!(report["files_ok"], present - usize::from(corrupt));
                assert_eq!(report["exit_code"], expected);
                assert_eq!(report["error"].is_null(), expected == 0);
            } else {
                assert!(
                    stdout(&output).contains("Ballast verification:"),
                    "{output:?}"
                );
            }
            if expected != 0 {
                assert!(
                    stderr(&output).contains("ballast verification found"),
                    "{output:?}"
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_growth_reports_floor_refusal_and_existing_reserve() {
    use storage_ballast_helper::core::config::Config;
    use storage_ballast_helper::daemon::policy::BehaviorPreset;

    for command in ["provision", "replenish"] {
        for available in 0..=2 {
            for json in [false, true] {
                let dir = disk_tempdir();
                let pool = verified_ballast_fixture(dir.path(), available);
                let existing: Vec<_> = (1..=available)
                    .map(|index| {
                        let slot = pool.join(format!("SBH_BALLAST_FILE_{index:05}.dat"));
                        let bytes = fs::read(&slot).unwrap();
                        (slot, bytes)
                    })
                    .collect();
                let path = config_in(dir.path());
                let mut config = Config::load(Some(&path)).unwrap();
                config.paths.ballast_dir = pool.clone();
                config.ballast.file_count = 2;
                config.ballast.file_size_bytes = 12_288;
                // v0.5 can release at Yellow. Rebuilding must leave Green
                // plus hysteresis: this valid 100% floor refuses every new
                // allocation without relying on how full the host is.
                config.behavior.preset = BehaviorPreset::V0_5;
                config.pressure.green_min_free_pct = 99.0;
                config.pressure.controller.hysteresis_pct = 1.0;
                config.pressure.green_min_free_bytes = 0;
                config.pressure.yellow_min_free_bytes = 0;
                config.pressure.orange_min_free_bytes = 0;
                config.pressure.red_min_free_bytes = 0;
                config.validate().unwrap();
                assert!((config.ballast_provision_floor_pct() - 100.0).abs() < f64::EPSILON);
                fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

                let mut args = vec!["ballast", command];
                if json {
                    args.push("--json");
                }
                let output = sbh(&path, &args);
                let expected = i32::from(available < 2);
                assert_eq!(output.status.code(), Some(expected), "{output:?}");
                if json {
                    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                    assert_eq!(report["files_created"], 0);
                    assert_eq!(report["files_skipped"], available);
                    assert_eq!(report["skipped_for_floor"], 2 - available);
                    assert_eq!(report["total_bytes"], 0);
                    assert!(report["errors"].as_array().unwrap().is_empty());
                    assert_eq!(report["exit_code"], expected);
                    assert_eq!(report["error"].is_null(), expected == 0);
                } else {
                    assert!(
                        stdout(&output).contains(&format!("Files skipped (existing): {available}")),
                        "{output:?}"
                    );
                }
                if expected != 0 {
                    assert!(stderr(&output).contains("headroom floor"), "{output:?}");
                }
                for (slot, bytes) in existing {
                    assert_eq!(fs::read(slot).unwrap(), bytes);
                }
                for index in (available + 1)..=2 {
                    assert!(
                        !pool
                            .join(format!("SBH_BALLAST_FILE_{index:05}.dat"))
                            .exists()
                    );
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_release_reports_only_completed_requests_as_success() {
    use std::os::unix::fs::MetadataExt;
    use storage_ballast_helper::core::config::Config;

    for (available, requested, expected) in [(2, "2", 0), (1, "2", 4), (0, "1", 1)] {
        for json in [false, true] {
            let dir = disk_tempdir();
            let pool = verified_ballast_fixture(dir.path(), available);
            let allocated: u64 = (1..=available)
                .map(|index| {
                    let meta = fs::metadata(pool.join(format!("SBH_BALLAST_FILE_{index:05}.dat")))
                        .unwrap();
                    meta.len().min(meta.blocks().saturating_mul(512))
                })
                .sum();
            let path = config_in(dir.path());
            let mut config = Config::load(Some(&path)).unwrap();
            config.paths.ballast_dir = pool.clone();
            config.ballast.file_count = 2;
            config.ballast.file_size_bytes = 12_288;
            fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
            let mut args = vec!["ballast", "release", requested];
            if json {
                args.push("--json");
            }
            let output = sbh(&path, &args);
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            if json {
                let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["requested"], requested.parse::<u64>().unwrap());
                assert_eq!(report["files_released"], available);
                assert_eq!(report["bytes_freed"], allocated);
                assert_eq!(report["bytes_basis"], "allocated_estimate");
                assert_eq!(report["remaining"], 0);
                assert_eq!(report["exit_code"], expected);
                assert_eq!(report["error"].is_null(), expected == 0);
            } else {
                assert!(
                    stdout(&output).contains(&format!(
                        "Files released: {available} of {requested} requested"
                    )),
                    "{output:?}"
                );
            }
            if expected != 0 {
                assert!(
                    stderr(&output).contains("requested ballast file"),
                    "{output:?}"
                );
            }
            for index in 1..=available {
                assert!(
                    !pool
                        .join(format!("SBH_BALLAST_FILE_{index:05}.dat"))
                        .exists()
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn configured_ballast_release_distinguishes_refused_from_partial_removal() {
    use std::os::unix::fs::{MetadataExt, symlink};
    use storage_ballast_helper::core::config::Config;

    for (available, expected) in [(0, 2), (1, 4)] {
        let dir = disk_tempdir();
        let pool = verified_ballast_fixture(dir.path(), available);
        let first = pool.join("SBH_BALLAST_FILE_00001.dat");
        let allocated = if available == 0 {
            0
        } else {
            let meta = fs::metadata(&first).unwrap();
            meta.len().min(meta.blocks().saturating_mul(512))
        };
        let foreign = dir.path().join("unrelated-data");
        fs::write(&foreign, b"must remain untouched").unwrap();
        let blocked = pool.join("SBH_BALLAST_FILE_00002.dat");
        symlink(&foreign, &blocked).unwrap();
        let path = config_in(dir.path());
        let mut config = Config::load(Some(&path)).unwrap();
        config.paths.ballast_dir = pool.clone();
        config.ballast.file_count = 2;
        config.ballast.file_size_bytes = 12_288;
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();

        let output = sbh(&path, &["--json", "ballast", "release", "2"]);
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["files_released"], available);
        assert_eq!(report["bytes_freed"], allocated);
        assert_eq!(report["exit_code"], expected);
        assert!(!report["errors"].as_array().unwrap().is_empty());
        assert_eq!(fs::read(&foreign).unwrap(), b"must remain untouched");
        assert_eq!(fs::read_link(blocked).unwrap(), foreign);
        assert!(!first.exists());
    }
}

#[cfg(unix)]
#[test]
fn explicit_ballast_directory_release_works_with_broken_or_missing_config() {
    use std::os::unix::fs::{MetadataExt, symlink};

    let dir = disk_tempdir();
    let pool = verified_ballast_fixture(dir.path(), 2);
    let alias = dir.path().join("reserve-alias");
    symlink(&pool, &alias).unwrap();
    let config = dir.path().join("broken.toml");
    let invalid = b"[paths\nthis is not valid TOML";
    fs::write(&config, invalid).unwrap();
    let lock_inode = fs::metadata(pool.join(".lock")).unwrap().ino();
    let output = sbh(
        &config,
        &[
            "--json",
            "ballast",
            "release",
            "1",
            "--directory",
            alias.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["mode"], "verified_directory");
    assert_eq!(payload["directory"], alias.to_str().unwrap());
    assert_eq!(payload["files_released"], 1);
    assert_eq!(payload["bytes_freed"], 12_288);
    assert_eq!(payload["bytes_basis"], "allocated_estimate");
    assert_eq!(payload["released"].as_array().unwrap().len(), 1);
    assert_eq!(payload["exit_code"], 0);
    assert!(!pool.join("SBH_BALLAST_FILE_00002.dat").exists());
    assert!(pool.join("SBH_BALLAST_FILE_00001.dat").exists());
    assert_eq!(fs::read(&config).unwrap(), invalid);
    // The explicit directory opt-in alone bypasses configuration. Ordinary
    // release still refuses the malformed configured environment.
    assert_eq!(
        sbh(&config, &["ballast", "release", "1"]).status.code(),
        Some(2)
    );
    assert!(pool.join("SBH_BALLAST_FILE_00001.dat").exists());
    let missing_config = dir.path().join("missing-config.toml");
    let output = sbh(
        &missing_config,
        &[
            "ballast",
            "release",
            "1",
            "--directory",
            pool.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(stdout(&output).contains("Verified ballast release"));
    assert!(stdout(&output).contains("Allocated bytes released (estimate)"));
    assert!(!missing_config.exists());
    assert!(!pool.join("SBH_BALLAST_FILE_00001.dat").exists());
    assert_eq!(fs::metadata(pool.join(".lock")).unwrap().ino(), lock_inode);
}

#[cfg(unix)]
#[test]
fn explicit_ballast_directory_release_preserves_partial_and_refused_results() {
    for corrupt in [false, true] {
        let dir = disk_tempdir();
        let pool = verified_ballast_fixture(dir.path(), if corrupt { 2 } else { 1 });
        let invalid_file = pool.join("SBH_BALLAST_FILE_00002.dat");
        if corrupt {
            fs::write(&invalid_file, b"unrelated data with a familiar filename").unwrap();
        }
        let config = dir.path().join("broken.toml");
        fs::write(&config, "[broken").unwrap();
        let release = |count| {
            sbh(
                &config,
                &[
                    "--json",
                    "ballast",
                    "release",
                    count,
                    "--directory",
                    pool.to_str().unwrap(),
                ],
            )
        };
        let partial = release("2");
        assert_eq!(partial.status.code(), Some(4), "{partial:?}");
        let payload: serde_json::Value = serde_json::from_slice(&partial.stdout).unwrap();
        assert_eq!(payload["requested"], 2);
        assert_eq!(payload["files_released"], 1);
        assert_eq!(payload["bytes_freed"], 12_288);
        assert_eq!(payload["released"].as_array().unwrap().len(), 1);
        assert_eq!(payload["exit_code"], 4);
        assert!(!pool.join("SBH_BALLAST_FILE_00001.dat").exists());
        let refused = release("1");
        let expected = if corrupt { 2 } else { 1 };
        assert_eq!(refused.status.code(), Some(expected), "{refused:?}");
        let payload: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
        assert_eq!(payload["files_released"], 0);
        assert_eq!(payload["bytes_freed"], 0);
        assert_eq!(payload["exit_code"], expected);
        if corrupt {
            assert_eq!(
                fs::read(&invalid_file).unwrap(),
                b"unrelated data with a familiar filename"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn explicit_ballast_directory_release_never_initializes_missing_reserve_state() {
    let dir = disk_tempdir();
    let config = dir.path().join("broken.toml");
    fs::write(&config, "[broken").unwrap();
    let missing = dir.path().join("absent-pool");
    let empty = dir.path().join("ordinary-directory");
    fs::create_dir(&empty).unwrap();
    fs::write(empty.join("notes.txt"), b"keep this directory unchanged").unwrap();
    for (count, directory, expected) in [("0", &missing, 1), ("1", &missing, 2), ("1", &empty, 1)] {
        let output = sbh(
            &config,
            &[
                "--json",
                "ballast",
                "release",
                count,
                "--directory",
                directory.to_str().unwrap(),
            ],
        );
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(payload["exit_code"], expected);
        assert_eq!(payload["files_released"], 0);
        assert_eq!(payload["bytes_freed"], 0);
    }
    assert!(!missing.exists());
    assert!(!empty.join(".lock").exists());
    assert_eq!(
        fs::read(empty.join("notes.txt")).unwrap(),
        b"keep this directory unchanged"
    );
    let pool = verified_ballast_fixture(dir.path(), 1);
    fs::rename(pool.join(".lock"), pool.join("saved-lock")).unwrap();
    let output = sbh(
        &config,
        &[
            "--json",
            "ballast",
            "release",
            "1",
            "--directory",
            pool.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["files_released"], 0);
    assert_eq!(payload["exit_code"], 2);
    assert!(!pool.join(".lock").exists());
    assert!(pool.join("SBH_BALLAST_FILE_00001.dat").exists());
}

/// What `check` tells this user to run: without root, `emergency` keeps nearly
/// everything (bd-f0yl).
fn suggests_emergency(report: &str) -> bool {
    if nix::unistd::geteuid().is_root() {
        report.contains("Run: sbh emergency /")
    } else {
        report.contains("Run: sudo /") && report.contains("sbh emergency /")
    }
}

/// `check --need` above what the volume has is a pressure condition: exit 1
/// (not the I/O class), and the report is on stdout.
#[test]
fn check_unmet_need_is_exit_one_with_the_report_on_stdout() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let need = u64::MAX / 2;
    let output = sbh(
        &config,
        &[
            "check",
            "--need",
            &need.to_string(),
            &dir.path().display().to_string(),
        ],
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let out = stdout(&output);
    assert!(out.contains("required"), "report on stdout: {out:?}");
    assert!(suggests_emergency(&out), "{out:?}");
    assert!(
        !stderr(&output).contains("required"),
        "report must not be on stderr: {}",
        stderr(&output)
    );

    let json = sbh(
        &config,
        &[
            "--json",
            "check",
            "--need",
            &need.to_string(),
            &dir.path().display().to_string(),
        ],
    );
    assert_eq!(json.status.code(), Some(1));
    let payload: serde_json::Value = serde_json::from_str(stdout(&json).trim()).unwrap();
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(payload["status"], "critical");
}

#[test]
fn check_positive_need_requires_a_writable_target_mount() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let readonly = dir.path().join("root");
    let table = serde_json::json!({
        "mounts": [
            { "path": dir.path(), "total": 100_000, "free": 90_000 },
            { "path": readonly, "total": 100_000, "free": 90_000, "readonly": true },
        ],
    });
    let check = |path: &Path, need: &str| {
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config)
            .args([
                "--json",
                "check",
                "--target-free",
                "0",
                "--allow-unprotected",
                "--need",
                need,
            ])
            .arg(path)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", table.to_string())
            .output()
            .expect("run writable-capacity preflight")
    };
    let output = check(&readonly, "1");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["reason"], "read_only_filesystem");
    assert_eq!(payload["is_readonly"], true);
    assert_eq!(payload["free_bytes"], 90_000);
    assert_eq!(payload["need_bytes"], 1);
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(check(dir.path(), "1").status.code(), Some(0));
    assert_eq!(check(&readonly, "0").status.code(), Some(0));
}

#[test]
fn check_reports_only_the_reserve_on_the_checked_filesystem() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let primary = dir.path().join("data/ballast");
    let secondary = dir.path().join("root");
    let second_alias = dir.path().join("bind");
    fs::create_dir(&second_alias).unwrap();
    let pool = secondary.join(".sbh/ballast");
    fs::create_dir_all(&primary).unwrap();
    fs::write(primary.join("SBH_BALLAST_FILE_00001.dat"), [1; 4096]).unwrap();
    let base = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!(
        "{base}\n[ballast]\nfile_count = 1\nfile_size_bytes = 4096\n[ballast.overrides.{:?}]\nfile_count = 2\n",
        secondary.to_str().unwrap()
    )).unwrap();
    let check = |path: &Path, secondary_device| {
        let mounts = serde_json::json!({"mounts": [
            { "path": dir.path(), "device": "/dev/sbh-a", "total": 100_000, "free": 90_000 },
            { "path": secondary, "device": secondary_device, "total": 100_000, "free": 90_000 },
            { "path": second_alias, "device": secondary_device, "total": 100_000, "free": 90_000 },
        ]});
        let output = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config)
            .args(["--json", "check", "--target-free", "0"])
            .arg(path)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", mounts.to_string())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        result["ballast"].clone()
    };
    let other = check(&secondary, "/dev/sbh-b");
    assert_eq!(other["ballast_dir"], pool.to_str().unwrap());
    assert_eq!(other["configured_pool_bytes"], 8192);
    assert_eq!(other["releasable_bytes"], 0);
    assert_eq!(other["missing_count"], 2);
    assert_eq!(other["health"], "empty");
    assert!(!pool.exists(), "preflight must leave a missing pool absent");

    fs::create_dir_all(&pool).unwrap();
    fs::write(pool.join("SBH_BALLAST_FILE_00001.dat"), [2; 4096]).unwrap();
    let partial = check(&secondary, "/dev/sbh-b");
    assert_eq!(partial["releasable_bytes"], 4096);
    assert_eq!(partial["missing_count"], 1);
    assert_eq!(partial["health"], "degraded");
    // The checked bind is unwatched and on a different device from the
    // configured primary. Only the daemon's watched roots identify its pool.
    let bound = check(&second_alias, "/dev/sbh-b");
    assert_eq!(bound["pool_mount_point"], secondary.to_str().unwrap());
    assert_eq!(bound["ballast_dir"], pool.to_str().unwrap());
    assert_eq!(bound["releasable_bytes"], 4096);
    let local = check(dir.path(), "/dev/sbh-b");
    assert_eq!(local["ballast_dir"], primary.to_str().unwrap());
    assert_eq!(local["configured_pool_bytes"], 4096);
    assert_eq!(local["health"], "ok");

    let alias = check(&secondary, "/dev/sbh-a");
    assert_eq!(alias["mount_point"], secondary.to_str().unwrap());
    assert_eq!(alias["pool_mount_point"], dir.path().to_str().unwrap());
    assert_eq!(alias["ballast_dir"], primary.to_str().unwrap());
}

/// Plenty of apparent tmpfs blocks must not hide insufficient host/process RAM.
/// Only mount capacity is injected; the binary reads native memory evidence.
#[cfg(target_os = "linux")]
#[test]
fn ram_backed_need_checks_native_memory_after_filesystem_capacity_passes() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let capacity = u64::MAX / 2;
    let need = u64::MAX / 4;
    let table = serde_json::json!({
        "mounts": [{
            "path": dir.path(),
            "fs_type": "tmpfs",
            "ram_backed": true,
            "total": capacity,
            "free": capacity,
        }],
    });
    let output = Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(config)
        .args(["--json", "check", "--target-free", "0", "--need"])
        .arg(need.to_string())
        .arg(dir.path())
        .env("SBH_TEST_MODE", "1")
        .env("SBH_TEST_FS_STATS", table.to_string())
        .output()
        .expect("run RAM-backed preflight");
    // Restricted CI namespaces may make native cgroup/process evidence partial.
    // Neither a known shortfall nor incomplete evidence may report success.
    assert!(matches!(output.status.code(), Some(1 | 4)), "{output:?}");
    let payload: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(payload["free_bytes"], capacity);
    let admission = &payload["ram_write_admission"];
    assert_eq!(admission["schema"], "sbh.ram_write_admission.v1");
    assert_eq!(admission["requested_bytes"], need);
    assert_eq!(admission["read_only"], true);
    assert!(matches!(admission["exit_code"].as_i64(), Some(1 | 4)));
    if let Some(available) = admission["host_available_bytes"].as_u64() {
        assert!(available < need);
    }
    assert!(
        matches!(
            payload["reason"].as_str(),
            Some(
                "ram_write_headroom" | "ram_write_admission_incomplete" | "ram_scratch_incomplete"
            )
        ),
        "{payload}"
    );
}

/// The ordinary command must inspect the current caller's quotas even without
/// --need. Native RAM evidence may be incomplete on a restricted host, but it
/// cannot erase a known caller quota failure or turn the command green.
#[cfg(target_os = "linux")]
#[test]
fn check_tmpfs_caller_quotas_apply_without_need_and_include_inode_exhaustion() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let uid = nix::unistd::geteuid().as_raw();
    for (need, used_bytes, used_inodes, reason) in [
        (None, 970, 0, "tmpfs_user_block_quota_pressure"),
        (Some("0"), 0, 97, "tmpfs_user_inode_quota_pressure"),
        (Some("1"), 0, 100, "tmpfs_user_inode_quota_pressure"),
    ] {
        let table = serde_json::json!({
            "mounts": [{
                "path": dir.path(),
                "fs_type": "tmpfs",
                "ram_backed": true,
                "options": ["rw", "usrquota"],
                "total": 1_000_000,
                "free": 900_000,
                "inodes": {"total": 100_000, "free": 90_000, "available": 90_000},
                "user_quotas": [{
                    "uid": uid,
                    "user": "caller",
                    "used_bytes": used_bytes,
                    "block_hard_limit_bytes": 1000,
                    "used_inodes": used_inodes,
                    "inode_hard_limit": 100,
                }],
            }],
        });
        let mut command = Command::new(common::sbh_bin_path());
        command
            .arg("--config")
            .arg(&config)
            .args(["--json", "check", "--target-free", "0"])
            .arg(dir.path())
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", table.to_string());
        if let Some(need) = need {
            command.args(["--need", need]);
        }
        let output = command.output().expect("run caller quota preflight");
        assert!(matches!(output.status.code(), Some(1 | 4)), "{output:?}");
        let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let quota = &payload["tmpfs_user_quota"];
        assert_eq!(quota["schema"], "sbh.tmpfs_user_quota_preflight.v1");
        assert_eq!(quota["status"], "known");
        assert_eq!(quota["uid"], uid);
        assert_eq!(quota["read_only"], true);
        assert_eq!(quota["reason"], reason);
        assert_eq!(quota["exit_code"], 1);
        assert_eq!(quota["quota"]["used_bytes"], used_bytes);
        assert_eq!(quota["quota"]["used_inodes"], used_inodes);
        assert_eq!(payload["free_bytes"], 900_000);
        assert_eq!(payload["inodes"]["stats"]["available"], 90_000);
        if output.status.code() == Some(1) {
            if payload["ram_write_admission"]["exit_code"] == 1 {
                assert_eq!(payload["reason"], "ram_write_headroom");
                assert_eq!(payload["ram_write_admission"]["observed_headroom_bytes"], 0);
            } else {
                assert_eq!(payload["reason"], reason);
            }
        } else {
            assert_eq!(payload["status"], "incomplete");
            assert_eq!(payload["exit_code"], 4);
            assert!(
                matches!(
                    payload["reason"].as_str(),
                    Some("ram_scratch_incomplete" | "ram_write_admission_incomplete")
                ),
                "{payload}"
            );
        }
    }
}

/// `check` on a volume above its threshold is exit 0 and prints nothing.
#[test]
fn check_above_threshold_is_exit_zero() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let output = sbh(
        &config,
        &[
            "check",
            "--target-free",
            "0",
            &dir.path().display().to_string(),
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
}

fn inode_fixture_check(config: &Path, path: &Path, inodes: &serde_json::Value) -> Output {
    let table = serde_json::json!({
        "mounts": [{
            "path": path,
            "fs_type": "ext4",
            "total": 1_000_000,
            "free": 900_000,
            "inodes": inodes,
        }],
    });
    Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(config)
        .args(["--json", "check", "--target-free", "0"])
        .arg(path)
        .env("SBH_TEST_MODE", "1")
        .env("SBH_TEST_FS_STATS", table.to_string())
        .output()
        .expect("run inode preflight")
}

#[test]
fn check_inode_exhaustion_fails_even_when_byte_capacity_is_healthy() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let output = inode_fixture_check(
        &config,
        dir.path(),
        &serde_json::json!({"total": 1000, "free": 10, "available": 0}),
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let payload: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(payload["reason"], "inode_pressure");
    assert_eq!(payload["exit_code"], 1);
    assert_eq!(payload["free_pct"], 90.0);
    assert_eq!(payload["free_bytes"], 900_000);
    assert_eq!(payload["inodes"]["status"], "known");
    assert_eq!(payload["inodes"]["stats"]["available"], 0);
    assert_eq!(payload["inodes"]["pressure"]["level"], "critical");
}

#[test]
fn check_inode_accounting_unknown_is_explicit_and_does_not_read_host_counters() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let output = inode_fixture_check(&config, dir.path(), &serde_json::Value::Null);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let payload: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(payload["inodes"]["status"], "unavailable");
    assert!(payload["inodes"]["stats"].is_null());
    assert!(payload["inodes"]["pressure"].is_null());
    assert_eq!(payload["free_bytes"], 900_000);
}

#[test]
fn check_inode_pressure_can_be_disabled_without_hiding_raw_counters() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let base = fs::read_to_string(&config).unwrap();
    fs::write(
        &config,
        format!("{base}\n[pressure.inodes]\nenabled = false\n"),
    )
    .unwrap();
    let output = inode_fixture_check(
        &config,
        dir.path(),
        &serde_json::json!({"total": 1000, "free": 0, "available": 0}),
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let payload: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(payload["inodes"]["status"], "disabled");
    assert_eq!(payload["inodes"]["enabled"], false);
    assert_eq!(payload["inodes"]["stats"]["available"], 0);
    assert!(payload["inodes"]["pressure"].is_null());
}

/// `check` without `--target-free` uses the daemon's Yellow line, absolute
/// floors included (bd-ud9s): a large disk well above its floor is not under
/// pressure just because its free share is below the percentage.
#[test]
fn check_honours_the_absolute_free_floors() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let base = fs::read_to_string(&config).unwrap();
    // Green plus the default controller hysteresis (1.0) must stay <= 100, or
    // the config is invalid and `check` falls back to the default lines.
    let percentages = "[pressure]\ngreen_min_free_pct = 98.0\nyellow_min_free_pct = 97.9\n\
                       orange_min_free_pct = 97.8\nred_min_free_pct = 97.7\n";
    let target = dir.path().display().to_string();

    fs::write(&config, format!("{base}{percentages}")).unwrap();
    let without_floors = sbh(&config, &["check", &target]);
    assert_eq!(without_floors.status.code(), Some(1), "{without_floors:?}");
    let out = stdout(&without_floors);
    assert!(suggests_emergency(&out), "{out:?}");

    let floors = "green_min_free_bytes = 4\nyellow_min_free_bytes = 3\n\
                  orange_min_free_bytes = 2\nred_min_free_bytes = 1\n";
    fs::write(&config, format!("{base}{percentages}{floors}")).unwrap();
    let with_floors = sbh(&config, &["check", &target]);
    assert_eq!(with_floors.status.code(), Some(0), "{with_floors:?}");
}

/// An invalid config does not fail `check` (it gates builds), but the
/// fallback to the default thresholds is named on stderr, not silent.
#[test]
fn check_names_an_invalid_config_instead_of_silently_using_defaults() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let base = fs::read_to_string(&config).unwrap();
    // Green plus the default hysteresis (1.0) above 100 is rejected by load.
    fs::write(
        &config,
        format!("{base}[pressure]\ngreen_min_free_pct = 99.9\n"),
    )
    .unwrap();
    let target = dir.path().display().to_string();
    let target = target.as_str();
    for args in [&["check", target][..], &["--json", "check", target][..]] {
        let output = sbh(&config, args);
        assert!(
            matches!(output.status.code(), Some(0 | 1)),
            "pressure outcome, not an error: {output:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("configuration not loaded") && stderr.contains("default thresholds"),
            "{output:?}"
        );
    }
    fs::write(&config, &base).unwrap();
    let valid = sbh(&config, &["check", target]);
    assert!(
        !String::from_utf8_lossy(&valid.stderr).contains("configuration not loaded"),
        "{valid:?}"
    );
}

/// A path that cannot be stat'ed is an I/O failure: exit 2.
#[test]
fn check_on_a_missing_path_is_exit_two() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let missing = dir.path().join("does-not-exist");
    let output = sbh(&config, &["check", &missing.display().to_string()]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
}

/// Nothing to reclaim is success for both `clean` and `emergency`.
#[test]
fn clean_and_emergency_with_nothing_to_reclaim_are_exit_zero() {
    let dir = tempdir_below_no_store();
    let config = config_in(dir.path());
    let root = dir.path().join("root").display().to_string();

    let clean = sbh(&config, &["clean", "--dry-run", &root]);
    assert_eq!(clean.status.code(), Some(0), "{clean:?}");

    let emergency = sbh(&config, &["emergency", "--yes", &root]);
    assert_eq!(emergency.status.code(), Some(0), "{emergency:?}");
    assert!(
        stdout(&emergency).contains("no cleanup candidates found"),
        "report on stdout: {emergency:?}"
    );

    let json = sbh(&config, &["--json", "emergency", "--yes", &root]);
    assert_eq!(json.status.code(), Some(0), "{json:?}");
    let payload: serde_json::Value = serde_json::from_str(stdout(&json).trim()).unwrap();
    assert_eq!(payload["candidates_count"], 0);
}

/// An overlapping scan root can reveal source that an opaque target's
/// classification never saw. The complete emergency plan must honor it.
#[cfg(target_os = "linux")]
#[test]
fn emergency_preserves_an_opaque_target_with_a_separately_observed_veto() {
    use std::collections::BTreeSet;

    let directory = tempdir_below_no_store();
    let config = config_in(directory.path());
    let root = directory.path().join("root").canonicalize().unwrap();
    let enclosing = root.join("enclosing-target");
    let peer = root.join("peer-target");
    for target in [&enclosing, &peer] {
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        fs::create_dir_all(target.join("debug/incremental")).unwrap();
        fs::write(target.join(".rustc_info.json"), "{}").unwrap();
    }
    let nested = enclosing.join("debug/deps/snapshot/captured");
    let source = nested.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("keep.rs"), "fn main() {}").unwrap();

    let planned = |roots: &[&Path]| {
        // A zero target lets us inspect admission while every file stays put.
        let mut args = vec![
            "--json",
            "emergency",
            "--yes",
            "--target-free",
            "0",
            "--min-age",
            "0",
        ];
        args.extend(roots.iter().map(|path| path.to_str().unwrap()));
        let output = sbh(&config, &args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["items_deleted"], 0, "{report}");
        report["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|candidate| PathBuf::from(candidate["path"].as_str().unwrap()))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(planned(&[&root]), BTreeSet::from([enclosing, peer.clone()]));
    assert_eq!(planned(&[&root, &nested]), BTreeSet::from([peer]));
    assert_eq!(fs::read(source.join("keep.rs")).unwrap(), b"fn main() {}");
}

/// A scan with no eligible artifacts can prove success, or report a pressure
/// condition, from current capacity. The default remains best effort.
#[test]
fn cleanup_byte_target_reports_capacity_and_can_require_it() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let root = dir.path().join("root");
    let root = root.to_str().unwrap();
    for command in ["clean", "emergency"] {
        if command == "emergency" && common::quarantine_above_is_closed(dir.path()) {
            continue;
        }
        for (target, required, expected) in [("100", false, 0), ("100", true, 1), ("0", true, 0)] {
            let mut args = vec!["--json", command, "--yes", root, "--target-free", target];
            if command == "emergency" && target == "100" {
                args.push("--force");
            }
            if required {
                args.push("--require-target");
            }
            let output = sbh(&config, &args);
            assert_eq!(output.status.code(), Some(expected), "{output:?}");
            let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(payload["exit_code"], expected);
            assert_eq!(payload["items_deleted"], 0);
            let goal = &payload["recovery_goals"][0];
            assert_eq!(goal["required"], required);
            assert_eq!(goal["targets_met"], target == "0");
            assert!(
                goal["total_bytes"].as_u64().unwrap() > goal["available_bytes"].as_u64().unwrap()
            );
            assert!(goal["target_free_inodes_pct"].is_null());
            assert!(goal["issue"].is_null());
        }
    }
}

/// bd-acv9: a btrfs subvolume has its own device number and shares the free
/// space of the mount it lies in. Planning, capacity goals and the reserve
/// beside it all have to work there.
#[cfg(target_os = "linux")]
#[test]
fn a_btrfs_subvolume_shares_the_free_space_of_the_mount_it_lies_in() {
    use std::os::unix::fs::MetadataExt;

    // Not in the build directory: rch stops a job that has another filesystem
    // in there, and a subvolume looks like one.
    let dir = tempfile::tempdir_in("/var/tmp").unwrap();
    let config = config_in(dir.path());
    let plain = dir.path().join("root");
    let subvolume = dir.path().join("subvolume");
    let made = Command::new("btrfs")
        .args(["subvolume", "create"])
        .arg(&subvolume)
        .output();
    if !made.is_ok_and(|output| output.status.success()) {
        eprintln!("skipped: /var/tmp is not on btrfs");
        return;
    }
    let device = |path: &Path| fs::metadata(path).unwrap().dev();
    assert_ne!(device(&subvolume), device(&plain));
    let run = |expected: i32, args: &[&str]| {
        let output = sbh(&config, args);
        assert_eq!(output.status.code(), Some(expected), "{args:?}: {output:?}");
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let (plain, inside) = (plain.to_str().unwrap(), subvolume.to_str().unwrap());

    let scan = run(0, &["--json", "scan", plain, inside]);
    assert_eq!(scan["plans_by_mount"].as_array().unwrap().len(), 1);

    // bd-401w: the daemon cannot clean a scan root in there yet; doctor says so.
    let warned = |config: &Path| {
        let output = sbh(config, &["--json", "doctor", "--system"]);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let checks = report["system"]["checks"].as_array().unwrap();
        let check = checks
            .iter()
            .find(|check| check["id"] == "scanner.nested_subvolume");
        check.map(|check| check["message"].as_str().unwrap().to_owned())
    };
    assert_eq!(warned(&config), None);
    let nested = dir.path().join("nested.toml");
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&nested, text.replace(plain, inside)).unwrap();
    assert!(warned(&nested).unwrap().contains(inside));

    for command in ["clean", "emergency"] {
        if command == "emergency" && common::quarantine_above_is_closed(dir.path()) {
            return;
        }
        let args = [
            "--json",
            command,
            "--yes",
            inside,
            "--target-free",
            "0",
            "--require-target",
        ];
        let report = run(0, &args);
        let goal = &report["recovery_goals"][0];
        assert!(goal["issue"].is_null(), "{report}");
        assert_eq!(goal["targets_met"], true, "{report}");
    }

    let reserve = verified_ballast_fixture(dir.path(), 1);
    assert_ne!(device(&reserve), device(&subvolume));
    // As root the default place for the receipt is the host's own state.
    let receipts = dir.path().join("receipts");
    // Partial success: the reserve goes, and the disk is still not 100% free.
    let args = [
        "--json",
        "emergency",
        "--yes",
        inside,
        "--target-free",
        "100",
        "--force",
        "--ballast-dir",
        reserve.to_str().unwrap(),
        "--receipt-dir",
        receipts.to_str().unwrap(),
    ];
    let report = run(4, &args);
    assert_eq!(
        report["recovery_goals"][0]["issue"],
        serde_json::Value::Null
    );
    assert_eq!(report["ballast_release"]["files_released"], 1, "{report}");
}

/// A missing requested volume cannot prevent recovery of an independently
/// verified live root, nor disappear from the final capacity report.
#[cfg(unix)]
#[test]
fn verified_cleanup_recovers_live_roots_and_reports_missing_peers() {
    // Neither command deletes anything while a process is hidden from it.
    if !common::sees_every_process() {
        return;
    }
    for command in ["clean", "emergency"] {
        for inode_goal in [false, true] {
            let directory = tempfile::tempdir_in("/tmp").unwrap();
            let config = config_in(directory.path());
            let root = directory.path().join("root").canonicalize().unwrap();
            let missing = directory.path().join("unavailable-volume");
            let cache = root.join("cache");
            fs::create_dir(&cache).unwrap();
            fs::write(
                cache.join("CACHEDIR.TAG"),
                "Signature: 8a477f597d28d172789f06886806bc55\n",
            )
            .unwrap();
            fs::write(cache.join("payload.bin"), vec![7_u8; 262_144]).unwrap();
            fs::write(root.join("keep.txt"), "keep ordinary data").unwrap();
            let table = serde_json::json!({"mounts": [{
                "path": &root, "fs_type": "ext4",
                "total": 1_000_000, "free": 1_000,
                "inodes": {"total": 1_000, "free": 10, "available": 1}
            }]});
            let run = || {
                let mut process = Command::new(common::sbh_bin_path());
                process
                    .arg("--config")
                    .arg(&config)
                    .args(["--json", command, "--yes", "--require-target"])
                    .args(["--target-free", if inode_goal { "0" } else { "10" }])
                    // The failing path comes first to expose the old global
                    // early return before the valid peer could be scanned.
                    .arg(&missing)
                    .arg(&root)
                    .env("SBH_TEST_MODE", "1")
                    .env("SBH_TEST_FS_STATS", table.to_string())
                    .env("SBH_USE_XDG_PATHS", "1")
                    .env("XDG_CONFIG_HOME", directory.path().join("config"))
                    .env("XDG_DATA_HOME", directory.path().join("data"))
                    .env("XDG_STATE_HOME", directory.path().join("state"));
                if inode_goal {
                    process.args(["--target-free-inodes", "10"]);
                }
                if command == "clean" {
                    process.args(["--no-quarantine", "--min-score", "0"]);
                } else {
                    process
                        .args(["--min-age", "0", "--receipt-dir"])
                        .arg(directory.path().join("receipts"));
                }
                process.output().expect("run verified multi-root cleanup")
            };

            let recovered = common::repeat_while_spoiled(run, common::kept_all_unchecked);
            assert_eq!(recovered.status.code(), Some(4), "{recovered:?}");
            let report: serde_json::Value = serde_json::from_slice(&recovered.stdout).unwrap();
            assert_eq!(report["items_deleted"], 1, "{report}");
            assert_eq!(report["exit_code"], 4, "{report}");
            let goals = report["recovery_goals"].as_array().unwrap();
            assert_eq!(goals.len(), 2, "{report}");
            let unavailable = goals
                .iter()
                .find(|goal| goal["path"] == missing.to_str().unwrap())
                .unwrap();
            assert!(unavailable["issue"].is_string(), "{report}");
            assert_eq!(unavailable["targets_met"], false, "{report}");
            assert!(!cache.exists());
            assert!(!missing.exists());
            assert_eq!(
                fs::read(root.join("keep.txt")).unwrap(),
                b"keep ordinary data"
            );

            // No deletion on a second run: observation failure is exit 2,
            // rather than claiming another partial recovery or success.
            let repeated = run();
            assert_eq!(repeated.status.code(), Some(2), "{repeated:?}");
            let report: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
            assert_eq!(report["items_deleted"], 0, "{report}");
            assert_eq!(report["exit_code"], 2, "{report}");
        }
    }
}

/// An ordinary cleanup can verify a finite inode goal independently of bytes.
#[test]
fn clean_reports_inode_recovery_and_fails_closed_without_inode_accounting() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let root = dir.path().join("root").canonicalize().unwrap();
    let run = |inodes: serde_json::Value, args: &[&str]| {
        let table = serde_json::json!({"mounts": [{
            "path": &root, "fs_type": "ext4", "total": 1000, "free": 900,
            "inodes": inodes
        }]});
        Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config)
            .args(["--json", "clean", "--target-free-inodes", "10", "--yes"])
            .args(args)
            .arg(&root)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", table.to_string())
            .output()
            .unwrap()
    };
    for (available, other_args, exit) in [
        (99, vec![], 1),
        (100, vec!["--require-target"], 0),
        (100, vec!["--target-free", "95"], 1),
        (100, vec!["--target-free", "90"], 0),
    ] {
        let out = run(
            serde_json::json!({"total": 1000, "free": 200, "available": available}),
            &other_args,
        );
        assert_eq!(out.status.code(), Some(exit), "{out:?}");
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let goal = &report["recovery_goals"][0];
        assert_eq!(goal["available_inodes"], available);
        assert_eq!(goal["target_available_inodes"], 100);
        assert_eq!(goal["targets_met"], exit == 0);
        assert_eq!(goal["required"], true);
        assert_eq!(
            goal["target_free_pct"].is_null(),
            !other_args.contains(&"--target-free")
        );
        assert_eq!(report["scanned_directories"], 0);
        let reason = if exit == 0 {
            "targets_already_met"
        } else {
            "quarantine_retains_inodes"
        };
        assert_eq!(report["scan_skipped_reason"], reason);
        assert!(!dir.path().join("data/activity.sqlite3").exists());
    }
    let unknown = run(serde_json::Value::Null, &[]);
    assert_eq!(unknown.status.code(), Some(2), "{unknown:?}");
    let report: serde_json::Value = serde_json::from_slice(&unknown.stdout).unwrap();
    assert_eq!(report["items_deleted"], 0);
    assert_eq!(report["recovery_goals"][0]["targets_met"], false);
    assert!(report["recovery_goals"][0]["issue"].is_string());
    assert!(report["plans_by_mount"][0]["inode_issue"].is_string());
    assert_eq!(report["scan_skipped_reason"], "quarantine_retains_inodes");
    assert_eq!(report["scanned_directories"], 0);
}

/// Healthy verified clean requests should have no scanning or ledger side effects.
#[test]
fn verified_clean_skips_inventory_and_ledger_but_preserves_nested_mount_discovery() {
    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let root = dir.path().join("root").canonicalize().unwrap();
    let nested = root.join("nested");
    fs::create_dir_all(nested.join("debug/deps")).unwrap();
    let mount = |path: &Path, free: u64| {
        serde_json::json!({
            "path": path, "fs_type": "ext4", "total": 1000, "free": free,
            "inodes": {"total": 1000, "free": 120, "available": 100},
        })
    };
    let run = |mounts: Vec<serde_json::Value>, args: &[&str], cross_devices: bool| {
        let output = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config)
            .args(["--json", "clean"])
            .args(args)
            .arg(&root)
            .env("SBH_SCANNER_CROSS_DEVICES", cross_devices.to_string())
            .env("SBH_TEST_MODE", "1")
            .env(
                "SBH_TEST_FS_STATS",
                serde_json::json!({"mounts":mounts}).to_string(),
            )
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    for args in [
        vec!["--target-free", "90", "--require-target"],
        vec!["--target-free-inodes", "10"],
    ] {
        let report = run(vec![mount(&root, 900)], &args, false);
        assert_eq!(
            report["scan_skipped_reason"], "targets_already_met",
            "{report}"
        );
        assert_eq!(report["scanned_directories"], 0);
        assert_eq!(report["items_deleted"], 0);
        assert_eq!(report["recovery_goals"][0]["targets_met"], true);
        assert_eq!(report["plans_by_mount"].as_array().unwrap().len(), 1);
        assert!(!dir.path().join("data/activity.sqlite3").exists());
    }
    // The scan runs either way, and enters the other disk only when allowed.
    for cross_devices in [false, true] {
        let nested_report = run(
            vec![mount(&root, 900), mount(&nested, 10)],
            &["--target-free", "20", "--require-target", "--yes"],
            cross_devices,
        );
        assert!(nested_report["scan_skipped_reason"].is_null());
        let scanned = nested_report["scanned_directories"].as_u64().unwrap();
        assert_eq!(scanned > 0, cross_devices, "{nested_report}");
    }
}

/// Repeated verified-recovery requests should observe capacity without
/// reopening the quarantine inventory or walking the artifact tree.
#[cfg(unix)]
#[test]
fn verified_emergency_skips_quarantine_and_walk_on_an_already_recovered_filesystem() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    let directory = disk_tempdir();
    let config = config_in(directory.path());
    let receipts = directory.path().join("receipts");
    let (root, record) = quarantined_emergency_fixture(directory.path(), 3);
    fs::create_dir_all(root.join("build/debug/deps")).unwrap();
    let result = sbh(
        &config,
        &[
            "--json",
            "emergency",
            "--yes",
            "--require-target",
            "--target-free",
            "0",
            "--receipt-dir",
            receipts.to_str().unwrap(),
            root.to_str().unwrap(),
        ],
    );
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["scanned_directories"], 0, "{report}");
    assert_eq!(
        report["quarantine_drain"]["candidates_count"], 0,
        "{report}"
    );
    assert_eq!(report["items_deleted"], 0);
    assert_eq!(
        report["receipt_coverage"],
        serde_json::json!({
            "records_synced": 0, "records_unconfirmed": 0,
            "records_buffered": 0, "records_dropped": 0,
            "directories": [], "first_error": null
        })
    );
    assert!(!receipts.exists());
    assert_eq!(report["recovery_goals"][0]["targets_met"], true);
    assert_eq!(
        QuarantineStore::under(&root)
            .record("emergency-held")
            .unwrap(),
        Some(record)
    );
}

/// Verified recovery inventories the pressured volume even when a large,
/// already recovered peer is requested first. Plain emergency still inventories
/// both; inode goals and explicit reserve pools also imply verified recovery.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn verified_emergency_skips_healthy_peers_before_reclaiming_bytes_or_inodes() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    if !common::sees_every_process() {
        return;
    }

    for (inode_goal, require_target, explicit_reserve) in [
        (false, true, false),
        (true, false, false),
        (false, false, true),
        (false, false, false),
    ] {
        let verified = inode_goal || require_target || explicit_reserve;
        let directory = tempfile::tempdir_in("/tmp").unwrap();
        let fixture = directory.path().canonicalize().unwrap();
        let (healthy, held) = quarantined_emergency_fixture(&fixture.join("healthy"), 3);
        let pressured = fixture.join("pressured");
        let alias = directory.path().join("healthy-alias");
        std::os::unix::fs::symlink(&healthy, &alias).unwrap();
        for index in 0..64 {
            fs::create_dir_all(healthy.join(format!("inventory/ordinary-{index}"))).unwrap();
        }
        for root in [&healthy, &pressured] {
            let cache = root.join("cache");
            fs::create_dir_all(&cache).unwrap();
            fs::write(
                cache.join("CACHEDIR.TAG"),
                "Signature: 8a477f597d28d172789f06886806bc55\n",
            )
            .unwrap();
            fs::write(cache.join("payload.bin"), vec![7_u8; 262_144]).unwrap();
        }
        let mount = |path: &Path, free: u64, available: u64| {
            serde_json::json!({
                "path": path, "fs_type": "ext4", "total": 1_000_000, "free": free,
                "inodes": {"total": 1000, "free": 500, "available": available},
            })
        };
        let table = serde_json::json!({"mounts": [
            mount(&healthy, 900_000, 500),
            mount(&pressured, if inode_goal { 900_000 } else { 1000 }, if inode_goal { 1 } else { 500 }),
        ]});
        let mut command = Command::new(common::sbh_bin_path());
        command
            .args([
                "--json",
                "emergency",
                "--yes",
                "--min-age",
                "0",
                "--receipt-dir",
            ])
            .arg(directory.path().join("receipts"))
            .arg(&alias)
            .arg(&pressured)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", table.to_string())
            .env("SBH_USE_XDG_PATHS", "1")
            .env("HOME", directory.path().join("home"))
            .env("XDG_CONFIG_HOME", directory.path().join("config"))
            .env("XDG_DATA_HOME", directory.path().join("data"))
            .env("XDG_STATE_HOME", directory.path().join("state"));
        if require_target {
            command.arg("--require-target");
        }
        if inode_goal {
            command.args(["--target-free-inodes", "10"]);
        }
        if explicit_reserve {
            command
                .arg("--ballast-dir")
                .arg(verified_ballast_fixture(&healthy, 1));
        }
        if verified {
            command.args(["--max-scan-entries", "16"]);
        }
        let output =
            common::repeat_while_spoiled(|| command.output().unwrap(), common::kept_all_unchecked);
        // The injected pressured counters remain low after actual removal.
        let exit = if verified { 4 } else { 0 };
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["exit_code"], exit, "{report}");
        // The two simulated mounts share a real device. Ordinary inventory
        // includes the healthy quarantine omission, so coverage cannot prove
        // either candidate independent on that ambiguous device. Preserve
        // this fail-closed behavior; verified runs avoid that inventory.
        assert_eq!(report["items_deleted"], usize::from(verified), "{report}");
        assert_eq!(report["items_failed"], 0, "{report}");
        assert_eq!(pressured.join("cache").exists(), !verified, "{report}");
        assert!(healthy.join("cache/payload.bin").is_file());
        if explicit_reserve {
            assert_eq!(report["ballast_release"]["files_released"], 0, "{report}");
            assert!(
                healthy
                    .join("verified-reserve/SBH_BALLAST_FILE_00001.dat")
                    .is_file()
            );
        }
        assert_eq!(
            QuarantineStore::under(&healthy)
                .record("emergency-held")
                .unwrap(),
            Some(held),
        );
        assert_eq!(
            report["quarantine_drain"]["candidates_count"],
            usize::from(!verified),
        );
        assert_eq!(
            report["candidates_count"],
            usize::from(verified),
            "{report}",
        );
        let scanned = report["scanned_directories"].as_u64().unwrap();
        assert_eq!(
            scanned < 64,
            verified,
            "healthy inventory must not delay recovery: {report}",
        );
        let goals = report["recovery_goals"].as_array().unwrap();
        assert_eq!(goals.len(), 2, "{report}");
        assert_eq!(goals[0]["path"], serde_json::json!(alias));
        assert_eq!(goals[0]["targets_met"], true, "{report}");
        assert_eq!(goals[1]["path"], serde_json::json!(pressured));
        assert_eq!(goals[1]["targets_met"], false, "{report}");
        assert!(goals.iter().all(|goal| goal["issue"].is_null()), "{report}");
    }
}

/// A selected nested filesystem is independently actionable even when its
/// selected ancestor has enough free space. Root aliases retain that scope.
#[cfg(unix)]
#[test]
fn verified_emergency_retains_pressured_nested_roots_below_a_healthy_alias() {
    if !common::sees_every_process() {
        return;
    }
    let directory = tempfile::tempdir_in("/tmp").unwrap();
    let healthy = directory.path().canonicalize().unwrap().join("healthy");
    let nested = healthy.join("nested");
    let cache = nested.join("cache");
    fs::create_dir_all(&cache).unwrap();
    fs::write(
        cache.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    fs::write(cache.join("payload.bin"), vec![7_u8; 262_144]).unwrap();
    for index in 0..64 {
        fs::create_dir_all(healthy.join(format!("inventory/ordinary-{index}"))).unwrap();
    }
    let alias = directory.path().join("selected");
    std::os::unix::fs::symlink(&healthy, &alias).unwrap();
    let table = serde_json::json!({"mounts": [
        {"path": &healthy, "fs_type": "ext4", "total": 1_000_000, "free": 900_000},
        {"path": &nested, "fs_type": "ext4", "total": 1_000_000, "free": 1000},
    ]});
    let run = || {
        Command::new(common::sbh_bin_path())
            .args([
                "--json",
                "emergency",
                "--yes",
                "--require-target",
                "--min-age",
                "0",
                "--max-scan-entries",
                "16",
                "--receipt-dir",
            ])
            .arg(directory.path().join("receipts"))
            .arg(&alias)
            .arg(alias.join("nested"))
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", table.to_string())
            .env("SBH_USE_XDG_PATHS", "1")
            .env("HOME", directory.path().join("home"))
            .env("XDG_CONFIG_HOME", directory.path().join("config"))
            .env("XDG_DATA_HOME", directory.path().join("data"))
            .env("XDG_STATE_HOME", directory.path().join("state"))
            .output()
            .unwrap()
    };
    let output = common::repeat_while_spoiled(run, common::kept_all_unchecked);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["items_deleted"], 1, "{report}");
    assert_eq!(report["items_failed"], 0, "{report}");
    assert_eq!(report["candidates_count"], 1, "{report}");
    assert_eq!(report["candidates"][0]["path"], serde_json::json!(cache));
    assert!(
        report["scanned_directories"].as_u64().unwrap() < 64,
        "{report}"
    );
    let goals = report["recovery_goals"].as_array().unwrap();
    assert_eq!(goals.len(), 2, "{report}");
    assert_eq!(goals[0]["path"], serde_json::json!(alias));
    assert_eq!(goals[0]["targets_met"], true, "{report}");
    assert_eq!(goals[1]["path"], serde_json::json!(alias.join("nested")));
    assert_eq!(goals[1]["targets_met"], false, "{report}");
    assert!(!cache.exists());
    assert_eq!(fs::read_dir(healthy.join("inventory")).unwrap().count(), 64);
}

/// Skipping a recovered nested request must preserve the scope that its
/// independent walk would have contributed to an opaque parent's admission.
#[cfg(target_os = "linux")]
#[test]
fn verified_emergency_preserves_recovered_nested_scope_inside_an_opaque_candidate() {
    if !common::sees_every_process() {
        return;
    }
    let directory = tempfile::tempdir_in("/tmp").unwrap();
    let root = directory.path().canonicalize().unwrap().join("root");
    let enclosing = root.join("enclosing-target");
    let peer = root.join("peer-target");
    for target in [&enclosing, &peer] {
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        fs::create_dir_all(target.join("debug/incremental")).unwrap();
        fs::write(target.join(".rustc_info.json"), "{}").unwrap();
        fs::write(target.join("debug/deps/payload.bin"), vec![7_u8; 262_144]).unwrap();
    }
    let nested = enclosing.join("debug/deps/snapshot/captured");
    let source = nested.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("keep.rs"), "fn main() {}").unwrap();
    let alias = directory.path().join("recovered-alias");
    std::os::unix::fs::symlink(&nested, &alias).unwrap();
    let table = serde_json::json!({"mounts": [
        {"path": &root, "fs_type": "ext4", "total": 1_000_000, "free": 1000},
        {"path": &nested, "fs_type": "ext4", "total": 1_000_000, "free": 900_000},
    ]});
    let run = || {
        Command::new(common::sbh_bin_path())
            .args([
                "--json",
                "emergency",
                "--yes",
                "--require-target",
                "--min-age",
                "0",
                "--max-scan-entries",
                "16",
                "--receipt-dir",
            ])
            .arg(directory.path().join("receipts"))
            .arg(&root)
            .arg(&alias)
            .env("SBH_TEST_MODE", "1")
            .env("SBH_TEST_FS_STATS", table.to_string())
            .env("SBH_USE_XDG_PATHS", "1")
            .env("HOME", directory.path().join("home"))
            .env("XDG_CONFIG_HOME", directory.path().join("config"))
            .env("XDG_DATA_HOME", directory.path().join("data"))
            .env("XDG_STATE_HOME", directory.path().join("state"))
            .output()
            .unwrap()
    };
    let output = common::repeat_while_spoiled(run, common::kept_all_unchecked);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["candidates_count"], 1, "{report}");
    assert_eq!(report["candidates"][0]["path"], serde_json::json!(peer));
    assert_eq!(report["items_deleted"], 1, "{report}");
    assert_eq!(report["items_failed"], 0, "{report}");
    assert!(!peer.exists());
    assert!(enclosing.join(".rustc_info.json").is_file());
    assert_eq!(fs::read(source.join("keep.rs")).unwrap(), b"fn main() {}");
    let goals = report["recovery_goals"].as_array().unwrap();
    assert_eq!(goals.len(), 2, "{report}");
    assert_eq!(goals[0]["path"], serde_json::json!(root));
    assert_eq!(goals[0]["targets_met"], false, "{report}");
    assert_eq!(goals[1]["path"], serde_json::json!(alias));
    assert_eq!(goals[1]["targets_met"], true, "{report}");
}

#[cfg(unix)]
fn emergency_fixture_command(directory: &Path, root: &Path, yes: bool) -> Output {
    let mut command = emergency_fixture_process(directory, root);
    if yes {
        command.arg("--yes");
    }
    command.output().expect("run fixture emergency recovery")
}

#[cfg(unix)]
fn emergency_fixture_process(directory: &Path, root: &Path) -> Command {
    let mut command = Command::new(common::sbh_bin_path());
    command
        .args([
            "--json",
            "emergency",
            "--target-free",
            "100",
            "--force",
            "--receipt-dir",
        ])
        .arg(directory.join("receipts"))
        .arg(root)
        .env("HOME", directory.join("home"))
        .env("XDG_CONFIG_HOME", directory.join("config"))
        .env("XDG_DATA_HOME", directory.join("data"))
        .env("XDG_CACHE_HOME", directory.join("cache"))
        .env("SBH_USE_XDG_PATHS", "1")
        .env_remove("SBH_TEST_MODE")
        .env_remove("SBH_TEST_FS_STATS");
    command
}

#[cfg(unix)]
fn quarantined_emergency_fixture(
    directory: &Path,
    size: u64,
) -> (
    PathBuf,
    storage_ballast_helper::scanner::quarantine::QuarantineRecord,
) {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;
    let root = directory.join("scan");
    let source = root.join("held-artifact");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("a.o"), b"obj").unwrap();
    let record = QuarantineStore::under(&root)
        .quarantine(
            &source,
            "emergency-held",
            size,
            std::time::Duration::from_hours(24),
            None,
        )
        .unwrap();
    (root, record)
}

#[cfg(unix)]
fn undo_fixture_command(directory: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(common::sbh_bin_path())
        .arg("--config")
        .arg(config)
        .args(["--json", "undo"])
        .args(args)
        .env("HOME", directory.join("home"))
        .env("XDG_CONFIG_HOME", directory.join("config"))
        .env("XDG_DATA_HOME", directory.join("data"))
        .env("XDG_STATE_HOME", directory.join("state"))
        .env("SBH_USE_XDG_PATHS", "1")
        .env_remove("SBH_TEST_MODE")
        .output()
        .expect("run fixture quarantine restore")
}

/// A damaged peer must stay visible as incomplete coverage while the user can
/// discover and restore a healthy payload without repairing unrelated metadata.
#[cfg(unix)]
#[test]
fn undo_partial_inventory_lists_healthy_entries_and_blocks_bulk_restore_before_mutation() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    for (separate_store, missing_manifest) in [(false, false), (true, false), (true, true)] {
        let directory = tempdir_below_no_store();
        let (root, healthy) = quarantined_emergency_fixture(directory.path(), 3);
        let damaged_root = if separate_store {
            directory.path().join("damaged-root")
        } else {
            root.clone()
        };
        let source = damaged_root.join("damaged-artifact");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("keep.o"), b"retained damaged payload").unwrap();
        let store = QuarantineStore::under(&damaged_root);
        let damaged = store
            .quarantine(
                &source,
                "damaged-held",
                23,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        let manifest = store.root().join("damaged-held.json");
        if missing_manifest {
            fs::rename(&manifest, directory.path().join("saved-manifest.json")).unwrap();
        } else {
            fs::write(&manifest, b"{damaged manifest").unwrap();
        }
        let config = directory.path().join("missing.toml");
        let roots = [
            "--root",
            root.to_str().unwrap(),
            "--root",
            damaged_root.to_str().unwrap(),
        ];
        let mut listing_args = vec!["--list"];
        listing_args.extend_from_slice(&roots);
        let listing = undo_fixture_command(directory.path(), &config, &listing_args);
        assert_eq!(listing.status.code(), Some(4), "{listing:?}");
        let report: serde_json::Value = serde_json::from_slice(&listing.stdout).unwrap();
        assert_eq!(report["inventory_complete"], false);
        assert_eq!(report["exit_code"], 4);
        assert!(report["held_bytes"].is_null());
        assert_eq!(report["intact_estimated_bytes"], 3);
        assert_eq!(report["held"].as_array().unwrap().len(), 1);
        assert_eq!(report["held"][0]["decision_id"], healthy.decision_id);
        assert!(!report["inventory_errors"].as_array().unwrap().is_empty());
        assert!(stderr(&listing).contains("quarantine search incomplete"));

        let mut bulk_args = vec!["--all-since", "1h"];
        bulk_args.extend_from_slice(&roots);
        let bulk = undo_fixture_command(directory.path(), &config, &bulk_args);
        assert_eq!(bulk.status.code(), Some(2), "{bulk:?}");
        assert!(stderr(&bulk).contains("quarantine search incomplete"));
        assert!(
            bulk.stdout.is_empty(),
            "bulk selection must fail before a restore report"
        );
        assert!(!healthy.original_path.exists());
        assert!(!damaged.original_path.exists());
        assert_eq!(
            fs::read(healthy.quarantine_path.join("a.o")).unwrap(),
            b"obj"
        );

        let mut restore_args = if missing_manifest {
            vec!["--path", healthy.original_path.to_str().unwrap()]
        } else {
            vec![healthy.decision_id.as_str()]
        };
        restore_args.extend_from_slice(&roots);
        let restored = undo_fixture_command(directory.path(), &config, &restore_args);
        assert_eq!(restored.status.code(), Some(0), "{restored:?}");
        assert_eq!(fs::read(healthy.original_path.join("a.o")).unwrap(), b"obj");
        assert_eq!(
            fs::read(damaged.quarantine_path.join("keep.o")).unwrap(),
            b"retained damaged payload"
        );
        assert!(!damaged.original_path.exists());

        let remaining = undo_fixture_command(directory.path(), &config, &listing_args);
        assert_eq!(remaining.status.code(), Some(4), "{remaining:?}");
        let remaining: serde_json::Value = serde_json::from_slice(&remaining.stdout).unwrap();
        assert!(remaining["held"].as_array().unwrap().is_empty());
        assert_eq!(remaining["inventory_complete"], false);
        assert!(remaining["held_bytes"].is_null());
        if separate_store {
            let scoped = undo_fixture_command(
                directory.path(),
                &config,
                &["--list", "--root", root.to_str().unwrap()],
            );
            assert_eq!(scoped.status.code(), Some(0), "{scoped:?}");
            let scoped: serde_json::Value = serde_json::from_slice(&scoped.stdout).unwrap();
            assert_eq!(scoped["inventory_complete"], true);
            assert_eq!(scoped["held_bytes"], 0);
        }
    }
}

#[cfg(unix)]
#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "APFS rejects non-UTF-8 file names (EILSEQ)"
)]
fn undo_partial_inventory_json_reports_non_utf8_metadata_names() {
    use std::os::unix::ffi::OsStringExt;
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    let directory = tempfile::tempdir().unwrap();
    let (root, healthy) = quarantined_emergency_fixture(directory.path(), 3);
    let malformed = QuarantineStore::under(&root)
        .root()
        .join(std::ffi::OsString::from_vec(b"invalid-\xff.json".to_vec()));
    fs::write(&malformed, b"{}").unwrap();
    let output = undo_fixture_command(
        directory.path(),
        &directory.path().join("missing.toml"),
        &["--list", "--root", root.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["inventory_complete"], false);
    assert_eq!(report["held"][0]["decision_id"], healthy.decision_id);
    assert!(
        report["inventory_errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["path"].as_str() == Some(malformed.to_string_lossy().as_ref()))
    );
    assert_eq!(fs::read(&malformed).unwrap(), b"{}");
    assert_eq!(
        fs::read(healthy.quarantine_path.join("a.o")).unwrap(),
        b"obj"
    );
    assert!(!healthy.original_path.exists());
}

/// Bulk undo must return the original parent object before restoring a child
/// that was held separately, including paths selected through root aliases.
#[cfg(unix)]
#[test]
fn undo_bulk_restores_ancestors_before_their_separately_held_children() {
    use std::os::unix::fs::MetadataExt;
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    for alias_parent in [false, true] {
        let directory = tempdir_below_no_store();
        let config = config_in(directory.path());
        let root = directory.path().join("root").canonicalize().unwrap();
        let alias = directory.path().join("root-alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let parent = root.join("build-session");
        let child = if alias_parent {
            parent.join("nested/target")
        } else {
            alias.join("build-session/nested/target")
        };
        let parent_source = if alias_parent {
            alias.join("build-session")
        } else {
            parent.clone()
        };
        fs::create_dir_all(&child).unwrap();
        fs::write(parent.join("parent-only.txt"), b"whole parent payload").unwrap();
        fs::write(child.join("child-only.txt"), b"separate child payload").unwrap();
        let unrelated = root.join("unrelated.txt");
        fs::write(&unrelated, b"keep unrelated destination").unwrap();
        let store = QuarantineStore::under(&root);
        store
            .quarantine(
                &child,
                "a-child",
                22,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        let parent_record = store
            .quarantine(
                &parent_source,
                "z-parent",
                20,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        let listing = undo_fixture_command(
            directory.path(),
            &config,
            &["--list", "--root", root.to_str().unwrap()],
        );
        assert_eq!(listing.status.code(), Some(0), "{listing:?}");
        let inventory: serde_json::Value = serde_json::from_slice(&listing.stdout).unwrap();
        assert_eq!(inventory["held"][0]["decision_id"], "a-child");
        assert_eq!(inventory["held"][1]["decision_id"], "z-parent");

        let output = undo_fixture_command(
            directory.path(),
            &config,
            &["--all-since", "1h", "--root", root.to_str().unwrap()],
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["restored"].as_array().unwrap().len(), 2, "{report}");
        assert_eq!(report["restored"][0]["decision_id"], "z-parent");
        assert_eq!(report["restored"][1]["decision_id"], "a-child");
        assert!(report["failed"].as_array().unwrap().is_empty(), "{report}");
        assert_eq!(fs::metadata(&parent).unwrap().ino(), parent_record.inode);
        assert_eq!(
            fs::read(parent.join("parent-only.txt")).unwrap(),
            b"whole parent payload"
        );
        assert_eq!(
            fs::read(child.join("child-only.txt")).unwrap(),
            b"separate child payload"
        );
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep unrelated destination");
        assert!(store.records().unwrap().is_empty());
    }
}

#[cfg(unix)]
#[test]
fn undo_bulk_holds_children_when_the_selected_parent_conflicts_or_uses_a_suffix() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    for (force_suffix, redirected_parent) in
        [(false, false), (true, false), (false, true), (true, true)]
    {
        let directory = tempdir_below_no_store();
        let config = config_in(directory.path());
        let root = directory.path().join("root").canonicalize().unwrap();
        let alias = directory.path().join("root-alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        let parent = root.join("build-session");
        let child = alias.join("build-session/nested/target");
        fs::create_dir_all(&child).unwrap();
        fs::write(parent.join("parent-only.txt"), b"whole parent payload").unwrap();
        fs::write(child.join("child-only.txt"), b"separate child payload").unwrap();
        let store = QuarantineStore::under(&root);
        let child_record = store
            .quarantine(
                &child,
                "a-child",
                22,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        let parent_record = store
            .quarantine(
                &parent,
                "z-parent",
                20,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        let replacement = if redirected_parent {
            root.join("rebuilt")
        } else {
            parent.clone()
        };
        fs::create_dir(&replacement).unwrap();
        fs::write(
            replacement.join("keep-current.txt"),
            b"unrelated replacement",
        )
        .unwrap();
        if redirected_parent {
            std::os::unix::fs::symlink(&replacement, &parent).unwrap();
        }
        let mut args = vec!["--all-since", "1h", "--root", root.to_str().unwrap()];
        if force_suffix {
            args.push("--force-suffix");
        }
        let output = undo_fixture_command(directory.path(), &config, &args);
        assert_eq!(
            output.status.code(),
            Some(if force_suffix { 4 } else { 2 }),
            "{output:?}"
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["restored"].as_array().unwrap().len(),
            usize::from(force_suffix)
        );
        assert!(
            report["failed"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["decision_id"] == "a-child")
        );
        assert_eq!(
            fs::read(parent.join("keep-current.txt")).unwrap(),
            b"unrelated replacement"
        );
        assert!(
            !parent.join("nested").exists(),
            "a held child must not alter the replacement parent"
        );
        assert_eq!(
            fs::read(child_record.quarantine_path.join("child-only.txt")).unwrap(),
            b"separate child payload"
        );
        assert!(store.record("a-child").unwrap().is_some());
        let recovered_parent = if force_suffix {
            root.join("build-session.restored-z-parent")
        } else {
            parent_record.quarantine_path
        };
        assert_eq!(
            fs::read(recovered_parent.join("parent-only.txt")).unwrap(),
            b"whole parent payload"
        );
        assert!(
            !recovered_parent.join("nested/target").exists(),
            "children must not be implicitly redirected to a suffix"
        );
    }
}

/// Competing generations retain their original order, and cannot grant an
/// ambiguous destination to a separately quarantined child.
#[cfg(unix)]
#[test]
fn undo_bulk_preserves_version_order_without_guessing_a_childs_parent_generation() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    for force_suffix in [false, true] {
        let directory = tempdir_below_no_store();
        let config = config_in(directory.path());
        let root = directory.path().join("root").canonicalize().unwrap();
        let parent = root.join("build-session");
        let child = parent.join("nested/target");
        fs::create_dir_all(&child).unwrap();
        fs::write(parent.join("generation.txt"), b"old generation").unwrap();
        fs::write(child.join("child.txt"), b"held child").unwrap();
        let store = QuarantineStore::under(&root);
        let child_record = store
            .quarantine(
                &child,
                "a-child",
                10,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        store
            .quarantine(
                &parent,
                "b-parent-old",
                14,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        fs::create_dir(&parent).unwrap();
        fs::write(parent.join("generation.txt"), b"new generation").unwrap();
        let newer = store
            .quarantine(
                &parent,
                "c-parent-new",
                14,
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
        let mut args = vec!["--all-since", "1h", "--root", root.to_str().unwrap()];
        if force_suffix {
            args.push("--force-suffix");
        }
        let output = undo_fixture_command(directory.path(), &config, &args);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["restored"][0]["decision_id"], "b-parent-old");
        assert_eq!(
            report["restored"].as_array().unwrap().len(),
            1 + usize::from(force_suffix)
        );
        assert!(
            report["failed"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["decision_id"] == "a-child")
        );
        assert_eq!(
            fs::read(parent.join("generation.txt")).unwrap(),
            b"old generation"
        );
        assert!(!child.exists());
        assert_eq!(
            fs::read(child_record.quarantine_path.join("child.txt")).unwrap(),
            b"held child"
        );
        let newer_path = if force_suffix {
            assert_eq!(report["restored"][1]["decision_id"], "c-parent-new");
            root.join("build-session.restored-c-parent-new")
        } else {
            newer.quarantine_path
        };
        assert_eq!(
            fs::read(newer_path.join("generation.txt")).unwrap(),
            b"new generation"
        );
    }
}

/// The restore manifest contains its own authority. Missing, malformed and
/// unreadable configurations cannot strand a payload in an explicit scope.
#[cfg(unix)]
#[test]
fn undo_explicit_scope_restores_with_unavailable_configuration() {
    for config_kind in ["missing", "malformed", "directory"] {
        let directory = tempdir_below_no_store();
        let (root, record) = quarantined_emergency_fixture(directory.path(), 3);
        let config = directory.path().join("unavailable.toml");
        match config_kind {
            "malformed" => fs::write(&config, "[invalid-toml").unwrap(),
            "directory" => fs::create_dir(&config).unwrap(),
            _ => {}
        }
        let listing = undo_fixture_command(
            directory.path(),
            &config,
            &["--list", "--root", root.to_str().unwrap()],
        );
        assert_eq!(listing.status.code(), Some(0), "{config_kind}: {listing:?}");
        let inventory: serde_json::Value = serde_json::from_slice(&listing.stdout).unwrap();
        assert_eq!(inventory["held"].as_array().unwrap().len(), 1);
        assert_eq!(inventory["held"][0]["decision_id"], record.decision_id);
        assert_eq!(inventory["exit_code"], 0);
        assert!(stderr(&listing).contains("configuration unavailable"));
        assert!(!record.original_path.exists());

        // A missing original can itself be the authorized scope; discovery
        // must still find the ancestor store without selecting its siblings.
        let restored = undo_fixture_command(
            directory.path(),
            &config,
            &[
                &record.decision_id,
                "--root",
                record.original_path.to_str().unwrap(),
            ],
        );
        assert_eq!(
            restored.status.code(),
            Some(0),
            "{config_kind}: {restored:?}"
        );
        let report: serde_json::Value = serde_json::from_slice(&restored.stdout).unwrap();
        assert_eq!(report["restored"].as_array().unwrap().len(), 1);
        assert_eq!(report["restored"][0]["decision_id"], record.decision_id);
        assert_eq!(report["restored"][0]["completeness"], "intact");
        assert_eq!(fs::read(record.original_path.join("a.o")).unwrap(), b"obj");
        assert!(!record.quarantine_path.exists());
        for absent in ["home", "config", "data", "state"] {
            assert!(
                !directory.path().join(absent).exists(),
                "{config_kind}: {absent}"
            );
        }
        match config_kind {
            "malformed" => assert_eq!(fs::read(&config).unwrap(), b"[invalid-toml"),
            "directory" => assert!(fs::read_dir(&config).unwrap().next().is_none()),
            _ => assert!(!config.exists()),
        }
    }
}

#[cfg(unix)]
#[test]
fn undo_path_without_configuration_keeps_exact_scope_and_explicit_root_boundaries() {
    use std::os::unix::fs::symlink;
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    let directory = tempdir_below_no_store();
    let (root, record) = quarantined_emergency_fixture(directory.path(), 3);
    let store = QuarantineStore::under(&root);
    let sibling = root.join("other-artifact");
    fs::create_dir(&sibling).unwrap();
    fs::write(sibling.join("a.o"), b"keep sibling").unwrap();
    let other = store
        .quarantine(
            &sibling,
            "unrelated",
            12,
            std::time::Duration::from_hours(24),
            None,
        )
        .unwrap();
    let alias = directory.path().join("scan-alias");
    symlink(&root, &alias).unwrap();
    let requested = alias.join("held-artifact");
    let excluded = directory.path().join("different-scope");
    fs::create_dir(&excluded).unwrap();
    let config = directory.path().join("unavailable.toml");
    fs::write(&config, "[invalid-toml").unwrap();

    let refused = undo_fixture_command(
        directory.path(),
        &config,
        &[
            "--path",
            requested.to_str().unwrap(),
            "--root",
            excluded.to_str().unwrap(),
        ],
    );
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(!record.original_path.exists());
    assert!(store.record(&record.decision_id).unwrap().is_some());

    let restored = undo_fixture_command(
        directory.path(),
        &config,
        &["--path", requested.to_str().unwrap()],
    );
    assert_eq!(restored.status.code(), Some(0), "{restored:?}");
    let report: serde_json::Value = serde_json::from_slice(&restored.stdout).unwrap();
    assert_eq!(report["restored"].as_array().unwrap().len(), 1);
    assert_eq!(report["restored"][0]["decision_id"], record.decision_id);
    assert_eq!(fs::read(record.original_path.join("a.o")).unwrap(), b"obj");
    assert_eq!(
        fs::read(other.quarantine_path.join("a.o")).unwrap(),
        b"keep sibling"
    );
    assert!(!sibling.exists());
    for absent in ["home", "config", "data", "state"] {
        assert!(!directory.path().join(absent).exists(), "{absent}");
    }
}

#[cfg(unix)]
#[test]
fn undo_unavailable_configuration_requires_a_scope_before_searching() {
    let directory = tempfile::tempdir().unwrap();
    let (_, record) = quarantined_emergency_fixture(directory.path(), 3);
    let config = directory.path().join("missing.toml");
    for selector in [
        vec![record.decision_id.as_str()],
        vec!["--list"],
        vec!["--all-since", "1h"],
    ] {
        let output = undo_fixture_command(directory.path(), &config, &selector);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(stderr(&output).contains("pass --root PATH"), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(
            fs::read(record.quarantine_path.join("a.o")).unwrap(),
            b"obj"
        );
        assert!(!record.original_path.exists());
    }
    for absent in ["home", "config", "data", "state", "missing.toml"] {
        assert!(!directory.path().join(absent).exists(), "{absent}");
    }
}

#[cfg(unix)]
#[test]
fn undo_preserves_legacy_id_case_and_prefers_exact_hex_matches() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    let directory = tempdir_below_no_store();
    let config = config_in(directory.path());
    let root = directory.path().join("root");
    // Distinct stores let both case spellings exist on case-insensitive
    // filesystems too; selection must distinguish their manifest IDs.
    let first = root.join("first");
    let second = root.join("second");
    let first_store = QuarantineStore::under(&first);
    let second_store = QuarantineStore::under(&second);
    for (id, scope, store) in [
        ("Legacy_Recovery-X9", &first, &first_store),
        ("ABCDEF123456", &first, &first_store),
        ("abcdef123456", &second, &second_store),
    ] {
        let source = scope.join(format!("artifact-{id}"));
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("a.o"), id.as_bytes()).unwrap();
        store
            .quarantine(
                &source,
                id,
                u64::try_from(id.len()).unwrap(),
                std::time::Duration::from_hours(24),
                None,
            )
            .unwrap();
    }
    let run = |id| {
        undo_fixture_command(
            directory.path(),
            &config,
            &[
                id,
                "--root",
                first.to_str().unwrap(),
                "--root",
                second.to_str().unwrap(),
            ],
        )
    };
    let refused = run("legacy_recovery-x9");
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert_eq!(first_store.records().unwrap().len(), 2);
    assert_eq!(second_store.records().unwrap().len(), 1);

    for (requested, expected, scope) in [
        ("Legacy_Recovery-X9", "Legacy_Recovery-X9", &first),
        ("ABCDEF123456", "ABCDEF123456", &first),
        // Uppercase input remains accepted for a generated lowercase ID
        // only after the exact, distinct legacy entry is no longer held.
        ("ABCDEF123456", "abcdef123456", &second),
    ] {
        let restored = run(requested);
        assert_eq!(restored.status.code(), Some(0), "{restored:?}");
        let report: serde_json::Value = serde_json::from_slice(&restored.stdout).unwrap();
        assert_eq!(report["restored"].as_array().unwrap().len(), 1);
        assert_eq!(report["restored"][0]["decision_id"], expected);
        assert_eq!(
            fs::read(scope.join(format!("artifact-{expected}/a.o"))).unwrap(),
            expected.as_bytes()
        );
        if expected == "ABCDEF123456" {
            assert!(second_store.record("abcdef123456").unwrap().is_some());
            assert!(!second.join("artifact-abcdef123456").exists());
        }
    }
    assert!(first_store.records().unwrap().is_empty());
    assert!(second_store.records().unwrap().is_empty());
}

/// A high free-space goal must not use emergency deletion rules merely
/// because --yes was supplied. Reject before even opening a quarantine store.
#[cfg(unix)]
#[test]
fn emergency_extended_target_is_rejected_before_quarantine_or_receipt_writes() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;

    let directory = tempfile::tempdir().unwrap();
    let (root, record) = quarantined_emergency_fixture(directory.path(), 3);
    let bad_config = directory.path().join("bad-config.toml");
    fs::write(&bad_config, "[").unwrap();
    let receipts = directory.path().join("receipts");
    for (target_flag, target) in [("--target-free", "25"), ("--target-free-inodes", "100")] {
        let output = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&bad_config)
            .args(["--json", "emergency", "--yes", target_flag, target])
            .arg(&root)
            .arg("--receipt-dir")
            .arg(&receipts)
            .env("HOME", directory.path().join("home"))
            .env("XDG_CONFIG_HOME", directory.path().join("config"))
            .env("XDG_DATA_HOME", directory.path().join("data"))
            .env("XDG_STATE_HOME", directory.path().join("state"))
            .env("SBH_USE_XDG_PATHS", "1")
            .env_remove("SBH_TEST_MODE")
            .env_remove("SBH_TEST_FS_STATS")
            .output()
            .expect("run guarded emergency recovery");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(stderr(&output).contains("--force"), "{output:?}");
        assert!(stderr(&output).contains(target_flag), "{output:?}");
        if target_flag == "--target-free" {
            assert!(stderr(&output).contains("sbh clean"), "{output:?}");
        }
    }
    assert_eq!(
        fs::read(record.quarantine_path.join("a.o")).unwrap(),
        b"obj"
    );
    assert_eq!(
        QuarantineStore::under(&root)
            .record("emergency-held")
            .unwrap()
            .unwrap(),
        record,
    );
    for absent in ["receipts", "home", "config", "data", "state"] {
        assert!(!directory.path().join(absent).exists(), "{absent}");
    }
    assert_eq!(fs::read(bad_config).unwrap(), b"[");
}

/// Merely asking for emergency recovery must not discard an undo copy before
/// the same --yes rule that protects ordinary candidate deletion is checked.
#[cfg(unix)]
#[test]
fn emergency_quarantine_without_yes_is_untouched_and_writes_no_ledger() {
    use storage_ballast_helper::scanner::quarantine::QuarantineStore;
    let directory = tempfile::tempdir().unwrap();
    let (root, record) = quarantined_emergency_fixture(directory.path(), 3);
    let output = emergency_fixture_command(directory.path(), &root, false);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(stderr(&output).contains("--yes"), "{output:?}");
    assert_eq!(
        fs::read(record.quarantine_path.join("a.o")).unwrap(),
        b"obj"
    );
    assert_eq!(
        QuarantineStore::under(&root)
            .record("emergency-held")
            .unwrap()
            .unwrap(),
        record,
    );
    assert!(!directory.path().join("data").exists());
    assert!(!directory.path().join("config").exists());
}

/// A quarantine-only recovery has real removal credit even though the scanner
/// finds no new candidates. Zero-size manifests still represent actual removals.
#[cfg(unix)]
#[test]
fn emergency_quarantine_only_recovery_reports_completed_items_and_estimates() {
    for (size, blocked_store) in [(0, false), (3, false), (3, true)] {
        let directory = tempdir_below_no_store();
        let receipts = directory.path().join("receipts");
        if blocked_store {
            fs::write(&receipts, b"not a directory").unwrap();
        }
        let (root, record) = quarantined_emergency_fixture(directory.path(), size);
        let output = emergency_fixture_command(directory.path(), &root, true);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(payload["candidates_count"], 0);
        assert_eq!(payload["items_deleted"], 1);
        assert_eq!(payload["items_failed"], 0);
        assert_eq!(payload["bytes_freed"], size);
        assert_eq!(payload["quarantine_drain"]["items_deleted"], 1);
        assert_eq!(payload["quarantine_drain"]["bytes_freed"], size);
        let coverage = &payload["receipt_coverage"];
        if blocked_store {
            assert_eq!(coverage["records_synced"], 0);
            assert_eq!(coverage["records_unconfirmed"], 2);
            assert_eq!(coverage["records_buffered"], 2);
            assert_eq!(coverage["records_dropped"], 0);
            assert_eq!(coverage["directories"], serde_json::json!([]));
            assert!(coverage["first_error"].is_string());
        } else {
            assert_eq!(
                coverage,
                &serde_json::json!({
                    "records_synced": 2, "records_unconfirmed": 0,
                    "records_buffered": 0, "records_dropped": 0,
                    "directories": [{"path": receipts}], "first_error": null
                })
            );
        }
        assert_eq!(
            payload["quarantine_drain"]["bytes_basis"],
            "decision_estimate"
        );
        assert_eq!(
            payload["quarantine_drain"]["removals"][0]["decision_id"],
            "emergency-held"
        );
        assert_eq!(payload["stalled"], false);
        assert!(!record.quarantine_path.exists());
    }
}

#[cfg(unix)]
#[test]
fn emergency_quarantine_store_failure_reports_partial_instead_of_empty_success() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("scan");
    fs::create_dir_all(root.join(".sbh")).unwrap();
    let refused = root.join(".sbh/quarantine");
    fs::write(&refused, b"not a directory").unwrap();
    let output = emergency_fixture_command(directory.path(), &root, true);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(payload["items_deleted"], 0);
    assert_eq!(payload["bytes_freed"], 0);
    assert_eq!(payload["items_failed"], 1);
    assert_eq!(payload["quarantine_drain"]["items_failed"], 1);
    assert_eq!(payload["errors"][0]["path"], refused.display().to_string());
    assert_eq!(fs::read(refused).unwrap(), b"not a directory");
    assert!(!directory.path().join("data").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn emergency_confirmation_failure_reports_prior_purges_and_preserves_unapproved_roots() {
    use std::io::Read;
    use std::process::Stdio;

    for (answers, purged, expected_code) in [
        (b"\xff\n".as_slice(), false, 2),
        (b"yes\n\xff\n".as_slice(), true, 4),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (first, one) = quarantined_emergency_fixture(&dir.path().join("first"), 3);
        let (second, two) = quarantined_emergency_fixture(&dir.path().join("second"), 3);
        // The command requires a terminal for interactive consent. An invalid
        // input line forces a real confirmation I/O error at the chosen root.
        let tty = nix::pty::openpty(None, None).unwrap();
        let input = dir.path().join("answers");
        fs::write(&input, answers).unwrap();
        let child = emergency_fixture_process(dir.path(), &first)
            .arg(&second)
            .stdin(fs::File::open(input).unwrap())
            .stdout(Stdio::from(tty.slave))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = Vec::new();
        if let Err(error) = fs::File::from(tty.master).read_to_end(&mut output) {
            // Linux closes a PTY master with EIO after the last slave exits.
            assert_eq!(error.raw_os_error(), Some(libc::EIO), "{error}");
        }
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.code(), Some(expected_code), "{result:?}");
        let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(report["exit_code"], expected_code);
        assert_eq!(report["interruption"]["stage"], "quarantine confirmation");
        assert!(report["interruption"]["error"].is_string());
        assert_eq!(report["quarantine_drain"]["unfinished"], true);
        assert_eq!(report["items_deleted"], u64::from(purged));
        assert_eq!(report["items_failed"], 0);
        assert_eq!(report["bytes_freed"], if purged { 3 } else { 0 });
        assert_eq!(report["scanned_directories"], 0);
        assert_eq!(
            report["receipt_coverage"]["records_synced"],
            if purged { 2 } else { 0 }
        );
        assert_eq!(one.quarantine_path.exists(), !purged);
        assert!(two.quarantine_path.exists());
        if purged {
            assert_eq!(
                report["quarantine_drain"]["removals"][0]["path"],
                serde_json::json!(one.original_path)
            );
        }
    }
}

/// Bad arguments are user errors: exit 1 (clap's own usage errors keep
/// clap's exit 2, which is the runtime class and out of this contract).
#[test]
fn user_errors_are_exit_one() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let output = sbh(&config, &["explain", "--id", "not-a-decision-id"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
}

/// Status is a read-only view of recorded evidence. A missing database must
/// be explicit without becoming an operational error or creating a log.
#[test]
fn status_ram_scratch_unavailable_is_explicit_and_does_not_create_database() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let database = dir.path().join("data/activity.sqlite3");
    let output = sbh(&config, &["--json", "status"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let json: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    assert_eq!(json["ram_scratch"]["availability"], "unavailable");
    assert!(json["ram_scratch"]["detail"].is_string());
    assert!(!database.exists());
    let human = sbh(&config, &["status"]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    assert!(stdout(&human).contains("RAM scratch: UNKNOWN (activity evidence unavailable)"));
    assert!(!database.exists());
}

fn append_warning(database: &Path, minutes_ago: i64, code: &str, message: &str) {
    use storage_ballast_helper::logger::sqlite::{ActivityRow, SqliteLogger};

    let at = chrono::Utc::now() - chrono::Duration::minutes(minutes_ago);
    let db = SqliteLogger::open(database).unwrap();
    db.log_activity(&ActivityRow {
        timestamp: at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        event_type: "info".to_string(),
        severity: "warning".to_string(),
        path: None,
        size_bytes: None,
        score: None,
        score_factors: None,
        pressure_level: None,
        free_pct: None,
        duration_ms: None,
        success: 1,
        error_code: Some(code.to_string()),
        error_message: None,
        details: Some(message.to_string()),
    })
    .unwrap();
}

/// The daemon's growth-attribution reports reach `sbh status`: the latest per
/// mount within the window, read-only, and not the budget warnings that share
/// their code.
#[test]
fn status_shows_the_latest_space_report_per_mount_read_only() {
    use storage_ballast_helper::daemon::attribution::{Consumer, report};

    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let database = dir.path().join("data/activity.sqlite3");
    let missing = sbh(&config, &["--json", "status"]);
    let json: serde_json::Value = serde_json::from_str(stdout(&missing).trim()).unwrap();
    assert!(json["space_reports"]["unavailable"].is_string(), "{json}");
    assert!(!database.exists());

    let consumer = |path: &str, gib: u64| Consumer {
        path: PathBuf::from(path),
        bytes: gib << 30,
        complete: true,
        estimated: None,
    };
    let older = report(
        "red",
        Path::new("/"),
        10,
        &[consumer("/home/ubuntu", 90)],
        &[],
    );
    let newer = report(
        "critical",
        Path::new("/"),
        10,
        &[consumer("/home/ubuntu", 120)],
        &[(
            PathBuf::from("/home/ubuntu"),
            vec![consumer("/home/ubuntu/.cache", 100)],
        )],
    );
    append_warning(
        &database,
        300,
        "SBH-2007",
        &older.replace("red on /", "red on /old"),
    );
    append_warning(&database, 70, "SBH-2007", &older);
    append_warning(&database, 12, "SBH-2007", &newer);
    append_warning(
        &database,
        2,
        "SBH-2007",
        "priority pre-scan stopped by cpu after 38 entries in 1.0s",
    );
    let before = fs::read(&database).unwrap();

    let output = sbh(&config, &["--json", "status"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let json: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    let reports = json["space_reports"]["reports"].as_array().unwrap();
    assert_eq!(reports.len(), 1, "{json}");
    assert_eq!(reports[0]["mount"], "/");
    assert_eq!(reports[0]["level"], "critical");
    assert_eq!(reports[0]["report"], newer.as_str());
    assert!((660..=780).contains(&reports[0]["age_seconds"].as_u64().unwrap()));

    let human = sbh(&config, &["status"]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let rendered = stdout(&human);
    assert!(
        rendered.contains("Space Attribution (daemon reports, last 3 h):"),
        "{rendered}"
    );
    assert!(
        rendered.contains("/ CRITICAL, 12 min ago: largest directories: \"/home/ubuntu\" 120.0 GiB; inside \"/home/ubuntu\": \"/home/ubuntu/.cache\" 100.0 GiB"),
        "{rendered}"
    );
    assert_eq!(
        fs::read(&database).unwrap(),
        before,
        "status changed the database"
    );
}

fn append_ram_scratch_notice(database: &Path, timestamp: &str, details: &serde_json::Value) {
    use storage_ballast_helper::logger::sqlite::{ActivityRow, SqliteLogger};

    let db = SqliteLogger::open(database).unwrap();
    db.log_activity(&ActivityRow {
        timestamp: timestamp.to_string(),
        event_type: "info".to_string(),
        severity: "warning".to_string(),
        path: None,
        size_bytes: None,
        score: None,
        score_factors: None,
        pressure_level: None,
        free_pct: None,
        duration_ms: None,
        success: 1,
        error_code: None,
        error_message: None,
        details: Some(serde_json::to_string_pretty(details).unwrap()),
    })
    .unwrap();
}

fn assert_ram_scratch_status(
    config: &Path,
    database: &Path,
    payload: &serde_json::Value,
    expected: &str,
) {
    let before = fs::read(database).unwrap();
    let output = sbh(config, &["--json", "status"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let json: serde_json::Value = serde_json::from_str(stdout(&output).trim()).unwrap();
    let notice = &json["ram_scratch"];
    assert_eq!(notice["availability"], "recorded");
    assert_eq!(notice["state"], payload["state"]);
    assert_eq!(notice["complete"], false);
    assert_eq!(notice["freshness"], "stale");
    assert_eq!(notice["issue_kinds"], payload["issue_kinds"]);
    assert!(notice["notice_age_seconds"].as_u64().unwrap() > 2100);
    let human = sbh(config, &["status"]);
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let rendered = stdout(&human);
    assert!(rendered.contains(expected), "{rendered}");
    assert!(
        rendered.contains("latest recorded notice; freshness stale"),
        "{rendered}"
    );
    assert!(
        rendered.contains(payload["issue_kinds"][0].as_str().unwrap()),
        "{rendered}"
    );
    if payload["state"] == "warning" {
        assert_eq!(notice["tmpfs_used_bytes"], 4096);
        assert!(rendered.contains("tmpfs_exceeds_half_ram"), "{rendered}");
    } else {
        assert!(notice["tmpfs_used_bytes"].is_null());
        assert!(rendered.contains("Observed tmpfs unknown"), "{rendered}");
    }
    assert_eq!(
        fs::read(database).unwrap(),
        before,
        "status changed the database"
    );
}

/// A later appended incomplete notice wins even if its clock moved backward
/// and it is older than the freshness threshold. Human and JSON status retain
/// incomplete evidence, including pressure warnings and failed probes.
#[test]
fn status_ram_scratch_retains_incomplete_notices_in_human_and_json_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let database = dir.path().join("data/activity.sqlite3");
    append_ram_scratch_notice(
        &database,
        "2001-01-01T00:00:00Z",
        &serde_json::json!({
            "schema": "sbh.ram_scratch.observation.v1",
            "state": "recovered", "complete": true,
            "observation": {"host": {"complete": true, "assessment": {
                "tmpfs_used_bytes": 0,
                "process_swap": {"bytes": 0, "complete": true},
                "memory": {"swap_free_bytes": 0, "swap_total_bytes": 0}
            }}}
        }),
    );

    for (payload, expected) in [
        (
            serde_json::json!({
                "schema": "sbh.ram_scratch.observation.v1",
                "state": "incomplete", "complete": false,
                "issue_kinds": ["mount_covered"],
                "observation": {
                    "observed_at": "2000-01-01T00:00:00Z",
                    "host": {"complete": false, "assessment": null}
                }
            }),
            "RAM scratch: INCOMPLETE",
        ),
        (
            serde_json::json!({
                "schema": "sbh.ram_scratch.observation.v1",
                "state": "warning", "complete": false,
                "issue_kinds": ["mount_covered"],
                "observation": {
                    "observed_at": "2000-01-01T00:00:00Z",
                    "host": {"complete": false, "assessment": {
                        "tmpfs_used_bytes": 4096,
                        "process_swap": {"bytes": 0},
                        "memory": {"swap_free_bytes": 0, "swap_total_bytes": 0},
                        "reasons": ["tmpfs_exceeds_half_ram"]
                    }}
                }
            }),
            "RAM scratch: WARNING; INCOMPLETE",
        ),
        (
            serde_json::json!({
                "schema": "sbh.ram_scratch.observation.v1",
                "state": "incomplete", "complete": false,
                "issue_kinds": ["probe_stalled"], "detail": "probe is still running"
            }),
            "RAM scratch: INCOMPLETE",
        ),
    ] {
        append_ram_scratch_notice(&database, "2000-01-01T00:00:01Z", &payload);
        assert_ram_scratch_status(&config, &database, &payload, expected);
    }
}

#[cfg(unix)]
mod truncate_logs {
    use super::*;
    use storage_ballast_helper::core::config::LogTruncationConfig;

    fn configure(dir: &Path, enabled: bool, paths: &[PathBuf]) -> PathBuf {
        let config = config_in(dir);
        let policy = LogTruncationConfig {
            enabled,
            paths: paths
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect(),
            min_size_bytes: 1,
            min_age_minutes: 0,
            ..LogTruncationConfig::default()
        };
        let base = fs::read_to_string(&config).unwrap();
        fs::write(
            &config,
            format!(
                "{base}\n[scanner.log_truncation]\n{}",
                toml::to_string(&policy).unwrap()
            ),
        )
        .unwrap();
        config
    }

    fn write_log(path: &Path) -> Vec<u8> {
        use std::io::Write as _;

        let contents = vec![b'x'; 16 * 1024];
        let mut file = fs::File::create(path).unwrap();
        file.write_all(&contents).unwrap();
        file.sync_all().unwrap();
        contents
    }

    #[test]
    fn json_distinguishes_preview_from_completed_truncation() {
        let dir = disk_tempdir();
        let log = dir.path().join("active.log");
        let contents = write_log(&log);
        let config = configure(dir.path(), true, std::slice::from_ref(&log));
        let preview = sbh(&config, &["--json", "truncate-logs", "--dry-run"]);
        assert_eq!(preview.status.code(), Some(0), "{preview:?}");
        let payload: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
        assert_eq!(payload["command"], "truncate-logs");
        assert_eq!(payload["status"], "success");
        assert_eq!(payload["exit_code"], 0);
        assert_eq!(payload["enabled"], true);
        assert_eq!(payload["dry_run"], true);
        assert_eq!(payload["files_truncated"], 0);
        assert_eq!(payload["bytes_reclaimed"], 0);
        assert_eq!(payload["files_would_truncate"], 1);
        assert!(payload["bytes_would_reclaim"].as_u64().unwrap() > 0);
        assert_eq!(payload["byte_counts_are_estimates"], true);
        assert!(payload["errors"].as_array().unwrap().is_empty());
        assert_eq!(fs::read(&log).unwrap(), contents);

        let human = sbh(&config, &["truncate-logs", "--dry-run"]);
        assert_eq!(human.status.code(), Some(0), "{human:?}");
        assert!(stdout(&human).contains("would free"));
        assert!(stdout(&human).contains("across 1 file(s)"));
        assert!(!stderr(&human).contains("would free"));
        assert_eq!(fs::read(&log).unwrap(), contents);

        let applied = sbh(&config, &["--json", "truncate-logs"]);
        assert_eq!(applied.status.code(), Some(0), "{applied:?}");
        let payload: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
        assert_eq!(payload["dry_run"], false);
        assert_eq!(payload["files_truncated"], 1);
        assert!(payload["bytes_reclaimed"].as_u64().unwrap() > 0);
        assert_eq!(payload["files_would_truncate"], 0);
        assert_eq!(payload["bytes_would_reclaim"], 0);
        assert!(fs::read(&log).unwrap().is_empty());
    }

    #[test]
    fn piped_disabled_report_is_explicit_and_override_still_works() {
        let dir = disk_tempdir();
        let log = dir.path().join("active.log");
        let contents = write_log(&log);
        let config = configure(dir.path(), false, std::slice::from_ref(&log));
        let disabled = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config)
            .arg("truncate-logs")
            .env_remove("SBH_TEST_MODE")
            .env_remove("SBH_OUTPUT_FORMAT")
            .output()
            .expect("run piped truncation command");
        assert_eq!(disabled.status.code(), Some(0), "{disabled:?}");
        let payload: serde_json::Value = serde_json::from_slice(&disabled.stdout).unwrap();
        assert_eq!(payload["status"], "disabled");
        assert_eq!(payload["exit_code"], 0);
        assert_eq!(payload["enabled"], false);
        assert_eq!(payload["dry_run"], false);
        assert_eq!(payload["files_truncated"], 0);
        assert_eq!(payload["files_would_truncate"], 0);
        assert_eq!(payload["bytes_reclaimed"], 0);
        assert_eq!(payload["bytes_would_reclaim"], 0);
        assert_eq!(payload["error_count"], 0);
        assert_eq!(fs::read(&log).unwrap(), contents);

        let preview = sbh(
            &config,
            &["--json", "truncate-logs", "--enable-anyway", "--dry-run"],
        );
        assert_eq!(preview.status.code(), Some(0), "{preview:?}");
        let payload: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
        assert_eq!(payload["status"], "success");
        assert_eq!(payload["enabled"], true);
        assert_eq!(payload["files_would_truncate"], 1);
        assert_eq!(payload["files_truncated"], 0);
        assert_eq!(fs::read(&log).unwrap(), contents);
    }

    #[test]
    fn failed_pattern_returns_partial_and_preserves_other_results() {
        for dry_run in [true, false] {
            let dir = disk_tempdir();
            let log = dir.path().join("active.log");
            let contents = write_log(&log);
            let too_deep = dir.path().join(["nested"; 130].join("/"));
            let config = configure(dir.path(), true, &[log.clone(), too_deep.clone()]);
            let mut args = vec!["--json", "truncate-logs"];
            if dry_run {
                args.push("--dry-run");
            }
            let output = sbh(&config, &args);
            assert_eq!(output.status.code(), Some(4), "{output:?}");
            let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(payload["status"], "partial_success");
            assert_eq!(payload["exit_code"], 4);
            assert_eq!(payload["dry_run"], dry_run);
            assert_eq!(payload["error_count"], 1);
            assert_eq!(payload["files_skipped"], 1);
            assert_eq!(
                payload["errors"][0]["path"],
                too_deep.to_string_lossy().as_ref()
            );
            assert!(
                payload["errors"][0]["error"]
                    .as_str()
                    .unwrap()
                    .contains("pattern has too many path segments")
            );
            if dry_run {
                assert_eq!(payload["files_would_truncate"], 1);
                assert_eq!(payload["files_truncated"], 0);
                assert_eq!(payload["bytes_reclaimed"], 0);
                assert_eq!(fs::read(&log).unwrap(), contents);
                let human = sbh(&config, &["truncate-logs", "--dry-run"]);
                assert_eq!(human.status.code(), Some(4), "{human:?}");
                assert!(stdout(&human).contains("would free"));
                assert!(!stdout(&human).contains("expand failed"));
                assert!(stderr(&human).contains("pattern has too many path segments"));
                assert_eq!(fs::read(&log).unwrap(), contents);
            } else {
                assert_eq!(payload["files_truncated"], 1);
                assert_eq!(payload["files_would_truncate"], 0);
                assert_eq!(payload["bytes_would_reclaim"], 0);
                assert!(fs::read(&log).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn safety_skips_are_reported_without_a_partial_failure() {
        let dir = disk_tempdir();
        let log = dir.path().join("preserved.log");
        let contents = write_log(&log);
        let alias = dir.path().join("alias.log");
        std::os::unix::fs::symlink(&log, &alias).unwrap();
        let directory = dir.path().join("not-a-log");
        fs::create_dir(&directory).unwrap();
        let config = configure(dir.path(), true, &[alias, directory]);
        let output = sbh(&config, &["--json", "truncate-logs"]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let payload: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(payload["status"], "success");
        assert_eq!(payload["exit_code"], 0);
        assert_eq!(payload["files_skipped"], 2);
        assert_eq!(payload["files_truncated"], 0);
        assert_eq!(payload["bytes_reclaimed"], 0);
        assert_eq!(payload["error_count"], 0);
        assert!(payload["errors"].as_array().unwrap().is_empty());
        let skipped = payload["skipped"].as_array().unwrap();
        assert!(
            skipped
                .iter()
                .any(|item| item["reason"] == "symlink_rejected")
        );
        assert!(
            skipped
                .iter()
                .any(|item| item["reason"] == "not_a_regular_file")
        );
        assert_eq!(fs::read(&log).unwrap(), contents);
    }
}

/// Transaction ownership applies to every supported Unix CLI, including macOS.
/// The copied binary chooses its own parent as the update destination; the test
/// never locks or updates the Cargo build directory or an installed host binary.
#[cfg(unix)]
#[test]
fn update_transactions_refuse_contention_but_allow_read_only_commands() {
    use std::os::unix::fs::MetadataExt as _;
    use storage_ballast_helper::update_handoff::acquire_update_lock;

    let dir = disk_tempdir();
    let config = config_in(dir.path());
    let home = dir.path().join("home");
    let install = dir.path().join("installation");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&install).unwrap();
    let binary = install.join("sbh");
    fs::copy(common::sbh_bin_path(), &binary).unwrap();
    let before = fs::metadata(&binary).unwrap();
    let missing_bundle = dir.path().join("missing-bundle.json");
    let invoke = |args: &[&str]| {
        let mut command = Command::new(&binary);
        command
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .arg("--config")
            .arg(&config)
            .args(["--json", "update"])
            .args(args);
        for key in [
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command.output().unwrap()
    };
    let guard = acquire_update_lock(&binary).unwrap();
    let applies: &[&[&str]] = &[
        &["--force", "--offline", missing_bundle.to_str().unwrap()],
        &["--rollback"],
    ];
    for args in applies {
        let output = invoke(args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["applied"], false);
        assert_eq!(report["success"], false);
        assert_eq!(report["exit_code"], 2);
        assert!(report["service_restart"].is_null());
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("another sbh update or rollback"),
            "{report}"
        );
        assert_eq!(
            fs::canonicalize(report["install_path"].as_str().unwrap()).unwrap(),
            fs::canonicalize(&binary).unwrap()
        );
    }
    let inventory = invoke(&["--list-backups"]);
    assert!(inventory.status.success(), "{inventory:?}");
    let inventory: serde_json::Value = serde_json::from_slice(&inventory.stdout).unwrap();
    assert!(inventory["backups"].as_array().unwrap().is_empty());
    for preview in ["--dry-run", "--check"] {
        let output = invoke(&["--rollback", preview]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["applied"], false);
        assert_eq!(report["dry_run"], preview == "--dry-run");
        assert_eq!(report["check_only"], preview == "--check");
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("no backups available"),
            "{report}"
        );
    }
    assert!(!home.join(".local/share/sbh/backups").exists());
    guard.unlock().unwrap();
    drop(guard);
    let output = invoke(&["--force", "--offline", missing_bundle.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(
        !stdout(&output).contains("another sbh update or rollback"),
        "{output:?}"
    );
    assert!(acquire_update_lock(&binary).is_ok());
    let after = fs::metadata(&binary).unwrap();
    assert_eq!((after.dev(), after.ino()), (before.dev(), before.ino()));
    assert_eq!(after.len(), before.len());
    assert_eq!(after.modified().unwrap(), before.modified().unwrap());
}

#[test]
fn deletion_log_merges_default_receipts_and_operates_without_daemon_history() {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let dir = tempfile::tempdir().unwrap();
    let config = config_in(dir.path());
    let receipts = dir.path().join("sbh/emergency");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&receipts)
        .unwrap();
    let path = receipts.join("20990101T000003.000000000Z-123-0.jsonl");
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    let receipt = serde_json::json!({
        "event": "emergency_deletion", "decision_id": "ab1234567890",
        "timestamp": "2099-01-01T00:00:03Z", "path": "/tmp/receipt",
        "estimated_bytes": 100, "invocation": {"pid": 123},
    });
    writeln!(file, "{receipt}").unwrap();

    // The newest daemon completion is outside the tail of the file. Delayed
    // earlier completions and later failures must not displace it.
    fs::write(
        dir.path().join("data/activity.jsonl"),
        concat!(
            "{\"ts\":\"2099-01-01T00:00:04Z\",\"event\":\"quarantine_purge\",\"ok\":true}\n",
            "{\"ts\":\"2099-01-01T00:00:01Z\",\"event\":\"artifact_delete\",\"ok\":true}\n",
            "{\"ts\":\"2099-01-01T00:00:02Z\",\"event\":\"artifact_delete\",\"ok\":true}\n",
            "{\"ts\":\"2099-01-01T00:00:05Z\",\"event\":\"artifact_delete\",\"ok\":false}\n",
            "{\"ts\":\"2099-01-01T00:00:06Z\",\"event\":\"deletion_failed\"}\n",
            "damaged deletion entry\n",
        ),
    )
    .unwrap();

    let query = |tail: &str| {
        let output = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config)
            .args(["--json", "log", "--type", "Deletion", "--tail", tail])
            .env("XDG_STATE_HOME", dir.path())
            .env("HOME", dir.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        stdout(&output)
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>()
    };
    let entries = query("2");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], receipt);
    assert_eq!(entries[1]["event"], "quarantine_purge");
    assert!(query("0").is_empty());

    // Rotate away the active file. A later completion in an older generation
    // must still win the global tail. A repeated inode must appear only once.
    let data = dir.path().join("data");
    fs::rename(data.join("activity.jsonl"), data.join("activity.jsonl.1")).unwrap();
    fs::hard_link(data.join("activity.jsonl.1"), data.join("activity.jsonl.2")).unwrap();
    let archived = serde_json::json!({
        "ts": "2099-01-01T00:00:07Z", "event": "artifact_delete", "ok": true,
    });
    fs::write(data.join("activity.jsonl.5"), format!("{archived}\n")).unwrap();
    let external = dir.path().join("outside.jsonl");
    fs::write(&external, format!("{archived}\n")).unwrap();
    std::os::unix::fs::symlink(&external, data.join("activity.jsonl.3")).unwrap();
    let entries = query("3");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0], receipt);
    assert_eq!(entries[1]["event"], "quarantine_purge");
    assert_eq!(entries[2], archived);

    // The emergency reader must still work after configuration breaks.
    fs::write(&config, "[invalid-toml").unwrap();
    assert_eq!(query("1"), [receipt]);
}

#[test]
fn emergency_history_counts_retried_records_once_before_applying_limits() {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let dir = tempfile::tempdir().unwrap();
    let target = fs::canonicalize(dir.path()).unwrap().join("removed-target");
    let config = dir.path().join("broken.toml");
    fs::write(&config, "[invalid-toml").unwrap();
    let primary = dir.path().join("sbh/emergency");
    let fallback = dir.path().join(".local/state/sbh/emergency");
    let older = serde_json::json!({
        "event": "emergency_deletion", "decision_id": "older-artifact",
        "attempt_id": "older-attempt", "timestamp": "2099-01-01T00:00:01Z",
        "path": target, "completed": true, "outcome": "completed",
    });
    let attempt = serde_json::json!({
        "event": "emergency_deletion_attempt", "decision_id": "ab1234567890",
        "attempt_id": "retried-attempt", "timestamp": "2099-01-01T00:00:03Z",
        "path": target, "completed": false, "outcome": "attempted",
    });
    let mut completed = attempt.clone();
    completed["event"] = serde_json::json!("emergency_deletion");
    completed["completed"] = serde_json::json!(true);
    completed["outcome"] = serde_json::json!("completed");
    for store in [&primary, &fallback] {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(store)
            .unwrap();
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(store.join("retry.jsonl"))
            .unwrap();
        if store == &primary {
            writeln!(file, "{older}").unwrap();
        }
        for record in [&attempt, &completed, &completed] {
            writeln!(file, "{record}").unwrap();
        }
    }
    let invoke = |arguments: &[&str]| {
        let output = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config)
            .arg("--json")
            .args(arguments)
            .env("XDG_STATE_HOME", dir.path())
            .env("HOME", dir.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        output
    };
    let log = invoke(&["log", "--type", "deletion", "--tail", "2"]);
    let records: Vec<serde_json::Value> = stdout(&log)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records, [older.clone(), completed.clone()]);

    for arguments in [
        vec!["explain", "--last", "3"],
        vec![
            "explain",
            "--path",
            target.to_str().unwrap(),
            "--limit",
            "3",
        ],
        vec!["explain", "--since", "1d", "--limit", "3"],
    ] {
        let output = invoke(&arguments);
        let history: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
        assert_eq!(history["count"], 3);
        let records: Vec<_> = history["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["receipt"].clone())
            .collect();
        assert_eq!(records, [completed.clone(), attempt.clone(), older.clone()]);
    }

    // A selected private directory and a copied/imported file use the same
    // bounded selection while the imported file retains append order.
    for path in [primary.clone(), primary.join("retry.jsonl")] {
        let output = invoke(&[
            "log",
            "--emergency-receipt",
            path.to_str().unwrap(),
            "--tail",
            "3",
        ]);
        let records: Vec<serde_json::Value> = stdout(&output)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records, [older.clone(), attempt.clone(), completed.clone()]);
    }
}
