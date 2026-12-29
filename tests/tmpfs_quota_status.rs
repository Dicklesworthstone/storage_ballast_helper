//! Per-user tmpfs quota pressure is visible without changing filesystem
//! capacity, reclaiming files, releasing ballast or creating daemon state.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

const TOTAL_BYTES: u64 = 100 * 1024 * 1024 * 1024;
const FREE_BYTES: u64 = 96 * 1024 * 1024 * 1024;
const BLOCK_LIMIT: u64 = 1000 * 1024;

#[derive(Debug, PartialEq, Eq)]
struct EntrySnapshot {
    identity: (u64, u64),
    mode: u32,
    links: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    bytes: Vec<u8>,
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, EntrySnapshot> {
    let mut entries = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            pending.extend(
                fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        }
        let bytes = if metadata.is_file() {
            assert!(
                metadata.len() <= 1024 * 1024,
                "status unexpectedly allocated a large file: {}",
                path.display()
            );
            fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        entries.insert(
            path.strip_prefix(root).unwrap().to_path_buf(),
            EntrySnapshot {
                identity: (metadata.dev(), metadata.ino()),
                mode: metadata.mode(),
                links: metadata.nlink(),
                size: metadata.len(),
                modified: (metadata.mtime(), metadata.mtime_nsec()),
                changed: (metadata.ctime(), metadata.ctime_nsec()),
                bytes,
            },
        );
    }
    entries
}

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    mount: PathBuf,
    config: PathBuf,
    home: PathBuf,
    data: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let mount = root.join("scratch-mount");
        let home = root.join("home");
        let data = root.join("data");
        let ballast = root.join("ballast");
        let target = mount.join("project/target");
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&ballast).unwrap();
        fs::write(target.join("debug/deps/keep.rlib"), vec![19; 8192]).unwrap();
        fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        fs::write(ballast.join("operator-reserve.bin"), b"keep this reserve").unwrap();

        // Keep every configured writable path inside the fixture. The data
        // directory deliberately does not exist: status must not create it.
        let quote = |path: &Path| serde_json::to_string(path).unwrap();
        let config = root.join("sbh.toml");
        fs::write(
            &config,
            format!(
                "[paths]\n\
                 ballast_dir = {}\n\
                 sqlite_db = {}\n\
                 jsonl_log = {}\n\
                 state_file = {}\n\
                 [scanner]\n\
                 root_paths = [{}]\n\
                 include_user_temp_dir = false\n\
                 rch_staging_bases = []\n\
                 min_file_age_minutes = 0\n\
                 parallelism = 1\n\
                 [notifications]\n\
                 enabled = false\n",
                quote(&ballast),
                quote(&data.join("activity.sqlite3")),
                quote(&data.join("activity.jsonl")),
                quote(&data.join("state.json")),
                quote(&mount),
            ),
        )
        .unwrap();
        Self {
            _temp: temp,
            root,
            mount,
            config,
            home,
            data,
        }
    }

    fn table(&self, fs_type: &str, options: &[&str], users: &[Value]) -> Value {
        let inodes = json!({
            "total": 1_000_000,
            "free": 990_000,
            "available": 990_000,
        });
        json!({
            "mounts": [
                {
                    // Shadow the host's mounts so machine pressure cannot
                    // influence this quota-only acceptance fixture.
                    "path": "/",
                    "fs_type": "ext4",
                    "total": TOTAL_BYTES,
                    "free": FREE_BYTES,
                    "inodes": inodes,
                    "options": ["rw"],
                },
                {
                    "path": self.mount,
                    "fs_type": fs_type,
                    "ram_backed": fs_type == "tmpfs",
                    "total": TOTAL_BYTES,
                    "free": FREE_BYTES,
                    "inodes": inodes,
                    "options": options,
                    "user_quotas": users,
                },
            ],
        })
    }

    fn status(&self, table: &Value, json_output: bool, test_mode: bool) -> String {
        let before = snapshot(&self.root);
        let mut command = Command::new(env!("CARGO_BIN_EXE_sbh"));
        command
            .arg("--config")
            .arg(&self.config)
            .arg("--no-color")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("config"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("SBH_OUTPUT_FORMAT", "human")
            .env("SBH_TEST_FS_STATS", serde_json::to_string(table).unwrap())
            .env_remove("SBH_TEST_MODE");
        if test_mode {
            command.env("SBH_TEST_MODE", "1");
        }
        if json_output {
            command.arg("--json");
        }
        let output = command.arg("status").output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "status failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(
            snapshot(&self.root),
            before,
            "status changed fixture files, directories, ballast or identity"
        );
        assert!(!self.data.exists(), "status created daemon state");
        String::from_utf8(output.stdout).unwrap()
    }

    fn status_json(&self, table: &Value) -> Value {
        let output = self.status(table, true, true);
        serde_json::from_str(&output)
            .unwrap_or_else(|error| panic!("invalid status JSON ({error}): {output}"))
    }
}

fn user(uid: u32, name: &str) -> Value {
    json!({
        "uid": uid,
        "user": name,
        "used_bytes": 0,
        "block_soft_limit_bytes": 0,
        "block_hard_limit_bytes": 0,
        "used_inodes": 0,
        "inode_soft_limit": 0,
        "inode_hard_limit": 0,
    })
}

fn mount_row<'a>(rows: &'a Value, path: &Path) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row["path"] == json!(path))
        .unwrap_or_else(|| panic!("missing mount {}: {rows}", path.display()))
}

fn user_row(mount: &Value, uid: u32) -> &Value {
    mount["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["uid"].as_u64() == Some(u64::from(uid)))
        .unwrap_or_else(|| panic!("missing uid {uid}: {mount}"))
}

fn assert_capacity_unchanged(mount: &Value, level: &str) {
    assert_eq!(mount["total"], TOTAL_BYTES, "{mount}");
    assert_eq!(mount["free"], FREE_BYTES, "{mount}");
    assert_eq!(mount["free_pct"], 96.0, "{mount}");
    assert_eq!(mount["level"], level, "{mount}");
}

#[test]
fn status_names_tmpfs_block_quota_pressure_without_changing_capacity_or_files() {
    let fixture = Fixture::new();
    for (option, used, level) in [
        ("usrquota", 970 * 1024, "red"),
        ("quota", BLOCK_LIMIT, "critical"),
    ] {
        let mut quota = user(1001, "quota-block-user");
        quota["used_bytes"] = json!(used);
        quota["block_hard_limit_bytes"] = json!(BLOCK_LIMIT);
        let table = fixture.table("tmpfs", &["rw", option], &[quota]);
        let status = fixture.status_json(&table);
        let pressure = &status["pressure"];
        assert_eq!(pressure["overall"], level, "{status}");

        let report = &pressure["tmpfs_quotas"];
        assert_eq!(report["status"], "known", "{status}");
        let quota_mount = mount_row(&report["mounts"], &fixture.mount);
        assert_eq!(quota_mount["pressured"], true, "{quota_mount}");
        assert_eq!(quota_mount["level"], level, "{quota_mount}");
        let quota_user = user_row(quota_mount, 1001);
        assert_eq!(quota_user["user"], "quota-block-user");
        assert_eq!(quota_user["used_bytes"], used);
        assert_eq!(quota_user["block_hard_limit_bytes"], BLOCK_LIMIT);
        assert_eq!(quota_user["block_limit_bytes"], BLOCK_LIMIT);
        assert_eq!(quota_user["pressured"], true);
        assert_eq!(quota_user["level"], level);
        let expected_pct = if level == "red" { 97.0 } else { 100.0 };
        assert!(
            (quota_user["block_used_pct"].as_f64().unwrap() - expected_pct).abs() < 1e-9,
            "{quota_user}"
        );

        let mount = mount_row(&pressure["mounts"], &fixture.mount);
        assert_capacity_unchanged(mount, level);
        assert_eq!(mount["quota_pressure"]["pressured"], true, "{mount}");
        assert_eq!(
            user_row(&mount["quota_pressure"], 1001)["user"],
            "quota-block-user"
        );

        let human = fixture.status(&table, false, true);
        assert!(human.contains("quota-block-user"), "{human}");
        assert!(human.contains(fixture.mount.to_str().unwrap()), "{human}");
        assert!(human.to_ascii_lowercase().contains("quota"), "{human}");
    }
}

/// hz3, 2026-12-28: `/dev/shm` stood at RED, no scan root was on it, and
/// `status` did not say that sbh would never clean there.
#[test]
fn status_says_when_no_scan_root_is_on_a_ram_disk_under_pressure() {
    let fixture = Fixture::new();
    let config = fs::read_to_string(&fixture.config).unwrap();
    let watch = |root: &Path| {
        let watched = config.replace(
            &format!("root_paths = [{:?}]", fixture.mount),
            &format!("root_paths = [{root:?}]"),
        );
        fs::write(&fixture.config, watched).unwrap();
    };
    let mut full = user(1003, "shm-user");
    full["used_bytes"] = json!(BLOCK_LIMIT);
    full["block_hard_limit_bytes"] = json!(BLOCK_LIMIT);
    for (root, used, unwatched) in [
        (&fixture.home, BLOCK_LIMIT, true),
        (&fixture.mount, BLOCK_LIMIT, false),
        // Nothing to say while it has room.
        (&fixture.home, 0, false),
    ] {
        watch(root);
        full["used_bytes"] = json!(used);
        let table = fixture.table("tmpfs", &["rw", "usrquota"], std::slice::from_ref(&full));
        let status = fixture.status_json(&table);
        let named = status["pressure"]["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|mount| mount["idle_reason"] == "no_root_path_on_device");
        assert_eq!(named, unwatched, "{root:?} {used}: {status}");
        let human = fixture.status(&table, false, true);
        let line = format!("sbh frees nothing on {}:", fixture.mount.display());
        assert_eq!(human.contains(&line), unwatched, "{root:?} {used}: {human}");
    }
}

#[test]
fn status_names_tmpfs_inode_quota_pressure_while_mount_inodes_remain_free() {
    let fixture = Fixture::new();
    let mut quota = user(1002, "quota-inode-user");
    quota["used_bytes"] = json!(1024);
    quota["used_inodes"] = json!(970);
    quota["inode_soft_limit"] = json!(1000);
    quota["inode_hard_limit"] = json!(2000);
    let table = fixture.table("tmpfs", &["rw", "usrquota"], &[quota]);
    let status = fixture.status_json(&table);
    let pressure = &status["pressure"];
    assert_eq!(pressure["overall"], "red", "{status}");
    let quota_mount = mount_row(&pressure["tmpfs_quotas"]["mounts"], &fixture.mount);
    let quota_user = user_row(quota_mount, 1002);
    assert_eq!(quota_user["user"], "quota-inode-user");
    assert_eq!(quota_user["used_inodes"], 970);
    assert_eq!(quota_user["inode_limit"], 1000);
    assert_eq!(quota_user["inode_used_pct"], 97.0);
    assert_eq!(quota_user["block_limit_bytes"].as_u64().unwrap_or(0), 0);
    assert!(quota_user["block_used_pct"].is_null(), "{quota_user}");
    assert_eq!(quota_user["pressured"], true, "{quota_user}");
    assert_capacity_unchanged(mount_row(&pressure["mounts"], &fixture.mount), "red");

    let human = fixture.status(&table, false, true);
    assert!(human.contains("quota-inode-user"), "{human}");
    assert!(human.to_ascii_lowercase().contains("inode"), "{human}");
}

#[test]
fn status_leaves_unlimited_and_inapplicable_quota_mounts_unchanged() {
    let fixture = Fixture::new();
    for (name, fs_type, options, used, limit) in [
        ("unlimited", "tmpfs", vec!["rw", "usrquota"], 512 * 1024, 0),
        (
            "below threshold",
            "tmpfs",
            vec!["rw", "usrquota"],
            970 * 1024 - 1,
            BLOCK_LIMIT,
        ),
        (
            "no quota option",
            "tmpfs",
            vec!["rw"],
            BLOCK_LIMIT,
            BLOCK_LIMIT,
        ),
        (
            "group quota only",
            "tmpfs",
            vec!["rw", "grpquota"],
            BLOCK_LIMIT,
            BLOCK_LIMIT,
        ),
        (
            "non tmpfs",
            "ext4",
            vec!["rw", "usrquota"],
            BLOCK_LIMIT,
            BLOCK_LIMIT,
        ),
    ] {
        let baseline = fixture.status_json(&fixture.table(fs_type, &options, &[]));
        let mut quota = user(1003, "quota-control-user");
        quota["used_bytes"] = json!(used);
        quota["block_hard_limit_bytes"] = json!(limit);
        // Usage by itself must not imply exhaustion when inode limits are zero.
        quota["used_inodes"] = json!(970);
        let status = fixture.status_json(&fixture.table(fs_type, &options, &[quota]));
        assert_eq!(status["pressure"]["overall"], "green", "{name}: {status}");
        assert_eq!(
            status["pressure"]["mounts"], baseline["pressure"]["mounts"],
            "{name}: ordinary mount reporting changed"
        );
        let report = &status["pressure"]["tmpfs_quotas"];
        assert_eq!(report["status"], "known", "{name}: {status}");
        let mounts = report["mounts"].as_array().unwrap();
        assert!(
            mounts.iter().all(|mount| mount["pressured"] != true),
            "{name}: {report}"
        );
        if fs_type != "tmpfs" || !options.contains(&"usrquota") {
            assert!(
                mounts
                    .iter()
                    .all(|mount| mount["path"] != json!(fixture.mount)),
                "{name}: {report}"
            );
        }
    }
}

#[test]
fn status_reports_failed_quota_read_without_inventing_pressure() {
    let fixture = Fixture::new();
    let mut table = fixture.table("tmpfs", &["rw", "usrquota"], &[]);
    let baseline = fixture.status_json(&table);
    table["mounts"][1]["quota_issues"] = json!(["quota read denied"]);
    let status = fixture.status_json(&table);
    let pressure = &status["pressure"];
    assert_eq!(pressure["overall"], "green", "{status}");
    assert_eq!(pressure["mounts"], baseline["pressure"]["mounts"]);
    let report = &pressure["tmpfs_quotas"];
    assert_eq!(report["status"], "partial", "{status}");
    assert!(report.to_string().contains("quota read denied"), "{report}");
    assert!(
        report["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|mount| mount["pressured"] != true),
        "{report}"
    );
}

#[test]
fn status_ignores_injected_quota_data_without_explicit_test_mode() {
    let fixture = Fixture::new();
    let mut quota = user(1004, "quota-injection-must-be-ignored");
    quota["used_bytes"] = json!(BLOCK_LIMIT);
    quota["block_hard_limit_bytes"] = json!(BLOCK_LIMIT);
    let table = fixture.table("tmpfs", &["rw", "usrquota"], &[quota]);
    let output = fixture.status(&table, true, false);
    let status: Value = serde_json::from_str(&output).unwrap();
    let pressure = &status["pressure"];
    assert!(
        !pressure
            .to_string()
            .contains("quota-injection-must-be-ignored"),
        "{pressure}"
    );
    if let Some(mounts) = pressure["tmpfs_quotas"]["mounts"].as_array() {
        assert!(
            mounts
                .iter()
                .all(|mount| mount["path"] != json!(fixture.mount)),
            "{pressure}"
        );
    }
}
