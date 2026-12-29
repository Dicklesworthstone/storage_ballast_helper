//! Explain-ledger verification (bd-rc-master-ajg1.3.6).
//!
//! A real daemon, run under the fs-stats overlay against a pressured fixture
//! mount, deletes a stale cargo target. Every `artifact_delete` it writes
//! must cite a decision id that `sbh explain` resolves at all four levels,
//! the selectors must agree with each other, the ledger schema and the
//! JSONL `decision` line are pinned, retention prunes by timestamp, and
//! `sbh emergency --yes` prints ids without writing a byte of ledger.

#![allow(missing_docs)]

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Value, json};
use storage_ballast_helper::logger::sqlite::SqliteLogger;

// ──────────────────── fixtures ────────────────────

/// A cargo target that classifies as Definite (`CACHEDIR.TAG` plus the
/// `debug/{deps,incremental,build,.fingerprint}` layout) with every mtime
/// set `age` in the past. Its birth time is now, so callers disable the
/// age floor (`min_file_age_minutes = 0`).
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
    let mtime = filetime::FileTime::from_system_time(SystemTime::now() - age);
    set_mtime_recursive(&target, mtime);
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

/// A scratch directory under a temp root. The fixtures' cargo targets have no
/// `Cargo.toml` beside them, so only temp placement makes them regenerable
/// output; under a `TMPDIR` outside every temp root (a build lane's own
/// `tmp`) the scanner rightly leaves them unscored and every why-not here
/// reads "part of an opaque tree" (bd-t73s).
fn scratch() -> tempfile::TempDir {
    let temp = std::env::temp_dir();
    let temp_root = ["/tmp", "/var/tmp", "/data/tmp", "/private/tmp"]
        .iter()
        .any(|root| temp.starts_with(root))
        || storage_ballast_helper::scanner::patterns::is_darwin_user_temp_path(&temp);
    let preferred = PathBuf::from("/data/tmp");
    if preferred.is_dir() {
        tempfile::tempdir_in(preferred).unwrap()
    } else if temp_root {
        tempfile::tempdir().unwrap()
    } else {
        // Canonical, as the injected mounts are: /tmp is /private/tmp on macOS.
        tempfile::tempdir_in(fs::canonicalize("/tmp").unwrap()).unwrap()
    }
}

/// `sbh --config <config> <args>`, captured. Stdout is a pipe here, which
/// the CLI treats as JSON unless told otherwise, so runs without `--json`
/// are pinned to human output. Its home is beside the config.
fn sbh(config: &Path, args: &[&str]) -> std::process::Output {
    let mut command = Command::new(common::sbh_bin_path());
    common::home_in(&mut command, config.parent().unwrap())
        .arg("--config")
        .arg(config)
        .args(args);
    if !args.contains(&"--json") {
        command.env("SBH_OUTPUT_FORMAT", "human");
    }
    command.output().expect("spawn sbh")
}

fn stdout_json(output: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .rev()
        .find(|line| line.trim_start().starts_with('{'))
        .unwrap_or_else(|| {
            panic!(
                "no JSON on stdout:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
    serde_json::from_str(line).expect("valid JSON line")
}

fn is_decision_id(id: &str) -> bool {
    id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

// ──────────────────── daemon runner ────────────────────

/// A daemon under the overlay: one pressured fixture mount (11% free of
/// 1 TB: Orange) holding the scan root, and a quiet read-only `/`.
struct Daemon {
    child: Child,
    config_path: PathBuf,
    data_dir: PathBuf,
    stderr_path: PathBuf,
}

impl Daemon {
    fn spawn(dir: &Path, root: &Path) -> Self {
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let config = format!(
            r#"[paths]
ballast_dir = "{ballast}"
jsonl_log = "{jsonl}"
sqlite_db = "{sqlite}"
state_file = "{state}"
[ballast]
file_count = 1
file_size_bytes = 1048576
[pressure]
poll_interval_ms = 500
[scanner]
include_user_temp_dir = false
rch_staging_bases = []
root_paths = ["{root}"]
min_file_age_minutes = 0
min_rescan_interval_secs = 5
max_depth = 6
parallelism = 2
[notifications]
enabled = false
"#,
            ballast = data_dir.join("ballast").display(),
            jsonl = data_dir.join("activity.jsonl").display(),
            sqlite = data_dir.join("activity.sqlite3").display(),
            state = data_dir.join("state.json").display(),
            root = root.display(),
        );
        let config_path = dir.join("config.toml");
        fs::write(&config_path, config).unwrap();
        let table = format!(
            r#"{{"mounts":[{{"path":"{}","fs_type":"ext4","total":1000000000000,"free":110000000000,"readonly":false,"series":[]}},{{"path":"/","fs_type":"ext4","total":1000000000000,"free":500000000000,"readonly":true,"series":[]}}]}}"#,
            dir.display()
        );
        let stderr_path = dir.join("daemon.stderr");
        let child = Command::new(common::sbh_bin_path())
            .arg("--config")
            .arg(&config_path)
            .arg("daemon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&stderr_path).unwrap())
            .env_remove("INVOCATION_ID")
            .env_remove("NOTIFY_SOCKET")
            .env("SBH_TEST_MODE", "1")
            .env_remove("XPC_SERVICE_NAME")
            .env("SBH_TEST_FS_STATS", table)
            .spawn()
            .expect("spawn sbh daemon");
        Self {
            child,
            config_path,
            data_dir,
            stderr_path,
        }
    }

    fn events(&self) -> Vec<Value> {
        fs::read_to_string(self.data_dir.join("activity.jsonl"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
    }

    fn events_of(&self, kind: &str) -> Vec<Value> {
        self.events()
            .into_iter()
            .filter(|event| event["event"].as_str() == Some(kind))
            .collect()
    }

    fn successful_deletes(&self) -> Vec<Value> {
        self.events_of("artifact_delete")
            .into_iter()
            .filter(|event| event["ok"] != Value::Bool(false))
            .collect()
    }

    fn stderr_tail(&self) -> String {
        let text = fs::read_to_string(&self.stderr_path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(25)..].join("\n")
    }

    fn signal(&self, sig: &str) {
        let _ = Command::new("kill")
            .arg(sig)
            .arg(self.child.id().to_string())
            .status();
    }

    /// Wait until the daemon has deleted something; a forced scan is
    /// requested once if the first passes did not reclaim.
    fn wait_for_a_deletion(&mut self, timeout: Duration) {
        let started = Instant::now();
        let mut nudged = false;
        loop {
            if let Some(status) = self.child.try_wait().expect("poll daemon") {
                panic!(
                    "daemon exited early ({status}); stderr tail:\n{}",
                    self.stderr_tail()
                );
            }
            if !self.successful_deletes().is_empty() {
                eprintln!(
                    "[explain_ledger] first deletion after {:?} (forced scan: {nudged})",
                    started.elapsed()
                );
                return;
            }
            assert!(
                started.elapsed() <= timeout,
                "no artifact_delete after {timeout:?}; events: {:?}; stderr tail:\n{}",
                self.events()
                    .iter()
                    .map(|e| e["event"].as_str().unwrap_or("?").to_string())
                    .collect::<Vec<_>>(),
                self.stderr_tail()
            );
            // Only once the daemon logged `daemon_start` (its signal handlers
            // are installed by then): SIGUSR1 before that is the default
            // action, which kills it. An IO-starved host (hz3) took >20 s.
            if !nudged
                && started.elapsed() > Duration::from_secs(20)
                && !self.events_of("daemon_start").is_empty()
            {
                self.signal("-USR1");
                nudged = true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn stop(mut self) {
        self.signal("-TERM");
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if self.child.try_wait().expect("poll daemon").is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ──────────────────── the ledger the daemon writes ────────────────────

/// `PRAGMA table_info(decision_log)`, one `name type notnull pk` per column.
/// Changing the schema is allowed; changing it silently is not.
const DECISION_LOG_SCHEMA: &[&str] = &[
    "id INTEGER 0 1",
    "decision_id TEXT 1 0",
    "timestamp TEXT 1 0",
    "path TEXT 1 0",
    "action TEXT 1 0",
    "effective_action TEXT 0 0",
    "policy_mode TEXT 1 0",
    "total_score REAL 1 0",
    "posterior_abandoned REAL 1 0",
    "expected_loss_keep REAL 1 0",
    "expected_loss_delete REAL 1 0",
    "vetoed INTEGER 1 0",
    "veto_reason TEXT 0 0",
    "record TEXT 1 0",
];

/// Top-level keys every JSONL `decision` line must carry.
const DECISION_LINE_KEYS: &[&str] = &[
    "decision_id",
    "details",
    "event",
    "path",
    "score",
    "severity",
    "size",
    "ts",
];

/// Keys the writer may additionally stamp on a line (run provenance); any
/// other extra key is a schema change and fails the pin.
const DECISION_LINE_OPTIONAL_KEYS: &[&str] = &["run_id", "schema_version"];

/// Keys every serialized `DecisionRecord` (the `details` payload, and what
/// level 3 returns) must carry.
const DECISION_RECORD_KEYS: &[&str] = &[
    "action",
    "age_secs",
    "classification",
    "decision_id",
    "expected_loss_delete",
    "expected_loss_keep",
    "factor_contributions",
    "factors",
    "id",
    "path",
    "policy_mode",
    "posterior_abandoned",
    "size_bytes",
    "timestamp",
    "total_score",
    "trace_id",
    "vetoed",
];

fn table_info(db: &Path) -> Vec<String> {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut stmt = conn.prepare("PRAGMA table_info(decision_log)").unwrap();
    stmt.query_map([], |row| {
        Ok(format!(
            "{} {} {} {}",
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(5)?
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

fn decision_log_ids(db: &Path) -> Vec<String> {
    let conn =
        rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut stmt = conn
        .prepare("SELECT decision_id FROM decision_log ORDER BY id")
        .unwrap();
    stmt.query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default()
}

fn ids_of(payload: &Value, key: &str) -> BTreeSet<String> {
    payload["decisions"]
        .as_array()
        .map(|decisions| decisions.iter().map(|d| d[key].to_string()).collect())
        .unwrap_or_default()
}

#[test]
#[allow(clippy::too_many_lines)]
fn daemon_deletions_resolve_through_explain_and_the_ledger_is_pinned() {
    if !common::sees_every_process() {
        return;
    }
    let dir = scratch();
    let root = dir.path().join("root");
    let stale = definite_target(
        &root.join("stale-proj"),
        Duration::from_hours(48),
        256 * 1024,
    );

    let mut daemon = Daemon::spawn(dir.path(), &root);
    daemon.wait_for_a_deletion(Duration::from_secs(90));
    let deletes = daemon.successful_deletes();
    let decisions = daemon.events_of("decision");
    let config = daemon.config_path.clone();
    let db = daemon.data_dir.join("activity.sqlite3");
    daemon.stop();

    assert!(
        deletes
            .iter()
            .any(|event| event["path"].as_str() == Some(&stale.to_string_lossy())),
        "the stale target is what got deleted: {deletes:?}"
    );
    assert!(!stale.exists(), "deleted target is gone from disk");

    // Every successful deletion cites a decision id that resolves at every
    // level, human and JSON, and matches a recorded decision for that path.
    let mut delete_ids = BTreeSet::new();
    for delete in &deletes {
        let id = delete["decision_id"]
            .as_str()
            .unwrap_or_else(|| panic!("artifact_delete without decision_id: {delete}"));
        assert!(is_decision_id(id), "malformed decision id {id}");
        delete_ids.insert(id.to_string());
        assert!(
            decisions
                .iter()
                .any(|d| d["decision_id"] == id && d["path"] == delete["path"]),
            "no JSONL decision {id} for {}",
            delete["path"]
        );

        let mut previous_key_count = 0;
        for level in ["0", "1", "2", "3"] {
            let json = sbh(
                &config,
                &["--json", "explain", "--id", id, "--level", level],
            );
            assert!(
                json.status.success(),
                "explain --id {id} --level {level} --json: {}",
                String::from_utf8_lossy(&json.stderr)
            );
            let payload = stdout_json(&json);
            assert_eq!(payload["source"], "sqlite", "the daemon's ledger is read");
            assert_eq!(payload["count"], 1);
            let decision = &payload["decisions"][0];
            assert_eq!(decision["id"], id);
            assert_eq!(decision["path"], delete["path"]);
            let key_count = keys(decision).len();
            assert!(
                key_count >= previous_key_count,
                "level {level} shows no less than the level below"
            );
            previous_key_count = key_count;

            let human = sbh(
                &config,
                &["--verbose", "explain", "--id", id, "--level", level],
            );
            assert!(human.status.success());
            let stdout = String::from_utf8_lossy(&human.stdout);
            assert!(
                stdout.contains(&format!("Decision {id}")),
                "level {level} names the id:\n{stdout}"
            );
            let stderr = String::from_utf8_lossy(&human.stderr);
            assert!(
                stderr.contains(&format!(
                    "[SBH-EXPLAIN] decision_id={id} level={level} source=sqlite"
                )),
                "verbose trace line at level {level}:\n{stderr}"
            );
        }
        let full = stdout_json(&sbh(
            &config,
            &["--json", "explain", "--id", id, "--level", "3"],
        ));
        let record_keys = keys(&full["decisions"][0]);
        for key in DECISION_RECORD_KEYS {
            assert!(record_keys.contains(*key), "level 3 record lacks {key}");
        }

        // --path returns only this path's decisions and includes this one.
        let by_path = stdout_json(&sbh(
            &config,
            &[
                "--json",
                "explain",
                "--path",
                delete["path"].as_str().unwrap(),
                "--limit",
                "100",
            ],
        ));
        let paths: BTreeSet<String> = ids_of(&by_path, "path");
        assert_eq!(paths.len(), 1, "one path only: {paths:?}");
        assert!(ids_of(&by_path, "id").contains(&json!(id).to_string()));
    }

    // --last and --since cover the same records once the limits are wide.
    let last = stdout_json(&sbh(
        &config,
        &["--json", "explain", "--last", "1000", "--level", "0"],
    ));
    let since = stdout_json(&sbh(
        &config,
        &[
            "--json", "explain", "--since", "1h", "--limit", "1000", "--level", "0",
        ],
    ));
    // Root also sees the host's own emergency receipts. They have no ledger
    // row, and may be older than the hour.
    let ledger_rows = |payload: &Value| {
        let mut rows = ids_of(payload, "decision_id");
        rows.remove("null");
        rows
    };
    let last_records = ledger_rows(&last);
    assert_eq!(
        last_records,
        ledger_rows(&since),
        "--last and --since disagree"
    );
    assert_eq!(
        last_records.len(),
        decision_log_ids(&db).len(),
        "--last 1000 returns every ledger row"
    );
    for id in &delete_ids {
        assert!(
            ids_of(&last, "id").contains(&json!(id).to_string()),
            "--last omits deletion decision {id}"
        );
    }

    // Schema and JSONL line pinned.
    assert_eq!(
        table_info(&db),
        DECISION_LOG_SCHEMA,
        "decision_log schema changed"
    );
    let line = &decisions[0];
    let line_keys = keys(line);
    for key in DECISION_LINE_KEYS {
        assert!(
            line_keys.contains(*key),
            "JSONL decision line lost {key}: {line}"
        );
    }
    let unexpected: Vec<&String> = line_keys
        .iter()
        .filter(|key| {
            !DECISION_LINE_KEYS.contains(&key.as_str())
                && !DECISION_LINE_OPTIONAL_KEYS.contains(&key.as_str())
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "JSONL decision line grew unknown keys {unexpected:?}: {line}"
    );
    let details: Value = serde_json::from_str(line["details"].as_str().unwrap()).unwrap();
    assert_eq!(
        details["id"], line["decision_id"],
        "details carry the same id"
    );
    for key in DECISION_RECORD_KEYS {
        assert!(keys(&details).contains(*key), "JSONL details lack {key}");
    }

    // Retention: rows older than 30 days go, younger ones stay, and explain
    // no longer resolves the pruned id.
    let before = decision_log_ids(&db).len();
    let conn = rusqlite::Connection::open(&db).unwrap();
    let old = (chrono::Utc::now() - chrono::Duration::days(31))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let young = (chrono::Utc::now() - chrono::Duration::days(29))
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    for (id, timestamp) in [("aaaaaaaaaaa1", &old), ("aaaaaaaaaaa2", &young)] {
        conn.execute(
            "INSERT INTO decision_log (decision_id, timestamp, path, action, effective_action, policy_mode, \
             total_score, posterior_abandoned, expected_loss_keep, expected_loss_delete, vetoed, veto_reason, record) \
             SELECT ?1, ?2, path, action, effective_action, policy_mode, total_score, posterior_abandoned, \
             expected_loss_keep, expected_loss_delete, vetoed, veto_reason, record FROM decision_log ORDER BY id LIMIT 1",
            rusqlite::params![id, timestamp],
        )
        .unwrap();
    }
    drop(conn);
    assert!(
        sbh(&config, &["explain", "--id", "aaaaaaaaaaa1"])
            .status
            .success(),
        "the aged row resolves before pruning"
    );
    let pruned = SqliteLogger::open(&db)
        .unwrap()
        .prune_decision_log(30)
        .unwrap();
    assert_eq!(pruned, 1, "exactly the 31-day-old row is pruned");
    let after = decision_log_ids(&db);
    assert_eq!(after.len(), before + 1);
    assert!(!after.contains(&"aaaaaaaaaaa1".to_string()));
    assert!(after.contains(&"aaaaaaaaaaa2".to_string()));
    let gone = sbh(&config, &["--json", "explain", "--id", "aaaaaaaaaaa1"]);
    assert!(!gone.status.success(), "pruned id no longer resolves");
    assert_eq!(stdout_json(&gone)["error"], "no_matching_decision");
}

// ──────────────────── emergency: zero writes, ids on stdout ────────────────────

/// Byte size and mtime of every file under `dir` (recursively), for a
/// before/after comparison.
fn tree_fingerprint(dir: &Path) -> Vec<(PathBuf, u64, SystemTime)> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(tree_fingerprint(&path));
            } else if let Ok(metadata) = fs::metadata(&path) {
                out.push((path, metadata.len(), metadata.modified().unwrap()));
            }
        }
    }
    out.sort();
    out
}

fn provision_emergency_ballast(pool: &Path) -> Vec<PathBuf> {
    use storage_ballast_helper::ballast::manager::BallastManager;
    use storage_ballast_helper::core::config::BallastConfig;

    let mut manager = BallastManager::new(
        pool.to_owned(),
        BallastConfig {
            file_count: 3,
            file_size_bytes: 12_288,
            ..BallastConfig::default()
        },
    )
    .unwrap();
    manager.set_provision_floor(0.0);
    let report = manager.provision(None).unwrap();
    assert_eq!(report.files_created, 3, "{report:?}");
    assert!(report.errors.is_empty(), "{report:?}");
    (1..=3)
        .map(|index| pool.join(format!("SBH_BALLAST_FILE_{index:05}.dat")))
        .collect()
}

fn emergency_ballast_command(
    root: &Path,
    pool: &Path,
    config: &Path,
    home: &Path,
    receipts: &Path,
    free: u64,
) -> Command {
    let table = json!({
        "mounts": [{
            "path": fs::canonicalize(root).unwrap(),
            "fs_type": "ext4",
            "total": 1_000_000,
            "free": free,
        }],
    });
    let mut command = Command::new(common::sbh_bin_path());
    command
        .args(["--json", "--config"])
        .arg(config)
        .arg("emergency")
        .arg(root)
        .args(["--yes", "--target-free", "10", "--ballast-dir"])
        .arg(pool)
        .arg("--receipt-dir")
        .arg(receipts)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("SBH_TEST_MODE", "1")
        .env("SBH_TEST_FS_STATS", table.to_string());
    command
}

#[test]
fn emergency_ballast_keeps_recovered_filesystems_untouched_without_configuration() {
    let tmp = scratch();
    let home = tmp.path().join("home");
    let data = home.join(".local/share/sbh");
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("activity.sqlite3"), b"ledger sentinel").unwrap();
    fs::write(data.join("activity.jsonl"), b"log sentinel").unwrap();
    // A directory cannot be read as a config file even by a root test runner.
    let config = tmp.path().join("unreadable-config.toml");
    fs::create_dir(&config).unwrap();
    let root = tmp.path().join("recovery");
    let target = definite_target(&root.join("project"), Duration::from_hours(48), 8192);
    let pool = tmp.path().join("reserve");
    let slots = provision_emergency_ballast(&pool);
    let receipts = tmp.path().join("receipts");
    let before = tree_fingerprint(tmp.path());

    let output = emergency_ballast_command(&root, &pool, &config, &home, &receipts, 900_000)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let payload = stdout_json(&output);
    assert_eq!(payload["exit_code"], 0);
    assert_eq!(payload["scanned_directories"], 0);
    assert_eq!(payload["items_deleted"], 0);
    assert_eq!(payload["ballast_release"]["files_released"], 0);
    assert_eq!(payload["recovery_goals"][0]["targets_met"], true);
    assert_eq!(payload["receipt_coverage"]["records_synced"], 0);
    assert_eq!(payload["receipt_coverage"]["records_unconfirmed"], 0);
    assert!(target.is_dir());
    assert!(slots.iter().all(|path| path.is_file()));
    assert!(!receipts.exists());
    assert_eq!(tree_fingerprint(tmp.path()), before);
    assert!(!home.join(".config").exists());
    assert!(!home.join(".local/state").exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn emergency_ballast_reports_partial_recovery_and_readable_receipts_without_configuration() {
    let tmp = scratch();
    let home = tmp.path().join("home");
    let data = home.join(".local/share/sbh");
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("activity.sqlite3"), b"ledger sentinel").unwrap();
    fs::write(data.join("activity.jsonl"), b"log sentinel").unwrap();
    let untouched_home = tree_fingerprint(&home);
    let config = tmp.path().join("unreadable-config.toml");
    fs::create_dir(&config).unwrap();
    let root = tmp.path().join("recovery");
    fs::create_dir(&root).unwrap();
    let pool = tmp.path().join("reserve");
    let slots = provision_emergency_ballast(&pool);
    let receipts = tmp.path().join("receipts");

    // Constant observed pressure cannot be satisfied by estimated reserve bytes.
    let output = emergency_ballast_command(&root, &pool, &config, &home, &receipts, 50_000)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(4),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let payload = stdout_json(&output);
    assert_eq!(payload["exit_code"], 4);
    assert_eq!(payload["items_deleted"], 0);
    assert_eq!(payload["candidates_count"], 0);
    assert_eq!(payload["bytes_freed"], 0);
    assert_eq!(payload["ballast_release"]["files_released"], 3);
    assert_eq!(payload["ballast_release"]["bytes_freed"], 36_864);
    assert_eq!(
        payload["ballast_release"]["bytes_basis"],
        "allocated_estimate"
    );
    assert_eq!(payload["total_reclaimed_bytes_estimate"], 36_864);
    assert_eq!(payload["recovery_goals"][0]["targets_met"], false);
    assert_eq!(payload["recovery_goals"][0]["available_bytes"], 50_000);
    assert_eq!(payload["receipt_coverage"]["records_synced"], 3);
    assert_eq!(payload["receipt_coverage"]["records_unconfirmed"], 0);
    let released = payload["ballast_release"]["pools"][0]["released"]
        .as_array()
        .unwrap();
    assert_eq!(released.len(), 3);
    assert!(slots.iter().all(|path| !path.exists()));
    assert!(pool.join(".lock").is_file());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);

    let log = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(&config)
        .args(["log", "--type", "deletion", "--emergency-receipt"])
        .arg(&receipts)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        log.status.success(),
        "{}",
        String::from_utf8_lossy(&log.stderr)
    );
    let records: Vec<Value> = String::from_utf8(log.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 3);
    for record in &records {
        assert_eq!(record["event"], "emergency_ballast_release");
        assert_eq!(record["completed"], true);
        assert_eq!(record["kind"], "Ballast");
        assert_eq!(record["estimated_bytes"], 12_288);
        assert_eq!(record["bytes_basis"], "allocated_estimate");
        assert!(record["reclaimed_bytes"].is_null());
        assert!(record["score"].is_null());
        let id = record["decision_id"].as_str().unwrap();
        assert!(is_decision_id(id));
        assert!(released.iter().any(|entry| entry["decision_id"] == id));
        let explain = Command::new(common::sbh_bin_path())
            .args(["--json", "--config"])
            .arg(&config)
            .args(["explain", "--id", id, "--emergency-receipt"])
            .arg(&receipts)
            .env("HOME", &home)
            .output()
            .unwrap();
        assert!(
            explain.status.success(),
            "{}",
            String::from_utf8_lossy(&explain.stderr)
        );
        assert_eq!(&stdout_json(&explain)["receipt"], record);
    }

    if common::quarantine_above_is_closed(&root) {
        return;
    }
    let recorded = tree_fingerprint(&receipts);
    let retry = emergency_ballast_command(&root, &pool, &config, &home, &receipts, 50_000)
        .output()
        .unwrap();
    assert_eq!(
        retry.status.code(),
        Some(1),
        "{}\n{}",
        String::from_utf8_lossy(&retry.stdout),
        String::from_utf8_lossy(&retry.stderr)
    );
    let retry_payload = stdout_json(&retry);
    assert_eq!(retry_payload["exit_code"], 1);
    assert_eq!(retry_payload["ballast_release"]["files_released"], 0);
    assert_eq!(retry_payload["items_deleted"], 0);
    assert_eq!(retry_payload["receipt_coverage"]["records_synced"], 0);
    assert_eq!(tree_fingerprint(&receipts), recorded);
    assert_eq!(tree_fingerprint(&home), untouched_home);
    assert!(!home.join(".config").exists());
    assert!(!home.join(".local/state").exists());
}

#[test]
fn emergency_discovery_limit_reports_partial_without_deleting_an_uninspected_cache() {
    let tmp = scratch();
    let root = tmp.path().join("recovery");
    let enclosing = root.join("cache");
    let cache = |path: &Path| {
        fs::create_dir_all(path).unwrap();
        fs::write(
            path.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        fs::write(path.join("artifact.bin"), b"regenerable cache data").unwrap();
    };
    cache(&enclosing);
    for index in 0..64 {
        // Parallel traversal may emit a leaf first. Only the enclosing cache
        // is tagged; an independently completed branch is not reclaimable.
        let branch = enclosing.join(format!("branch-{index:03}"));
        fs::create_dir(&branch).unwrap();
        fs::write(branch.join("payload.bin"), b"ordinary retained data").unwrap();
    }
    let hidden = enclosing.join("branch-063/hidden");
    fs::create_dir(&hidden).unwrap();
    let marker = hidden.join(".sbh-protect");
    fs::write(&marker, b"keep this subtree").unwrap();
    // Bounded discovery measures a tagged cache as one opaque unit, so
    // ordinary peers give it more than its one-entry budget to observe.
    for index in 0..4 {
        let peer = root.join(format!("peer-{index}"));
        fs::create_dir(&peer).unwrap();
        fs::write(peer.join("notes.txt"), b"ordinary retained data").unwrap();
    }
    set_mtime_recursive(
        &enclosing,
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_hours(48)),
    );
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    let config = tmp.path().join("unreadable-config.toml");
    fs::create_dir(&config).unwrap();
    let receipts = tmp.path().join("receipts");
    let before = tree_fingerprint(tmp.path());
    let table = json!({
        "mounts": [{
            "path": fs::canonicalize(&root).unwrap(),
            "fs_type": "ext4",
            "total": 1_000_000,
            "free": 50_000,
        }],
    });

    // Whether discovery retains the enclosing cache or an ordinary branch,
    // its single observation cannot authorize removal of the uninspected tree.
    // The target is deliberately not required: interruption alone must fail.
    let output = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(&config)
        .arg("emergency")
        .arg(&root)
        .args([
            "--yes",
            "--target-free",
            "10",
            "--min-age",
            "0",
            "--max-scan-entries",
            "1",
            "--receipt-dir",
        ])
        .arg(&receipts)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("SBH_TEST_MODE", "1")
        .env("SBH_TEST_FS_STATS", table.to_string())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(4),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let payload = stdout_json(&output);
    assert_eq!(payload["exit_code"], 4);
    assert_eq!(payload["scanned_directories"], 1);
    assert_eq!(payload["discovery_budget"]["limit_reached"], true);
    assert_eq!(payload["discovery_budget"]["stop_reason"], "entry_limit");
    assert_eq!(payload["recovery_goals"][0]["required"], false);
    assert_eq!(payload["recovery_goals"][0]["targets_met"], false);
    assert_eq!(payload["items_deleted"], 0);
    assert_eq!(payload["receipt_coverage"]["records_synced"], 0);
    assert!(enclosing.is_dir());
    assert_eq!(fs::read(marker).unwrap(), b"keep this subtree");
    assert_eq!(tree_fingerprint(tmp.path()), before);
    assert!(!receipts.exists());
}

#[test]
fn explain_emergency_receipt_accepts_legacy_quarantine_ids_without_configuration() {
    let tmp = scratch();
    let receipt = tmp.path().join("emergency.jsonl");
    fs::write(
        &receipt,
        b"{\"event\":\"emergency_quarantine_deletion\",\"decision_id\":\"Legacy-Entry_1\"}\n",
    )
    .unwrap();
    let bad_config = tmp.path().join("bad.toml");
    fs::write(&bad_config, "[").unwrap();
    let output = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(bad_config)
        .args(["explain", "--id", "Legacy-Entry_1", "--emergency-receipt"])
        .arg(receipt)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        stdout_json(&output)["receipt"]["decision_id"],
        "Legacy-Entry_1"
    );
}

#[test]
fn imported_receipt_queries_recover_after_damage_and_ignore_unterminated_outcomes() {
    let tmp = scratch();
    let receipt = tmp.path().join("copied.jsonl");
    let id = "012345abcdef";
    let attempt = json!({
        "event": "emergency_deletion_attempt", "attempt_id": "a", "decision_id": id,
        "completed": false, "outcome": "attempted", "timestamp": "2026-11-30T03:00:00Z",
    });
    let completion = json!({
        "event": "emergency_deletion", "decision_id": id, "timestamp": "2026-11-30T02:00:00Z",
    });
    let torn = json!({
        "event": "emergency_deletion", "decision_id": id, "timestamp": "2026-11-30T04:00:00Z",
    });
    // A transferred or disk-full receipt may have damage between intact
    // frames and a syntactically valid final JSON value with no terminating newline.
    let damaged = "x".repeat(1024 * 1024 + 8);
    fs::write(
        &receipt,
        format!("{damaged}\n{attempt}\n{completion}\n{torn}"),
    )
    .unwrap();
    let run = |args: &[&str]| {
        let result = Command::new(common::sbh_bin_path())
            .arg("--json")
            .args(args)
            .arg("--emergency-receipt")
            .arg(&receipt)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        result
    };
    let log = run(&["log", "--type", "deletion"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&log.stdout).unwrap(),
        completion
    );
    let explanation = run(&["explain", "--id", "012345ABCDEF"]);
    assert_eq!(stdout_json(&explanation)["receipt"], attempt);
}

#[test]
fn log_receipt_directory_preserves_audit_phases_without_false_deletion_credit() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = scratch();
    let directory = tmp.path().join("receipts");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let config = tmp.path().join("broken.toml");
    fs::write(&config, "[").unwrap();
    let phases = [
        ("emergency_deletion_attempt", "attempted", false),
        ("emergency_quarantine_deletion_failed", "incomplete", false),
        ("emergency_deletion_cancelled", "cancelled", false),
        ("emergency_quarantine_deletion", "completed", true),
    ];
    let records: Vec<Value> = phases
        .into_iter()
        .enumerate()
        .map(|(index, (event, outcome, completed))| {
            let mut record = json!({
                "event": event,
                "decision_id": format!("audit-{index}"),
                "attempt_id": format!("attempt-{index}"),
                "timestamp": format!("2026-11-30T00:00:{index:02}Z"),
                "path": "/tmp/removed-target",
                "outcome": outcome,
                "completed": completed,
                "reclaimed_bytes": null,
            });
            if outcome != "attempted" {
                record["ok"] = json!(completed);
            }
            record
        })
        .collect();
    let path = directory.join("audit.jsonl");
    // The chronological tail must not depend on append order.
    let lines = records.iter().rev().fold(String::new(), |mut out, record| {
        let _ = writeln!(out, "{record}");
        out
    });
    fs::write(&path, lines).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let query = |extra: &[&str]| -> Vec<Value> {
        let output = Command::new(common::sbh_bin_path())
            .args(["--json", "--config"])
            .arg(&config)
            .args(["log", "--emergency-receipt"])
            .arg(&directory)
            .args(extra)
            .env("HOME", tmp.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };
    assert_eq!(query(&[]), records);
    assert_eq!(query(&["--type", "deletion"]), vec![records[3].clone()]);
    assert_eq!(
        query(&["--type", "emergency_deletion_attempt"]),
        vec![records[0].clone()]
    );
    assert_eq!(query(&["--tail", "2"]), records[2..].to_vec());
    assert!(
        !tmp.path()
            .join(".local/share/sbh/activity.sqlite3")
            .exists()
    );
}

#[test]
fn log_reads_a_private_receipt_directory_across_runs_without_configuration() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = scratch();
    let dir = tmp.path().join("receipts");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let bad_config = tmp.path().join("broken.toml");
    fs::write(&bad_config, "[").unwrap();

    // The latest two completions are in separate files, out of filename order.
    for (name, id, second, event) in [
        ("z.jsonl", "old", 1, "emergency_quarantine_deletion"),
        ("c.jsonl", "mid", 2, "emergency_quarantine_deletion"),
        ("a.jsonl", "new", 3, "emergency_deletion"),
        ("public.jsonl", "ignore", 4, "emergency_deletion"),
    ] {
        let path = dir.join(name);
        let record = json!({
            "event": event, "decision_id": id,
            "timestamp": format!("2026-11-29T00:00:0{second}Z"),
        });
        fs::write(&path, format!("{record}\n")).unwrap();
        let mode = if id == "ignore" { 0o644 } else { 0o600 };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }
    symlink(dir.join("a.jsonl"), dir.join("extra.jsonl")).unwrap();
    let run = |path: &Path, args: &[&str]| {
        Command::new(common::sbh_bin_path())
            .args(["--json", "--config"])
            .arg(&bad_config)
            .args(["log", "--emergency-receipt"])
            .arg(path)
            .args(args)
            .output()
            .unwrap()
    };
    let ids = |output: std::process::Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["decision_id"].clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(run(&dir, &["--tail", "2"])),
        [json!("mid"), json!("new")]
    );
    assert_eq!(
        ids(run(&dir, &["--type", "quarantine", "--tail", "1"])),
        [json!("mid")]
    );
    assert!(ids(run(&dir, &["--tail", "0"])).is_empty());
    assert!(!run(&dir, &["--follow"]).status.success());

    let alias = tmp.path().join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(!run(&alias.join("."), &[]).status.success());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!run(&dir, &[]).status.success());
}

#[test]
fn explain_discovers_default_receipts_without_config_or_a_ledger() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = scratch();
    let state = tmp.path().join("state");
    let dir = state.join("sbh/emergency");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let id = "Legacy-Case_1";
    for (name, timestamp) in [
        ("older.jsonl", "2026-11-29T23:00:00Z"),
        ("newer.jsonl", "2026-11-29T21:30:00-05:00"),
    ] {
        let path = dir.join(name);
        let record = json!({
            "event": "emergency_quarantine_deletion", "decision_id": id,
            "timestamp": timestamp, "path": "/tmp/build",
        });
        fs::write(&path, format!("{record}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bad_config = tmp.path().join("bad.toml");
    fs::write(&bad_config, "[").unwrap();
    let explain = |id: &str| {
        Command::new(common::sbh_bin_path())
            .args(["--json", "--config"])
            .arg(&bad_config)
            .args(["explain", "--id", id])
            .env("XDG_STATE_HOME", &state)
            .env("HOME", tmp.path())
            .output()
            .unwrap()
    };
    let result = explain(id);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let response: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(response["source"], "emergency_receipt");
    assert_eq!(
        response["receipt"]["timestamp"],
        "2026-11-29T21:30:00-05:00"
    );
    assert!(!explain("legacy-case_1").status.success());
}

#[test]
fn explain_uses_the_latest_private_audit_record_across_runs() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = scratch();
    let dir = tmp.path().join("target-local-store");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let broken = tmp.path().join("bad.toml");
    fs::write(&broken, "[").unwrap();
    let id = "012345abcdef";
    let write = |name: &str, record: &Value, mode: u32| {
        let path = dir.join(name);
        fs::write(&path, format!("{record}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let earlier = json!({
        "event": "emergency_deletion", "decision_id": id,
        "timestamp": "2026-11-29T23:59:59Z",
    });
    write("z.jsonl", &earlier, 0o600);
    let attempted = json!({
        "event": "emergency_deletion_attempt", "decision_id": id, "attempt_id": "next",
        "outcome": "attempted", "completed": false, "timestamp": "2026-11-29T20:00:00-05:00",
    });
    write("a.jsonl", &attempted, 0o600);
    let mut newer_public = earlier;
    newer_public["timestamp"] = json!("2026-12-01T12:00:00Z");
    write("public.jsonl", &newer_public, 0o644);

    let query = |store: &Path| {
        Command::new(common::sbh_bin_path())
            .args(["--json", "--config"])
            .arg(&broken)
            .args(["explain", "--id", "012345ABCDEF", "--emergency-receipt"])
            .arg(store)
            .output()
            .unwrap()
    };
    let result = query(&dir);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(stdout_json(&result)["receipt"], attempted);
    let failed = json!({
        "event": "emergency_deletion_failed", "decision_id": id, "attempt_id": "next",
        "outcome": "incomplete", "completed": false, "timestamp": "2026-11-30T01:00:01Z",
    });
    write("b.jsonl", &failed, 0o600);
    let result = query(&dir);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(stdout_json(&result)["receipt"], failed);

    let alias = tmp.path().join("alias");
    symlink(&dir, &alias).unwrap();
    assert!(!query(&alias).status.success());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!query(&dir).status.success());
}

#[test]
fn explain_resolves_each_emergency_outcome_after_clock_rollback_or_equal_timestamps() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = scratch();
    let broken = tmp.path().join("bad.toml");
    fs::write(&broken, "[").unwrap();
    let id = "012345abcdef";
    let attempted = json!({
        "event": "emergency_deletion_attempt", "decision_id": id,
        "attempt_id": "one-removal", "outcome": "attempted", "completed": false,
        "timestamp": "2026-12-01T12:00:00Z",
    });
    for (suffix, outcome) in [
        ("", "completed"),
        ("", "legacy"),
        ("_failed", "incomplete"),
        ("_cancelled", "cancelled"),
    ] {
        for (clock, timestamp) in [
            ("rollback", "2026-12-01T11:59:00Z"),
            ("equal", "2026-12-01T12:00:00Z"),
        ] {
            let mut terminal = json!({
                "event": format!("emergency_deletion{suffix}"), "decision_id": id,
                "attempt_id": "one-removal", "outcome": outcome,
                "completed": suffix.is_empty(), "ok": suffix.is_empty(),
                "timestamp": timestamp,
            });
            if outcome == "legacy" {
                terminal.as_object_mut().unwrap().remove("outcome");
            }
            for terminal_first in [false, true] {
                let root = tmp
                    .path()
                    .join(format!("{outcome}-{clock}-{terminal_first}"));
                let state = root.join("state");
                let dir = state.join("sbh/emergency");
                fs::create_dir_all(&dir).unwrap();
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
                let records = if terminal_first {
                    [&terminal, &attempted]
                } else {
                    [&attempted, &terminal]
                };
                // Failover can put the outcome in a different file. Exercise
                // both placements and both append orders for imported copies.
                for (index, record) in records.iter().enumerate() {
                    let path = dir.join(format!("{index}.jsonl"));
                    fs::write(&path, format!("{record}\n")).unwrap();
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
                }
                let imported = root.join("imported.jsonl");
                fs::write(&imported, format!("{}\n{}\n", records[0], records[1])).unwrap();
                for location in [Some(dir.as_path()), Some(imported.as_path()), None] {
                    let mut command = Command::new(common::sbh_bin_path());
                    command
                        .args(["--json", "--config"])
                        .arg(&broken)
                        .args(["explain", "--id", "012345ABCDEF"])
                        .env("XDG_STATE_HOME", &state)
                        .env("HOME", &root);
                    if let Some(path) = location {
                        command.arg("--emergency-receipt").arg(path);
                    }
                    let result = command.output().unwrap();
                    assert!(
                        result.status.success(),
                        "{}",
                        String::from_utf8_lossy(&result.stderr)
                    );
                    assert_eq!(
                        stdout_json(&result)["receipt"],
                        terminal,
                        "{outcome}, {clock}, terminal_first={terminal_first}, location={location:?}",
                    );
                }
            }
        }
    }
}

#[test]
fn explain_keeps_distinct_retries_separate_when_resolving_terminal_receipts() {
    let tmp = scratch();
    let broken = tmp.path().join("bad.toml");
    fs::write(&broken, "[").unwrap();
    let id = "012345abcdef";
    let old_completion = json!({
        "event": "emergency_deletion", "decision_id": id, "attempt_id": "older",
        "outcome": "completed", "completed": true, "ok": true,
        "timestamp": "2026-12-01T12:00:00Z",
    });
    let new_attempt = json!({
        "event": "emergency_deletion_attempt", "decision_id": id, "attempt_id": "newer",
        "outcome": "attempted", "completed": false,
        "invocation": {"pid": 42},
        "timestamp": "2026-12-01T12:02:00Z",
    });
    let new_failure = json!({
        "event": "emergency_deletion_failed", "decision_id": id, "attempt_id": "newer",
        "outcome": "incomplete", "completed": false, "ok": false,
        "invocation": {"pid": 42},
        "timestamp": "2026-12-01T12:01:00Z",
    });
    let unrelated = json!({
        "event": "emergency_deletion", "decision_id": "fedcba543210", "attempt_id": "newer",
        "outcome": "completed", "completed": true, "ok": true,
        "timestamp": "2026-12-01T12:03:00Z",
    });
    let wrong_family = json!({
        "event": "emergency_quarantine_deletion", "decision_id": id, "attempt_id": "newer",
        "outcome": "completed", "completed": true, "ok": true,
        "invocation": {"pid": 42},
        "timestamp": "2026-12-01T12:01:30Z",
    });
    let wrong_invocation = json!({
        "event": "emergency_deletion", "decision_id": id, "attempt_id": "newer",
        "outcome": "completed", "completed": true, "ok": true,
        "invocation": {"pid": 43},
        "timestamp": "2026-12-01T12:01:30Z",
    });
    let malformed_attempt = json!({
        "event": "emergency_deletion_attempt", "decision_id": id, "attempt_id": "newer",
        "completed": false, "invocation": {"pid": 42},
        "timestamp": "2026-12-01T12:04:00Z",
    });
    for failed in [false, true] {
        for reversed in [false, true] {
            let mut records = vec![
                &old_completion,
                &new_attempt,
                &unrelated,
                &wrong_family,
                &wrong_invocation,
                &malformed_attempt,
            ];
            if failed {
                records.push(&new_failure);
            }
            if reversed {
                records.reverse();
            }
            let path = tmp.path().join(format!("{failed}-{reversed}.jsonl"));
            let mut contents = String::new();
            for record in records {
                writeln!(contents, "{record}").unwrap();
            }
            fs::write(&path, contents).unwrap();
            let result = Command::new(common::sbh_bin_path())
                .args(["--json", "--config"])
                .arg(&broken)
                .args(["explain", "--id", id, "--emergency-receipt"])
                .arg(path)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let expected = if failed { &new_failure } else { &new_attempt };
            assert_eq!(
                &stdout_json(&result)["receipt"],
                expected,
                "failed={failed}, reversed={reversed}",
            );
        }
    }
}

#[test]
fn explain_retains_incomplete_emergency_evidence_without_counting_a_deletion() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = scratch();
    let state = tmp.path().join("state");
    let dir = state.join("sbh/emergency");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("interrupted.jsonl");
    let timestamp = chrono::Utc::now().to_rfc3339();
    let attempted = json!({
        "event": "emergency_deletion_attempt",
        "decision_id": "interrupted-operation",
        "attempt_id": "attempt-without-terminal-record",
        "timestamp": timestamp,
        "path": "/tmp/interrupted-target",
        "outcome": "attempted",
        "completed": false,
        "reclaimed_bytes": null,
    });
    let failed = json!({
        "event": "emergency_quarantine_deletion_failed",
        "decision_id": "partially-removed-operation",
        "attempt_id": "partial-attempt",
        "timestamp": timestamp,
        "path": "/tmp/partial-target",
        "outcome": "incomplete",
        "completed": false,
        "reclaimed_bytes": null,
        "error": "fixture: permission denied after a child unlink",
    });
    fs::write(&path, format!("{attempted}\n{failed}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let config = tmp.path().join("broken.toml");
    fs::write(&config, "[").unwrap();

    for expected in [&attempted, &failed] {
        let id = expected["decision_id"].as_str().unwrap();
        for imported in [false, true] {
            let mut command = Command::new(common::sbh_bin_path());
            command
                .args(["--json", "--config"])
                .arg(&config)
                .args(["explain", "--id", id])
                .env("XDG_STATE_HOME", &state)
                .env("HOME", tmp.path());
            if imported {
                command.arg("--emergency-receipt").arg(&path);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(&stdout_json(&output)["receipt"], expected);
        }
    }

    let deletions = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(&config)
        .args(["log", "--type", "deletion", "--emergency-receipt"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        deletions.status.success(),
        "{}",
        String::from_utf8_lossy(&deletions.stderr)
    );
    assert!(
        deletions.stdout.is_empty(),
        "incomplete work is not a completed deletion"
    );
    let audit = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(&config)
        .args(["log", "--emergency-receipt"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(audit.status.success());
    let records: Vec<Value> = String::from_utf8(audit.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records, vec![attempted, failed]);
    assert!(
        !tmp.path()
            .join(".local/share/sbh/activity.sqlite3")
            .exists()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn emergency_prints_decision_ids_and_writes_no_ledger() {
    // bd-1ouz: a non-root macOS user cannot see other users' processes, so
    // emergency refuses every candidate and says how to reclaim instead.
    let hidden = common::other_users_hidden();
    if !hidden && !common::sees_every_process() {
        return;
    }
    let dir = scratch();
    let state = dir.path().join("state");
    let receipts = state.join("sbh/emergency");
    let home = dir.path().join("home");
    let data = home.join(".local").join("share").join("sbh");
    fs::create_dir_all(&data).unwrap();
    // A pre-existing ledger and activity log that emergency must not touch.
    fs::write(data.join("activity.sqlite3"), b"not even a database").unwrap();
    fs::write(data.join("activity.jsonl"), b"{\"event\":\"sentinel\"}\n").unwrap();
    let untouched = tree_fingerprint(&home);

    // JSON: every candidate carries a resolvable-looking id and the target
    // is actually removed (100% target-free never stops early).
    let root_json = dir.path().join("root-json");
    let target = definite_target(&root_json.join("proj"), Duration::from_hours(48), 64 * 1024);
    // Emergency reports canonical paths (macOS temp dirs live under the
    // /var -> /private/var link), and the target is gone afterwards.
    let canonical_target = fs::canonicalize(&target).unwrap();
    let mut command = Command::new(common::sbh_bin_path());
    command
        .args(["--json", "emergency"])
        .arg(&root_json)
        .args([
            "--yes",
            "--force",
            "--target-free",
            "100",
            "--min-age",
            "0",
            "--receipt-dir",
        ])
        .arg(&receipts)
        .env("HOME", &home)
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CONFIG_HOME");
    let output = command.output().expect("spawn sbh emergency");
    assert!(
        output.status.success(),
        "emergency --yes --json: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload = stdout_json(&output);
    assert_eq!(payload["command"], "emergency");
    if hidden {
        assert!(
            payload["candidates"].as_array().is_none_or(Vec::is_empty),
            "every candidate is refused: {payload}"
        );
        assert!(target.exists(), "emergency deleted nothing");
        assert!(!receipts.exists(), "no completion opens a receipt");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("sudo sbh emergency"), "{stderr}");
        assert_eq!(
            tree_fingerprint(&home),
            untouched,
            "emergency wrote into the user's data dir"
        );
        return;
    }
    let candidates = payload["candidates"].as_array().expect("candidates array");
    assert!(
        !candidates.is_empty(),
        "the stale target is a candidate: {payload}"
    );
    for candidate in candidates {
        let id = candidate["decision_id"].as_str().expect("decision_id");
        assert!(is_decision_id(id), "malformed id {id} in {candidate}");
    }
    assert!(
        candidates
            .iter()
            .any(|c| c["path"].as_str() == Some(&canonical_target.to_string_lossy())),
        "the target is listed: {payload}"
    );
    assert_eq!(
        payload["items_deleted"].as_u64().unwrap_or(0),
        u64::try_from(candidates.len()).unwrap()
    );
    assert!(!target.exists(), "emergency deleted the target");

    let receipt = fs::read_dir(&receipts)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let log = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(data.join("activity.sqlite3")) // intentionally malformed as TOML
        .args(["log", "--emergency-receipt"])
        .arg(&receipt)
        .output()
        .unwrap();
    assert!(
        log.status.success(),
        "{}",
        String::from_utf8_lossy(&log.stderr)
    );
    let events: Vec<Value> = String::from_utf8(log.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2 * candidates.len());
    for pair in events.as_chunks::<2>().0 {
        assert_eq!(pair[0]["event"], "emergency_deletion_attempt");
        assert_eq!(pair[0]["outcome"], "attempted");
        assert_eq!(pair[0]["completed"], false);
        assert_eq!(pair[0]["attempt_id"], pair[1]["attempt_id"]);
        assert_eq!(pair[0]["decision_id"], pair[1]["decision_id"]);
        assert_eq!(pair[1]["event"], "emergency_deletion");
        assert_eq!(pair[1]["completed"], true);
    }
    let event = events
        .iter()
        .find(|e| {
            e["path"].as_str() == canonical_target.to_str() && e["event"] == "emergency_deletion"
        })
        .unwrap();
    assert_eq!(event["event"], "emergency_deletion");
    assert!(event["mtime"].is_string() && event["score"].is_number());
    assert!(event["invocation"]["pid"].is_number());
    let explain = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(data.join("activity.sqlite3"))
        .args(["explain", "--emergency-receipt"])
        .arg(&receipt)
        .args(["--id", event["decision_id"].as_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        explain.status.success(),
        "{}",
        String::from_utf8_lossy(&explain.stderr)
    );
    assert_eq!(&stdout_json(&explain)["receipt"], event);

    let discovered = Command::new(common::sbh_bin_path())
        .args(["--json", "--config"])
        .arg(data.join("activity.sqlite3"))
        .args(["explain", "--id", event["decision_id"].as_str().unwrap()])
        .env("XDG_STATE_HOME", &state)
        .env("HOME", &home)
        .output()
        .unwrap();
    assert!(
        discovered.status.success(),
        "{}",
        String::from_utf8_lossy(&discovered.stderr)
    );
    assert_eq!(
        &serde_json::from_slice::<Value>(&discovered.stdout).unwrap()["receipt"],
        event
    );

    // Human: the plan names each candidate's id.
    let root_human = dir.path().join("root-human");
    definite_target(
        &root_human.join("proj"),
        Duration::from_hours(48),
        64 * 1024,
    );
    let mut command = Command::new(common::sbh_bin_path());
    command
        .arg("emergency")
        .arg(&root_human)
        .args([
            "--yes",
            "--force",
            "--target-free",
            "100",
            "--min-age",
            "0",
            "--receipt-dir",
        ])
        .arg(&receipts)
        .env("SBH_OUTPUT_FORMAT", "human")
        .env("HOME", &home)
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CONFIG_HOME");
    let output = command.output().expect("spawn sbh emergency");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let id_lines: Vec<&str> = stdout
        .lines()
        .filter(|line| line.contains(", id "))
        .collect();
    assert!(!id_lines.is_empty(), "candidate lines carry ids:\n{stdout}");
    for line in id_lines {
        let id = line.rsplit(", id ").next().unwrap().trim_end_matches(')');
        assert!(is_decision_id(id), "malformed id in line {line:?}");
    }

    // Zero writes: nothing under HOME changed or appeared.
    assert_eq!(
        tree_fingerprint(&home),
        untouched,
        "emergency wrote into the user's data dir"
    );
    assert!(
        !home.join(".config").exists(),
        "emergency must not create a config dir"
    );
}

// ──────────────────── explain --why-not / --replay ────────────────────

/// A config whose ledger lives under `dir` and whose age floor is off, so a
/// fixture born now can be scored on its merits. `extra` is appended raw.
fn explain_config(dir: &Path, extra: &str) -> PathBuf {
    let data = dir.join("data");
    fs::create_dir_all(&data).unwrap();
    let config = format!(
        r#"[paths]
ballast_dir = "{ballast}"
jsonl_log = "{jsonl}"
sqlite_db = "{sqlite}"
state_file = "{state}"
[scanner]
include_user_temp_dir = false
rch_staging_bases = []
min_file_age_minutes = 0
[notifications]
enabled = false
{extra}"#,
        ballast = data.join("ballast").display(),
        jsonl = data.join("activity.jsonl").display(),
        sqlite = data.join("activity.sqlite3").display(),
        state = data.join("state.json").display(),
    );
    let path = dir.join("config.toml");
    fs::write(&path, config).unwrap();
    path
}

fn write_emergency_history(state: &Path, name: &str, rows: &[Value]) {
    use std::os::unix::fs::PermissionsExt;

    let dir = state.join("sbh/emergency");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join(name);
    let lines = rows.iter().fold(String::new(), |mut out, row| {
        let _ = writeln!(out, "{row}");
        out
    });
    fs::write(&path, lines).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn history_command(config: &Path, state: &Path, home: &Path) -> Command {
    let mut command = Command::new(common::sbh_bin_path());
    command
        .args(["--json", "--config"])
        .arg(config)
        .arg("explain")
        .env("XDG_STATE_HOME", state)
        .env("HOME", home);
    command
}

fn history_response(output: &std::process::Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // A history query emits one complete response, including when config is
    // broken. A preceding error object would make this parse fail.
    serde_json::from_slice(&output.stdout).unwrap()
}

fn history_decision(
    id: &str,
    timestamp: &str,
    path: &Path,
) -> storage_ballast_helper::scanner::decision_record::DecisionRecord {
    serde_json::from_value(json!({
        "id": id, "decision_id": 1, "trace_id": "history-fixture",
        "timestamp": timestamp, "policy_mode": "live", "path": path,
        "age_secs": 100, "size_bytes": 4096,
        "classification": {"pattern_name": "target", "category": "RustTarget", "combined_confidence": 1.0},
        "factors": {"location": 1, "name": 1, "age": 1, "size": 1, "structure": 1, "pressure_multiplier": 1},
        "factor_contributions": [], "total_score": 1, "posterior_abandoned": 1,
        "expected_loss_keep": 1, "expected_loss_delete": 0, "calibration_score": 1,
        "fallback_active": false, "vetoed": false, "action": "delete", "summary": "fixture",
    })).unwrap()
}

#[test]
fn explain_history_selects_receipts_without_config_sqlite_or_existing_artifacts() {
    let tmp = scratch();
    let state = tmp.path().join("state");
    let project = tmp.path().join("project");
    fs::create_dir(&project).unwrap();
    let target = project.join("target");
    let config = tmp.path().join("broken.toml");
    fs::write(&config, "[").unwrap();
    let now = chrono::Utc::now();
    let newest = json!({
        "event": "emergency_deletion_attempt", "decision_id": "interrupted",
        "attempt_id": "unfinished", "timestamp": (now - chrono::Duration::minutes(5)).to_rfc3339(),
        "path": target, "outcome": "attempted", "completed": false, "reclaimed_bytes": null,
    });
    let middle = json!({
        "event": "emergency_quarantine_deletion_failed", "decision_id": "partial",
        "attempt_id": "partial-attempt",
        "timestamp": (now - chrono::Duration::minutes(30))
            .with_timezone(&chrono::FixedOffset::west_opt(5 * 3600).unwrap()).to_rfc3339(),
        "path": project.join("other"), "outcome": "incomplete", "completed": false,
        "reclaimed_bytes": null, "error": "permission denied after unlink",
    });
    let oldest = json!({
        "event": "emergency_deletion", "decision_id": "completed",
        "timestamp": (now - chrono::Duration::hours(2)).to_rfc3339(), "path": target,
    });
    // The newest event is first in its file, and another generation contains
    // an older local clock that is a newer instant than the final line.
    write_emergency_history(&state, "one.jsonl", &[newest.clone(), oldest]);
    write_emergency_history(&state, "two.jsonl", std::slice::from_ref(&middle));
    let before = tree_fingerprint(tmp.path());

    for args in [["--last", "2"], ["--since", "1h"]] {
        let output = history_command(&config, &state, tmp.path())
            .args(args)
            .output()
            .unwrap();
        let response = history_response(&output);
        assert_eq!(response["source"], "emergency_receipt");
        assert_eq!(response["count"], 2);
        assert_eq!(response["decisions"][0]["receipt"], newest);
        assert_eq!(response["decisions"][1]["receipt"], middle);
    }
    let output = history_command(&config, &state, tmp.path())
        .current_dir(&project)
        .args(["--path", "target", "--limit", "1"])
        .output()
        .unwrap();
    let response = history_response(&output);
    assert_eq!(response["count"], 1);
    assert_eq!(response["decisions"][0]["receipt"], newest);
    assert_eq!(
        response["decisions"][0]["receipt"]["reclaimed_bytes"],
        Value::Null
    );
    assert!(!target.exists());
    assert_eq!(tree_fingerprint(tmp.path()), before, "history is read-only");
}

#[test]
fn explain_history_matches_authoritative_non_utf8_receipt_paths() {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let tmp = scratch();
    let state = tmp.path().join("state");
    let config = tmp.path().join("broken.toml");
    fs::write(&config, "[").unwrap();
    let target = tmp.path().join(OsString::from_vec(b"target-\xff".to_vec()));
    let display = target.to_string_lossy().to_string();
    let timestamp = chrono::Utc::now().to_rfc3339();
    let exact = json!({
        "event": "emergency_deletion_attempt", "decision_id": "raw-path",
        "attempt_id": "raw-attempt", "timestamp": timestamp,
        "path": display, "path_bytes": target.as_os_str().as_bytes(),
        "completed": false, "outcome": "attempted",
    });
    let mut malformed = exact.clone();
    malformed["decision_id"] = json!("malformed-bytes");
    malformed["path_bytes"] = json!([256]);
    let utf8 = json!({
        "event": "emergency_deletion", "decision_id": "display-only",
        "timestamp": timestamp, "path": display,
    });
    write_emergency_history(
        &state,
        "paths.jsonl",
        &[exact.clone(), malformed, utf8.clone()],
    );
    let raw = history_command(&config, &state, tmp.path())
        .arg("--path")
        .arg(&target)
        .output()
        .unwrap();
    let raw = history_response(&raw);
    assert_eq!(raw["count"], 1);
    assert_eq!(raw["decisions"][0]["receipt"], exact);
    let text = history_command(&config, &state, tmp.path())
        .args(["--path", &display])
        .output()
        .unwrap();
    let text = history_response(&text);
    assert_eq!(text["count"], 1);
    assert_eq!(text["decisions"][0]["receipt"], utf8);
    assert!(!target.exists());
}

#[test]
#[allow(clippy::too_many_lines)]
fn explain_history_merges_chronologically_and_preserves_ledger_evidence() {
    use storage_ballast_helper::logger::dual::ActivityEvent;
    use storage_ballast_helper::scanner::quarantine::RecoveryState;
    use storage_ballast_helper::scanner::regret::{DecisionOutcome, Outcome};

    for sqlite in [false, true] {
        let tmp = scratch();
        let state = tmp.path().join("state");
        let config = explain_config(tmp.path(), "");
        let data = tmp.path().join("data");
        let target = tmp.path().join("target");
        let newest = history_decision("aaaaaaaaaaaa", "2099-01-01T07:00:00Z", &target);
        let middle = history_decision("cccccccccccc", "2099-01-01T05:00:00Z", &target);
        let oldest = history_decision("eeeeeeeeeeee", "2000-01-01T00:00:00Z", &target);
        if sqlite {
            let db = SqliteLogger::open(&data.join("activity.sqlite3")).unwrap();
            // A delayed old append must not evict the newest decision before
            // it can be merged with the other source's newest audit records.
            for record in [&newest, &middle, &oldest] {
                db.log_decision(record).unwrap();
            }
            db.mark_decision_restored(&newest.id, RecoveryState::PurgeStarted)
                .unwrap();
            db.log_outcome(&DecisionOutcome {
                decision_id: newest.id.clone(),
                path: target.clone(),
                category: "RustTarget".into(),
                certainty: "definite".into(),
                outcome: Outcome::Unknown,
                observed_at: 1_800_000_000,
                after_secs: 30,
                detail: "fixture observation remained uncertain".into(),
            })
            .unwrap();
            let plan = json!({
                "level": "red", "target_bytes": 4096, "planned_bytes": 4096,
                "risk_budget": 1, "risk_used": 0.1,
                "chosen": [{"path": target, "decision_id": newest.id, "rank": 1,
                    "bytes": 4096, "posterior": 0.99, "expected_loss": 0.1, "value": 40960}],
                "skipped_for_budget": [], "top_n_risk": 0.1, "top_n_bytes": 4096, "target_met": true,
            });
            db.log_activity_event(&ActivityEvent::Info {
                message: format!("planner fixture json={plan}"),
            })
            .unwrap();
        } else {
            let line = |record| json!({"event": "decision", "details": serde_json::to_string(record).unwrap()});
            // Rotation filenames and append order are deliberately opposite
            // to decision chronology, and malformed rows remain skippable.
            fs::write(
                data.join("activity.jsonl.5"),
                format!("{}\n", line(&newest)),
            )
            .unwrap();
            fs::write(
                data.join("activity.jsonl"),
                format!("{{broken}}\n{}\n{}\n", line(&middle), line(&oldest)),
            )
            .unwrap();
        }
        let attempt = json!({
            "event": "emergency_deletion_attempt", "decision_id": "bbbbbbbbbbbb",
            "attempt_id": "pending", "timestamp": "2099-01-01T01:00:00-05:00",
            "path": target, "outcome": "attempted", "completed": false, "reclaimed_bytes": null,
        });
        let partial = json!({
            "event": "emergency_quarantine_deletion_failed", "decision_id": "dddddddddddd",
            "attempt_id": "partial", "timestamp": "2099-01-01T08:00:00+04:00",
            "path": tmp.path().join("other"), "outcome": "incomplete", "completed": false,
        });
        write_emergency_history(&state, "run.jsonl", &[attempt.clone(), partial]);
        let query = |args: &[&str]| {
            let output = history_command(&config, &state, tmp.path())
                .args(["--level", "3"])
                .args(args)
                .output()
                .unwrap();
            history_response(&output)
        };
        let last = query(&["--last", "2"]);
        assert_eq!(last["source"], "mixed");
        assert_eq!(
            last["count"], 2,
            "the limit applies after merging both sources"
        );
        assert_eq!(last["decisions"][0]["id"], newest.id);
        assert_eq!(last["decisions"][1]["receipt"], attempt);
        let decision = &last["decisions"][0];
        assert_eq!(decision["source"], if sqlite { "sqlite" } else { "jsonl" });
        assert_eq!(decision["trace_id"], "history-fixture");
        assert_eq!(decision["calibration_score"], 1.0);
        assert!(decision["factors"].is_object());
        if sqlite {
            assert_eq!(
                decision["recovery"]["completeness"],
                json!(RecoveryState::PurgeStarted)
            );
            assert_eq!(decision["outcomes"][0]["outcome"], "unknown");
            assert_eq!(decision["plans"].as_array().unwrap().len(), 1);
        }
        let since = query(&["--since", "1h", "--limit", "10"]);
        let ids: Vec<_> = since["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            [
                "aaaaaaaaaaaa",
                "bbbbbbbbbbbb",
                "cccccccccccc",
                "dddddddddddd"
            ]
        );
        let by_path = query(&["--path", target.to_str().unwrap(), "--limit", "3"]);
        let ids: Vec<_> = by_path["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["aaaaaaaaaaaa", "bbbbbbbbbbbb", "cccccccccccc"]);

        if sqlite {
            // The shared renderer must preserve the existing ID explanation
            // and its scored/recovery evidence as well as mixed history.
            let by_id = query(&["--id", &newest.id]);
            assert_eq!(by_id["decisions"][0]["outcomes"], decision["outcomes"]);
            assert_eq!(by_id["decisions"][0]["recovery"], decision["recovery"]);
            let human = Command::new(common::sbh_bin_path())
                .arg("--config")
                .arg(&config)
                .args(["explain", "--last", "2"])
                .env("SBH_OUTPUT_FORMAT", "human")
                .env("XDG_STATE_HOME", &state)
                .env("HOME", tmp.path())
                .output()
                .unwrap();
            assert!(human.status.success());
            let text = String::from_utf8(human.stdout).unwrap();
            assert!(text.contains("Recovery (latest for this decision ID)"));
            assert!(text.contains("Outcome: unknown"));
            assert!(text.contains("Plan:"));
            assert!(text.contains("emergency_deletion_attempt"));
        } else {
            assert!(!data.join("activity.sqlite3").exists());
            let mut appended = newest.clone();
            appended.timestamp = "2001-01-01T00:00:00Z".into();
            appended.summary = "latest appended revision".into();
            let path = data.join("activity.jsonl");
            let previous = fs::read_to_string(&path).unwrap();
            let line =
                json!({"event": "decision", "details": serde_json::to_string(&appended).unwrap()});
            fs::write(path, format!("{previous}{line}\n")).unwrap();
            let by_id = query(&["--id", &newest.id]);
            assert_eq!(by_id["records_with_id"], 2);
            assert_eq!(by_id["decisions"][0]["summary"], "latest appended revision");
        }
        assert!(!target.exists());
    }
}

#[test]
fn explain_queries_rotated_decisions_after_an_oversized_row_without_sqlite() {
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let data = dir.path().join("data");
    let id = "ab1234567890";
    let decision = |size| {
        let record = json!({
            "id": id, "decision_id": 1, "trace_id": "test",
            "timestamp": "2099-01-01T00:00:00.000Z", "policy_mode": "live",
            "path": "/tmp/archived-build", "age_secs": 100, "size_bytes": size,
            "classification": {"pattern_name": "target", "category": "RustTarget", "combined_confidence": 1.0},
            "factors": {"location": 1, "name": 1, "age": 1, "size": 1, "structure": 1, "pressure_multiplier": 1},
            "factor_contributions": [], "total_score": 1, "posterior_abandoned": 1,
            "expected_loss_keep": 1, "expected_loss_delete": 0, "calibration_score": 1,
            "fallback_active": false, "vetoed": false, "action": "delete", "summary": "fixture",
        });
        json!({"event": "decision", "details": record.to_string()}).to_string()
    };
    fs::write(data.join("activity.jsonl.5"), decision(10)).unwrap();
    fs::write(
        data.join("activity.jsonl.1"),
        format!("{}\n{}\n", "x".repeat(1024 * 1024 + 1), decision(20)),
    )
    .unwrap();
    let query = |selector: &[&str]| {
        let mut args = vec!["--json", "explain", "--level", "3"];
        args.extend_from_slice(selector);
        let output = sbh(&config, &args);
        assert!(output.status.success(), "{output:?}");
        stdout_json(&output)
    };
    let by_id = query(&["--id", id]);
    assert_eq!(by_id["source"], "jsonl");
    assert_eq!(by_id["records_with_id"], 2);
    assert_eq!(by_id["decisions"][0]["size_bytes"], 20);
    let by_path = query(&["--path", "/tmp/archived-build", "--limit", "1"]);
    assert_eq!(by_path["count"], 1);
    assert_eq!(by_path["decisions"][0]["size_bytes"], 20);
    let last = query(&["--last", "2"]);
    assert_eq!(last["decisions"][1]["size_bytes"], 10);
    assert!(!data.join("activity.sqlite3").exists());
}

#[cfg(unix)]
#[test]
fn explain_path_finds_decisions_recorded_through_a_linked_directory() {
    // The ledger keeps the spelling of the scanner's configured root. On
    // macOS /tmp and /var are links into /private, so a query resolved to
    // its physical path alone found nothing recorded under /tmp.
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let data = dir.path().join("data");
    // Build from the physical scratch path, so the link below is the only
    // second spelling (a macOS scratch dir is itself beneath /var).
    let base = dir.path().canonicalize().unwrap();
    let physical = base.join("physical");
    fs::create_dir(&physical).unwrap();
    let linked = base.join("linked");
    std::os::unix::fs::symlink(&physical, &linked).unwrap();
    let decision = |path: &Path, size: u64| {
        let record = json!({
            "id": format!("ab{size:010}"), "decision_id": size, "trace_id": "test",
            "timestamp": format!("2099-01-01T00:00:{size:02}.000Z"), "policy_mode": "live",
            "path": path, "age_secs": 100, "size_bytes": size,
            "classification": {"pattern_name": "target", "category": "RustTarget", "combined_confidence": 1.0},
            "factors": {"location": 1, "name": 1, "age": 1, "size": 1, "structure": 1, "pressure_multiplier": 1},
            "factor_contributions": [], "total_score": 1, "posterior_abandoned": 1,
            "expected_loss_keep": 1, "expected_loss_delete": 0, "calibration_score": 1,
            "fallback_active": false, "vetoed": false, "action": "delete", "summary": "fixture",
        });
        json!({"event": "decision", "details": record.to_string()}).to_string()
    };
    let through_link = linked.join("build");
    fs::write(
        data.join("activity.jsonl"),
        format!(
            "{}\n{}\n",
            decision(&through_link, 1),
            decision(&physical.join("build"), 2)
        ),
    )
    .unwrap();
    for query in [&through_link, &physical.join("build")] {
        let output = sbh(
            &config,
            &[
                "--json",
                "explain",
                "--path",
                query.to_str().unwrap(),
                "--limit",
                "5",
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let report = stdout_json(&output);
        let sizes: Vec<_> = report["decisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|decision| decision["size_bytes"].as_u64().unwrap())
            .collect();
        // Both spellings name one directory; a query by the physical path
        // has no link spelling to add and finds only its own record.
        if query == &through_link {
            assert_eq!(sizes, vec![2, 1], "{report}");
        } else {
            assert_eq!(sizes, vec![2], "{report}");
        }
    }
}

fn why_not(config: &Path, path: &Path, counterfactual: bool) -> Value {
    let mut args = vec!["--json", "explain", "--why-not", path.to_str().unwrap()];
    if counterfactual {
        args.push("--counterfactual");
    }
    let output = sbh(config, &args);
    assert!(
        output.status.success(),
        "explain --why-not {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    stdout_json(&output)
}

/// hz4 2026-12-22: `sbh scan /data/tmp` called 75 GiB in directories holding
/// a `.sbh-protect` reclaimable and pointed at `sbh clean`, which refused
/// every one of them. Only `scan --explain` looked for the marker.
#[test]
fn scan_does_not_offer_what_clean_will_refuse() {
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let root = dir.path().join("root");
    let targets = ["free-proj", "marked-proj", "nested-proj"]
        .map(|project| definite_target(&root.join(project), Duration::from_hours(48), 256 * 1024));
    // Linux keeps a directory's birth time, so these count as new there, and
    // so does a freshly marked one anywhere. New targets still score 0.6.
    let offered = || {
        let root = root.to_str().unwrap();
        let output = sbh(&config, &["--json", "scan", root, "--min-score", "0.5"]);
        let report = stdout_json(&output);
        let mut paths: Vec<PathBuf> = report["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|candidate| candidate["path"].as_str().unwrap().into())
            .collect();
        paths.sort();
        paths
    };
    assert_eq!(offered(), targets);

    fs::write(targets[1].join(".sbh-protect"), "").unwrap();
    fs::write(targets[2].join("debug/deps/.sbh-protect"), "").unwrap();
    assert_eq!(offered(), targets[..1]);
}

/// rch puts `<job>.rch-alias` links beside the build directories in
/// `/data/tmp` and leaves them there when the directory goes. One such link
/// made `explain --why-not` fail for everything in the same parent.
#[test]
fn why_not_scores_a_directory_with_links_beside_it() {
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let project = dir.path().join("root").join("linked-proj");
    let target = definite_target(&project, Duration::from_hours(48), 256 * 1024);
    let link = |to: &Path, name: &str| {
        std::os::unix::fs::symlink(to, project.join(name)).unwrap();
    };
    link(&project.join("gone"), "gone.rch-alias");
    link(&project.join("loop"), "loop");
    link(&target, "target.rch-alias");

    let report = why_not(&config, &target, false);
    assert!(report["scanner_note"].is_null(), "{report}");
    assert_eq!(report["excluded"], false, "{report}");
    assert_eq!(report["trace"]["category"], "RustTarget", "{report}");
}

/// `scan --catalog` named folders that `explain --why-not` called "unknown"
/// and vetoed, because only the preview knew the catalog.
#[test]
fn why_not_answers_for_a_catalog_folder_as_the_preview_does() {
    // The preview reads every cache of the disk, and no others are on this one.
    #[cfg(target_os = "linux")]
    let dir = tempfile::tempdir_in("/dev/shm").unwrap();
    #[cfg(not(target_os = "linux"))]
    let dir = scratch();
    let cache = dir.path().join("home/.cache/some-tool");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("notes.txt"), b"x").unwrap();
    let elsewhere = dir.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let config = explain_config(dir.path(), "");
    let text = fs::read_to_string(&config).unwrap();
    let watch = |root: &Path| {
        let watched = format!("[scanner]\nroot_paths = [\"{}\"]", root.display());
        fs::write(&config, text.replace("[scanner]", &watched)).unwrap();
    };
    let answer = "catalog rule catalog-user-cache-entry keeps it: min idle not reached";

    // No scan root on this disk: the catalog decides there, if the daemon
    // measures the disk, and none runs here.
    watch(&dir.path().join("absent"));
    let report = why_not(&config, &cache, false);
    let catalog = report["catalog"].as_str().unwrap();
    assert!(
        catalog.starts_with(answer) && catalog.contains("unknown here"),
        "{report}"
    );
    assert_eq!(report["verdict"], catalog, "{report}");
    let report = why_not(&config, &elsewhere, false);
    assert!(report["catalog"].is_null(), "{report}");
    #[cfg(target_os = "linux")]
    {
        let disk = dir.path().to_str().unwrap();
        let output = sbh(&config, &["--json", "scan", "--catalog", disk]);
        let preview: Value = serde_json::from_slice(&output.stdout).unwrap();
        let rows = preview["roots"].as_array().unwrap();
        let row = rows
            .iter()
            .find(|row| row["path"] == cache.to_str().unwrap())
            .unwrap_or_else(|| panic!("{preview}"));
        let same = format!(
            "catalog rule {} keeps it: {}",
            row["rule"].as_str().unwrap(),
            row["kept_because"].as_str().unwrap()
        );
        assert_eq!(same, answer);
        assert!(catalog.ends_with(preview["scans"].as_str().unwrap()));
    }

    // A scan root on it keeps catalog cleanup away, and scoring decides.
    watch(&elsewhere);
    let report = why_not(&config, &cache, false);
    let catalog = report["catalog"].as_str().unwrap();
    assert!(
        catalog.starts_with(answer) && catalog.contains("not run here"),
        "{report}"
    );
    // The preflight would only say that the score keeps it, not why. Who cannot
    // see every process gets that reason first.
    let verdict = report["verdict"].as_str().unwrap();
    let named = if report["open_file_scan_complete"] == true {
        verdict.starts_with("score ") && verdict.contains("below scoring.min_score")
    } else {
        let incomplete = [
            "sweep incomplete",
            "did not cover every visible process",
            // macOS
            "other-user processes not visible",
        ];
        verdict.starts_with("vetoed by scoring: ")
            && incomplete.iter().any(|reason| verdict.contains(reason))
    };
    assert!(named, "{report}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn why_not_names_the_first_rail_for_each_fixture_class() {
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let root = dir.path().join("root");

    // A marker inside the directory protects it before anything is scored.
    let protected = definite_target(&root.join("protected-proj"), Duration::from_hours(48), 4096);
    fs::write(protected.join(".sbh-protect"), b"keep\n").unwrap();
    let report = why_not(&config, &protected, false);
    // The walker refuses to enter the marked tree ("not visited: protected
    // by ..."); a scored path would say "protected: ...". Either way the
    // verdict is the marker's reason, never a score.
    let protection = report["protection"].as_str().expect("protection reason");
    let verdict = report["verdict"].as_str().unwrap();
    assert!(
        protection.contains(".sbh-protect") && verdict.ends_with(protection),
        "{report}"
    );

    // A source tree is refused by scoring or by the preflight, never scored
    // as reclaimable.
    let source = root.join("src-proj");
    fs::create_dir_all(source.join("src")).unwrap();
    fs::write(source.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    fs::write(source.join("src").join("main.rs"), "fn main() {}\n").unwrap();
    let report = why_not(&config, &source, true);
    let verdict = report["verdict"].as_str().unwrap();
    assert!(
        verdict.starts_with("vetoed by scoring:")
            || verdict.starts_with("refused by the deletion preflight:")
            || verdict.starts_with("score "),
        "a source tree must not come out reclaimable: {report}"
    );
    assert_ne!(
        report["decision"]["action"], "delete",
        "a source tree is never Delete: {report}"
    );

    // A fresh Definite cargo target is scored on its merits with the age
    // floor off; the counterfactuals cover the three knobs and any flip
    // they name lands on Delete.
    let target = definite_target(
        &root.join("fresh-proj"),
        Duration::from_hours(48),
        256 * 1024,
    );
    let report = why_not(&config, &target, true);
    let veto = report["decision"]["veto_reason"]
        .as_str()
        .unwrap_or_default();
    if report["open_file_scan_complete"] == false
        || veto.contains("other-user processes not visible")
        || veto.contains("did not cover every visible process")
    {
        // Without every process visible (a non-root user) sbh vetoes the
        // target, as it must; the rails above held, nothing more to prove.
        eprintln!("skipped the remaining rails: this user cannot see every process");
        return;
    }
    let verdict = report["verdict"].as_str().unwrap();
    assert!(
        verdict.starts_with("decided ")
            || verdict.starts_with("score ")
            || verdict.starts_with("nothing keeps it"),
        "{report}"
    );
    assert!(report["preflight"]["ok"].as_bool().unwrap(), "{report}");
    assert!(
        is_decision_id(report["decision"]["id"].as_str().unwrap()),
        "{report}"
    );
    assert_eq!(report["trace"]["category"], "RustTarget", "{report}");
    let counterfactuals = report["counterfactuals"].as_array().unwrap();
    let factors: Vec<&str> = counterfactuals
        .iter()
        .map(|c| c["factor"].as_str().unwrap())
        .collect();
    if verdict.starts_with("nothing keeps it") {
        assert_eq!(
            factors,
            ["none"],
            "already Delete needs no change: {report}"
        );
    } else {
        assert_eq!(factors, ["age", "size", "pressure"], "{report}");
    }

    // Weak evidence (a bare build dir holding one object file) is kept, and
    // the counterfactuals cover the three knobs; any flip they name lands on
    // Delete, and anything they cannot flip says so.
    let weak = root.join("weak-proj").join("build");
    fs::create_dir_all(&weak).unwrap();
    fs::write(weak.join("main.o"), vec![0u8; 8192]).unwrap();
    set_mtime_recursive(
        &weak,
        filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_hours(48)),
    );
    let report = why_not(&config, &weak, true);
    let verdict = report["verdict"].as_str().unwrap();
    assert!(
        !verdict.starts_with("nothing keeps it"),
        "a bare build dir is not reclaimable at Green: {report}"
    );
    let counterfactuals = report["counterfactuals"].as_array().unwrap();
    let factors: Vec<&str> = counterfactuals
        .iter()
        .map(|c| c["factor"].as_str().unwrap())
        .collect();
    // Under a Linux temp root a `build/` with no manifest beside it whose
    // tool writes it is never scored at all (SignalOnly, 183fd53): nothing
    // can flip it, so there is nothing to counter.
    let signal_only = report["scanner_note"]
        .as_str()
        .is_some_and(|note| note.contains("SignalOnly"));
    assert!(
        factors == ["age", "size", "pressure"]
            || factors == ["veto"]
            || (signal_only && factors.is_empty()),
        "{report}"
    );
    for item in counterfactuals {
        if item["needed"].is_string() {
            assert_eq!(item["action_after"], "Delete", "{item}");
            assert!(item["needed_value"].is_number(), "{item}");
        } else {
            assert!(item["note"].is_string(), "{item}");
        }
    }

    // A file is not what the scanner scores.
    let file = target.join("CACHEDIR.TAG");
    let report = why_not(&config, &file, false);
    assert!(
        report["scanner_note"]
            .as_str()
            .unwrap()
            .contains("directories"),
        "{report}"
    );
    assert!(report["decision"].is_null());

    // With the default five-minute floor the same target is too young.
    let floored = explain_config(&dir.path().join("floored"), "");
    fs::write(
        &floored,
        fs::read_to_string(&floored)
            .unwrap()
            .replace("min_file_age_minutes = 0", "min_file_age_minutes = 5"),
    )
    .unwrap();
    // On Linux the 48-hour mtime leaves the birth time at now, so the same
    // target is too young. APFS moves the birth time back with the mtime, so
    // macOS needs a target that really is new.
    let young = if cfg!(target_os = "macos") {
        definite_target(&root.join("young-proj"), Duration::ZERO, 256 * 1024)
    } else {
        target.clone()
    };
    let report = why_not(&floored, &young, false);
    assert!(
        report["trace"]["mtime_check"]
            .as_str()
            .unwrap()
            .contains("below minimum"),
        "{report}"
    );

    // Human output carries the same verdict and the factor table.
    let human = sbh(
        &config,
        &[
            "explain",
            "--why-not",
            target.to_str().unwrap(),
            "--counterfactual",
        ],
    );
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.starts_with("Why not: "), "{text}");
    assert!(text.contains("verdict:"), "{text}");
    assert!(text.contains("Counterfactuals"), "{text}");
}

#[test]
fn replay_matches_the_record_until_the_config_changes() {
    if common::other_users_hidden() {
        // Every candidate is vetoed there, so no decision is recorded to replay.
        eprintln!("skipped: this user cannot see every process");
        return;
    }
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let root = dir.path().join("root");
    definite_target(&root.join("proj"), Duration::from_hours(48), 256 * 1024);

    // A dry-run clean records its plan in the ledger.
    let clean = sbh(
        &config,
        &[
            "--json",
            "clean",
            root.to_str().unwrap(),
            "--dry-run",
            "--min-score",
            "0",
        ],
    );
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let last = stdout_json(&sbh(&config, &["--json", "explain", "--last", "1"]));
    let id = last["decisions"][0]["id"].as_str().unwrap().to_string();

    // Same code, same config: no drift, every factor reproduces.
    let replay = stdout_json(&sbh(&config, &["--json", "explain", "--replay", &id]));
    assert_eq!(replay["mode"], "replay");
    assert_eq!(replay["id"], id.as_str());
    assert_eq!(replay["drift"], Value::Bool(false), "{replay}");
    assert_eq!(
        replay["stored_action"], replay["replayed_action"],
        "{replay}"
    );
    for factor in replay["factors"].as_array().unwrap() {
        let delta = factor["delta"].as_f64().unwrap();
        assert!(delta.abs() < 1e-6, "{factor}");
    }
    let approximations = replay["approximations"].as_array().unwrap();
    assert_eq!(
        approximations.len(),
        1,
        "only the non-persisted open-file evidence is approximated: {approximations:?}"
    );

    // A heavier structure weight changes the total: drift is reported.
    let retuned = explain_config(
        &dir.path().join("retuned"),
        "[scoring]\nstructure_weight = 0.30\nage_weight = 0.05\n",
    );
    fs::write(
        &retuned,
        fs::read_to_string(&retuned).unwrap().replace(
            &format!(
                "sqlite_db = \"{}\"",
                dir.path().join("retuned/data/activity.sqlite3").display()
            ),
            &format!(
                "sqlite_db = \"{}\"",
                dir.path().join("data/activity.sqlite3").display()
            ),
        ),
    )
    .unwrap();
    let replay = stdout_json(&sbh(&retuned, &["--json", "explain", "--replay", &id]));
    assert_eq!(replay["drift"], Value::Bool(true), "{replay}");
    let structure = replay["factors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "total_score")
        .unwrap();
    assert!(
        structure["delta"].as_f64().unwrap().abs() > 0.005,
        "{replay}"
    );

    // Human output and the unknown-id path.
    let human = sbh(&config, &["explain", "--replay", &id]);
    assert!(human.status.success());
    assert!(
        String::from_utf8_lossy(&human.stdout).starts_with(&format!("Replay {id}")),
        "{}",
        String::from_utf8_lossy(&human.stdout)
    );
    let unknown = sbh(&config, &["explain", "--replay", "000000000000"]);
    assert_eq!(unknown.status.code(), Some(1));
}

/// bd-1ouz: `clean` refuses every candidate when other users' processes are
/// hidden (a non-root macOS user) and says to run as root; elsewhere the same
/// small definite target is a candidate. A dry run deletes nothing either way.
#[test]
fn clean_refuses_every_candidate_when_other_users_are_hidden() {
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let root = dir.path().join("root");
    let target = definite_target(&root.join("proj"), Duration::from_hours(48), 256 * 1024);
    let output = sbh(
        &config,
        &[
            "--json",
            "clean",
            "--dry-run",
            "--yes",
            "--min-score",
            "0",
            root.to_str().unwrap(),
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let payload = stdout_json(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if common::other_users_hidden() {
        assert_eq!(payload["candidates_count"], 0, "{payload}");
        assert!(
            stderr.contains("every deletion candidate is refused"),
            "{stderr}"
        );
        assert!(stderr.contains("sudo sbh clean"), "{stderr}");
        let report = why_not(&config, &target, false);
        assert_eq!(
            report["decision"]["veto_reason"],
            "fd check incomplete: other-user processes not visible",
            "{report}"
        );
    } else {
        assert!(
            payload["candidates_count"].as_u64().unwrap_or(0) >= 1,
            "{payload}"
        );
        assert!(
            !stderr.contains("every deletion candidate is refused"),
            "{stderr}"
        );
    }
    assert!(target.exists(), "a dry run deletes nothing");
}

/// bd-huh7: a program with mounts of its own (a sandbox, a container) shows in
/// `/proc` the paths that it has itself. Whatever it uses must stay all the same.
#[cfg(target_os = "linux")]
#[test]
fn clean_keeps_what_a_process_uses_under_a_mount_of_its_own() {
    use std::io::Read as _;

    if !nix::unistd::geteuid().is_root() || !common::sees_every_process() {
        eprintln!("skipped: only root can mount and see every process");
        return;
    }
    let dir = scratch();
    let config = explain_config(dir.path(), "");
    let root = dir.path().join("root");
    let inside = dir.path().join("inside");
    fs::create_dir(&inside).unwrap();
    let maps = fs::read_to_string("/proc/self/maps").unwrap();
    let library = maps
        .split_whitespace()
        .find(|word| word.contains("/libgcc_s.so"))
        .unwrap();

    // Each runs with the target mounted at "$0", waits for its input, and has
    // the target's real path nowhere: not in its arguments, not in its environment.
    let uses = [
        ("folder", r#"cd "$0"; echo; read x"#),
        (
            "file",
            r#"exec 3<"$0/debug/deps/libfixture.rlib"; echo; read x"#,
        ),
        ("program", r#"exec "$0/debug/fixture" -c "echo; read x""#),
        (
            "library",
            r#"LD_PRELOAD="$0/debug/fixture.so" exec bash -c "echo; read x""#,
        ),
        (
            "build",
            r#"CARGO_TARGET_DIR="$0" exec bash -c "printf cargo >/proc/\$\$/comm; echo; read x""#,
        ),
    ];
    let mut running = uses.map(|(name, command)| {
        let target = definite_target(&root.join(name), Duration::from_hours(48), 256 * 1024);
        for (from, to) in [
            ("/bin/bash", "debug/fixture"),
            (library, "debug/fixture.so"),
        ] {
            // Not by this process: a fork of another test could hold the file
            // open for writing, and then nobody can run it.
            let copied = Command::new("cp").arg(from).arg(target.join(to)).status();
            assert!(copied.unwrap().success());
        }
        let idle = SystemTime::now() - Duration::from_hours(48);
        set_mtime_recursive(&target, filetime::FileTime::from_system_time(idle));
        let mut process = Command::new("unshare")
            .args(["--mount", "--propagation", "private", "--", "bash", "-c"])
            .arg(r#"mount --bind "$1" "$2" && exec bash -c "$3" "$2""#)
            .arg("bash")
            .args([&target, &inside])
            .arg(command)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let ready = process.stdout.as_mut().unwrap().read_exact(&mut [0]);
        ready.unwrap_or_else(|error| panic!("{name}: {error}"));
        (name, target, process)
    });

    let clean = || {
        let root = root.to_str().unwrap();
        let args = ["--json", "clean", "--yes", "--no-quarantine"];
        let output = sbh(&config, &[&args[..], &["--min-score", "0", root]].concat());
        assert!(output.status.success(), "{output:?}");
        stdout_json(&output)
    };
    let report = clean();
    let kept = running
        .each_ref()
        .map(|(name, target, _)| (*name, target.exists()));
    assert_eq!(kept, uses.map(|(name, _)| (name, true)), "{report}");

    for (_, _, process) in &mut running {
        drop(process.stdin.take());
        process.wait().unwrap();
    }
    let report = clean();
    let kept = running
        .each_ref()
        .map(|(name, target, _)| (*name, target.exists()));
    assert_eq!(kept, uses.map(|(name, _)| (name, false)), "{report}");
}
