//! Exercise Cargo cache admission, process protection and physical cleanup together.
#![cfg(unix)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};

fn git(path: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "user.name=Cargo cache fixture",
            "-c",
            "user.email=cache@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "commit.gpgSign=false",
            "-C",
        ])
        .arg(path)
        .args(arguments)
        .output()
        .unwrap();
    assert!(output.status.success(), "{arguments:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

struct Cache {
    home: PathBuf,
    store: PathBuf,
    checkout: PathBuf,
    database: PathBuf,
}

/// Dates the note cargo keeps of its last use of a home.
fn last_use(home: &Path, hours_ago: u64) {
    fs::File::create(home.join(".global-cache"))
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_hours(hours_ago))
        .unwrap();
}

fn cache(base: &Path, workspace: &Path, name: &str) -> Cache {
    let seed = base.join(format!("{name}-upstream"));
    fs::create_dir_all(seed.join("src")).unwrap();
    fs::write(
        seed.join("Cargo.toml"),
        "[package]\nname='dependency'\nversion='0.1.0'\n",
    )
    .unwrap();
    fs::write(seed.join("src/lib.rs"), b"pub fn dependency() {}\n").unwrap();
    fs::write(seed.join(".gitattributes"), b"src/lib.rs filter=proof\n").unwrap();
    // More than the 1 MiB under which a store stays.
    fs::write(seed.join("exclusive.bin"), vec![19; 1_310_720]).unwrap();
    fs::write(
        seed.join("shared.bin"),
        b"an external hard link must survive\n",
    )
    .unwrap();
    git(
        &seed,
        &["init", "--quiet", "--initial-branch=main", "--template="],
    );
    git(&seed, &["add", "."]);
    git(&seed, &["commit", "--quiet", "-m", "published dependency"]);
    let head = git(&seed, &["rev-parse", "HEAD"]);
    let home = workspace.join(name).join(".cargo");
    let store = home.join("git/checkouts");
    let database = home.join("git/db/dependency-0123456789abcdef");
    let checkout = store.join("dependency-0123456789abcdef").join(&head[..7]);
    fs::create_dir_all(database.parent().unwrap()).unwrap();
    fs::create_dir_all(checkout.parent().unwrap()).unwrap();
    // Independent, genuine cache intent keeps this test focused on source
    // safety and deletion instead of the age/risk calibration of fresh caches.
    // It cannot override any Git, protection-marker or active-client veto.
    fs::write(
        store.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    git(
        base,
        &[
            "clone",
            "--quiet",
            "--bare",
            seed.to_str().unwrap(),
            database.to_str().unwrap(),
        ],
    );
    git(
        base,
        &[
            "clone",
            "--quiet",
            database.to_str().unwrap(),
            checkout.to_str().unwrap(),
        ],
    );
    fs::write(checkout.join(".cargo-ok"), b"").unwrap();
    // Past the week that a store stays after cargo's last use, so that every
    // cache here stays or goes for its own reason.
    last_use(&home, 8 * 24);
    Cache {
        home,
        store,
        checkout,
        database,
    }
}

#[cfg(target_os = "linux")]
struct ActiveCargo(std::process::Child);

#[cfg(target_os = "linux")]
impl Drop for ActiveCargo {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
fn active_cargo(base: &Path, home: &Path) -> ActiveCargo {
    use std::os::unix::fs::symlink;
    use std::process::Stdio;
    use std::time::Instant;

    let executable = base.join("cargo");
    symlink(std::env::current_exe().unwrap(), &executable).unwrap();
    let child = ActiveCargo(
        Command::new(executable)
            .args([
                "--exact",
                "cargo_git_checkouts_clean_preserves_local_work_and_active_clients",
                "--test-threads=1",
            ])
            .env_clear()
            .env("CARGO_HOME", home)
            .current_dir(base)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let process = PathBuf::from(format!("/proc/{}", child.0.id()));
    let deadline = Instant::now() + Duration::from_secs(10);
    while fs::read_to_string(process.join("comm")).unwrap().trim() != "cargo" {
        assert!(Instant::now() < deadline, "Cargo fixture did not start");
        std::thread::sleep(Duration::from_millis(1));
    }
    // Its declared CARGO_HOME is the only reference to the cache.
    assert!(
        !fs::read_link(process.join("cwd"))
            .unwrap()
            .starts_with(home)
    );
    for entry in fs::read_dir(process.join("fd")).unwrap() {
        if let Ok(path) = fs::read_link(entry.unwrap().path()) {
            assert!(!path.starts_with(home));
        }
    }
    child
}

#[test]
#[allow(clippy::too_many_lines)]
fn cargo_git_checkouts_clean_preserves_local_work_and_active_clients() {
    #[cfg(target_os = "linux")]
    if std::env::args_os().next().is_some_and(|arg| {
        Path::new(&arg)
            .file_name()
            .is_some_and(|name| name == "cargo")
    }) {
        loop {
            std::thread::park();
        }
    }

    if !common::sees_every_process() {
        return;
    }
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let base = temp.path().canonicalize().unwrap();
    let workspace = base.join("workspace");
    let idle = cache(&base, &workspace, "idle");
    let edited = cache(&base, &workspace, "edited");
    let annotated = cache(&base, &workspace, "annotated");
    let filtered = cache(&base, &workspace, "filtered");
    let protected = cache(&base, &workspace, "protected");
    let nested = cache(&base, &workspace, "nested");
    let unfinished = cache(&base, &workspace, "unfinished");
    let used = cache(&base, &workspace, "used");
    last_use(&used.home, 1);
    #[cfg(target_os = "linux")]
    let active = cache(&base, &workspace, "active");
    #[cfg(target_os = "linux")]
    let _client = active_cargo(&base, &active.home);

    let external_link = base.join("external-shared.bin");
    fs::hard_link(idle.checkout.join("shared.bin"), &external_link).unwrap();
    fs::write(
        edited.checkout.join("src/lib.rs"),
        b"irreplaceable edited source\n",
    )
    .unwrap();
    git(
        &annotated.checkout,
        &["tag", "-a", "user-note", "-m", "irreplaceable annotation"],
    );
    git(
        &filtered.checkout,
        &["config", "extensions.worktreeConfig", "true"],
    );
    let sentinel = base.join("filter-executed");
    fs::write(
        filtered.checkout.join(".git/config.worktree"),
        format!(
            "[filter \"proof\"]\nclean = touch '{}'; cat '{}'\n",
            sentinel.display(),
            base.join("filtered-upstream/src/lib.rs").display()
        ),
    )
    .unwrap();
    fs::write(
        filtered.checkout.join("src/lib.rs"),
        b"filtered local source\n",
    )
    .unwrap();
    fs::write(protected.checkout.join("src/.sbh-protect"), b"keep").unwrap();
    fs::create_dir(nested.checkout.join("local-project")).unwrap();
    git(
        &nested.checkout.join("local-project"),
        &["init", "--quiet", "--template="],
    );
    fs::remove_file(unfinished.checkout.join(".cargo-ok")).unwrap();

    let config = base.join("sbh.toml");
    let data = base.join("sbh-data");
    fs::create_dir(&data).unwrap();
    let quote = |path: &Path| serde_json::to_string(path).unwrap();
    fs::write(
        &config,
        format!(
            "[paths]\nballast_dir={}\nsqlite_db={}\njsonl_log={}\nstate_file={}\n\
             [scanner]\nroot_paths=[{}]\ninclude_user_temp_dir=false\nrch_staging_bases=[]\n\
             min_file_age_minutes=0\nparallelism=1\n[notifications]\nenabled=false\n",
            quote(&data.join("ballast")),
            quote(&data.join("activity.sqlite3")),
            quote(&data.join("activity.jsonl")),
            quote(&data.join("state.json")),
            quote(&workspace),
        ),
    )
    .unwrap();
    #[allow(unused_mut)]
    let mut caches = vec![
        &idle,
        &edited,
        &annotated,
        &filtered,
        &protected,
        &nested,
        &unfinished,
        &used,
    ];
    #[cfg(target_os = "linux")]
    caches.push(&active);

    let clean = |roots: &[&Path], preview: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sbh"));
        command.arg("--config").arg(&config)
            .args(["--json", "clean", "--min-score", "0", "--target-free", "90", "--yes", "--no-quarantine"])
            .args(roots)
            .env("SBH_TEST_MODE", "1")
            .env(
                "SBH_TEST_FS_STATS",
                json!({"mounts":[{"path":workspace,"fs_type":"ext4","total":1_000_000,"free":1_000}]}).to_string(),
            );
        if preview {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        // Fixed test pressure may still report unmet recovery after the one
        // eligible store is removed. Both preview and physical effects matter.
        assert!(matches!(output.status.code(), Some(0 | 4)), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };

    let broad = clean(&[&workspace], true);
    let nominees = broad["candidates"].as_array().unwrap();
    assert!(
        nominees
            .iter()
            .any(|candidate| candidate["path"] == json!(idle.store)),
        "a broad scan must discover the completed, unmodified Cargo checkout store: {broad}"
    );
    for cache in caches.iter().skip(1) {
        assert!(
            !nominees
                .iter()
                .any(|candidate| candidate["path"] == json!(cache.store)),
            "protected cache nominated: {broad}"
        );
    }
    // The same broad request must remove only the validated store. Its
    // independent backup database and every protected peer must survive.
    let done = clean(&[&workspace], false);
    assert_eq!(done["items_deleted"], 1, "{done}");
    assert!(!idle.store.exists(), "{done}");
    for cache in caches.iter().skip(1) {
        assert!(cache.checkout.join("src/lib.rs").is_file(), "{done}");
        assert!(cache.checkout.join(".git/HEAD").is_file(), "{done}");
    }
    assert_eq!(
        fs::read(edited.checkout.join("src/lib.rs")).unwrap(),
        b"irreplaceable edited source\n"
    );
    assert!(git(&annotated.checkout, &["tag", "-n99"]).contains("irreplaceable annotation"));
    assert!(protected.checkout.join("src/.sbh-protect").is_file());
    assert!(nested.checkout.join("local-project/.git/HEAD").is_file());
    assert!(!sentinel.exists(), "local Git filters must never run");
    assert_eq!(
        fs::read(external_link).unwrap(),
        b"an external hard link must survive\n"
    );
    for cache in caches {
        assert!(cache.database.join("HEAD").is_file());
    }
}
