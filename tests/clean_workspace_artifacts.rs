//! Reclaim untracked Cargo output under a workspace without removing source or protected output.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

fn git(project: &Path, args: &[&str]) {
    let output = Command::new("git")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg("-C")
        .arg(project)
        .args(args)
        .output()
        .expect("run git for the fixture");
    assert!(output.status.success(), "{output:?}");
}

fn make_project(workspace: &Path, name: &str) -> PathBuf {
    let project = workspace.join(name);
    let target = project.join("target");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(project.join("src/lib.rs"), b"pub fn keep() {}").unwrap();
    fs::write(
        project.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    for subdir in ["deps", "build", "incremental", ".fingerprint"] {
        fs::create_dir_all(target.join("debug").join(subdir)).unwrap();
    }
    fs::write(
        target.join("CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )
    .unwrap();
    fs::write(target.join("debug/deps/libfixture.rlib"), vec![1; 262_144]).unwrap();
    git(&project, &["init", "--quiet"]);
    git(&project, &["add", "Cargo.toml", "src/lib.rs"]);
    target
}

#[test]
fn broad_workspace_clean_reclaims_untracked_target_and_preserves_protected_peers() {
    if !common::sees_every_process() {
        return;
    }
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let base = dir.path().canonicalize().unwrap();
    let workspace = base.join("workspace");
    let alias = base.join("workspace-alias");
    let idle = make_project(&workspace, "idle");
    let tracked = make_project(&workspace, "tracked");
    let protected = make_project(&workspace, "protected");
    let nested = make_project(&workspace, "nested");
    git(
        tracked.parent().unwrap(),
        &["add", "-f", "target/debug/deps/libfixture.rlib"],
    );
    fs::write(protected.join("debug/deps/.sbh-protect"), b"keep").unwrap();
    // A real work tree nested inside the proposed deletion scope.
    git(&nested.join("debug/deps"), &["init", "--quiet"]);
    symlink(&workspace, &alias).unwrap();

    let config = base.join("sbh.toml");
    let data = base.join("data");
    fs::create_dir(&data).unwrap();
    let quote = |path: &Path| serde_json::to_string(path).unwrap();
    fs::write(
        &config,
        format!(
            "[paths]\nballast_dir = {}\nsqlite_db = {}\njsonl_log = {}\nstate_file = {}\n\
             [scanner]\nroot_paths = [{}]\ninclude_user_temp_dir = false\nrch_staging_bases = []\n\
             min_file_age_minutes = 0\nparallelism = 1\n[notifications]\nenabled = false\n",
            quote(&data.join("ballast")),
            quote(&data.join("activity.sqlite3")),
            quote(&data.join("activity.jsonl")),
            quote(&data.join("state.json")),
            quote(&workspace),
        ),
    )
    .unwrap();

    let clean = |root: &Path, preview| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sbh"));
        command
            .arg("--config")
            .arg(&config)
            .args([
                "--json",
                "clean",
                "--min-score",
                "0",
                "--target-free",
                "90",
                "--yes",
                "--no-quarantine",
            ])
            .arg(root)
            .env("SBH_TEST_MODE", "1")
            .env(
                "SBH_TEST_FS_STATS",
                json!({"mounts": [{
                    "path": workspace, "fs_type": "ext4", "total": 1_000_000, "free": 1_000
                }]})
                .to_string(),
            );
        if preview {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };

    for root in [&workspace, &alias] {
        let report = clean(root, true);
        let candidates = report["candidates"].as_array().unwrap();
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate["path"] == json!(idle)),
            "missing the untracked Cargo target: {report}"
        );
        assert!(idle.exists());
    }

    let done = clean(&workspace, false);
    assert_eq!(done["items_deleted"], 1, "{done}");
    assert!(!idle.exists());
    for target in [&idle, &tracked, &protected, &nested] {
        let parent = target.parent().unwrap();
        assert_eq!(
            fs::read(parent.join("src/lib.rs")).unwrap(),
            b"pub fn keep() {}"
        );
        assert!(parent.join("Cargo.toml").is_file());
        assert!(parent.join(".git/index").is_file());
    }
    assert!(tracked.join("debug/deps/libfixture.rlib").is_file());
    assert!(protected.join("debug/deps/.sbh-protect").is_file());
    assert!(nested.join("debug/deps/.git/HEAD").is_file());
}
