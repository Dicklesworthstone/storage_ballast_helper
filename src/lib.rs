#![forbid(unsafe_code)]

//! Storage Ballast Helper (sbh) — system service preventing disk-full scenarios
//! from coding agent swarms.
//!
//! Three-pronged defense:
//! 1. **Ballast files** — pre-allocated sacrificial space released under pressure
//! 2. **Artifact scanner** — multi-factor scoring to find/delete stale build artifacts
//! 3. **Special location monitor** — hawk-like surveillance of /tmp, /dev/shm, etc.
//!
//! # Library usage
//!
//! Use the [`prelude`] for convenient access to the most common types:
//!
//! ```rust,no_run
//! use storage_ballast_helper::prelude::*;
//! ```
//!
//! Individual modules can also be imported directly:
//!
//! ```rust,no_run
//! use storage_ballast_helper::core::config::Config;
//! use storage_ballast_helper::scanner::walker::{DirectoryWalker, WalkerConfig};
//! ```

pub mod prelude;

pub mod ballast;
#[cfg(feature = "cli")]
pub mod cli;
pub mod core;
pub mod daemon;
pub mod fuzzing;
pub mod logger;
pub mod monitor;
pub mod platform;
#[cfg(unix)]
pub mod relocate;
pub mod scanner;
#[cfg(feature = "tui")]
pub mod tui;
pub mod tuning;
pub mod update_handoff;

#[cfg(test)]
mod decision_plane_tests;

#[cfg(all(test, target_os = "linux"))]
mod mount_test;

/// A real private directory for Unix socket tests. RCH's job TMPDIR can be
/// 85 bytes before tempfile adds a directory and the test adds its socket.
#[cfg(all(test, unix))]
pub(crate) fn socket_test_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;

    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("short private directory for a Unix socket fixture")
}

/// A scratch directory for a test whose fixture must not sit inside a Git
/// checkout or a projects folder. Under rch, `TMPDIR` is `<mirror>/.rch-tmp`,
/// and most workers' mirrors are Git checkouts, so a fixture there is
/// repository content to every git-aware rule (30 lib tests failed that way
/// on 8 of 10 workers, 2026-10-29). A mirror also keeps its path, and below
/// `/data/projects` only names that are plainly build output are ever deleted
/// (12 more failed that way, 2026-12-22).
///
/// Nor may it sit below a quarantine store of the host's own daemon: stores of
/// parent directories count, and root's entries are unreadable to an ordinary
/// user (25 lib and CLI tests failed that way on trj, 2026-12-23). Two workers
/// have one at `/`. A store holds only what was on its own disk, so the last
/// place is `/dev/shm`, a disk of its own (bd-a1fo). An ordinary user cannot
/// write to `/mnt` (322 lib tests failed on one worker, 2026-12-26), so a place
/// counts only once the directory exists.
#[cfg(test)]
pub(crate) fn tempdir_outside_git() -> tempfile::TempDir {
    let candidates = [
        std::env::temp_dir(),
        "/tmp".into(),
        "/var/tmp".into(),
        "/mnt".into(),
        "/dev/shm".into(),
    ];
    let usable = |base: &&std::path::PathBuf| {
        let mount = scanner::quarantine::mount_point_of(base);
        base.is_dir()
            && !scanner::deletion::is_hardcoded_source_tree(&base.join("fixture"))
            && !base.ancestors().any(|dir| {
                dir.join(".git").exists()
                    || dir.starts_with(&mount) && dir.join(".sbh/quarantine").exists()
            })
    };
    candidates
        .iter()
        .filter(usable)
        .find_map(|base| tempfile::tempdir_in(base).ok())
        .unwrap_or_else(|| tempfile::tempdir_in(&candidates[1]).expect("scratch directory"))
}

/// Writes a shell script that the test runs right away.
///
/// Another process writes it. A process that some other test starts meanwhile
/// holds every file this one has open until its own program runs, and a program
/// open for writing cannot be started ("Text file busy").
#[cfg(all(test, unix))]
pub(crate) fn write_script(path: &std::path::Path, script: &str) {
    let written = std::process::Command::new("/bin/sh")
        .args(["-c", r#"printf %s "$2" > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .arg(script)
        .status()
        .unwrap();
    assert!(written.success(), "{}: {written}", path.display());
}

/// Dates `dir` and everything in it ten days back.
#[cfg(test)]
pub(crate) fn leave_alone_for_ten_days(dir: &std::path::Path) {
    let then = std::time::SystemTime::now() - std::time::Duration::from_hours(240);
    let date_back = |path: &std::path::Path| {
        std::fs::File::open(path)
            .unwrap()
            .set_modified(then)
            .unwrap();
    };
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            leave_alone_for_ten_days(&path);
        } else {
            date_back(&path);
        }
    }
    date_back(dir);
}
