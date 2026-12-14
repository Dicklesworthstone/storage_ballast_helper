//! Real mount fixtures must never change the worker's view of its output tree.
//! Like the RAM-scratch integration tests, re-exec only the selected case.
//! A thread-local mount namespace would make /proc/self/mountinfo unreliable.

use std::fs;
use std::path::Path;
use std::process::Command;

const PARENT: &str = "SBH_TEST_MOUNT_PARENT";
const CAP_SYS_ADMIN: u64 = 1 << 21;

macro_rules! isolate {
    ($case:ident) => {
        if !$crate::mount_test::in_child(concat!(module_path!(), "::", stringify!($case))) {
            return;
        }
    };
}
pub(crate) use isolate;

fn private_propagation(table: &str) -> bool {
    !table.is_empty()
        && table.lines().all(|line| {
            let Some((mount, _)) = line.split_once(" - ") else {
                return false;
            };
            !mount
                .split_whitespace()
                .skip(6)
                .any(|field| field.starts_with("shared:") || field.starts_with("master:"))
        })
}

/// Only the verified child may enter the fixture body. Never retry a failed
/// namespace setup or a failed child in the caller's namespace.
pub fn in_child(qualified: &str) -> bool {
    let (_, name) = qualified.split_once("::").expect("crate-qualified test");
    let current = fs::read_link("/proc/self/ns/mnt").unwrap();
    if let Some(parent) = std::env::var_os(PARENT) {
        let pid = nix::unistd::getppid();
        let live = fs::read_link(format!("/proc/{pid}/ns/mnt")).unwrap();
        assert_eq!(live, Path::new(&parent), "wrong harness namespace");
        assert_ne!(current, live, "refusing a mount in the harness namespace");
        assert!(
            private_propagation(&fs::read_to_string("/proc/self/mountinfo").unwrap()),
            "fixture requires private mount propagation"
        );
        return true;
    }

    // Preserve the unprivileged test lane. uid 0 in a container does not
    // imply permission to mount. A capable worker must actually run the case.
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let caps = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .unwrap();
    if u64::from_str_radix(caps.trim(), 16).unwrap() & CAP_SYS_ADMIN == 0 {
        eprintln!("skipped: {name} needs CAP_SYS_ADMIN");
        return false;
    }
    let output = Command::new("unshare")
        .args(["--mount", "--propagation", "private", "--"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", name, "--test-threads=1", "--nocapture"])
        .env(PARENT, &current)
        .output()
        .expect("mount tests require util-linux unshare");
    assert_eq!(fs::read_link("/proc/self/ns/mnt").unwrap(), current);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "{name} did not pass in isolation: {stdout} {stderr}"
    );
    if !stderr.is_empty() {
        eprint!("{stderr}");
    }
    false
}

#[test]
fn private_mounts_reject_incomplete_or_propagating_tables() {
    let root = "27 1 0:1 / / rw - tmpfs tmpfs rw";
    assert!(private_propagation(root));
    assert!(!private_propagation(""));
    assert!(!private_propagation("incomplete"));
    for tag in ["shared:4", "master:6"] {
        let table = format!("{root}\n32 27 0:2 / /tmp rw {tag} - tmpfs tmpfs rw");
        assert!(!private_propagation(&table));
    }
}
