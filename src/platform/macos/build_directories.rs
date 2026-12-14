//! Live-build cache evidence from native macOS process records.
//!
//! Do not invoke ps or a build tool, inspect unrelated environments, or use
//! sbh's HOME. Bound process work, each argument record and retained paths.
//! Checked observations preserve positive references alongside incomplete
//! coverage; the positive-only API is not a certificate of process visibility.

#[cfg(test)]
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::platform::types::{OPEN_FILES_MAX_PIDS, OPEN_FILES_SCAN_BUDGET};

mod checked;

const MAX_DECLARED_PATHS: usize = 65_536;
const MAX_DECLARED_PATH_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessIdentity {
    pid: i32,
    generation: sbh_mach::ProcessGeneration,
    name: Vec<u8>,
    real_uid: u32,
}

/// The native identity itself straddled an exec. Keep this distinct from a
/// failed syscall so even an unprivileged observer can retry proven churn.
#[derive(Debug)]
struct GenerationChanged;

impl std::fmt::Display for GenerationChanged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("process executed while its identity was read")
    }
}

impl std::error::Error for GenerationChanged {}

fn read_in_generation<T>(
    mut generation: impl FnMut() -> io::Result<sbh_mach::ProcessGeneration>,
    read: impl FnOnce() -> io::Result<T>,
) -> io::Result<(sbh_mach::ProcessGeneration, T)> {
    let before = generation()?;
    let observation = read()?;
    if generation()? != before {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            GenerationChanged,
        ));
    }
    Ok((before, observation))
}

trait ProcessAccess {
    fn pids(&self) -> io::Result<Vec<i32>>;
    fn identity(&self, pid: i32) -> io::Result<ProcessIdentity>;
    fn arguments(&self, pid: i32) -> io::Result<Vec<u8>>;
    fn cwd(&self, pid: i32) -> io::Result<PathBuf>;
    fn now(&self) -> Instant;

    /// Wait before observing a changed or unreadable process again.
    fn pause(&self, duration: Duration) {
        std::thread::sleep(duration);
    }

    /// Whether this process runs as root. Only root can read every process,
    /// so only for root can a failed read be a passing state worth retrying.
    fn privileged(&self) -> bool {
        nix::unistd::geteuid().is_root()
    }

    fn configuration(&self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
        crate::platform::cargo_config::read_file(path, limit)
    }
}

struct NativeProcesses;

impl ProcessAccess for NativeProcesses {
    fn pids(&self) -> io::Result<Vec<i32>> {
        super::libproc::proc_listpids_safe()
    }

    fn identity(&self, pid: i32) -> io::Result<ProcessIdentity> {
        let (generation, raw) = read_in_generation(
            || sbh_mach::proc_pid_generation(pid),
            || super::libproc::proc_pidinfo_task_all(pid),
        )?;
        if u32::try_from(pid).ok() != Some(raw.pbsd.pbi_pid.0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "process id changed",
            ));
        }
        let bytes = |array: &[libc::c_char]| {
            array
                .iter()
                .take_while(|byte| **byte != 0)
                .map(|byte| byte.to_ne_bytes()[0])
                .collect::<Vec<u8>>()
        };
        let mut name = bytes(&raw.pbsd.pbi_name);
        if name.is_empty() {
            name = bytes(&raw.pbsd.pbi_comm);
        }
        Ok(ProcessIdentity {
            pid,
            generation,
            name,
            real_uid: raw.pbsd.pbi_ruid,
        })
    }

    fn arguments(&self, pid: i32) -> io::Result<Vec<u8>> {
        sbh_mach::proc_pid_arguments(pid)
    }

    fn cwd(&self, pid: i32) -> io::Result<PathBuf> {
        sbh_mach::proc_pid_cwd(pid)
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[derive(Clone, Copy)]
struct Limits {
    time: Duration,
    pids: usize,
    paths: usize,
    bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            time: OPEN_FILES_SCAN_BUDGET,
            pids: OPEN_FILES_MAX_PIDS,
            paths: MAX_DECLARED_PATHS,
            bytes: MAX_DECLARED_PATH_BYTES,
        }
    }
}

pub(super) fn collect() -> Vec<(i32, PathBuf)> {
    collect_checked().0
}

/// Keep coverage attached to the same native observation as its references.
/// Missing evidence may veto mutation; it never discards another live build.
pub(super) fn collect_checked() -> (Vec<(i32, PathBuf)>, bool) {
    checked::collect_with(&NativeProcesses, std::process::id(), Limits::default())
}

#[cfg(test)]
fn collect_with(access: &impl ProcessAccess, own: u32, limits: Limits) -> Vec<(i32, PathBuf)> {
    checked::collect_with(access, own, limits).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::fs;
    use std::process::{Child, Command, Stdio};

    #[test]
    fn native_identity_metadata_is_bound_to_one_exec_generation() {
        let before = sbh_mach::ProcessGeneration {
            unique_id: 100,
            exec_version: 1,
        };
        for after in [
            before,
            sbh_mach::ProcessGeneration {
                unique_id: 100,
                exec_version: 2,
            },
            sbh_mach::ProcessGeneration {
                unique_id: 101,
                exec_version: 1,
            },
        ] {
            let mut generations = [before, after].into_iter();
            let calls = RefCell::new(Vec::new());
            let result = read_in_generation(
                || {
                    calls.borrow_mut().push("generation");
                    Ok(generations.next().unwrap())
                },
                || {
                    calls.borrow_mut().push("metadata");
                    Ok("same executable name and uid")
                },
            );
            assert_eq!(*calls.borrow(), ["generation", "metadata", "generation"]);
            if after == before {
                assert_eq!(result.unwrap(), (before, "same executable name and uid"));
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert!(error.get_ref().unwrap().is::<GenerationChanged>());
            }
        }
    }

    #[test]
    fn unreadable_native_identity_is_not_mislabeled_as_observed_exec() {
        let generation = sbh_mach::ProcessGeneration {
            unique_id: 100,
            exec_version: 1,
        };
        for code in [libc::ESRCH, libc::EACCES, libc::EIO] {
            for fail_metadata in [false, true] {
                let reads = Cell::new(0);
                let error = read_in_generation(
                    || {
                        reads.set(reads.get() + 1);
                        if !fail_metadata && reads.get() == 2 {
                            Err(io::Error::from_raw_os_error(code))
                        } else {
                            Ok(generation)
                        }
                    },
                    || {
                        if fail_metadata {
                            Err(io::Error::from_raw_os_error(code))
                        } else {
                            Ok(())
                        }
                    },
                )
                .unwrap_err();
                assert_eq!(error.raw_os_error(), Some(code));
                assert!(error.get_ref().is_none());
                assert_eq!(reads.get(), if fail_metadata { 1 } else { 2 });
            }
        }
    }

    struct FixtureProcess {
        name: Vec<u8>,
        arguments: Vec<u8>,
        cwd: Option<PathBuf>,
    }

    struct Fixture {
        processes: BTreeMap<i32, FixtureProcess>,
        denied: BTreeSet<i32>,
        changed: Option<i32>,
        reads: RefCell<Vec<(i32, &'static str)>>,
        now: Cell<Instant>,
        elapsed_per_read: Duration,
    }

    impl Default for Fixture {
        fn default() -> Self {
            Self {
                processes: BTreeMap::new(),
                denied: BTreeSet::new(),
                changed: None,
                reads: RefCell::new(Vec::new()),
                now: Cell::new(Instant::now()),
                elapsed_per_read: Duration::ZERO,
            }
        }
    }

    fn arguments(name: &str, environment: &[u8]) -> Vec<u8> {
        let mut raw = 1_i32.to_ne_bytes().to_vec();
        raw.extend_from_slice(b"/usr/bin/builder\0\0\0");
        raw.extend_from_slice(name.as_bytes());
        raw.push(0);
        raw.extend_from_slice(environment);
        raw
    }

    impl Fixture {
        fn add(&mut self, pid: i32, name: &str, environment: &[u8]) {
            self.processes.insert(
                pid,
                FixtureProcess {
                    name: name.as_bytes().to_vec(),
                    arguments: arguments(name, environment),
                    cwd: Some(PathBuf::from("/workspace")),
                },
            );
        }

        fn read(&self, pid: i32, kind: &'static str) {
            self.reads.borrow_mut().push((pid, kind));
            self.now.set(self.now.get() + self.elapsed_per_read);
        }

        fn invocation(&mut self, pid: i32, name: &str, argv: &[&[u8]], environment: &[u8]) {
            self.add(pid, name, environment);
            let mut raw = i32::try_from(argv.len()).unwrap().to_ne_bytes().to_vec();
            raw.extend_from_slice(b"/usr/bin/interpreter\0\0");
            for arg in argv {
                raw.extend_from_slice(arg);
                raw.push(0);
            }
            raw.extend_from_slice(environment);
            self.processes.get_mut(&pid).unwrap().arguments = raw;
        }
    }

    impl ProcessAccess for Fixture {
        fn pids(&self) -> io::Result<Vec<i32>> {
            Ok(self.processes.keys().copied().collect())
        }

        fn identity(&self, pid: i32) -> io::Result<ProcessIdentity> {
            self.read(pid, "identity");
            let count = self
                .reads
                .borrow()
                .iter()
                .filter(|read| **read == (pid, "identity"))
                .count();
            Ok(ProcessIdentity {
                pid,
                // Keep changing on every read: a single transition is now
                // re-observed, but persistent instability must never publish
                // an observation assembled across process identities.
                generation: sbh_mach::ProcessGeneration {
                    unique_id: 100
                        + if self.changed == Some(pid) {
                            u64::try_from(count).unwrap()
                        } else {
                            0
                        },
                    exec_version: 0,
                },
                name: self.processes[&pid].name.clone(),
                real_uid: 1000,
            })
        }

        fn arguments(&self, pid: i32) -> io::Result<Vec<u8>> {
            self.read(pid, "arguments");
            if self.denied.contains(&pid) {
                return Err(io::Error::from_raw_os_error(libc::EACCES));
            }
            Ok(self.processes[&pid].arguments.clone())
        }

        fn cwd(&self, pid: i32) -> io::Result<PathBuf> {
            self.read(pid, "cwd");
            self.processes[&pid]
                .cwd
                .clone()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EACCES))
        }

        fn now(&self) -> Instant {
            self.now.get()
        }

        fn pause(&self, duration: Duration) {
            self.now.set(self.now.get() + duration);
        }

        fn privileged(&self) -> bool {
            true
        }
    }

    #[test]
    fn interpreter_hosted_package_managers_reach_native_cache_protection() {
        let mut fixture = Fixture::default();
        fixture.invocation(
            41,
            "Python",
            &[b"python3", b"-m", b"pip"],
            b"HOME=/builder\0",
        );
        fixture.invocation(
            42,
            "node",
            &[b"node", b"/opt/npm/bin/npm-cli.js"],
            b"HOME=/builder\0",
        );
        fixture.invocation(
            43,
            "python3",
            &[b"python3", b"worker.py", b"-m", b"pip"],
            b"HOME=/builder\0",
        );
        assert_eq!(
            collect_with(&fixture, 99, Limits::default()),
            vec![
                (41, PathBuf::from("/builder/Library/Caches/pip")),
                (42, PathBuf::from("/builder/.npm")),
            ]
        );
        // A changed PID/start-time still defeats invocation-based evidence.
        fixture.changed = Some(41);
        fixture.reads.borrow_mut().clear();
        assert_eq!(
            collect_with(&fixture, 99, Limits::default()),
            vec![(42, PathBuf::from("/builder/.npm"))]
        );
    }

    #[test]
    fn command_line_only_output_directories_reach_the_native_provider() {
        let mut fixture = Fixture::default();
        fixture.invocation(
            41,
            "rustc",
            &[b"rustc", b"lib.rs", b"--out-dir", b"/active/objects"],
            b"",
        );
        fixture.invocation(
            42,
            "Python",
            &[b"python3", b"-m", b"pip", b"--cache-dir", b"../pip-cache"],
            b"",
        );
        assert_eq!(
            collect_with(&fixture, 99, Limits::default()),
            vec![
                (41, PathBuf::from("/active/objects")),
                (42, PathBuf::from("/workspace/../pip-cache")),
            ]
        );
        fixture.processes.get_mut(&42).unwrap().cwd = None;
        assert_eq!(
            collect_with(&fixture, 99, Limits::default()),
            vec![(41, PathBuf::from("/active/objects"))]
        );
    }

    #[test]
    fn native_transport_shape_feeds_shared_cache_rules_without_descriptors() {
        let mut fixture = Fixture::default();
        fixture.add(
            42,
            "rustc",
            b"CARGO_HOME=/cache/cargo\0CARGO_TARGET_DIR=/target\0",
        );
        fixture.add(43, "go", b"HOME=/builder\0");
        fixture.add(44, "npm", b"HOME=/builder\0");
        fixture.add(45, "uv", b"HOME=/builder\0");
        let found = collect_with(&fixture, 99, Limits::default());
        assert!(found.contains(&(42, PathBuf::from("/cache/cargo/registry/src"))));
        assert!(found.contains(&(42, PathBuf::from("/target"))));
        assert!(found.contains(&(43, PathBuf::from("/builder/Library/Caches/go-build"))));
        assert!(found.contains(&(43, PathBuf::from("/builder/go/pkg/mod"))));
        assert!(found.contains(&(44, PathBuf::from("/builder/.npm"))));
        assert!(found.contains(&(45, PathBuf::from("/builder/.cache/uv"))));
        assert_eq!(found.len(), 10);
    }

    #[test]
    fn unrelated_and_own_processes_never_have_their_arguments_read() {
        let mut fixture = Fixture::default();
        fixture.add(41, "bash", b"CARGO_HOME=/unrelated\0");
        fixture.add(42, "cargo", b"CARGO_HOME=/own\0");
        fixture.add(43, "rustc", b"CARGO_TARGET_DIR=/active\0");
        assert_eq!(
            collect_with(&fixture, 42, Limits::default()),
            vec![(43, PathBuf::from("/active"))]
        );
        assert!(
            !fixture
                .reads
                .borrow()
                .iter()
                .any(|(pid, kind)| { *pid == 42 || (*pid == 41 && *kind != "identity") })
        );
    }

    #[test]
    fn denied_or_malformed_processes_keep_other_builds_positive_evidence() {
        let mut fixture = Fixture::default();
        for pid in 1..=4 {
            fixture.add(pid, "rustc", b"CARGO_TARGET_DIR=/active\0");
        }
        fixture.denied.insert(1);
        fixture.processes.get_mut(&2).unwrap().arguments = vec![0xff; 3];
        fixture.processes.get_mut(&3).unwrap().arguments =
            vec![0; sbh_mach::PROCESS_ARGUMENTS_MAX_BYTES + 1];
        assert_eq!(
            collect_with(&fixture, 99, Limits::default()),
            vec![(4, PathBuf::from("/active"))]
        );
    }

    #[test]
    fn relative_cache_values_require_the_observed_cwd_not_daemon_state() {
        let mut fixture = Fixture::default();
        fixture.add(
            42,
            "rustc",
            b"CARGO_TARGET_DIR=../target\0SCCACHE_DIR=/absolute\0",
        );
        let found = collect_with(&fixture, 99, Limits::default());
        assert!(found.contains(&(42, PathBuf::from("/workspace/../target"))));
        assert!(found.contains(&(42, PathBuf::from("/absolute"))));
        fixture.processes.get_mut(&42).unwrap().cwd = None;
        assert_eq!(
            collect_with(&fixture, 99, Limits::default()),
            vec![(42, PathBuf::from("/absolute"))]
        );
    }

    #[test]
    fn changed_process_identity_cannot_publish_a_mixed_observation() {
        let mut fixture = Fixture::default();
        fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/active\0");
        fixture.changed = Some(42);
        assert!(collect_with(&fixture, 99, Limits::default()).is_empty());
    }

    #[test]
    fn metadata_work_cannot_renew_the_deadline_or_exceed_result_bounds() {
        let mut fixture = Fixture::default();
        fixture.add(42, "rustc", b"CARGO_HOME=/active\0");
        fixture.add(43, "rustc", b"CARGO_HOME=/other\0");
        fixture.elapsed_per_read = Duration::from_secs(1);
        let limits = Limits {
            time: Duration::from_secs(2),
            ..Limits::default()
        };
        assert!(collect_with(&fixture, 99, limits).is_empty());
        assert_eq!(
            *fixture.reads.borrow(),
            vec![(42, "identity"), (42, "arguments")]
        );
        fixture.elapsed_per_read = Duration::ZERO;
        let found = collect_with(
            &fixture,
            99,
            Limits {
                paths: 2,
                ..Limits::default()
            },
        );
        assert_eq!(found.len(), 2);
        assert!(found.iter().all(|(pid, _)| *pid == 42));
        assert!(
            collect_with(
                &fixture,
                99,
                Limits {
                    pids: 0,
                    ..Limits::default()
                }
            )
            .is_empty()
        );
        assert!(
            collect_with(
                &fixture,
                99,
                Limits {
                    paths: 0,
                    ..Limits::default()
                }
            )
            .is_empty()
        );
    }

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn macos_pal_exposes_a_live_builds_cwd_and_descriptor_free_cache() {
        use crate::platform::pal::Platform;
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        let executable = root.join("cargo");
        // A native process fixture with a build-tool name, not a Cargo build.
        fs::copy("/bin/sleep", &executable).unwrap();
        let workspace = root.join("workspace");
        let home = root.join("cargo-home");
        fs::create_dir_all(workspace.join(".cargo")).unwrap();
        fs::create_dir(workspace.join("intermediate-objects")).unwrap();
        fs::write(
            workspace.join(".cargo/config.toml"),
            "[build]\nbuild-dir='intermediate-objects'",
        )
        .unwrap();
        fs::create_dir_all(home.join("registry/src")).unwrap();
        let child = ChildGuard(
            Command::new(&executable)
                .arg("30")
                .current_dir(&workspace)
                .env("CARGO_HOME", &home)
                .env("CARGO_TARGET_DIR", root.join("target"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let pid = i32::try_from(child.0.id()).unwrap();
        let platform = super::super::pal::MacOsPal::new();
        let outputs = platform.build_directories_in_use();
        assert!(outputs.contains(&(pid, home.join("registry/src"))));
        // The sleeping process holds no descriptor below this directory and
        // does not name it in its argv or environment. Cargo configuration
        // still declares the entire output scope as busy.
        assert!(outputs.contains(&(pid, workspace.join("intermediate-objects"))));
        let process = platform
            .process_list()
            .unwrap()
            .into_iter()
            .find(|process| process.pid == pid)
            .unwrap();
        assert_eq!(process.cwd.as_deref(), Some(workspace.as_path()));
        assert!(home.is_dir());
    }
}
