//! Coverage-aware observation of the visible macOS build-process inventory.
//!
//! Positive references and coverage travel together. An unreadable process is
//! not an idle process; a finished observation is not an atomic snapshot or a
//! guarantee of visibility into other users or namespaces. Never log argv/env.

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use super::{Limits, ProcessAccess};
use crate::platform::build_environment::{self, CacheLayout, Tool};
use crate::platform::process_arguments::darwin_arguments;
use crate::platform::swiftpm;
use crate::platform::{build_invocation, cargo_config};

fn gone(error: &io::Error) -> bool {
    // Only the native process-exit errno certifies disappearance. Permission,
    // malformed-record and generic NotFound errors are not absence evidence.
    error.raw_os_error() == Some(libc::ESRCH)
}

fn generation_changed(error: &io::Error) -> bool {
    matches!(error.get_ref(), Some(cause) if cause.is::<super::GenerationChanged>())
}

/// Rounds in which a process whose native read failed is observed again.
const RETRY_ROUNDS: usize = 10;
/// Pause before each retry round. Ten rounds wait half a second in all.
const RETRY_PAUSE: Duration = Duration::from_millis(50);

/// What one observation of a process established.
enum Observed {
    /// Its evidence is recorded; `false` means it revoked coverage.
    Settled(bool),
    /// A native read failed with an error other than process exit. A process
    /// that is exiting, or between fork and exec, fails `KERN_PROCARGS2` with
    /// EIO or EINVAL for a moment (on a Mac Studio running ~200 build-tool
    /// processes, a few per pass), so as root it is observed again before its
    /// missing evidence revokes coverage. Without root, other users' processes
    /// fail the same reads for good, so there is nothing to wait for.
    Unreadable,
    /// Identity observations disagreed, including the generation reads around
    /// one native name lookup. Retry the whole observation even without root:
    /// this is observed process churn, not missing privilege.
    Changed,
    /// A sweep budget ran out: coverage is revoked and the sweep stops.
    Exhausted,
}

/// Positive evidence gathered so far, with the resolvers that share caches
/// across processes.
#[derive(Default)]
struct Evidence {
    directories: BTreeSet<(i32, PathBuf)>,
    path_bytes: usize,
    configurations: cargo_config::Resolver,
    swift_packages: swiftpm::Resolver,
}

pub(super) fn collect_with(
    access: &impl ProcessAccess,
    own: u32,
    limits: Limits,
) -> (Vec<(i32, PathBuf)>, bool) {
    let started = access.now();
    let in_budget = || {
        access
            .now()
            .checked_duration_since(started)
            .is_some_and(|elapsed| elapsed < limits.time)
    };
    if limits.pids == 0 || limits.paths == 0 || limits.bytes == 0 || !in_budget() {
        return (Vec::new(), false);
    }
    let Ok(pids) = access.pids() else {
        return (Vec::new(), false);
    };
    let mut evidence = Evidence::default();
    let mut complete = true;
    let mut exhausted = false;
    let mut pending = Vec::new();
    let retry_unreadable = access.privileged();
    for (seen, pid) in pids.into_iter().enumerate() {
        if seen >= limits.pids || !in_budget() {
            complete = false;
            exhausted = true;
            break;
        }
        if pid <= 0 || u32::try_from(pid).ok() == Some(own) {
            continue;
        }
        match observe(access, pid, limits, in_budget, &mut evidence) {
            Observed::Settled(settled) => complete &= settled,
            Observed::Unreadable if retry_unreadable => pending.push(pid),
            Observed::Changed => pending.push(pid),
            Observed::Unreadable => complete = false,
            Observed::Exhausted => {
                complete = false;
                exhausted = true;
                break;
            }
        }
    }
    // Observe changed or unreadable processes again: one that has exited held
    // nothing, one that becomes stably readable gives fresh evidence, and only
    // one that cannot settle through every round revokes coverage. Failed reads
    // still do not wait without root, even after a known identity transition.
    let mut rounds = 0;
    while !exhausted && !pending.is_empty() && rounds < RETRY_ROUNDS && in_budget() {
        rounds += 1;
        access.pause(RETRY_PAUSE);
        let mut again = Vec::new();
        for pid in std::mem::take(&mut pending) {
            if exhausted || !in_budget() {
                again.push(pid);
                continue;
            }
            match observe(access, pid, limits, in_budget, &mut evidence) {
                Observed::Settled(settled) => complete &= settled,
                Observed::Unreadable if retry_unreadable => again.push(pid),
                Observed::Changed => again.push(pid),
                Observed::Unreadable => complete = false,
                Observed::Exhausted => {
                    complete = false;
                    exhausted = true;
                }
            }
        }
        pending = again;
    }
    complete &= pending.is_empty();
    // Include discovery, failed calls, empty inventories, retries and the last
    // metadata read in the original deadline; successful progress never renews it.
    complete &= in_budget();
    (evidence.directories.into_iter().collect(), complete)
}

#[allow(clippy::too_many_lines)] // one bounded observation with independent positive evidence
fn observe(
    access: &impl ProcessAccess,
    pid: i32,
    limits: Limits,
    in_budget: impl Fn() -> bool + Copy,
    evidence: &mut Evidence,
) -> Observed {
    let before = match access.identity(pid) {
        Ok(identity) => identity,
        Err(error) if gone(&error) => return Observed::Settled(true),
        Err(error) if generation_changed(&error) => return Observed::Changed,
        Err(_) => return Observed::Unreadable,
    };
    if before.pid != pid || before.name.is_empty() {
        return Observed::Settled(false);
    }
    let Some(tool) = build_invocation::observed_tool(&before.name) else {
        return Observed::Settled(true);
    };
    if !in_budget() {
        return Observed::Exhausted;
    }
    let raw = match access.arguments(pid) {
        Ok(raw) => raw,
        Err(error) if gone(&error) => return Observed::Settled(true),
        Err(_) => return Observed::Unreadable,
    };
    if raw.len() > sbh_mach::PROCESS_ARGUMENTS_MAX_BYTES {
        return Observed::Settled(false);
    }
    let Some(arguments) = darwin_arguments(&raw) else {
        return Observed::Settled(false);
    };
    if !in_budget() {
        return Observed::Exhausted;
    }
    let mut complete = true;
    // Missing cwd revokes coverage, but independently observed absolute
    // destinations remain useful once the process identity is rechecked.
    let mut cwd_unreadable = false;
    let cwd = match access.cwd(pid) {
        Ok(cwd) if cwd.is_absolute() => Some(cwd),
        Err(error) if gone(&error) => return Observed::Settled(true),
        Err(_) => {
            cwd_unreadable = true;
            None
        }
        Ok(_) => {
            complete = false;
            None
        }
    };
    if !in_budget() {
        return Observed::Exhausted;
    }
    match access.identity(pid) {
        Ok(after) if after == before => {}
        Err(error) if gone(&error) => return Observed::Settled(true),
        Err(error) if generation_changed(&error) => return Observed::Changed,
        Err(_) => return Observed::Unreadable,
        // An exec or a reused pid invalidates all of this observation's paths,
        // but need not make the entire sweep incomplete. Observe the new
        // identity and all of its records afresh in the bounded retry pass.
        // Nothing from the mismatched observation has been published yet.
        Ok(_) => return Observed::Changed,
    }
    // The final identity read may itself finish late. Keep its verified
    // positives, but the final deadline check still revokes coverage.
    let mut paths = build_invocation::references(
        CacheLayout::MacOs,
        tool,
        arguments.argv,
        arguments.environment,
        cwd.as_deref(),
    );
    let is_cargo = tool == Tool::Rust && cargo_config::is_cargo(arguments.argv);
    if is_cargo {
        // A build can wait for downloads or a cache lock before opening
        // any output. Configured and default output scopes must protect
        // its whole tree during that descriptor-free interval too.
        let found = evidence.configurations.observe(
            arguments.argv,
            arguments.environment,
            cwd.as_deref(),
            Some(before.real_uid),
            |path, limit| {
                if in_budget() {
                    access.configuration(path, limit)
                } else {
                    Err(io::ErrorKind::TimedOut.into())
                }
            },
        );
        complete &= found.complete;
        for directory in found.directories {
            if !paths.contains(&directory) {
                paths.push(directory);
            }
        }
    }
    if tool == Tool::Rust
        && !is_cargo
        && build_invocation::has_unresolved_rust_child_build_dir(
            arguments.argv,
            arguments.environment,
            cwd.as_deref(),
        )
    {
        // Cargo expands these templates from its workspace context. An
        // omitted unresolved path is missing evidence, not an idle scope.
        complete = false;
    }
    if matches!(tool, Tool::Swift | Tool::SwiftPm) {
        let found = evidence.swift_packages.observe(
            tool,
            arguments.argv,
            arguments.environment,
            cwd.as_deref(),
            |path| {
                if in_budget() {
                    swiftpm::manifest_exists(path)
                } else {
                    Err(io::ErrorKind::TimedOut.into())
                }
            },
        );
        complete &= found.complete;
        for directory in found.directories {
            if !paths.contains(&directory) {
                paths.push(directory);
            }
        }
    }
    for directory in paths {
        let key = (pid, directory);
        if evidence.directories.contains(&key) {
            continue;
        }
        let bytes = key.1.as_os_str().as_encoded_bytes().len();
        if evidence.directories.len() >= limits.paths
            || bytes > limits.bytes.saturating_sub(evidence.path_bytes)
        {
            return Observed::Exhausted;
        }
        evidence.path_bytes += bytes;
        evidence.directories.insert(key);
    }
    if cwd_unreadable {
        Observed::Unreadable
    } else {
        Observed::Settled(complete)
    }
}

#[cfg(test)]
mod tests {
    use super::super::ProcessIdentity;
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    struct Process {
        name: Vec<u8>,
        raw: Vec<u8>,
        cwd: Option<PathBuf>,
        real_uid: u32,
    }

    // These independent switches exercise privilege, faults, and exec versus
    // PID reuse, including combinations that are not states of one machine.
    #[allow(clippy::struct_excessive_bools)]
    struct Fixture {
        processes: BTreeMap<i32, Process>,
        fault: Option<(i32, &'static str, usize, i32)>,
        /// The fault also fails every later read of its kind.
        fault_persists: bool,
        /// The process exits once this many retry pauses have passed.
        exits_after_pauses: Option<(i32, usize)>,
        pauses: Cell<usize>,
        privileged: bool,
        changed: Option<i32>,
        changes_persist: bool,
        exec_changed: bool,
        identity_change_at: Option<(i32, usize)>,
        replacement: Option<(i32, Process)>,
        reads: RefCell<Vec<(i32, &'static str)>>,
        now: Cell<Instant>,
        step: Duration,
        discovery_time: Duration,
        configurations: BTreeMap<PathBuf, Vec<u8>>,
        configuration_reads: RefCell<Vec<PathBuf>>,
        denied_configuration: Option<PathBuf>,
        configuration_time: Duration,
    }

    impl Default for Fixture {
        fn default() -> Self {
            Self {
                processes: BTreeMap::new(),
                fault: None,
                fault_persists: false,
                exits_after_pauses: None,
                pauses: Cell::new(0),
                privileged: true,
                changed: None,
                changes_persist: false,
                exec_changed: false,
                identity_change_at: None,
                replacement: None,
                reads: RefCell::new(Vec::new()),
                now: Cell::new(Instant::now()),
                step: Duration::ZERO,
                discovery_time: Duration::ZERO,
                configurations: BTreeMap::new(),
                configuration_reads: RefCell::new(Vec::new()),
                denied_configuration: None,
                configuration_time: Duration::ZERO,
            }
        }
    }

    impl Fixture {
        fn add(&mut self, pid: i32, name: &str, env: &[u8]) {
            let mut raw = 1_i32.to_ne_bytes().to_vec();
            raw.extend_from_slice(b"/usr/bin/build-tool\0\0");
            raw.extend_from_slice(name.as_bytes());
            raw.push(0);
            raw.extend_from_slice(env);
            self.processes.insert(
                pid,
                Process {
                    name: name.as_bytes().to_vec(),
                    raw,
                    cwd: Some("/workspace".into()),
                    real_uid: 1000,
                },
            );
        }

        fn read(&self, pid: i32, kind: &'static str) -> io::Result<usize> {
            self.reads.borrow_mut().push((pid, kind));
            self.now.set(self.now.get() + self.step);
            let count = self
                .reads
                .borrow()
                .iter()
                .filter(|entry| **entry == (pid, kind))
                .count();
            if let Some((target, after)) = self.exits_after_pauses
                && target == pid
                && self.pauses.get() >= after
            {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            if let Some((target, field, nth, code)) = self.fault
                && target == pid
                && field == kind
                && (nth == 0 || nth == count || (self.fault_persists && count > nth))
            {
                return Err(io::Error::from_raw_os_error(code));
            }
            Ok(count)
        }

        fn collect(&self, limits: Limits) -> (Vec<(i32, PathBuf)>, bool) {
            collect_with(self, 99, limits)
        }

        fn process(&self, pid: i32) -> &Process {
            if let Some((target, process)) = &self.replacement
                && *target == pid
                && self
                    .reads
                    .borrow()
                    .iter()
                    .filter(|entry| **entry == (pid, "identity"))
                    .count()
                    > 1
            {
                return process;
            }
            &self.processes[&pid]
        }

        fn invocation(&mut self, pid: i32, name: &str, args: &[&str], env: &[u8]) {
            self.add(pid, name, env);
            let mut raw = i32::try_from(args.len()).unwrap().to_ne_bytes().to_vec();
            raw.extend_from_slice(b"/usr/bin/build-tool\0\0");
            for arg in args {
                raw.extend_from_slice(arg.as_bytes());
                raw.push(0);
            }
            raw.extend_from_slice(env);
            self.processes.get_mut(&pid).unwrap().raw = raw;
        }

        fn put_configuration(&mut self, path: &str, content: &str) {
            self.configurations
                .insert(path.into(), content.as_bytes().to_vec());
        }
    }

    impl ProcessAccess for Fixture {
        fn pids(&self) -> io::Result<Vec<i32>> {
            self.read(0, "pids")?;
            self.now.set(self.now.get() + self.discovery_time);
            Ok(self.processes.keys().copied().collect())
        }
        fn identity(&self, pid: i32) -> io::Result<ProcessIdentity> {
            let count = self.read(pid, "identity")?;
            if self.identity_change_at == Some((pid, count)) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    super::super::GenerationChanged,
                ));
            }
            let generation = if self.changed != Some(pid) {
                0
            } else if self.changes_persist {
                u64::try_from(count).unwrap()
            } else {
                u64::from(count > 1)
            };
            let process = self.process(pid);
            Ok(ProcessIdentity {
                pid,
                generation: sbh_mach::ProcessGeneration {
                    unique_id: 100 + if self.exec_changed { 0 } else { generation },
                    exec_version: if self.exec_changed {
                        i32::try_from(generation).unwrap()
                    } else {
                        0
                    },
                },
                name: process.name.clone(),
                real_uid: process.real_uid,
            })
        }
        fn arguments(&self, pid: i32) -> io::Result<Vec<u8>> {
            self.read(pid, "arguments")?;
            Ok(self.process(pid).raw.clone())
        }
        fn cwd(&self, pid: i32) -> io::Result<PathBuf> {
            self.read(pid, "cwd")?;
            self.process(pid)
                .cwd
                .clone()
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
        }
        fn now(&self) -> Instant {
            self.now.get()
        }

        fn pause(&self, duration: Duration) {
            self.pauses.set(self.pauses.get() + 1);
            self.now.set(self.now.get() + duration);
        }

        fn privileged(&self) -> bool {
            self.privileged
        }

        fn configuration(&self, path: &std::path::Path, limit: usize) -> io::Result<Vec<u8>> {
            self.configuration_reads
                .borrow_mut()
                .push(path.to_path_buf());
            self.now.set(self.now.get() + self.configuration_time);
            if self.denied_configuration.as_deref() == Some(path) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let raw = self
                .configurations
                .get(path)
                .ok_or(io::ErrorKind::NotFound)?;
            if raw.len() > limit {
                return Err(io::Error::other("configuration exceeds the read allowance"));
            }
            Ok(raw.clone())
        }
    }

    #[test]
    fn empty_readable_inventory_is_distinct_from_failed_discovery() {
        let mut fixture = Fixture::default();
        assert_eq!(fixture.collect(Limits::default()), (Vec::new(), true));
        fixture.fault = Some((0, "pids", 0, libc::EACCES));
        assert_eq!(fixture.collect(Limits::default()), (Vec::new(), false));
    }

    #[test]
    fn cargo_configuration_and_manifest_outputs_protect_descriptor_free_builds() {
        let mut fixture = Fixture::default();
        fixture.invocation(
            41,
            "cargo",
            &["cargo", "build", "--manifest-path=/selected/Cargo.toml"],
            b"HOME=/builder\0",
        );
        fixture.put_configuration(
            "/workspace/.cargo/config.toml",
            "[build]\nbuild-dir='intermediate'",
        );
        fixture.put_configuration(
            "/builder/.cargo/config.toml",
            "[build]\nbuild-dir='/shared/objects'",
        );
        fixture.put_configuration(
            "/selected/Cargo.toml",
            "[package]\nname='example'\nversion='0.1.0'",
        );
        fixture.put_configuration(
            "/selected/.cargo/config.toml",
            "[build]\nbuild-dir='/wrong-configuration-base'",
        );
        let (paths, complete) = fixture.collect(Limits::default());
        assert!(complete);
        for path in [
            "/workspace/intermediate",
            "/shared/objects",
            "/selected/target",
        ] {
            assert!(paths.contains(&(41, path.into())), "{path}: {paths:?}");
        }
        assert!(!paths.contains(&(41, "/wrong-configuration-base".into())));
    }

    #[test]
    fn cargo_configuration_cache_is_shared_within_a_sweep_and_renewed_for_the_next() {
        let mut fixture = Fixture::default();
        for pid in [41, 42] {
            fixture.invocation(
                pid,
                "cargo",
                &["cargo", "build", "--target-dir=/final"],
                b"HOME=/builder\0",
            );
        }
        for output in ["/first-build-dir", "/changed-build-dir"] {
            fixture.put_configuration(
                "/workspace/.cargo/config.toml",
                &format!("[build]\nbuild-dir='{output}'"),
            );
            fixture.configuration_reads.borrow_mut().clear();
            let (paths, complete) = fixture.collect(Limits::default());
            assert!(complete);
            for pid in [41, 42] {
                assert!(paths.contains(&(pid, output.into())));
            }
            assert_eq!(
                fixture
                    .configuration_reads
                    .borrow()
                    .iter()
                    .filter(|path| {
                        path.as_path() == std::path::Path::new("/workspace/.cargo/config.toml")
                    })
                    .count(),
                1,
                "one shared workspace read per sweep, not one per compiler"
            );
            if output == "/changed-build-dir" {
                assert!(
                    !paths
                        .iter()
                        .any(|(_, path)| path == std::path::Path::new("/first-build-dir"))
                );
            }
        }
    }

    #[test]
    fn cargo_configuration_failures_keep_independent_references_and_revoke_coverage() {
        for failure in ["denied", "malformed", "template"] {
            let mut fixture = Fixture::default();
            fixture.invocation(
                41,
                "cargo",
                &[
                    "cargo",
                    "build",
                    "--config=build.build-dir='/inline-objects'",
                ],
                b"HOME=/builder\0CARGO_TARGET_DIR=/known-final\0",
            );
            fixture.add(42, "rustc", b"OUT_DIR=/other-build\0");
            fixture.put_configuration(
                "/workspace/.cargo/config.toml",
                if failure == "malformed" {
                    "[build]\nbuild-dir = ["
                } else {
                    "[build]\nbuild-dir='{workspace-root}/intermediate'"
                },
            );
            if failure == "denied" {
                fixture.denied_configuration = Some("/workspace/.cargo/config.toml".into());
            }
            let (paths, complete) = fixture.collect(Limits::default());
            assert!(!complete, "{failure}");
            for (pid, path) in [
                (41, "/known-final"),
                (41, "/inline-objects"),
                (42, "/other-build"),
            ] {
                assert!(paths.contains(&(pid, path.into())), "{failure}: {paths:?}");
            }
        }
    }

    #[test]
    fn cargo_environment_templates_hold_the_batch_on_macos_too() {
        // Unrecognized templates always hold the batch even when concrete
        // output flags are present.
        for name in ["cargo", "rustc"] {
            let mut fixture = Fixture::default();
            let args = if name == "cargo" {
                vec![name, "build", "--target-dir=/known-final"]
            } else {
                vec![name, "lib.rs", "--out-dir=/known-final"]
            };
            fixture.invocation(
                41,
                name,
                &args,
                b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={unknown-placeholder}/objects\0OUT_DIR=/resolved-output\0",
            );
            let (paths, complete) = fixture.collect(Limits::default());
            assert!(!complete, "{name}");
            assert!(paths.contains(&(41, "/known-final".into())));
            assert!(paths.contains(&(41, "/resolved-output".into())));
            assert!(
                !paths
                    .iter()
                    .any(|(_, path)| path.to_string_lossy().contains('{'))
            );
        }

        // `{cargo-cache-home}` with a usable HOME resolves cleanly on macOS too,
        // and `{workspace-root}` resolves when the workspace manifest is observed.
        let mut fixture = Fixture::default();
        fixture.put_configuration("/workspace/Cargo.toml", "[workspace]");
        fixture.invocation(
            41,
            "cargo",
            &["cargo", "build", "--target-dir=/known-final"],
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={workspace-root}/objects\0",
        );
        fixture.invocation(
            42,
            "rustc",
            &["rustc", "lib.rs", "--out-dir=/workspace/objects/debug/deps"],
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={workspace-root}/objects\0",
        );
        fixture.invocation(
            43,
            "cargo",
            &["cargo", "build", "--target-dir=/known-final"],
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={cargo-cache-home}/objects\0",
        );
        let (paths, complete) = fixture.collect(Limits::default());
        assert!(complete, "{paths:?}");
        assert!(paths.contains(&(41, "/workspace/objects".into())));
        assert!(paths.contains(&(42, "/workspace/objects/debug/deps".into())));
        assert!(paths.contains(&(43, "/builder/.cargo/objects".into())));
    }

    #[test]
    fn cargo_home_fallback_uses_the_observed_real_uid() {
        let mut fixture = Fixture::default();
        fixture.invocation(41, "cargo", &["cargo", "build", "--target-dir=/final"], b"");
        fixture.processes.get_mut(&41).unwrap().real_uid = 501;
        fixture.put_configuration(
            "/etc/passwd",
            "wrong:*:1000:1000::/wrong:/bin/sh\nbuilder:*:501:20::/Users/builder:/bin/zsh\n",
        );
        fixture.put_configuration(
            "/Users/builder/.cargo/config.toml",
            "[build]\nbuild-dir='/account-objects'",
        );
        fixture.put_configuration(
            "/wrong/.cargo/config.toml",
            "[build]\nbuild-dir='/wrong-objects'",
        );
        let (paths, complete) = fixture.collect(Limits::default());
        assert!(complete);
        assert!(paths.contains(&(41, "/account-objects".into())));
        assert!(!paths.contains(&(41, "/wrong-objects".into())));
    }

    #[test]
    fn configuration_io_cannot_renew_the_process_sweep_deadline() {
        let mut fixture = Fixture {
            configuration_time: Duration::from_secs(1),
            ..Fixture::default()
        };
        fixture.invocation(
            41,
            "cargo",
            &["cargo", "build", "--target-dir=/kept"],
            b"HOME=/builder\0",
        );
        let (paths, complete) = fixture.collect(Limits {
            time: Duration::from_secs(1),
            ..Limits::default()
        });
        assert!(!complete);
        assert!(paths.contains(&(41, "/kept".into())));
        assert_eq!(fixture.configuration_reads.borrow().len(), 1);
    }

    #[test]
    fn swiftpm_native_arguments_preserve_scopes_and_checked_coverage() {
        let temp = tempfile::tempdir().unwrap();
        let package = std::fs::canonicalize(temp.path()).unwrap();
        let cwd = package.join("Sources/Example");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(package.join("Package.swift"), "// swift-tools-version: 6.0").unwrap();
        for (name, args, env, expected, complete) in [
            (
                "swift-build",
                vec!["swift-build"],
                b"".as_slice(),
                vec![(41, package.join(".build"))],
                true,
            ),
            (
                "swift-build",
                vec![
                    "swift-build",
                    "--package-path=/selected",
                    "--scratch-path=relative",
                ],
                b"SWIFTPM_BUILD_DIR=/kept\0",
                vec![(41, PathBuf::from("/kept"))],
                false,
            ),
            (
                "swift-build",
                vec!["unknown-entrypoint"],
                b"SWIFTPM_BUILD_DIR=/kept\0",
                vec![(41, PathBuf::from("/kept"))],
                false,
            ),
            (
                "swift",
                vec!["swift", "script.swift", "--scratch-path=/decoy"],
                b"SWIFTPM_BUILD_DIR=/not-a-build\0",
                Vec::new(),
                true,
            ),
        ] {
            let mut fixture = Fixture::default();
            fixture.add(41, name, env);
            let mut raw = i32::try_from(args.len()).unwrap().to_ne_bytes().to_vec();
            raw.extend_from_slice(b"/usr/bin/swift-build\0\0");
            for arg in args {
                raw.extend_from_slice(arg.as_bytes());
                raw.push(0);
            }
            raw.extend_from_slice(env);
            let process = fixture.processes.get_mut(&41).unwrap();
            process.raw = raw;
            process.cwd = Some(cwd.clone());
            assert_eq!(fixture.collect(Limits::default()), (expected, complete));
        }
    }

    #[test]
    fn persistent_metadata_failures_revoke_coverage_without_erasing_other_builders() {
        for (field, nth) in [("identity", 1), ("arguments", 1), ("identity", 2)] {
            for code in [
                libc::EACCES,
                libc::EPERM,
                libc::EIO,
                libc::EINVAL,
                libc::ENOENT,
            ] {
                let mut fixture = Fixture {
                    fault_persists: true,
                    ..Fixture::default()
                };
                fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/unobserved\0");
                fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
                fixture.fault = Some((41, field, nth, code));
                let (paths, complete) = fixture.collect(Limits::default());
                assert!(!complete, "{field} {nth} {code}");
                assert_eq!(paths, vec![(42, PathBuf::from("/kept"))]);
                // Observed again in every round, then given up on.
                assert_eq!(fixture.pauses.get(), RETRY_ROUNDS, "{field} {nth} {code}");
            }
        }
    }

    #[test]
    fn a_read_that_fails_once_is_observed_again_not_counted_as_missing() {
        // A process between fork and exec, or exiting, fails KERN_PROCARGS2
        // with EIO or EINVAL for a moment (seen on a Mac Studio, 2026-12-10).
        for (field, nth) in [
            ("identity", 1),
            ("arguments", 1),
            ("cwd", 1),
            ("identity", 2),
        ] {
            for code in [libc::EIO, libc::EINVAL, libc::EACCES] {
                let mut fixture = Fixture::default();
                fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/recovered\0");
                fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
                fixture.fault = Some((41, field, nth, code));
                assert_eq!(
                    fixture.collect(Limits::default()),
                    (
                        vec![
                            (41, PathBuf::from("/recovered")),
                            (42, PathBuf::from("/kept"))
                        ],
                        true
                    ),
                    "{field} {nth} {code}"
                );
                assert_eq!(fixture.pauses.get(), 1, "{field} {nth} {code}");
            }
        }
    }

    #[test]
    fn without_root_a_failed_read_is_not_waited_for() {
        let mut fixture = Fixture {
            privileged: false,
            ..Fixture::default()
        };
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/unobserved\0");
        fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
        fixture.fault = Some((41, "arguments", 1, libc::EINVAL));
        assert_eq!(
            fixture.collect(Limits::default()),
            (vec![(42, PathBuf::from("/kept"))], false)
        );
        assert_eq!(fixture.pauses.get(), 0);
    }

    #[test]
    fn a_process_that_exits_while_unreadable_held_nothing() {
        let mut fixture = Fixture {
            fault_persists: true,
            exits_after_pauses: Some((41, 3)),
            ..Fixture::default()
        };
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/exiting\0");
        fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
        fixture.fault = Some((41, "arguments", 1, libc::EIO));
        assert_eq!(
            fixture.collect(Limits::default()),
            (vec![(42, PathBuf::from("/kept"))], true)
        );
        assert_eq!(fixture.pauses.get(), 3);
    }

    #[test]
    fn retries_cannot_renew_the_sweep_deadline() {
        let mut fixture = Fixture {
            fault_persists: true,
            ..Fixture::default()
        };
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/unobserved\0");
        fixture.fault = Some((41, "arguments", 1, libc::EIO));
        let (paths, complete) = fixture.collect(Limits {
            time: RETRY_PAUSE * 2 + RETRY_PAUSE / 2,
            ..Limits::default()
        });
        assert!(!complete);
        assert!(paths.is_empty());
        assert_eq!(fixture.pauses.get(), 3);
    }

    #[test]
    fn native_process_exit_is_not_an_inspection_failure() {
        for (field, nth) in [
            ("identity", 1),
            ("arguments", 1),
            ("cwd", 1),
            ("identity", 2),
        ] {
            let mut fixture = Fixture::default();
            fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/exited\0");
            fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/live\0");
            fixture.fault = Some((41, field, nth, libc::ESRCH));
            assert_eq!(
                fixture.collect(Limits::default()),
                (vec![(42, PathBuf::from("/live"))], true)
            );
        }
    }

    #[test]
    fn malformed_or_oversized_arguments_are_not_an_empty_complete_observation() {
        for raw in [
            Vec::new(),
            vec![0xff; 3],
            vec![0; sbh_mach::PROCESS_ARGUMENTS_MAX_BYTES + 1],
        ] {
            let mut fixture = Fixture::default();
            fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/bad\0");
            fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
            fixture.processes.get_mut(&41).unwrap().raw = raw;
            assert_eq!(
                fixture.collect(Limits::default()),
                (vec![(42, PathBuf::from("/kept"))], false)
            );
        }
    }

    #[test]
    fn missing_or_relative_cwd_keeps_absolute_paths_and_revokes_coverage() {
        for cwd in [None, Some(PathBuf::from("relative"))] {
            let mut fixture = Fixture::default();
            fixture.add(
                41,
                "rustc",
                b"CARGO_TARGET_DIR=../target\0SCCACHE_DIR=/kept\0",
            );
            fixture.processes.get_mut(&41).unwrap().cwd = cwd;
            assert_eq!(
                fixture.collect(Limits::default()),
                (vec![(41, PathBuf::from("/kept"))], false)
            );
        }
    }

    #[test]
    fn changed_identity_cannot_certify_absence_or_mix_builders() {
        for (privileged, exec_changed) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut fixture = Fixture {
                // An identity that keeps changing never produces a bracketed
                // observation, even after every allowed retry.
                changed: Some(41),
                changes_persist: true,
                privileged,
                exec_changed,
                ..Fixture::default()
            };
            fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/mixed\0");
            fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
            assert_eq!(
                fixture.collect(Limits::default()),
                (vec![(42, PathBuf::from("/kept"))], false)
            );
            assert_eq!(fixture.pauses.get(), RETRY_ROUNDS);
        }
    }

    #[test]
    fn exec_and_pid_reuse_are_reobserved_without_mixing_argument_or_cwd_records() {
        for (privileged, reused_pid, same_image) in [
            (false, false, false),
            (false, true, false),
            (false, false, true),
            (true, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            let mut fixture = Fixture {
                privileged,
                exec_changed: same_image,
                ..Fixture::default()
            };
            fixture.add(
                41,
                if reused_pid || same_image {
                    "rustc"
                } else {
                    "cargo"
                },
                b"CARGO_TARGET_DIR=../unverified-previous\0",
            );
            fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
            let mut replacement = Fixture::default();
            replacement.add(41, "rustc", b"CARGO_TARGET_DIR=../current-output\0");
            let mut process = replacement.processes.remove(&41).unwrap();
            process.cwd = Some("/replacement/workspace".into());
            fixture.replacement = Some((41, process));
            fixture.changed = (reused_pid || same_image).then_some(41);
            assert_eq!(
                fixture.collect(Limits::default()),
                (
                    vec![
                        (
                            41,
                            PathBuf::from("/replacement/workspace/../current-output")
                        ),
                        (42, PathBuf::from("/kept")),
                    ],
                    true
                ),
                "privileged: {privileged}, pid reused: {reused_pid}, same image: {same_image}"
            );
            assert_eq!(fixture.pauses.get(), 1);
            assert_eq!(
                fixture
                    .reads
                    .borrow()
                    .iter()
                    .filter(|entry| **entry == (41, "arguments"))
                    .count(),
                2,
                "a fresh identity must have a fresh argument record"
            );
        }
    }

    #[test]
    fn a_changed_process_that_exits_during_retry_does_not_block_other_builders() {
        let mut fixture = Fixture {
            changed: Some(41),
            exits_after_pauses: Some((41, 1)),
            ..Fixture::default()
        };
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/unverified\0");
        fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
        assert_eq!(
            fixture.collect(Limits::default()),
            (vec![(42, PathBuf::from("/kept"))], true)
        );
        assert_eq!(fixture.pauses.get(), 1);
    }

    #[test]
    fn exec_inside_one_native_identity_read_is_retried_without_root() {
        for (privileged, nth) in [(false, 1), (false, 2), (true, 1), (true, 2)] {
            let mut fixture = Fixture {
                privileged,
                identity_change_at: Some((41, nth)),
                ..Fixture::default()
            };
            fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/current\0");
            fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
            assert_eq!(
                fixture.collect(Limits::default()),
                (
                    vec![
                        (41, PathBuf::from("/current")),
                        (42, PathBuf::from("/kept"))
                    ],
                    true
                )
            );
            assert_eq!(fixture.pauses.get(), 1);
        }
    }

    #[test]
    fn identity_transition_retries_keep_the_original_deadline() {
        for (privileged, exec_changed) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let mut fixture = Fixture {
                privileged,
                exec_changed,
                changed: Some(41),
                ..Fixture::default()
            };
            fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/unverified\0");
            fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
            assert_eq!(
                fixture.collect(Limits {
                    time: RETRY_PAUSE,
                    ..Limits::default()
                }),
                (vec![(42, PathBuf::from("/kept"))], false)
            );
            assert_eq!(fixture.pauses.get(), 1);
            assert_eq!(
                fixture
                    .reads
                    .borrow()
                    .iter()
                    .filter(|entry| **entry == (41, "identity"))
                    .count(),
                2,
                "no metadata call starts after the deadline"
            );
        }
    }

    #[test]
    fn a_read_refused_after_a_non_root_identity_transition_is_not_retried_forever() {
        let mut fixture = Fixture {
            privileged: false,
            changed: Some(41),
            exec_changed: true,
            fault: Some((41, "arguments", 2, libc::EACCES)),
            fault_persists: true,
            ..Fixture::default()
        };
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/unverified\0");
        fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/kept\0");
        assert_eq!(
            fixture.collect(Limits::default()),
            (vec![(42, PathBuf::from("/kept"))], false)
        );
        assert_eq!(fixture.pauses.get(), 1);
    }

    #[test]
    fn discovery_and_last_identity_read_consume_the_original_deadline() {
        let fixture = Fixture {
            discovery_time: Duration::from_secs(2),
            ..Fixture::default()
        };
        let limits = Limits {
            time: Duration::from_secs(2),
            ..Limits::default()
        };
        assert_eq!(fixture.collect(limits), (Vec::new(), false));
        let mut fixture = Fixture {
            step: Duration::from_secs(1),
            ..Fixture::default()
        };
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/verified\0");
        let (paths, complete) = fixture.collect(Limits {
            time: Duration::from_secs(5),
            ..limits
        });
        assert_eq!(paths, vec![(41, PathBuf::from("/verified"))]);
        assert!(
            !complete,
            "the final identity syscall finished at the deadline"
        );
        assert_eq!(fixture.reads.borrow().len(), 5);
    }

    #[test]
    fn exhausted_budget_does_not_start_another_metadata_call() {
        let mut fixture = Fixture {
            step: Duration::from_secs(1),
            ..Fixture::default()
        };
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/unknown\0");
        let result = fixture.collect(Limits {
            time: Duration::from_secs(3),
            ..Limits::default()
        });
        assert_eq!(result, (Vec::new(), false));
        assert_eq!(
            *fixture.reads.borrow(),
            vec![(0, "pids"), (41, "identity"), (41, "arguments")]
        );
    }

    #[test]
    fn exact_pid_and_path_limits_do_not_claim_truncated_discovery_complete() {
        for cap in 1..=3 {
            let mut fixture = Fixture::default();
            fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/a\0");
            fixture.add(42, "rustc", b"CARGO_TARGET_DIR=/b\0");
            let (paths, complete) = fixture.collect(Limits {
                pids: cap,
                ..Limits::default()
            });
            assert_eq!(paths.len(), cap.min(2));
            assert_eq!(complete, cap >= 2);
            let (paths, complete) = fixture.collect(Limits {
                paths: cap,
                ..Limits::default()
            });
            assert_eq!(paths.len(), cap.min(2));
            assert_eq!(complete, cap >= 2);
        }
    }

    #[test]
    fn retained_path_bytes_are_bounded_independently_of_path_count() {
        let mut fixture = Fixture::default();
        fixture.add(41, "rustc", b"CARGO_TARGET_DIR=/one\0SCCACHE_DIR=/two\0");
        for bytes in [3, 4, 7, 8, 9] {
            let (paths, complete) = fixture.collect(Limits {
                bytes,
                ..Limits::default()
            });
            assert!(
                paths
                    .iter()
                    .map(|(_, path)| path.as_os_str().as_encoded_bytes().len())
                    .sum::<usize>()
                    <= bytes
            );
            assert_eq!(paths.len(), (bytes / 4).min(2));
            assert_eq!(complete, bytes >= 8);
        }
    }

    #[test]
    fn unrelated_and_own_processes_do_not_require_argument_access() {
        let mut fixture = Fixture::default();
        fixture.add(41, "bash", b"CARGO_TARGET_DIR=/unrelated\0");
        fixture.add(99, "rustc", b"CARGO_TARGET_DIR=/own\0");
        fixture.fault = Some((41, "arguments", 0, libc::EACCES));
        assert_eq!(fixture.collect(Limits::default()), (Vec::new(), true));
        assert_eq!(*fixture.reads.borrow(), vec![(0, "pids"), (41, "identity")]);
    }

    #[test]
    fn independent_builders_sharing_a_directory_retain_both_identities() {
        let mut fixture = Fixture::default();
        for pid in [41, 42] {
            fixture.add(
                pid,
                "rustc",
                b"CARGO_TARGET_DIR=/shared\0SCCACHE_DIR=/shared\0",
            );
        }
        assert_eq!(
            fixture.collect(Limits {
                paths: 2,
                bytes: 14,
                ..Limits::default()
            }),
            (
                vec![
                    (41, PathBuf::from("/shared")),
                    (42, PathBuf::from("/shared"))
                ],
                true
            )
        );
    }
}
