//! Fresh, coverage-aware descriptor observations for every candidate root.
//!
//! Native enumeration is not an atomic process snapshot. Access failures and
//! exhausted work budgets are missing evidence, never an empty safe inventory.
//! Process generations bracket descriptor reads; positive observations from
//! other processes survive a failed or changed process. No argv is inspected.

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{
    OpenFile, OpenFileKind, OpenFileMode, OpenFilesResult, ProcFdInfo, ProcFdType,
    macos_process_path_variants, observed_process_path_under_root, open_file_kind, open_file_mode,
    proc_listpids_safe, proc_pid_list_fds, proc_pidfdinfo_vnode_path,
};
use crate::platform::macos::libproc::native_or;
use crate::platform::types::{OPEN_FILES_MAX_PIDS, OPEN_FILES_SCAN_BUDGET};
use sbh_mach::ProcessGeneration;

const MAX_DESCRIPTORS: usize = 262_144;
const MAX_DESCRIPTORS_PER_PID: usize = 131_072;
const MAX_RETAINED_PATH_BYTES: usize = 8 * 1024 * 1024;
const MAX_GENERATION_RESTARTS: usize = 2;

#[derive(Clone, Copy)]
struct Limits {
    time: Duration,
    pids: usize,
    descriptors: usize,
    per_pid: usize,
    bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            time: OPEN_FILES_SCAN_BUDGET,
            pids: OPEN_FILES_MAX_PIDS,
            descriptors: MAX_DESCRIPTORS,
            per_pid: MAX_DESCRIPTORS_PER_PID,
            bytes: MAX_RETAINED_PATH_BYTES,
        }
    }
}

trait ProcessAccess {
    type Descriptor;

    fn pids(&self) -> io::Result<Vec<i32>>;
    fn identity(&self, pid: i32) -> io::Result<ProcessGeneration>;
    fn descriptors(&self, pid: i32) -> io::Result<Vec<Self::Descriptor>>;
    fn reference(
        &self,
        pid: i32,
        descriptor: Self::Descriptor,
        roots: &[PathBuf],
    ) -> io::Result<Option<OpenFile>>;
    fn now(&self) -> Instant;
    /// Whether this process runs as root, which can read every descriptor
    /// the kernel does not guard.
    fn privileged(&self) -> bool;
}

struct NativeProcesses;

impl ProcessAccess for NativeProcesses {
    type Descriptor = ProcFdInfo;

    fn pids(&self) -> io::Result<Vec<i32>> {
        proc_listpids_safe()
    }

    fn identity(&self, pid: i32) -> io::Result<ProcessGeneration> {
        sbh_mach::proc_pid_generation(pid)
    }

    fn descriptors(&self, pid: i32) -> io::Result<Vec<ProcFdInfo>> {
        proc_pid_list_fds(pid)
    }

    fn reference(
        &self,
        pid: i32,
        descriptor: ProcFdInfo,
        roots: &[PathBuf],
    ) -> io::Result<Option<OpenFile>> {
        let fd = descriptor.proc_fd.0;
        if fd < 0 {
            return Err(io::Error::other("invalid process descriptor"));
        }
        let kind = descriptor
            .fd_type()
            .map_err(|_| io::Error::other("unknown process descriptor type"))?;
        if kind == ProcFdType::SOCKET {
            let Some(bound) = sbh_mach::proc_pid_unix_socket_path(pid, fd)? else {
                return Ok(None);
            };
            // Relative bindings cannot be reconstructed from a later cwd.
            // Preserve the existing absolute-bound-socket observation scope.
            return Ok(
                observed_process_path_under_root(&bound, roots).map(|path| OpenFile {
                    pid,
                    path,
                    fd: Some(fd),
                    kind: OpenFileKind::Socket,
                    mode: OpenFileMode::ReadWrite,
                }),
            );
        }
        if kind != ProcFdType::VNODE {
            return Ok(None);
        }
        let info = proc_pidfdinfo_vnode_path(pid, fd)?
            .ok_or_else(|| native_or(io::Error::other("vnode descriptor returned no metadata")))?;
        let path = info
            .path()
            .map_err(|_| io::Error::other("invalid vnode pathname"))?;
        if !path.is_absolute() {
            return Err(io::Error::other("vnode pathname is not absolute"));
        }
        Ok(
            observed_process_path_under_root(path, roots).map(|path| OpenFile {
                pid,
                path,
                fd: Some(fd),
                kind: open_file_kind(&info),
                mode: open_file_mode(info.pfi.fi_openflags),
            }),
        )
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn privileged(&self) -> bool {
        nix::unistd::geteuid().is_root()
    }
}

/// One fresh descriptor sweep, not one sweep or cached verdict per root.
/// Bounds cover attempted work and retained results, not the native adapter's
/// temporary enumeration buffers or a kernel call that blocks indefinitely.
pub(super) fn collect(roots: &[PathBuf]) -> io::Result<OpenFilesResult> {
    let mut variants: Vec<_> = roots
        .iter()
        .flat_map(|root| macos_process_path_variants(root))
        .collect();
    variants.sort();
    variants.dedup();
    collect_with(&NativeProcesses, &variants, Limits::default())
}

fn incomplete(result: &mut OpenFilesResult, reason: &'static str) {
    result.complete = false;
    result
        .incomplete_reason
        .get_or_insert_with(|| reason.to_owned());
}

fn gone(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::ESRCH)
}

#[allow(clippy::too_many_lines)] // one shared budget and per-process publication boundary
fn collect_with(
    access: &impl ProcessAccess,
    roots: &[PathBuf],
    limits: Limits,
) -> io::Result<OpenFilesResult> {
    let mut result = OpenFilesResult::complete(Vec::new());
    if roots.is_empty() {
        return Ok(result);
    }
    let started = access.now();
    let in_budget = || {
        access
            .now()
            .checked_duration_since(started)
            .is_some_and(|elapsed| elapsed < limits.time)
    };
    if !in_budget() {
        incomplete(
            &mut result,
            "macOS descriptor inspection deadline exhausted",
        );
        return Ok(result);
    }
    let pids = access.pids()?;
    let mut visited = BTreeSet::new();
    let mut descriptors_seen = 0_usize;
    let mut retained_bytes = 0_usize;
    'processes: for (seen, pid) in pids.into_iter().enumerate() {
        if seen >= limits.pids || !in_budget() {
            incomplete(&mut result, "macOS process discovery budget exhausted");
            break;
        }
        if pid == 0 || !visited.insert(pid) {
            continue;
        }
        if pid < 0 {
            incomplete(
                &mut result,
                "macOS process inventory contained an invalid pid",
            );
            continue;
        }
        let first = result.files.len();
        let bytes_before = retained_bytes;
        let complete_before = result.complete;
        let reason_before = result.incomplete_reason.clone();
        let mut within_pid = 0;
        let mut restarts = 0;
        loop {
            if !in_budget() {
                incomplete(
                    &mut result,
                    "macOS descriptor inspection deadline exhausted",
                );
                break 'processes;
            }
            let before = match access.identity(pid) {
                Ok(identity) => identity,
                Err(error) => {
                    if !gone(&error) {
                        incomplete(&mut result, "macOS process identity was unreadable");
                    }
                    continue 'processes;
                }
            };
            if !in_budget() {
                incomplete(
                    &mut result,
                    "macOS descriptor inspection deadline exhausted",
                );
                break 'processes;
            }
            let descriptors = match access.descriptors(pid) {
                Ok(descriptors) => descriptors,
                Err(error) => {
                    if !gone(&error) {
                        incomplete(
                            &mut result,
                            "macOS process descriptor inventory was unreadable",
                        );
                    }
                    continue 'processes;
                }
            };
            let mut exited = false;
            let mut stop = false;
            let mut pid_exhausted = false;
            for descriptor in descriptors {
                if !in_budget() || descriptors_seen >= limits.descriptors {
                    incomplete(&mut result, "macOS descriptor inspection budget exhausted");
                    stop = true;
                    break;
                }
                if within_pid >= limits.per_pid {
                    incomplete(&mut result, "macOS per-process descriptor limit exhausted");
                    pid_exhausted = true;
                    break;
                }
                descriptors_seen += 1;
                within_pid += 1;
                match access.reference(pid, descriptor, roots) {
                    Ok(Some(reference)) => {
                        let bytes = reference.path.as_os_str().as_encoded_bytes().len();
                        if bytes > limits.bytes.saturating_sub(retained_bytes) {
                            incomplete(&mut result, "macOS descriptor pathname budget exhausted");
                            stop = true;
                            break;
                        }
                        retained_bytes += bytes;
                        result.files.push(reference);
                    }
                    Ok(None) => {}
                    Err(error) if gone(&error) => {
                        exited = true;
                        break;
                    }
                    // A descriptor can close after its inventory was read. Only
                    // the descriptor-level EBADF is benign; list/identity errors
                    // with the same errno still represent missing coverage.
                    Err(error) if error.raw_os_error() == Some(libc::EBADF) => {}
                    // A native ENOENT for a descriptor is an open file that was
                    // unlinked (Spotlight's mds held one): it lies under no root.
                    Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
                    // As root every descriptor is readable except those the kernel
                    // guards: routined's SQLite caches refuse PROC_PIDFDVNODEPATHINFO
                    // with EPERM even to root, on every Mac. They are system
                    // daemons' own container files; counting them as unknown use
                    // left coverage incomplete on every pass, so nothing was ever
                    // deleted. Without root, EPERM is a missing privilege and
                    // still revokes coverage.
                    Err(error)
                        if access.privileged() && error.raw_os_error() == Some(libc::EPERM) => {}
                    Err(_) => incomplete(&mut result, "macOS descriptor metadata was unreadable"),
                }
            }
            let mut changed = false;
            let verified = if exited {
                false
            } else if !in_budget() {
                incomplete(
                    &mut result,
                    "macOS descriptor inspection deadline exhausted",
                );
                stop = true;
                false
            } else {
                match access.identity(pid) {
                    Ok(after) if after == before => true,
                    Ok(_) => {
                        changed = true;
                        false
                    }
                    Err(error) if gone(&error) => false,
                    Err(_) => {
                        incomplete(
                            &mut result,
                            "macOS process changed during descriptor inspection",
                        );
                        false
                    }
                }
            };
            if !verified {
                // Exec can replace descriptor numbers without changing the PID or
                // start time. Discard the entire superseded inventory.
                result.files.truncate(first);
                retained_bytes = bytes_before;
            }
            if changed {
                if !stop && !pid_exhausted && restarts < MAX_GENERATION_RESTARTS {
                    restarts += 1;
                    // Only this generation's missing evidence is replaced. Earlier
                    // processes' coverage stays unchanged, and attempted descriptor
                    // work still counts against both the global and per-PID limits.
                    result.complete = complete_before;
                    result.incomplete_reason.clone_from(&reason_before);
                    continue;
                }
                incomplete(
                    &mut result,
                    "macOS process kept changing during descriptor inspection",
                );
            }
            if stop {
                break 'processes;
            }
            break;
        }
    }
    result.files.sort_by(|left, right| {
        left.pid
            .cmp(&right.pid)
            .then_with(|| left.fd.cmp(&right.fd))
            .then_with(|| left.path.cmp(&right.path))
    });
    // The last failed syscall, identity recheck and ordering count too.
    if !in_budget() {
        incomplete(
            &mut result,
            "macOS descriptor inspection deadline exhausted",
        );
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    struct Fixture {
        pids: Vec<i32>,
        files: BTreeMap<i32, Vec<i32>>,
        after_exec_files: BTreeMap<i32, Vec<i32>>,
        exec_once: Option<i32>,
        exec_churn: Option<i32>,
        identity_fault_at: Option<(usize, i32)>,
        fault: Option<(i32, &'static str, i32)>,
        changed: Option<i32>,
        calls: RefCell<Vec<(i32, &'static str)>>,
        now: Cell<Instant>,
        step: Duration,
        discovery_step: Duration,
        privileged: bool,
    }

    impl Default for Fixture {
        fn default() -> Self {
            Self {
                pids: vec![41, 42],
                files: BTreeMap::from([(41, vec![0, 1]), (42, vec![0])]),
                after_exec_files: BTreeMap::new(),
                exec_once: None,
                exec_churn: None,
                identity_fault_at: None,
                fault: None,
                changed: None,
                calls: RefCell::new(Vec::new()),
                now: Cell::new(Instant::now()),
                step: Duration::ZERO,
                discovery_step: Duration::ZERO,
                privileged: false,
            }
        }
    }

    impl Fixture {
        fn record(&self, pid: i32, field: &'static str) -> io::Result<()> {
            self.calls.borrow_mut().push((pid, field));
            self.now.set(self.now.get() + self.step);
            if let Some((target, name, code)) = self.fault
                && target == pid
                && name == field
            {
                return Err(io::Error::from_raw_os_error(code));
            }
            Ok(())
        }

        fn scan(&self, limits: Limits) -> OpenFilesResult {
            collect_with(self, &[PathBuf::from("/scan")], limits).unwrap()
        }

        fn count(&self, pid: i32, field: &'static str) -> usize {
            self.calls
                .borrow()
                .iter()
                .filter(|call| **call == (pid, field))
                .count()
        }

        fn reference_count(&self, pid: i32) -> usize {
            self.count(pid, "fd0") + self.count(pid, "fd1")
        }

        fn execs_with_new_descriptors() -> Self {
            Self {
                pids: vec![41],
                files: BTreeMap::from([(41, vec![0])]),
                after_exec_files: BTreeMap::from([(41, vec![7])]),
                exec_once: Some(41),
                ..Self::default()
            }
        }
    }

    impl ProcessAccess for Fixture {
        type Descriptor = i32;

        fn pids(&self) -> io::Result<Vec<i32>> {
            self.record(0, "pids")?;
            self.now.set(self.now.get() + self.discovery_step);
            Ok(self.pids.clone())
        }

        fn identity(&self, pid: i32) -> io::Result<ProcessGeneration> {
            self.record(pid, "identity")?;
            let count = self.count(pid, "identity");
            if let Some((nth, code)) = self.identity_fault_at
                && count == nth
            {
                return Err(io::Error::from_raw_os_error(code));
            }
            let exec_version = if self.exec_churn == Some(pid) {
                i32::try_from(self.count(pid, "descriptors")).unwrap()
            } else {
                i32::from(self.exec_once == Some(pid) && self.reference_count(pid) > 0)
            };
            Ok(ProcessGeneration {
                unique_id: 100
                    + if self.changed == Some(pid) {
                        u64::try_from(count).unwrap()
                    } else {
                        0
                    },
                exec_version,
            })
        }

        fn descriptors(&self, pid: i32) -> io::Result<Vec<i32>> {
            self.record(pid, "descriptors")?;
            let files = if self.exec_once == Some(pid) && self.reference_count(pid) > 0 {
                &self.after_exec_files
            } else {
                &self.files
            };
            Ok(files.get(&pid).cloned().unwrap_or_default())
        }

        fn reference(&self, pid: i32, fd: i32, roots: &[PathBuf]) -> io::Result<Option<OpenFile>> {
            self.record(pid, if fd == 0 { "fd0" } else { "fd1" })?;
            let path = PathBuf::from(format!("/scan/pid-{pid}/fd-{fd}"));
            Ok(roots
                .iter()
                .any(|root| path.starts_with(root))
                .then_some(OpenFile {
                    pid,
                    path,
                    fd: Some(fd),
                    kind: OpenFileKind::Regular,
                    mode: OpenFileMode::Read,
                }))
        }

        fn now(&self) -> Instant {
            self.now.get()
        }

        fn privileged(&self) -> bool {
            self.privileged
        }
    }

    #[test]
    fn readable_inventory_is_complete_and_sorted() {
        let fixture = Fixture {
            pids: vec![42, 41],
            ..Fixture::default()
        };
        let result = fixture.scan(Limits::default());
        assert!(result.complete);
        assert!(result.incomplete_reason.is_none());
        assert_eq!(
            result
                .files
                .iter()
                .map(|file| (file.pid, file.fd))
                .collect::<Vec<_>>(),
            vec![(41, Some(0)), (41, Some(1)), (42, Some(0))]
        );
    }

    #[test]
    fn unreadable_process_preserves_other_processes_and_revokes_coverage() {
        for field in ["identity", "descriptors"] {
            for code in [
                libc::EACCES,
                libc::EPERM,
                libc::EIO,
                libc::EBADF,
                libc::ENOENT,
            ] {
                let fixture = Fixture {
                    fault: Some((41, field, code)),
                    ..Fixture::default()
                };
                let result = fixture.scan(Limits::default());
                assert!(!result.complete, "{field}: {code}");
                assert!(result.incomplete_reason.is_some());
                assert_eq!(result.files.len(), 1);
                assert_eq!(result.files[0].pid, 42);
            }
        }
    }

    #[test]
    fn unreadable_descriptor_keeps_other_descriptors_of_the_same_process() {
        let fixture = Fixture {
            fault: Some((41, "fd0", libc::EACCES)),
            ..Fixture::default()
        };
        let result = fixture.scan(Limits::default());
        assert!(!result.complete);
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files[0].pid, 41);
        assert_eq!(result.files[0].fd, Some(1));
        assert_eq!(result.files[1].pid, 42);
    }

    #[test]
    fn a_guarded_descriptor_is_not_missing_coverage_only_for_root() {
        // routined's guarded SQLite descriptors refuse even root with EPERM.
        for privileged in [false, true] {
            let fixture = Fixture {
                fault: Some((41, "fd0", libc::EPERM)),
                privileged,
                ..Fixture::default()
            };
            let result = fixture.scan(Limits::default());
            assert_eq!(result.complete, privileged, "privileged={privileged}");
            assert_eq!(result.files.len(), 2);
        }
        // Root still loses coverage for any other descriptor error, and for
        // EPERM on a process's identity or descriptor list.
        for (field, code) in [
            ("fd0", libc::EACCES),
            ("fd0", libc::EIO),
            ("identity", libc::EPERM),
            ("descriptors", libc::EPERM),
        ] {
            let fixture = Fixture {
                fault: Some((41, field, code)),
                privileged: true,
                ..Fixture::default()
            };
            assert!(!fixture.scan(Limits::default()).complete, "{field}: {code}");
        }
    }

    #[test]
    fn closed_descriptor_and_exited_process_are_not_permission_failures() {
        for field in ["identity", "descriptors", "fd1"] {
            let fixture = Fixture {
                fault: Some((41, field, libc::ESRCH)),
                ..Fixture::default()
            };
            let result = fixture.scan(Limits::default());
            assert!(result.complete);
            assert_eq!(result.files.len(), 1);
            assert_eq!(result.files[0].pid, 42);
        }
        // A descriptor closed since the inventory (EBADF), or whose file was
        // unlinked (ENOENT): neither is missing coverage.
        for code in [libc::EBADF, libc::ENOENT] {
            let fixture = Fixture {
                fault: Some((41, "fd0", code)),
                ..Fixture::default()
            };
            let result = fixture.scan(Limits::default());
            assert!(result.complete, "errno {code}");
            assert_eq!(result.files.len(), 2);
        }
    }

    #[test]
    fn reused_pid_does_not_publish_mixed_descriptor_evidence() {
        let fixture = Fixture {
            changed: Some(41),
            ..Fixture::default()
        };
        let result = fixture.scan(Limits::default());
        assert!(!result.complete);
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].pid, 42);
    }

    #[test]
    fn exec_reenumerates_descriptors_and_replaces_superseded_evidence() {
        let fixture = Fixture::execs_with_new_descriptors();
        let result = fixture.scan(Limits {
            bytes: "/scan/pid-41/fd-7".len(),
            ..Limits::default()
        });
        assert!(result.complete);
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].fd, Some(7));
        assert_eq!(result.files[0].path, PathBuf::from("/scan/pid-41/fd-7"));
        assert_eq!(fixture.count(41, "descriptors"), 2);
        assert_eq!(fixture.count(41, "identity"), 4);
    }

    #[test]
    fn persistent_exec_never_certifies_an_empty_descriptor_inventory() {
        let fixture = Fixture {
            pids: vec![41],
            files: BTreeMap::new(),
            exec_churn: Some(41),
            ..Fixture::default()
        };
        let result = fixture.scan(Limits::default());
        assert!(!result.complete);
        assert!(result.files.is_empty());
        assert_eq!(
            fixture.count(41, "descriptors"),
            MAX_GENERATION_RESTARTS + 1
        );
        assert_eq!(
            fixture.count(41, "identity"),
            2 * (MAX_GENERATION_RESTARTS + 1)
        );
    }

    #[test]
    fn a_recovered_exec_does_not_repair_another_processes_missing_coverage() {
        let mut fixture = Fixture {
            pids: vec![42, 41],
            fault: Some((42, "fd0", libc::EACCES)),
            ..Fixture::execs_with_new_descriptors()
        };
        fixture.files.insert(42, vec![0]);
        let result = fixture.scan(Limits::default());
        assert!(!result.complete);
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].pid, 41);
        assert_eq!(result.files[0].fd, Some(7));
        assert_eq!(
            result.incomplete_reason.as_deref(),
            Some("macOS descriptor metadata was unreadable")
        );
    }

    #[test]
    fn exec_retries_cannot_renew_descriptor_or_wall_clock_budgets() {
        for limits in [
            Limits {
                descriptors: 1,
                ..Limits::default()
            },
            Limits {
                per_pid: 1,
                ..Limits::default()
            },
        ] {
            let fixture = Fixture::execs_with_new_descriptors();
            let result = fixture.scan(limits);
            assert!(!result.complete);
            assert!(result.files.is_empty());
            assert_eq!(fixture.reference_count(41), 1);
        }
        assert!(
            Fixture::execs_with_new_descriptors()
                .scan(Limits {
                    descriptors: 2,
                    per_pid: 2,
                    ..Limits::default()
                })
                .complete
        );
        let fixture = Fixture {
            step: Duration::from_secs(1),
            ..Fixture::execs_with_new_descriptors()
        };
        let result = fixture.scan(Limits {
            time: Duration::from_secs(5),
            ..Limits::default()
        });
        assert!(!result.complete);
        assert!(result.files.is_empty());
        assert_eq!(fixture.count(41, "identity"), 2);
        assert_eq!(fixture.count(41, "descriptors"), 1);
    }

    #[test]
    fn a_newly_unreadable_generation_cannot_reuse_earlier_descriptor_evidence() {
        let fixture = Fixture {
            identity_fault_at: Some((3, libc::EACCES)),
            ..Fixture::execs_with_new_descriptors()
        };
        let result = fixture.scan(Limits::default());
        assert!(!result.complete);
        assert!(result.files.is_empty());
        assert_eq!(fixture.count(41, "descriptors"), 1);
    }

    #[test]
    fn multiple_roots_share_one_process_and_descriptor_sweep() {
        let fixture = Fixture::default();
        let result = collect_with(
            &fixture,
            &[
                PathBuf::from("/scan/pid-41"),
                PathBuf::from("/scan/pid-42"),
                PathBuf::from("/scan"),
            ],
            Limits::default(),
        )
        .unwrap();
        assert!(result.complete);
        assert_eq!(result.files.len(), 3);
        let calls = fixture.calls.borrow();
        assert_eq!(
            calls.iter().filter(|(_, field)| *field == "pids").count(),
            1
        );
        assert_eq!(
            calls
                .iter()
                .filter(|(_, field)| *field == "descriptors")
                .count(),
            2
        );
        assert_eq!(
            calls
                .iter()
                .filter(|(_, field)| matches!(*field, "fd0" | "fd1"))
                .count(),
            3
        );
    }

    #[test]
    fn per_pid_limit_preserves_later_processes_and_exact_eof() {
        let fixture = Fixture::default();
        let result = fixture.scan(Limits {
            per_pid: 1,
            ..Limits::default()
        });
        assert!(!result.complete);
        assert_eq!(result.files.len(), 2);
        assert_eq!(result.files[1].pid, 42);
        assert!(
            Fixture::default()
                .scan(Limits {
                    per_pid: 2,
                    ..Limits::default()
                })
                .complete
        );
    }

    #[test]
    fn total_descriptor_and_pid_limits_distinguish_exact_eof_from_truncation() {
        for descriptors in 0..=4 {
            let result = Fixture::default().scan(Limits {
                descriptors,
                ..Limits::default()
            });
            assert_eq!(result.files.len(), descriptors.min(3));
            assert_eq!(result.complete, descriptors >= 3);
        }
        for pids in 0..=3 {
            let result = Fixture::default().scan(Limits {
                pids,
                ..Limits::default()
            });
            assert_eq!(result.complete, pids >= 2);
        }
    }

    #[test]
    fn pathname_retention_budget_has_an_exact_boundary() {
        let fixture = Fixture {
            pids: vec![42],
            ..Fixture::default()
        };
        let bytes = "/scan/pid-42/fd-0".len();
        assert!(
            fixture
                .scan(Limits {
                    bytes,
                    ..Limits::default()
                })
                .complete
        );
        let result = fixture.scan(Limits {
            bytes: bytes - 1,
            ..Limits::default()
        });
        assert!(!result.complete);
        assert!(result.files.is_empty());
    }

    #[test]
    fn deadline_includes_empty_discovery_and_does_not_start_another_syscall() {
        let fixture = Fixture {
            pids: Vec::new(),
            discovery_step: Duration::from_secs(2),
            ..Fixture::default()
        };
        assert!(
            !fixture
                .scan(Limits {
                    time: Duration::from_secs(1),
                    ..Limits::default()
                })
                .complete
        );
        let fixture = Fixture {
            step: Duration::from_secs(1),
            ..Fixture::default()
        };
        let result = fixture.scan(Limits {
            time: Duration::from_secs(2),
            ..Limits::default()
        });
        assert!(!result.complete);
        assert!(result.files.is_empty());
        assert_eq!(*fixture.calls.borrow(), vec![(0, "pids"), (41, "identity")]);
    }

    #[test]
    fn late_final_identity_retains_verified_positive_but_not_complete_verdict() {
        let fixture = Fixture {
            pids: vec![42],
            step: Duration::from_secs(1),
            ..Fixture::default()
        };
        let result = fixture.scan(Limits {
            time: Duration::from_secs(5),
            ..Limits::default()
        });
        assert!(!result.complete);
        assert_eq!(result.files.len(), 1);
        assert_eq!(result.files[0].pid, 42);
    }

    #[test]
    fn missing_scope_and_failed_discovery_have_distinct_results() {
        let fixture = Fixture {
            fault: Some((0, "pids", libc::EACCES)),
            ..Fixture::default()
        };
        let empty = collect_with(&fixture, &[], Limits::default()).unwrap();
        assert!(empty.complete);
        assert!(fixture.calls.borrow().is_empty());
        assert!(collect_with(&fixture, &[PathBuf::from("/scan")], Limits::default()).is_err());
    }

    #[test]
    fn successive_observations_do_not_reuse_an_empty_negative_snapshot() {
        let mut fixture = Fixture {
            files: BTreeMap::new(),
            ..Fixture::default()
        };
        let first = fixture.scan(Limits::default());
        assert!(first.complete);
        assert!(first.files.is_empty());
        fixture.files.insert(42, vec![0]);
        let second = fixture.scan(Limits::default());
        assert!(second.complete);
        assert_eq!(second.files.len(), 1);
    }
}
