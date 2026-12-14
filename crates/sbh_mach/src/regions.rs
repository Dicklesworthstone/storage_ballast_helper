//! Error-preserving iteration over native file-backed memory mappings.
//!
//! libproc returns zero on syscall failure and leaves the reason in errno.
//! A zero result must not be converted to generic `NotFound`: callers need to
//! distinguish an exhausted vnode query from inaccessible process memory.

use std::io;
use std::mem::{MaybeUninit, size_of};

use crate::ProcRegionWithPathInfo;

// XNU bsd/sys/proc_info.h: same result layout as PROC_PIDREGIONPATHINFO,
// but skip anonymous regions instead of returning every VM allocation.
const PROC_PIDREGIONPATHINFO2: i32 = 22;

// XNU bsd/sys/proc_info_private.h declares this fixed, 56-byte API. Unlike
// process start time, its identity version changes on exec, including exec of
// the same binary. See kern_exec.c's proc_setpidversion call.
const PROC_PIDUNIQIDENTIFIERINFO: i32 = 17;

#[repr(C)]
#[derive(Default)]
struct ProcUniqueIdentifierInfo {
    executable_uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    identity_version: i32,
    original_parent_version: i32,
    reserved: [u64; 2],
}

const _: () = {
    assert!(size_of::<ProcUniqueIdentifierInfo>() == 56);
    assert!(std::mem::offset_of!(ProcUniqueIdentifierInfo, unique_id) == 16);
    assert!(std::mem::offset_of!(ProcUniqueIdentifierInfo, identity_version) == 32);
    assert!(std::mem::offset_of!(ProcUniqueIdentifierInfo, reserved) == 40);
};

/// Identity of one incarnation of a process and its executable image.
///
/// Equal start times alone do not bracket descriptor or VM inventories: exec
/// replaces those inventories without creating a new process. This observation
/// detects completed exec transitions, not changes after the final check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessGeneration {
    /// Kernel identifier that changes when a PID is reused.
    pub unique_id: u64,
    /// Kernel identity version that changes when the process executes an image.
    pub exec_version: i32,
}

/// Read the kernel's process and exec generation without fetching task counters.
/// Native failures and short records remain errors, never a default identity.
#[allow(unsafe_code)]
pub fn proc_pid_generation(pid: i32) -> io::Result<ProcessGeneration> {
    if pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "process generation requires a positive process id",
        ));
    }
    let size = i32::try_from(size_of::<ProcUniqueIdentifierInfo>())
        .map_err(|_| io::Error::other("process identity buffer size overflow"))?;
    let mut info = ProcUniqueIdentifierInfo::default();
    // SAFETY: info is initialized, aligned storage for the fixed native ABI.
    // The exact capacity is supplied and the returned size is checked below.
    let returned = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    let errno = (returned <= 0)
        .then(|| io::Error::last_os_error().raw_os_error())
        .flatten();
    generation_from_record(returned, errno, &info)
}

fn generation_from_record(
    returned: i32,
    errno: Option<i32>,
    info: &ProcUniqueIdentifierInfo,
) -> io::Result<ProcessGeneration> {
    if returned <= 0 {
        return Err(match errno {
            Some(code) if code != 0 => io::Error::from_raw_os_error(code),
            _ => io::Error::other("native process identity query failed without errno"),
        });
    }
    if usize::try_from(returned).ok() != Some(size_of::<ProcUniqueIdentifierInfo>())
        || info.unique_id == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native process identity record was incomplete or invalid",
        ));
    }
    Ok(ProcessGeneration {
        unique_id: info.unique_id,
        exec_version: info.identity_version,
    })
}

/// Observe the next file-backed region at or after `address`.
///
/// `None` is XNU's EINVAL termination signal for this specific, fixed-flavor
/// query. Other native failures retain their errno. This is not an atomic VM
/// snapshot: XNU can also terminate this query when a vnode disappears during
/// lookup. Callers must bound iteration and recheck process identity; neither
/// termination nor a successful record is a durable permission to mutate files.
#[allow(unsafe_code)]
pub fn proc_pid_next_mapped_region(
    pid: i32,
    address: u64,
) -> io::Result<Option<ProcRegionWithPathInfo>> {
    if pid <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mapped-region inspection requires a positive process id",
        ));
    }
    let size = i32::try_from(size_of::<ProcRegionWithPathInfo>())
        .map_err(|_| io::Error::other("mapped-region buffer size overflow"))?;
    let mut region = MaybeUninit::<ProcRegionWithPathInfo>::zeroed();
    // SAFETY: region provides size bytes of writable, aligned storage for the
    // fixed proc_regionwithpathinfo ABI. No reference to uninitialized memory
    // escapes, and the exact returned byte count is checked before assume_init.
    let returned = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDREGIONPATHINFO2,
            address,
            region.as_mut_ptr().cast(),
            size,
        )
    };
    // Read errno immediately, before any other native call or diagnostic.
    // A successful response must not inherit stale errno from an earlier call.
    let errno = (returned <= 0)
        .then(|| io::Error::last_os_error().raw_os_error())
        .flatten();
    if !has_region(returned, size, errno)? {
        return Ok(None);
    }
    // SAFETY: has_region accepted only a fully populated fixed-size record.
    Ok(Some(unsafe { region.assume_init() }))
}

fn has_region(returned: i32, expected: i32, errno: Option<i32>) -> io::Result<bool> {
    if returned > 0 {
        if returned == expected {
            return Ok(true);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native mapped-region record had an unexpected byte count",
        ));
    }
    match errno {
        // This errno has meaning only at this native region-query boundary;
        // never apply it to PID discovery, identity checks or path decoding.
        Some(libc::EINVAL) if returned == 0 => Ok(false),
        Some(code) if code != 0 => Err(io::Error::from_raw_os_error(code)),
        _ => Err(io::Error::other(
            "native mapped-region query failed without errno",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_generation_layout_matches_the_fixed_xnu_api() {
        assert_eq!(size_of::<ProcUniqueIdentifierInfo>(), 56);
        assert_eq!(
            std::mem::offset_of!(ProcUniqueIdentifierInfo, unique_id),
            16
        );
        assert_eq!(
            std::mem::offset_of!(ProcUniqueIdentifierInfo, identity_version),
            32
        );
        assert_eq!(std::mem::offset_of!(ProcUniqueIdentifierInfo, reserved), 40);
    }

    #[test]
    fn incomplete_generation_records_never_certify_a_default_identity() {
        let info = ProcUniqueIdentifierInfo {
            unique_id: 123,
            identity_version: 456,
            ..ProcUniqueIdentifierInfo::default()
        };
        for returned in [-1, 0] {
            for code in [
                libc::ESRCH,
                libc::EACCES,
                libc::EPERM,
                libc::EIO,
                libc::EINVAL,
            ] {
                assert_eq!(
                    generation_from_record(returned, Some(code), &info)
                        .unwrap_err()
                        .raw_os_error(),
                    Some(code)
                );
            }
            for errno in [None, Some(0)] {
                assert!(generation_from_record(returned, errno, &info).is_err());
            }
        }
        for returned in [1, 55, 57, i32::MAX] {
            assert_eq!(
                generation_from_record(returned, None, &info)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(generation_from_record(56, None, &ProcUniqueIdentifierInfo::default()).is_err());
        assert_eq!(
            generation_from_record(56, Some(libc::ESRCH), &info).unwrap(),
            ProcessGeneration {
                unique_id: 123,
                exec_version: 456,
            }
        );
    }

    #[test]
    fn invalid_ids_do_not_start_native_generation_reads() {
        for pid in [i32::MIN, -1, 0] {
            assert_eq!(
                proc_pid_generation(pid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn executing_the_same_binary_changes_generation_without_changing_the_process() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Child, Command, Stdio};
        use std::sync::mpsc;
        use std::time::Duration;

        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut child = ChildGuard(
            Command::new("/bin/sh")
                .args([
                    "-c",
                    r#"printf 'before\n'; IFS= read -r trigger; exec /bin/sh -c 'printf "after\n"; IFS= read -r trigger'"#,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let pid = i32::try_from(child.0.id()).unwrap();
        let stdout = child.0.stdout.take().unwrap();
        let (send, receive) = mpsc::sync_channel(2);
        let reader = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if send.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        assert_eq!(
            receive.recv_timeout(Duration::from_secs(10)).unwrap(),
            "before"
        );
        let before = proc_pid_generation(pid).unwrap();
        let image_before = crate::proc_pidpath(pid).unwrap();
        child.0.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
        assert_eq!(
            receive.recv_timeout(Duration::from_secs(10)).unwrap(),
            "after"
        );
        let after = proc_pid_generation(pid).unwrap();
        assert_eq!(crate::proc_pidpath(pid).unwrap(), image_before);
        assert_eq!(after.unique_id, before.unique_id);
        assert_ne!(after.exec_version, before.exec_version);
        drop(child);
        reader.join().unwrap();
    }

    #[test]
    fn zero_and_negative_returns_preserve_native_failures() {
        for returned in [0, -1] {
            for code in [
                libc::EACCES,
                libc::EPERM,
                libc::ESRCH,
                libc::EIO,
                libc::ENOENT,
            ] {
                assert_eq!(
                    has_region(returned, 64, Some(code))
                        .unwrap_err()
                        .raw_os_error(),
                    Some(code)
                );
            }
        }
    }

    #[test]
    fn only_native_zero_einval_is_the_end_of_region_signal() {
        assert!(!has_region(0, 64, Some(libc::EINVAL)).unwrap());
        assert_eq!(
            has_region(-1, 64, Some(libc::EINVAL))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        for errno in [None, Some(0)] {
            assert!(has_region(0, 64, errno).is_err());
        }
    }

    #[test]
    fn short_or_oversized_records_are_not_complete_or_end_of_scan() {
        for returned in [1, 63, 65, i32::MAX] {
            assert_eq!(
                has_region(returned, 64, Some(libc::EINVAL))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(has_region(64, 64, Some(libc::EACCES)).unwrap());
    }

    #[test]
    fn invalid_process_ids_fail_before_a_native_query() {
        for pid in [i32::MIN, -1, 0] {
            assert_eq!(
                proc_pid_next_mapped_region(pid, 0).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn native_current_process_has_a_region_and_a_terminal_address() {
        let pid = i32::try_from(std::process::id()).unwrap();
        let region = proc_pid_next_mapped_region(pid, 0)
            .unwrap()
            .expect("current executable must have a file-backed mapping");
        assert!(region.prp_prinfo.pri_size > 0);
        assert!(region.prp_vip.path().unwrap().is_absolute());
        assert!(
            proc_pid_next_mapped_region(pid, u64::MAX)
                .unwrap()
                .is_none()
        );
    }
}
