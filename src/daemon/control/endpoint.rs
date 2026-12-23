//! Ownership of a filesystem control endpoint across startup and shutdown.
//!
//! The persistent sidecar lease serializes cooperating servers for this name;
//! it is never unlinked (unlinking a flock inode creates two lock domains).
//! Reclaim only an owned socket whose nonblocking connect probe was refused.
//! Cleanup is relative to the opened parent and checks the bound socket's
//! identity, so a replaced endpoint or parent is not somebody else's cleanup.
//! These checks do not make an attacker with the same uid unable to rename
//! files between syscalls; the endpoint directory remains a trust boundary.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt, PermissionsExt as _,
};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno as NixErrno;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, connect, socket};
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, Stat, flock, fstat, openat, statat, unlinkat,
};
use rustix::io::Errno;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    device: u64,
    inode: u64,
    kind: FileType,
    uid: u32,
}

impl Identity {
    fn of(stat: &Stat) -> Self {
        // Preserve Darwin's signed dev_t widening without a sign-loss cast.
        #[cfg(target_vendor = "apple")]
        let device = u64::from_ne_bytes(i64::from(stat.st_dev).to_ne_bytes());
        #[cfg(not(target_vendor = "apple"))]
        let device = stat.st_dev;
        #[allow(clippy::unnecessary_cast)]
        Self {
            device,
            inode: stat.st_ino as u64,
            kind: FileType::from_raw_mode(stat.st_mode),
            uid: stat.st_uid,
        }
    }
}

fn occupied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::AddrInUse, message)
}

fn inspect(parent: &File, name: &OsStr) -> io::Result<Option<Stat>> {
    match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn lease_name(name: &OsStr) -> OsString {
    let mut lease = name.to_os_string();
    lease.push(".lock");
    lease
}

/// Why a daemon of user `uid` must not use this lease, and what lets it.
///
/// Anyone who can open or replace the lease could keep the socket shut or
/// split its lock in two, so it must be private to the daemon.
fn lease_refusal(lease: &Path, stat: &Stat, uid: u32) -> Option<String> {
    let lease = lease.display();
    let mode = stat.st_mode & 0o777;
    let (problem, fix) = if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        ("is not a regular file".to_string(), "move it away".into())
    } else if stat.st_nlink != 1 {
        (
            "is a hard link to another file".to_string(),
            "move it away".into(),
        )
    } else if stat.st_uid != uid {
        (
            format!(
                "belongs to uid {}, but the daemon runs as uid {uid}",
                stat.st_uid
            ),
            format!("run `chown {uid} {lease}`"),
        )
    } else if mode & 0o077 != 0 {
        (
            format!("is open to other users (mode {mode:o})"),
            format!("run `chmod 600 {lease}`"),
        )
    } else {
        return None;
    };
    Some(format!(
        "its lock file {lease} {problem}; {fix} and restart the daemon"
    ))
}

/// Why the daemon of user `uid` cannot serve `socket`, when the lock file
/// beside it is the reason.
#[must_use]
pub fn refused_lease(socket: &Path, uid: u32) -> Option<String> {
    let lease = socket.with_file_name(lease_name(socket.file_name()?));
    lease_refusal(&lease, &rustix::fs::lstat(&lease).ok()?, uid)
}

/// Holds the lease until after the listener has closed and cleanup finishes.
pub(super) struct EndpointGuard {
    parent: File,
    parent_path: PathBuf,
    name: OsString,
    lease_name: OsString,
    lease: File,
    bound: Option<Identity>,
    /// Only the acquiring process unlocks the lease (see `Drop`).
    owner_pid: u32,
}

impl EndpointGuard {
    fn check_location(&self) -> io::Result<()> {
        let named_parent = statat(
            rustix::fs::CWD,
            &self.parent_path,
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        if Identity::of(&named_parent) != Identity::of(&fstat(&self.parent)?) {
            return Err(occupied("control socket parent changed during startup"));
        }
        let lease = inspect(&self.parent, &self.lease_name)?
            .ok_or_else(|| occupied("control socket lease disappeared"))?;
        if Identity::of(&lease) != Identity::of(&fstat(&self.lease)?) || lease.st_nlink != 1 {
            return Err(occupied("control socket lease was replaced"));
        }
        Ok(())
    }

    fn remove_same_socket(&self, expected: Identity) -> io::Result<()> {
        let Some(current) = inspect(&self.parent, &self.name)? else {
            return Ok(());
        };
        if Identity::of(&current) != expected || expected.kind != FileType::Socket {
            return Err(occupied(
                "control socket changed; leaving replacement untouched",
            ));
        }
        match unlinkat(&self.parent, &self.name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

impl Drop for EndpointGuard {
    fn drop(&mut self) {
        if let Some(expected) = self.bound.take() {
            // No pathname traversal here, including when a parent was renamed.
            // Never remove the sidecar: another process may have opened it.
            let _ = self.remove_same_socket(expected);
        }
        // Closing the lease alone leaves its lock held while a child another
        // thread is forking has a copy of the descriptor (bd-skat), so unlock
        // explicitly once the socket is gone. Only the acquiring process
        // unlocks; a forked copy must not unlock its parent's lease.
        if self.owner_pid == std::process::id() {
            let _ = flock(&self.lease, FlockOperation::Unlock);
        }
    }
}

// A predictable fallback under a sticky root may have been pre-created by
// somebody else. Never follow, repair, or clean up a conflicting entry.
fn prepare_private_parent(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.uid() != nix::unistd::geteuid().as_raw()
        || meta.mode() & 0o777 != 0o700
    {
        return Err(occupied(
            "control socket fallback needs a private owned directory",
        ));
    }
    Ok(())
}

/// Bind with an owner-only, independently linked, nonblocking lifetime lease.
pub(super) fn bind(path: &Path) -> io::Result<(UnixListener, EndpointGuard)> {
    let absolute = std::path::absolute(path)?;
    let name = absolute.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "control socket has no filename",
        )
    })?;
    let parent_path = absolute.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "control socket has no parent")
    })?;
    if parent_path == super::short_socket_parent() {
        let root = fs::symlink_metadata(super::SYSTEM_SOCKET_ROOT)?;
        if !root.is_dir()
            || root.uid() != 0
            || (root.mode() & 0o022 != 0 && root.mode() & 0o1000 == 0)
        {
            return Err(occupied(
                "untrusted system temporary directory for control socket",
            ));
        }
        prepare_private_parent(parent_path)?;
    } else {
        fs::create_dir_all(parent_path)?;
    }
    let parent_path = fs::canonicalize(parent_path)?;
    let resolved = parent_path.join(name);
    // Reject unsupported/overlong addresses before touching an existing entry.
    let _address = UnixAddr::new(&resolved)?;
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&parent_path)?;
    let lease_name = lease_name(name);
    let lease = File::from(openat(
        &parent,
        &lease_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let metadata = fstat(&lease)?;
    let lease_path = parent_path.join(&lease_name);
    if let Some(refusal) = lease_refusal(&lease_path, &metadata, nix::unistd::geteuid().as_raw()) {
        return Err(occupied(&refusal));
    }
    if metadata.st_dev != fstat(&parent)?.st_dev {
        return Err(occupied(&format!(
            "its lock file {} is a mount of its own; unmount it and restart the daemon",
            lease_path.display()
        )));
    }
    lock_lease(&lease)?;
    let mut guard = EndpointGuard {
        parent,
        parent_path,
        name: name.to_os_string(),
        lease_name,
        lease,
        bound: None,
        owner_pid: std::process::id(),
    };
    guard.check_location()?;
    if let Some(existing) = inspect(&guard.parent, &guard.name)? {
        let identity = Identity::of(&existing);
        if identity.kind != FileType::Socket
            || identity.uid != nix::unistd::geteuid().as_raw()
            || existing.st_nlink != 1
        {
            return Err(occupied(
                "control endpoint exists but is not an owned socket",
            ));
        }
        if !connection_refused(&resolved)? {
            return Err(occupied(
                "control socket is active or its liveness is uncertain",
            ));
        }
        guard.check_location()?;
        guard.remove_same_socket(identity)?;
    }
    guard.check_location()?;
    let listener = UnixListener::bind(&resolved)?;
    let bound = inspect(&guard.parent, &guard.name)?
        .ok_or_else(|| occupied("bound control socket disappeared"))?;
    let identity = Identity::of(&bound);
    if identity.kind != FileType::Socket || identity.uid != nix::unistd::geteuid().as_raw() {
        return Err(occupied("bound control socket was replaced"));
    }
    guard.bound = Some(identity);
    guard.check_location()?;
    // Only after ownership is established. The server does not accept until
    // this mode change and its own nonblocking setup have both succeeded.
    fs::set_permissions(&resolved, fs::Permissions::from_mode(0o600))?;
    guard.check_location()?;
    if inspect(&guard.parent, &guard.name)?
        .as_ref()
        .map(Identity::of)
        != guard.bound
    {
        return Err(occupied("control socket changed while setting permissions"));
    }
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

/// How long a refused lease lock is retried. A child that another thread
/// forks holds a copy of the lease's open file description, and with it the
/// lock, until it execs and `O_CLOEXEC` closes it. Before the guard unlocked
/// explicitly, a server restarted in a process that spawns children was
/// refused by its own released lease: 2,523 of 3,000 restarts with 8 threads
/// spawning `true` (bd-skat). The retry still covers a previous owner that
/// exited while one of its children was between fork and exec. A live
/// server's lease is still refused, one second later.
const LEASE_LOCK_RETRY: Duration = Duration::from_secs(1);

fn lock_lease(lease: &File) -> io::Result<()> {
    let deadline = Instant::now() + LEASE_LOCK_RETRY;
    loop {
        match flock(lease, FlockOperation::NonBlockingLockExclusive) {
            Err(Errno::WOULDBLOCK) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(2));
            }
            result => return result.map_err(io::Error::from),
        }
    }
}

fn connection_refused(path: &Path) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    let flags = SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let flags = SockFlag::empty();
    let fd = socket(AddressFamily::Unix, SockType::Stream, flags, None)?;
    #[cfg(not(target_os = "linux"))]
    {
        use nix::fcntl::{FcntlArg, FdFlag, fcntl};
        fcntl(&fd, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))?;
    }
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(true)?;
    match connect(stream.as_raw_fd(), &UnixAddr::new(path)?) {
        Err(NixErrno::ECONNREFUSED) => Ok(true),
        // Success, backlog saturation, interrupted/in-progress connection,
        // wrong socket type and permission failures all preserve the endpoint.
        Ok(()) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Closes a test's listener and waits until its socket refuses connections.
/// A child that another test thread spawns can inherit the listener and keep
/// the closed socket connectable, and `bind` is right to refuse a connectable
/// socket. On macOS 344 of 3,000 closed listeners still accepted a connect
/// while 8 threads spawned `true`, and 0 of 3,000 without them. A fixture
/// that needs a stale socket therefore waits until it is stale.
#[cfg(test)]
pub(super) fn close_until_stale(listener: UnixListener, path: &Path) {
    drop(listener);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !connection_refused(path).unwrap() {
        assert!(
            Instant::now() < deadline,
            "{} still accepts connections 10 s after its listener closed",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
    use std::sync::Arc;

    use super::super::{
        ControlBackend, ControlCommand, ControlResponse, ControlServer, Peer, request,
    };

    struct Echo;

    impl ControlBackend for Echo {
        fn handle(&self, command: ControlCommand, _peer: Option<Peer>) -> ControlResponse {
            ControlResponse::success(serde_json::json!({ "command": command.name() }))
        }
    }

    #[test]
    fn private_parent_refuses_symlinks_and_permissive_directories_without_repair() {
        let temp = crate::socket_test_dir();
        let parent = temp.path().join("private");
        prepare_private_parent(&parent).unwrap();
        prepare_private_parent(&parent).unwrap();
        let alias = temp.path().join("alias");
        symlink(&parent, &alias).unwrap();
        assert!(prepare_private_parent(&alias).is_err());
        assert_eq!(fs::read_link(&alias).unwrap(), parent);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_private_parent(&parent).is_err());
        assert_eq!(fs::metadata(&parent).unwrap().mode() & 0o777, 0o755);
    }

    #[test]
    fn an_existing_regular_file_is_never_treated_as_a_stale_socket() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        fs::write(&path, b"not a socket; preserve me").unwrap();
        assert!(ControlServer::start(&path, "secret", Arc::new(Echo)).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"not a socket; preserve me");
    }

    #[test]
    fn endpoint_symlinks_and_dangling_symlinks_are_left_untouched() {
        for dangling in [false, true] {
            let temp = crate::socket_test_dir();
            let path = temp.path().join("control.sock");
            let target = temp.path().join("elsewhere");
            if !dangling {
                fs::write(&target, b"keep").unwrap();
            }
            symlink(&target, &path).unwrap();
            assert!(bind(&path).is_err());
            assert_eq!(fs::read_link(&path).unwrap(), target);
            if !dangling {
                assert_eq!(fs::read(target).unwrap(), b"keep");
            }
        }
    }

    #[test]
    fn a_live_server_keeps_its_endpoint_when_another_server_starts() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        let first = ControlServer::start(&path, "first", Arc::new(Echo)).unwrap();
        let inode = fs::symlink_metadata(&path).unwrap().ino();
        assert!(ControlServer::start(&path, "second", Arc::new(Echo)).is_err());
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), inode);
        assert!(
            request(&path, "first", "ping", &serde_json::json!({}))
                .unwrap()
                .ok
        );
        first.stop();
        let replacement = ControlServer::start(&path, "second", Arc::new(Echo)).unwrap();
        assert!(
            request(&path, "second", "ping", &serde_json::json!({}))
                .unwrap()
                .ok
        );
        replacement.stop();
    }

    #[test]
    fn dropping_the_guard_unlocks_a_lease_a_forked_child_still_holds() {
        // A child forked while the lease was open holds its file description,
        // and with it the lock, until exec closes it (bd-skat).
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        let (listener, guard) = bind(&path).unwrap();
        let child_copy = guard.lease.try_clone().unwrap();
        drop(listener);
        drop(guard);
        let lease = File::open(temp.path().join(lease_name(OsStr::new("control.sock")))).unwrap();
        flock(&lease, FlockOperation::NonBlockingLockExclusive)
            .expect("the guard released its lock although a copy is still open");
        flock(&lease, FlockOperation::Unlock).unwrap();
        drop(child_copy);
    }

    #[test]
    fn a_lease_released_moments_later_does_not_refuse_the_restart() {
        // A previous owner exited while its forked child still held the lock.
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        drop(bind(&path).unwrap());
        let leftover =
            File::open(temp.path().join(lease_name(OsStr::new("control.sock")))).unwrap();
        flock(&leftover, FlockOperation::NonBlockingLockExclusive).unwrap();
        let exec = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(leftover);
        });
        let (listener, guard) = bind(&path).unwrap();
        exec.join().unwrap();
        drop(listener);
        drop(guard);
    }

    #[test]
    fn an_unleased_live_listener_is_not_unlinked() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let inode = fs::symlink_metadata(&path).unwrap().ino();
        assert!(bind(&path).is_err());
        assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), inode);
        assert!(UnixStream::connect(&path).is_ok());
        close_until_stale(listener, &path);
        let (listener, guard) = bind(&path).unwrap();
        drop(listener);
        drop(guard);
        assert!(!path.exists());
    }

    #[test]
    fn confirmed_stale_socket_recovers_with_private_permissions() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        close_until_stale(UnixListener::bind(&path).unwrap(), &path);
        let (listener, guard) = bind(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!connection_refused(&path).unwrap());
        drop(listener);
        drop(guard);
        assert!(!path.exists());
    }

    #[test]
    fn lease_inode_survives_shutdown_and_is_reused_on_restart() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        let lease = temp.path().join("control.sock.lock");
        let (listener, guard) = bind(&path).unwrap();
        let inode = fs::metadata(&lease).unwrap().ino();
        assert_eq!(
            fs::metadata(&lease).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(listener);
        drop(guard);
        assert_eq!(fs::metadata(&lease).unwrap().ino(), inode);
        let (listener, guard) = bind(&path).unwrap();
        assert_eq!(fs::metadata(&lease).unwrap().ino(), inode);
        drop(listener);
        drop(guard);
    }

    #[test]
    fn independent_names_in_a_shared_directory_have_independent_leases() {
        let temp = crate::socket_test_dir();
        let (first, first_guard) = bind(&temp.path().join("first.sock")).unwrap();
        let (second, second_guard) = bind(&temp.path().join("second.sock")).unwrap();
        drop(first);
        drop(first_guard);
        assert!(UnixStream::connect(temp.path().join("second.sock")).is_ok());
        drop(second);
        drop(second_guard);
    }

    #[test]
    fn shutdown_preserves_a_replacement_file_or_socket() {
        for replacement_socket in [false, true] {
            let temp = crate::socket_test_dir();
            let path = temp.path().join("control.sock");
            let (old, guard) = bind(&path).unwrap();
            fs::rename(&path, temp.path().join("old.sock")).unwrap();
            let replacement = if replacement_socket {
                Some(UnixListener::bind(&path).unwrap())
            } else {
                fs::write(&path, b"replacement").unwrap();
                None
            };
            let inode = fs::symlink_metadata(&path).unwrap().ino();
            drop(old);
            drop(guard);
            assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), inode);
            if replacement_socket {
                assert!(UnixStream::connect(&path).is_ok());
            } else {
                assert_eq!(fs::read(&path).unwrap(), b"replacement");
            }
            drop(replacement);
        }
    }

    #[test]
    fn parent_replacement_cannot_redirect_shutdown_cleanup() {
        let temp = crate::socket_test_dir();
        let parent = temp.path().join("current");
        let path = parent.join("control.sock");
        let (old, guard) = bind(&path).unwrap();
        let moved_parent = temp.path().join("retired");
        fs::rename(&parent, &moved_parent).unwrap();
        fs::create_dir(&parent).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();
        drop(old);
        drop(guard);
        assert!(UnixStream::connect(&path).is_ok());
        assert!(!moved_parent.join("control.sock").exists());
        assert!(moved_parent.join("control.sock.lock").exists());
        drop(replacement);
    }

    #[test]
    fn lease_links_and_nonprivate_leases_are_rejected_without_modification() {
        for (kind, told) in [
            ("symlink", None),
            ("hardlink", Some("is a hard link to another file")),
            (
                "public",
                Some("is open to other users (mode 644); run `chmod 600 "),
            ),
        ] {
            let temp = crate::socket_test_dir();
            let path = temp.path().join("control.sock");
            let target = temp.path().join("important");
            let lease = temp.path().join("control.sock.lock");
            fs::write(&target, b"not lock contents").unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
            match kind {
                "symlink" => symlink(&target, &lease).unwrap(),
                "hardlink" => fs::hard_link(&target, &lease).unwrap(),
                _ => {
                    fs::write(&lease, b"public").unwrap();
                    fs::set_permissions(&lease, fs::Permissions::from_mode(0o644)).unwrap();
                }
            }
            let error = bind(&path).err().expect(kind).to_string();
            // The kernel refuses to open a symlink, so sbh has no say there.
            if let Some(told) = told {
                assert!(error.contains(told), "{kind}: {error}");
            }
            assert!(!path.exists());
            assert_eq!(fs::read(&target).unwrap(), b"not lock contents");
            assert_eq!(
                fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    /// The service's user changed, and the lease is still the old user's.
    #[test]
    fn a_lease_of_another_user_names_both_users_and_the_fix() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        drop(bind(&path).unwrap());
        let owner = nix::unistd::geteuid().as_raw();
        assert_eq!(refused_lease(&path, owner), None);

        let lease = temp.path().join("control.sock.lock");
        let daemon = owner + 1;
        assert_eq!(
            refused_lease(&path, daemon).unwrap(),
            format!(
                "its lock file {0} belongs to uid {owner}, but the daemon runs as uid {daemon}; \
                 run `chown {daemon} {0}` and restart the daemon",
                lease.display()
            )
        );
        // Without a lease there is nothing to blame.
        assert_eq!(refused_lease(&temp.path().join("other.sock"), daemon), None);
    }

    #[test]
    fn fifo_endpoint_is_refused_without_opening_it() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        nix::unistd::mkfifo(
            &path,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        assert!(bind(&path).is_err());
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_fifo());
    }

    #[test]
    fn lease_replacement_is_detected_before_endpoint_mutation() {
        let temp = crate::socket_test_dir();
        let path = temp.path().join("control.sock");
        let (listener, guard) = bind(&path).unwrap();
        let lease = temp.path().join("control.sock.lock");
        fs::rename(&lease, temp.path().join("retired.lock")).unwrap();
        fs::write(&lease, b"replacement").unwrap();
        assert!(guard.check_location().is_err());
        // The endpoint still exists and the replacement lock is not altered.
        assert!(path.exists());
        assert_eq!(fs::read(&lease).unwrap(), b"replacement");
        drop(listener);
        drop(guard);
        assert_eq!(fs::read(lease).unwrap(), b"replacement");
    }

    #[test]
    fn parent_aliases_share_one_endpoint_lease() {
        let temp = crate::socket_test_dir();
        let parent = temp.path().join("real");
        fs::create_dir(&parent).unwrap();
        let alias = temp.path().join("alias");
        symlink(&parent, &alias).unwrap();
        let (listener, guard) = bind(&parent.join("control.sock")).unwrap();
        assert!(bind(&alias.join("control.sock")).is_err());
        assert!(UnixStream::connect(alias.join("control.sock")).is_ok());
        drop(listener);
        drop(guard);
    }
}
