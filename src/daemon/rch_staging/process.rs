//! Terminate RCH's private process group before reaping its leader.
//!
//! A top-level child exit is not a revocation of its helpers. Keep the leader
//! waitable while signalling its private process group, including after exit,
//! and never block the staging worker waiting for a killed native IO request.
//! A signal cannot undo a syscall already in progress, and a helper that
//! deliberately leaves this group is outside this supervision boundary.

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use native::ChildGroup;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod native {
    use std::io;
    use std::os::unix::process::CommandExt as _;
    use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use parking_lot::Mutex;
    use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

    // Normal staging uses one leader at a time. A killed leader stuck in native
    // IO still consumes a slot. This bounds owned leaders, not all descendants.
    const MAX_OWNED_LEADERS: usize = 8;
    static OWNED: AtomicUsize = AtomicUsize::new(0);
    static DEFERRED: Mutex<DeferredChildren> = Mutex::new(DeferredChildren {
        children: Vec::new(),
        reaping: false,
    });

    struct DeferredChildren {
        children: Vec<OwnedChild>,
        reaping: bool,
    }

    impl DeferredChildren {
        fn poll(&mut self) {
            self.children
                .retain_mut(|child| !child.terminate_and_reap());
        }

        // Only the worker can relinquish its slot. Admissions can also
        // empty the queue while the worker is asleep.
        fn poll_worker(&mut self) -> bool {
            self.poll();
            self.reaping = !self.children.is_empty();
            self.reaping
        }

        fn enqueue(child: OwnedChild) {
            let mut pending = DEFERRED.lock();
            pending.children.push(child);
            if pending.reaping {
                return;
            }
            pending.reaping = true;
            drop(pending);
            if std::thread::Builder::new()
                .name("sbh-rch-reap".into())
                .spawn(Self::reap_until_empty)
                .is_err()
            {
                // Retain ownership even if the OS refuses a thread. The
                // next admission still polls, and the next drop retries.
                DEFERRED.lock().reaping = false;
            }
        }

        // A cancelled pass may be the last one. Never wait on its caller
        // for a child stuck in kernel I/O, or let it delay a ready peer.
        fn reap_until_empty() {
            let mut delay = Duration::from_millis(10);
            loop {
                std::thread::sleep(delay);
                let more = DEFERRED.lock().poll_worker();
                if !more {
                    return;
                }
                delay = (delay * 2).min(Duration::from_secs(1));
            }
        }
    }

    struct Permit;

    impl Permit {
        fn acquire(deadline: Instant, stop: &AtomicBool) -> Result<Self, String> {
            loop {
                if stop.load(Ordering::Acquire) {
                    return Err("rch stopped with the pass".to_string());
                }
                if Instant::now() >= deadline {
                    return Err("rch timed out waiting for earlier children to exit".to_string());
                }
                // Poll each retained child once, without blocking. Completed
                // children return their slots before another spawn is tried.
                DEFERRED.lock().poll();
                if OWNED
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |owned| {
                        (owned < MAX_OWNED_LEADERS).then_some(owned + 1)
                    })
                    .is_ok()
                {
                    return Ok(Self);
                }
                std::thread::sleep(
                    Duration::from_millis(20)
                        .min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
    }

    impl Drop for Permit {
        fn drop(&mut self) {
            OWNED.fetch_sub(1, Ordering::AcqRel);
        }
    }

    struct OwnedChild {
        child: Child,
        _permit: Permit,
    }

    impl OwnedChild {
        fn has_exited(&self) -> rustix::io::Result<bool> {
            // NOWAIT keeps the leader waitable on Linux and macOS. Reaping it
            // early would let its group ID be reused before cancellation.
            waitid(
                WaitId::Pid(Pid::from_child(&self.child)),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            )
            .map(|status| status.is_some())
        }

        fn stop_group(&self) -> io::Result<()> {
            let pid = Pid::from_child(&self.child);
            // kill(-1, SIGKILL) is not a process-group operation.
            if pid.is_init() {
                return Err(io::Error::other("refusing an invalid rch process group"));
            }
            match kill_process_group(pid, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
                // XNU's killpg skips zombies and answers EPERM, not ESRCH, when
                // it finds no member it may signal. Once our leader has exited,
                // a group holding only that unreaped leader gets EPERM, so the
                // leader was never reaped and its slot never returned. A live
                // member we may signal still receives SIGKILL above; a leader
                // that has not exited keeps the error.
                #[cfg(target_os = "macos")]
                Err(rustix::io::Errno::PERM) if matches!(self.has_exited(), Ok(true)) => Ok(()),
                Err(error) => Err(error.into()),
            }
        }

        /// An unknown wait result cannot authorize a signal to a possibly
        /// reused PID. Keep the slot for a later observation instead.
        fn terminate_and_reap(&mut self) -> bool {
            match self.has_exited() {
                Err(rustix::io::Errno::CHILD) => return true,
                Err(_) => return false,
                Ok(_) => {}
            }
            if self.stop_group().is_err() {
                return false;
            }
            match self.child.try_wait() {
                Ok(status) => status.is_some(),
                Err(error) => error.raw_os_error() == Some(libc::ECHILD),
            }
        }
    }

    pub struct ChildGroup {
        owned: Option<OwnedChild>,
    }

    impl ChildGroup {
        pub(crate) fn spawn(
            command: &mut Command,
            deadline: Instant,
            stop: &AtomicBool,
            validate: impl FnOnce() -> Result<(), String>,
        ) -> Result<Self, String> {
            let permit = Permit::acquire(deadline, stop)?;
            if stop.load(Ordering::Acquire) {
                return Err("rch stopped with the pass".to_string());
            }
            if Instant::now() >= deadline {
                return Err("rch timed out before starting its child".to_string());
            }
            // Capacity admission can wait. Renew executable authorization
            // afterwards, then recheck a stop/deadline crossed by validation.
            validate()?;
            if stop.load(Ordering::Acquire) {
                return Err("rch stopped with the pass".to_string());
            }
            if Instant::now() >= deadline {
                return Err("rch timed out before starting its child".to_string());
            }
            let child = command
                .process_group(0)
                .spawn()
                .map_err(|error| format!("cannot start rch: {error}"))?;
            Ok(Self {
                owned: Some(OwnedChild {
                    child,
                    _permit: permit,
                }),
            })
        }

        pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
            self.owned.as_mut()?.child.stdout.take()
        }

        pub(crate) fn take_stderr(&mut self) -> Option<ChildStderr> {
            self.owned.as_mut()?.child.stderr.take()
        }

        pub(crate) fn has_exited(&mut self) -> io::Result<bool> {
            let result = self
                .owned
                .as_ref()
                .ok_or_else(|| io::Error::other("rch child was already reaped"))?
                .has_exited();
            if result == Err(rustix::io::Errno::CHILD) {
                // Another reaper or SIGCHLD disposition withdrew ownership.
                // Drop must not signal this now-unowned PID or process group.
                self.owned.take();
            }
            result.map_err(Into::into)
        }

        pub(crate) fn finish(&mut self) -> io::Result<ExitStatus> {
            if !self.has_exited()? {
                return Err(io::Error::other("rch has not exited"));
            }
            let owned = self
                .owned
                .as_mut()
                .ok_or_else(|| io::Error::other("rch child was already reaped"))?;
            // Helpers that close their output must not outlive a successful
            // invocation either. The unreaped leader still pins this group.
            owned.stop_group()?;
            match owned.child.try_wait() {
                Ok(Some(status)) => {
                    self.owned.take();
                    Ok(status)
                }
                Ok(None) => Err(io::Error::other("rch exit was not yet waitable")),
                Err(error) => {
                    if error.raw_os_error() == Some(libc::ECHILD) {
                        self.owned.take();
                    }
                    Err(error)
                }
            }
        }
    }

    impl Drop for ChildGroup {
        fn drop(&mut self) {
            if let Some(mut owned) = self.owned.take()
                && !owned.terminate_and_reap()
            {
                // A permit was reserved before spawn, so the queue plus live
                // invocations can never hold more than MAX_OWNED_LEADERS entries.
                DeferredChildren::enqueue(owned);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::process::Stdio;

        fn exited_child() -> ChildGroup {
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", "exit 7"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut child =
                ChildGroup::spawn(&mut command, deadline, &AtomicBool::new(false), || Ok(()))
                    .unwrap();
            while !child.has_exited().unwrap() {
                assert!(Instant::now() < deadline, "fixture child did not exit");
                std::thread::sleep(Duration::from_millis(5));
            }
            child
        }

        #[test]
        fn deferred_leader_is_reaped_without_another_admission() {
            let mut child = exited_child();
            let owned = child.owned.take().unwrap();
            let pid = Pid::from_child(&owned.child);
            DeferredChildren::enqueue(owned);
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                // NOWAIT cannot reap the fixture on the worker's behalf.
                match waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                ) {
                    Err(rustix::io::Errno::CHILD) => break,
                    Ok(Some(status)) => assert_eq!(status.exit_status(), Some(7)),
                    result => panic!("unexpected child state: {result:?}"),
                }
                assert!(Instant::now() < deadline, "leader was never reaped");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        #[test]
        fn observing_exit_keeps_the_leader_waitable_until_group_cleanup() {
            let mut child = exited_child();
            let pid = Pid::from_child(&child.owned.as_ref().unwrap().child);
            for _ in 0..2 {
                assert!(child.has_exited().unwrap());
                let status = waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                )
                .unwrap()
                .expect("the child is still ours to reap");
                assert!(status.exited());
                assert_eq!(status.exit_status(), Some(7));
            }
            assert_eq!(child.finish().unwrap().code(), Some(7));
            assert!(child.owned.is_none());
            assert_eq!(
                waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                )
                .unwrap_err(),
                rustix::io::Errno::CHILD
            );
        }

        #[test]
        fn an_external_reaper_withdraws_permission_to_signal_the_group() {
            let mut child = exited_child();
            let pid = Pid::from_child(&child.owned.as_ref().unwrap().child);
            assert!(
                waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOHANG
                )
                .unwrap()
                .is_some()
            );
            assert_eq!(
                child.has_exited().unwrap_err().raw_os_error(),
                Some(libc::ECHILD)
            );
            assert!(
                child.owned.is_none(),
                "Drop must not signal an unowned group"
            );
        }

        #[test]
        fn a_stopped_spawn_does_not_start_a_process() {
            let mut command = Command::new("/no-such-rch-binary");
            let result = ChildGroup::spawn(
                &mut command,
                Instant::now() + Duration::from_secs(5),
                &AtomicBool::new(true),
                || panic!("a stopped spawn must not attempt validation"),
            );
            assert!(matches!(result, Err(error) if error.contains("stopped")));
        }
    }
}

// The tier's supported hosts both provide waitid(WNOWAIT). Refuse execution
// elsewhere instead of running a cleanup child we cannot retain and supervise.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub use unsupported::ChildGroup;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod unsupported {
    use std::io;
    use std::process::{ChildStderr, ChildStdout, Command, ExitStatus};
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    pub struct ChildGroup;

    impl ChildGroup {
        pub(crate) fn spawn(
            _command: &mut Command,
            _deadline: Instant,
            _stop: &AtomicBool,
            _validate: impl FnOnce() -> Result<(), String>,
        ) -> Result<Self, String> {
            Err("rch cleanup requires owned Unix process-group supervision".to_string())
        }

        pub(crate) fn take_stdout(&mut self) -> Option<ChildStdout> {
            None
        }

        pub(crate) fn take_stderr(&mut self) -> Option<ChildStderr> {
            None
        }

        pub(crate) fn has_exited(&mut self) -> io::Result<bool> {
            Err(io::Error::other("rch child supervision is unavailable"))
        }

        pub(crate) fn finish(&mut self) -> io::Result<ExitStatus> {
            Err(io::Error::other("rch child supervision is unavailable"))
        }
    }
}
