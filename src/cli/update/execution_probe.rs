//! Bounded, non-interactive `--version` probes for staged and installed binaries.

use std::io::Read as _;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

pub(super) fn verify(path: &Path, timeout: Duration) -> Result<(), String> {
    run(path, timeout, false).map(drop)
}

pub(super) fn installed_version(bin_dir: &Path, timeout: Duration) -> Result<String, String> {
    // The line is read after the probe has exited, so it must fit into the
    // pipe. The smallest one macOS hands out holds 512 bytes.
    const MAX_LINE: u64 = 256;
    let installed = bin_dir.join(if cfg!(windows) { "sbh.exe" } else { "sbh" });
    if !installed.is_file() {
        return Err(format!("sbh binary not found at {}", installed.display()));
    }
    let pipe = run(&installed, timeout, true)?.ok_or("missing version output pipe")?;
    // The probe has exited. An inherited write descriptor must not extend
    // the deadline while we read its single, short version line.
    #[cfg(unix)]
    {
        use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

        fcntl_getfl(&pipe)
            .and_then(|flags| fcntl_setfl(&pipe, flags | OFlags::NONBLOCK))
            .map_err(|e| format!("cannot bound version output: {e}"))?;
    }
    let mut line = String::new();
    let bytes = pipe
        .take(MAX_LINE + 1)
        .read_to_string(&mut line)
        .map_err(|e| format!("cannot read version output: {e}"))?;
    let line = line.trim_end_matches(['\r', '\n']);
    if bytes as u64 > MAX_LINE
        || !line.strip_prefix("sbh ").is_some_and(|version| {
            version.bytes().all(|b| b.is_ascii_graphic())
                && super::parse_release_tag(version).is_some()
        })
    {
        return Err("expected a single sbh version line from --version".to_owned());
    }
    Ok(line.to_owned())
}

fn run(path: &Path, timeout: Duration, capture: bool) -> Result<Option<ChildStdout>, String> {
    let started = Instant::now();
    let child = spawn_probe(path, timeout, capture)?;
    wait_for_child(child, timeout.saturating_sub(started.elapsed()))
}

fn spawn_probe(path: &Path, timeout: Duration, capture: bool) -> Result<Child, String> {
    // Always probe the specified file, even when the caller passed a bare
    // relative name that Command would otherwise search for on PATH.
    let resolved = std::path::absolute(path).map_err(|e| format!("invalid binary path: {e}"))?;
    let started = Instant::now();
    loop {
        match Command::new(&resolved)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(if capture {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => return Ok(child),
            // A child forked by another thread can briefly inherit the
            // staging file's write descriptor; exec then fails with ETXTBSY
            // until that child execs or exits.
            Err(error)
                if error.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && started.elapsed() < timeout =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(format!("failed to execute binary: {error}")),
        }
    }
}

fn wait_for_child(child: Child, timeout: Duration) -> Result<Option<ChildStdout>, String> {
    let mut probe = ProbeChild {
        child,
        reaped: false,
    };
    let started = Instant::now();
    loop {
        match probe.child.try_wait() {
            Ok(Some(status)) => {
                probe.reaped = true;
                return if status.success() {
                    Ok(probe.child.stdout.take())
                } else {
                    Err(format!("binary exited with status {status}"))
                };
            }
            Ok(None) => {}
            Err(error) => return Err(format!("failed to wait for binary self-test: {error}")),
        }
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            return Err(format!(
                "binary --version self-test timed out after {} ms",
                timeout.as_millis()
            ));
        }
        std::thread::sleep(
            timeout
                .saturating_sub(elapsed)
                .min(Duration::from_millis(10)),
        );
    }
}

struct ProbeChild {
    child: Child,
    reaped: bool,
}

impl Drop for ProbeChild {
    fn drop(&mut self) {
        if !self.reaped {
            // Closing pipes alone does not stop a stuck child. Always terminate
            // and reap it on timeout or a wait error.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// What production gives a staged binary. macOS assesses a new script on
    /// its first launch, which took over 2 s right after a build.
    const LAUNCH_LIMIT: Duration = Duration::from_secs(30);

    fn script(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sbh");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        (temp, path)
    }

    #[test]
    fn installed_probe_requires_one_bounded_sbh_version_line() {
        let (dir, _) = script("test \"$1\" = --version && echo 'sbh 1.2.3-rc.1+build'");
        assert_eq!(
            installed_version(dir.path(), LAUNCH_LIMIT).unwrap(),
            "sbh 1.2.3-rc.1+build"
        );
        for body in [
            "exit 0",
            "echo 'something 1.2.3'",
            "echo 'sbh invalid'",
            "echo 'sbh 1.2.3'; echo 'extra'",
            "printf 'sbh 1.2.3+%0256d' 0",
        ] {
            let (dir, _) = script(body);
            let error = installed_version(dir.path(), LAUNCH_LIMIT).unwrap_err();
            assert!(error.contains("version line"), "{body}: {error}");
        }
    }

    #[test]
    fn installed_probe_uses_the_same_timeout_and_refuses_missing_installations() {
        let (dir, _) = script("exec sleep 30");
        let error = installed_version(dir.path(), Duration::from_millis(80)).unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        let missing = tempfile::tempdir().unwrap();
        let error = installed_version(missing.path(), Duration::from_secs(2)).unwrap_err();
        assert!(error.contains("not found"), "{error}");
    }

    #[test]
    fn accepts_successful_version_probe() {
        let (_temp, path) = script("test \"$1\" = --version");
        verify(&path, LAUNCH_LIMIT).unwrap();
    }

    #[test]
    fn reports_nonzero_exit() {
        let (_temp, path) = script("exit 7");
        assert!(verify(&path, LAUNCH_LIMIT).unwrap_err().contains("status"));
    }

    #[test]
    fn reports_spawn_failure() {
        let temp = tempfile::tempdir().unwrap();
        assert!(verify(&temp.path().join("missing"), Duration::from_secs(2)).is_err());
    }

    #[test]
    fn does_not_wait_for_interactive_input() {
        let (_temp, path) = script("if read -r line; then exit 1; else exit 0; fi");
        verify(&path, LAUNCH_LIMIT).unwrap();
    }

    #[test]
    fn times_out_and_reaps_stuck_child() {
        let (_temp, path) = script("exec sleep 30");
        let child = spawn_probe(&path, Duration::from_millis(40), false).unwrap();
        #[cfg(target_os = "linux")]
        let pid = child.id();
        let error = wait_for_child(child, Duration::from_millis(40)).unwrap_err();
        assert!(error.contains("timed out"));
        #[cfg(target_os = "linux")]
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn noisy_child_cannot_fill_a_capture_buffer_or_pipe() {
        let (_temp, path) = script("while :; do printf 'noise'; printf 'noise' >&2; done");
        let error = verify(&path, Duration::from_millis(40)).unwrap_err();
        assert!(error.contains("timed out"));
    }
}
