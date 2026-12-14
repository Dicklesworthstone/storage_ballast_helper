//! Keep the daemon's own stderr log file bounded (bd-af3g).
//!
//! launchd appends the daemon's stderr to a plain file (`StandardErrorPath`)
//! and nothing rotates it. newsyslog would not help: it renames the file, and
//! launchd keeps writing to the renamed one until the next restart. One host
//! reached 399 MB and 1.25 million lines. So the daemon trims the file
//! itself, in place: once it passes [`CAP_BYTES`] it keeps the newest
//! [`KEEP_BYTES`], from a line start. launchd opened the file `O_APPEND`, so
//! later writes land at the new end. Lines another thread writes between the
//! read and the truncation are lost; that is the price of not restarting.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Size past which the stderr log is trimmed.
pub const CAP_BYTES: u64 = 64 << 20;
/// Newest bytes a trim keeps.
pub const KEEP_BYTES: u64 = 8 << 20;

/// The files launchd may send the daemon's stderr to; none elsewhere, where
/// stderr goes to the journal.
#[must_use]
pub fn launchd_stderr_paths() -> Vec<PathBuf> {
    if !cfg!(target_os = "macos") {
        return Vec::new();
    }
    let mut paths = vec![PathBuf::from("/var/log/sbh/sbh.err")];
    if let Some(home) = std::env::var_os("HOME") {
        paths.push(PathBuf::from(home).join("Library/Logs/sbh/sbh.err"));
    }
    paths
}

/// Trim whichever of `candidates` is this process's own stderr, once it has
/// grown past `cap`. A file that is not our stderr is never touched. Returns
/// the bytes removed.
pub fn cap_own_stderr(candidates: &[PathBuf], cap: u64, keep: u64) -> io::Result<u64> {
    let Some(identity) = stderr_identity() else {
        return Ok(0);
    };
    for path in candidates {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            continue;
        };
        if meta.is_file() && (meta.dev(), meta.ino()) == identity {
            let mut file = open_log(path)?;
            if file_identity(&file)? != Some(identity) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stderr log changed before it could be opened",
                ));
            }
            return trim_open_log(&mut file, path, cap, keep);
        }
    }
    Ok(0)
}

/// Device and inode of the file on fd 2, when fd 2 is a regular file.
fn stderr_identity() -> Option<(u64, u64)> {
    let stderr = OpenOptions::new().append(true).open("/dev/fd/2").ok()?;
    file_identity(&stderr).ok().flatten()
}

fn file_identity(file: &File) -> io::Result<Option<(u64, u64)>> {
    let meta = file.metadata()?;
    Ok(meta.is_file().then(|| (meta.dev(), meta.ino())))
}

/// Pin the file before checking it. Neither a replaced pathname nor a linked
/// log may redirect a later truncation or append into an unrelated file.
fn open_log(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if file_identity(&file)?.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stderr log is not a regular file",
        ));
    }
    Ok(file)
}

/// Keep the newest `keep` bytes of `path`, from the first line start in
/// them, once the file is larger than `cap`. Returns the bytes removed.
pub fn trim_to_tail(path: &Path, cap: u64, keep: u64) -> io::Result<u64> {
    trim_open_log(&mut open_log(path)?, path, cap, keep)
}

fn trim_open_log(file: &mut File, path: &Path, cap: u64, keep: u64) -> io::Result<u64> {
    let len = file.metadata()?.len();
    if len <= cap {
        return Ok(0);
    }
    let tail_start = len.saturating_sub(keep);
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = Vec::new();
    Read::by_ref(file).take(keep).read_to_end(&mut tail)?;
    let line_start = tail
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(tail.len(), |newline| newline + 1);
    let kept = &tail[line_start..];
    let note = format!(
        "[SBH-LOG] {} passed {} MiB; kept its newest {} bytes\n",
        path.display(),
        cap >> 20,
        kept.len()
    );
    let new_len = (note.len() as u64).saturating_add(kept.len() as u64);
    if new_len > tail_start.saturating_add(line_start as u64) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stderr log tail overlaps the space needed for a safe rewrite",
        ));
    }
    // Rewrite through the verified handle, then shorten it only after the
    // newest lines are durable. The destination cannot overlap the original
    // tail: failed or partial writes and delayed allocation errors must leave
    // that copy intact, including when callers use limits other than defaults.
    file.seek(SeekFrom::Start(0))?;
    file.write_all(note.as_bytes())?;
    file.write_all(kept)?;
    file.sync_data()?;
    file.set_len(new_len)?;
    Ok(len.saturating_sub(new_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    fn log_with_lines(dir: &Path, count: usize) -> PathBuf {
        let path = dir.join("sbh.err");
        let mut body = String::new();
        for i in 0..count {
            let _ = writeln!(body, "line {i:04}");
        }
        std::fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn an_oversized_log_keeps_its_newest_whole_lines() {
        let temp = tempfile::tempdir().unwrap();
        // 100 lines of 10 bytes.
        let path = log_with_lines(temp.path(), 100);
        let removed = trim_to_tail(&path, 500, 35).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines();
        assert!(lines.next().unwrap().starts_with("[SBH-LOG] "), "{text}");
        // 35 bytes reach into line 96; the partial line is dropped.
        assert_eq!(
            lines.collect::<Vec<_>>(),
            ["line 0097", "line 0098", "line 0099"]
        );
        assert_eq!(removed, 1000 - std::fs::metadata(&path).unwrap().len());
        // Appends after the trim land at the new end.
        let mut appender = OpenOptions::new().append(true).open(&path).unwrap();
        appender.write_all(b"after\n").unwrap();
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .ends_with("line 0099\nafter\n")
        );
    }

    #[test]
    fn a_log_under_the_cap_or_not_our_stderr_is_untouched() {
        let temp = tempfile::tempdir().unwrap();
        let path = log_with_lines(temp.path(), 10);
        assert_eq!(trim_to_tail(&path, 500, 35).unwrap(), 0);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 100);
        // The test process's stderr is not this file.
        assert_eq!(
            cap_own_stderr(std::slice::from_ref(&path), 0, 0).unwrap(),
            0
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 100);
    }

    #[test]
    fn a_replaced_path_cannot_redirect_an_admitted_log_trim() {
        let temp = tempfile::tempdir().unwrap();
        let path = log_with_lines(temp.path(), 100);
        let mut log = open_log(&path).unwrap();
        let identity = file_identity(&log).unwrap();
        let original = temp.path().join("original.log");
        std::fs::rename(&path, &original).unwrap();
        std::fs::write(&path, b"unrelated file must survive\n").unwrap();

        assert!(trim_open_log(&mut log, &path, 500, 35).unwrap() > 0);
        assert_eq!(file_identity(&log).unwrap(), identity);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"unrelated file must survive\n"
        );
        assert!(
            std::fs::read_to_string(original)
                .unwrap()
                .ends_with("line 0097\nline 0098\nline 0099\n")
        );
    }

    #[test]
    fn an_unwritable_log_keeps_its_original_tail_and_length() {
        let temp = tempfile::tempdir().unwrap();
        let path = log_with_lines(temp.path(), 100);
        let original = std::fs::read(&path).unwrap();
        // An actually read-only descriptor fails even when tests run as root.
        let mut log = File::open(&path).unwrap();
        assert!(trim_open_log(&mut log, &path, 500, 35).is_err());
        assert_eq!(std::fs::read(path).unwrap(), original);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_write_failure_keeps_the_tail_even_when_truncation_would_succeed() {
        use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};

        let mut log = File::from(
            memfd_create(
                "sbh-stderr-write-failure",
                MemfdFlags::ALLOW_SEALING | MemfdFlags::CLOEXEC,
            )
            .unwrap(),
        );
        let original = "original newest line\n".repeat(100);
        log.write_all(original.as_bytes()).unwrap();
        // This is a writable descriptor to a regular file. The kernel seal
        // forbids writes but still permits shrinking, unlike a read-only fd
        // where truncate-first would fail without exposing the ordering bug.
        fcntl_add_seals(&log, SealFlags::WRITE).unwrap();
        let error = trim_open_log(&mut log, Path::new("sealed.stderr"), 500, 100).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        assert_eq!(log.metadata().unwrap().len(), original.len() as u64);
        log.seek(SeekFrom::Start(0)).unwrap();
        let mut preserved = String::new();
        log.read_to_string(&mut preserved).unwrap();
        assert_eq!(preserved, original);
        log.set_len(0).unwrap();
        assert_eq!(log.metadata().unwrap().len(), 0);
    }

    #[test]
    fn an_overlapping_tail_is_refused_before_any_log_bytes_are_changed() {
        let temp = tempfile::tempdir().unwrap();
        let path = log_with_lines(temp.path(), 100);
        let original = std::fs::read(&path).unwrap();
        for keep in [600, 1000, 2000] {
            let error = trim_to_tail(&path, 500, keep).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "keep={keep}");
            assert_eq!(std::fs::read(&path).unwrap(), original, "keep={keep}");
        }
    }

    #[test]
    fn linked_logs_and_nonregular_destinations_are_never_trimmed() {
        let temp = tempfile::tempdir().unwrap();
        let path = log_with_lines(temp.path(), 100);
        let original = std::fs::read(&path).unwrap();
        let link = temp.path().join("linked.log");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(trim_to_tail(&link, 500, 35).is_err());
        assert_eq!(std::fs::read(path).unwrap(), original);
        assert!(trim_to_tail(temp.path(), 500, 35).is_err());
    }
}
