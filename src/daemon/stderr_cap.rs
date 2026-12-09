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

use std::fs::OpenOptions;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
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
        let Ok(meta) = std::fs::metadata(path) else {
            continue;
        };
        if meta.is_file() && (meta.dev(), meta.ino()) == identity {
            return trim_to_tail(path, cap, keep);
        }
    }
    Ok(0)
}

/// Device and inode of the file on fd 2, when fd 2 is a regular file.
fn stderr_identity() -> Option<(u64, u64)> {
    let stderr = OpenOptions::new().append(true).open("/dev/fd/2").ok()?;
    let meta = stderr.metadata().ok()?;
    meta.is_file().then(|| (meta.dev(), meta.ino()))
}

/// Keep the newest `keep` bytes of `path`, from the first line start in
/// them, once the file is larger than `cap`. Returns the bytes removed.
pub fn trim_to_tail(path: &Path, cap: u64, keep: u64) -> io::Result<u64> {
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let len = file.metadata()?.len();
    if len <= cap {
        return Ok(0);
    }
    file.seek(SeekFrom::Start(len.saturating_sub(keep)))?;
    let mut tail = Vec::new();
    Read::by_ref(&mut file).take(keep).read_to_end(&mut tail)?;
    let line_start = tail
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(tail.len(), |newline| newline + 1);
    let kept = &tail[line_start..];
    file.set_len(0)?;
    let mut appender = OpenOptions::new().append(true).open(path)?;
    let note = format!(
        "[SBH-LOG] {} passed {} MiB; kept its newest {} bytes\n",
        path.display(),
        cap >> 20,
        kept.len()
    );
    appender.write_all(note.as_bytes())?;
    appender.write_all(kept)?;
    Ok(len.saturating_sub(kept.len() as u64))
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
        assert_eq!(removed, 1000 - 30);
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
}
