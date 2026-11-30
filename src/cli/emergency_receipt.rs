//! Append-only receipts for irreversible emergency actions. A run opens a
//! private file only after its first removal; a recording error is advisory.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use nix::unistd::Uid;
use parking_lot::Mutex;
use rustix::fs::{Dir, FileType, Mode, OFlags, openat};
use serde_json::{Value, json};

use crate::scanner::decision_record::stable_decision_id;
use crate::scanner::quarantine::QuarantineCompletion;
use crate::scanner::scoring::CandidacyScore;

const MAX_RECEIPT_LINE: u64 = 1024 * 1024;
const MAX_ARGV_BYTES: usize = 32 * 1024;

fn directories() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if Uid::effective().is_root() {
        paths.push(PathBuf::from("/var/lib/sbh/emergency"));
    }
    if let Some(path) = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from)
        && path.is_absolute()
    {
        paths.push(path.join("sbh/emergency"));
    }
    if let Some(path) = std::env::var_os("HOME").map(PathBuf::from)
        && path.is_absolute()
    {
        paths.push(path.join(".local/state/sbh/emergency"));
    }
    paths
}

/// Stream completed emergency actions from this user's existing default
/// receipt stores. Neither config nor the daemon ledger is needed. Stores
/// and records are visited in filesystem order, without allocating a list.
pub fn visit_default_receipts(visit: impl FnMut(&Path, DateTime<Utc>, Value)) -> io::Result<()> {
    visit_receipts_in(&directories(), visit)
}

fn visit_receipts_in(
    directories: &[PathBuf],
    mut visit: impl FnMut(&Path, DateTime<Utc>, Value),
) -> io::Result<()> {
    let mut seen = HashSet::new();
    let mut first_error = None;
    for dir in directories {
        let parent = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir)
        {
            Ok(parent) => parent,
            Err(error) => {
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)
                ) {
                    first_error.get_or_insert(error);
                }
                continue;
            }
        };
        let result = (|| -> io::Result<()> {
            let meta = parent.metadata()?;
            // XDG_STATE_HOME and HOME can name the same directory.
            if !is_owner_private(&meta) || !seen.insert((meta.dev(), meta.ino())) {
                return Ok(());
            }
            for entry in Dir::read_from(&parent)? {
                let entry = entry?;
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                if Path::new(name).extension() != Some(OsStr::new("jsonl"))
                    || !matches!(entry.file_type(), FileType::RegularFile | FileType::Unknown)
                {
                    continue;
                }
                let path = dir.join(name);
                if let Err(error) = visit_private_file(&parent, name, |time, record| {
                    visit(&path, time, record);
                }) {
                    first_error.get_or_insert(error);
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn is_owner_private(meta: &fs::Metadata) -> bool {
    meta.uid() == Uid::effective().as_raw() && meta.mode() & 0o077 == 0
}

fn visit_private_file(
    parent: &File,
    name: &OsStr,
    visit: impl FnMut(DateTime<Utc>, Value),
) -> io::Result<()> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match openat(parent, name, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        // Rotation or replacement between enumeration and opening.
        Err(rustix::io::Errno::NOENT | rustix::io::Errno::LOOP) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || !is_owner_private(&meta) || meta.nlink() != 1 {
        return Ok(());
    }
    read_receipts(file.take(meta.len()), visit)
}

/// Recognize a completed emergency action in both default and imported receipts.
pub fn is_emergency_completion(record: &Value) -> bool {
    record["event"].as_str().is_some_and(|event| {
        event.eq_ignore_ascii_case("emergency_deletion")
            || event.eq_ignore_ascii_case("emergency_quarantine_deletion")
    }) && record["decision_id"].as_str().is_some_and(|id| !id.is_empty())
        && record.get("ok").is_none_or(|ok| ok.as_bool() == Some(true))
        && record
            .get("quarantined")
            .is_none_or(|held| held.as_bool() == Some(false))
}

/// Read one file up to its observed EOF. A short write, an oversized line
/// or malformed JSON is never completion evidence. Resume at the next
/// newline so damage to one record cannot hide later intact receipts.
fn read_receipts(input: impl Read, mut visit: impl FnMut(DateTime<Utc>, Value)) -> io::Result<()> {
    let mut input = BufReader::new(input);
    let mut line = Vec::new();
    loop {
        line.clear();
        if (&mut input)
            .take(MAX_RECEIPT_LINE + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        if line.last() != Some(&b'\n') {
            input.skip_until(b'\n')?;
            continue;
        }
        if let Ok(record) = serde_json::from_slice::<Value>(&line)
            && is_emergency_completion(&record)
            && let Some(time) = record["timestamp"]
                .as_str()
                .and_then(|time| time.parse::<DateTime<Utc>>().ok())
        {
            visit(time, record);
        }
    }
}

fn open_run(dir: &Path) -> io::Result<(File, PathBuf)> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let parent = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir)?;
    let meta = parent.metadata()?;
    if !is_owner_private(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected an owner-private receipt directory",
        ));
    }
    let name = format!(
        "{}-{}-{}.jsonl",
        Utc::now().format("%Y%m%dT%H%M%S%.9fZ"),
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
    );
    let file = File::from(openat(
        &parent,
        name.as_str(),
        OFlags::WRONLY
            | OFlags::APPEND
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    parent.sync_all()?;
    Ok((file, dir.join(name)))
}

fn timestamp(time: SystemTime) -> String {
    DateTime::<Utc>::from(time).to_rfc3339()
}

// Linux permits an invocation larger than the activity reader's 1 MiB
// record limit. Bound the displayed prefix even for millions of empty argv
// entries, and mark it explicitly when the original command line is larger.
fn argv_prefix(args: impl Iterator<Item = OsString>) -> (Vec<String>, usize) {
    let mut left = MAX_ARGV_BYTES;
    let mut argv = Vec::new();
    let mut original_bytes = 0;
    for arg in args {
        let bytes = arg.as_os_str().as_bytes();
        original_bytes += bytes.len() + 1;
        if left > 0 {
            let end = bytes.len().min(left - 1);
            argv.push(String::from_utf8_lossy(&bytes[..end]).into_owned());
            left -= end + 1;
        }
    }
    (argv, original_bytes)
}

fn invocation() -> Value {
    let mut parents = Vec::new();
    let mut parent = nix::unistd::getppid().as_raw();
    while parent > 0 && !parents.contains(&parent) && parents.len() < 64 {
        parents.push(parent);
        // /proc is optional. Other platforms retain the immediate parent.
        let Some(next) = std::fs::read_to_string(format!("/proc/{parent}/stat"))
            .ok()
            .and_then(|stat| {
                let (_, fields) = stat.rsplit_once(')')?;
                fields.split_whitespace().nth(1)?.parse::<i32>().ok()
            })
        else {
            break;
        };
        parent = next;
    }
    let (argv, bytes) = argv_prefix(std::env::args_os());
    json!({
        "argv": argv,
        "argv_bytes": bytes,
        "argv_truncated": bytes > MAX_ARGV_BYTES,
        "uid": Uid::current().as_raw(),
        "euid": Uid::effective().as_raw(),
        "pid": std::process::id(),
        "parent_pids": parents,
    })
}

#[derive(Default)]
struct Output {
    file: Option<(usize, File)>,
    warned: bool,
}

/// One run's receipt stream, shared by the quarantine and unlink paths.
pub struct EmergencyReceipts {
    directories: Vec<PathBuf>,
    output: Mutex<Output>,
    invocation: OnceLock<Value>,
}

impl EmergencyReceipts {
    /// Resolve destinations without creating files or touching the filesystem.
    pub fn new(directory: Option<PathBuf>) -> Self {
        Self {
            directories: directory.map_or_else(directories, |dir| vec![dir]),
            output: Mutex::default(),
            invocation: OnceLock::new(),
        }
    }

    fn append(&self, mut record: Value, path: &Path) {
        record["path"] = json!(path.to_string_lossy());
        if path.to_str().is_none() {
            record["path_bytes"] = json!(path.as_os_str().as_bytes());
        }
        record["invocation"] = self.invocation.get_or_init(invocation).clone();
        let mut output = self.output.lock();
        let result = self.write_record(&mut output, &record);
        if let Err(error) = result {
            if !output.warned {
                let _ = writeln!(
                    io::stderr().lock(),
                    "[SBH-EMERGENCY] deletion receipt unavailable: {error}; recovery continues"
                );
                output.warned = true;
            }
        } else {
            output.warned = false;
        }
    }

    fn write_record(&self, output: &mut Output, record: &Value) -> io::Result<()> {
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        let write = |file: &mut File| -> io::Result<()> {
            file.write_all(&line)?;
            file.sync_all()
        };
        let mut error = io::Error::new(
            io::ErrorKind::NotFound,
            "no emergency receipt directory available",
        );
        let mut failed = None;
        if let Some((index, mut file)) = output.file.take() {
            match write(&mut file) {
                Ok(()) => {
                    output.file = Some((index, file));
                    return Ok(());
                }
                Err(e) => {
                    // A short write may leave a fragment. Never append another
                    // record to that file; try the same receipt elsewhere.
                    failed = Some(index);
                    error = e;
                }
            }
        }
        for (index, dir) in self.directories.iter().enumerate() {
            if failed == Some(index) {
                continue;
            }
            match open_run(dir).and_then(|(mut file, path)| {
                write(&mut file)?;
                Ok((file, path))
            }) {
                Ok((file, path)) => {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "[SBH-EMERGENCY] deletion receipts: {}",
                        path.display()
                    );
                    output.file = Some((index, file));
                    return Ok(());
                }
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    /// Record the executor's checked unlink and its pre-mutation metadata.
    pub fn unlink(&self, candidate: &CandidacyScore, metadata: &fs::Metadata) {
        let id = stable_decision_id(&candidate.path, candidate.identity, candidate.size_bytes);
        self.append(
            json!({
                "event": "emergency_deletion",
                "timestamp": timestamp(SystemTime::now()),
                "decision_id": id,
                "kind": format!("{:?}", candidate.classification.category),
                "action": format!("{:?}", candidate.decision.action),
                "reason": candidate.ledger.summary,
                "score": candidate.total_score,
                "estimated_bytes": candidate.size_bytes,
                "mtime": metadata.modified().ok().map(timestamp),
            }),
            &candidate.path,
        );
    }

    /// Record only a physically completed quarantine purge.
    pub fn purge(&self, completion: &QuarantineCompletion) {
        let record = &completion.record;
        let score = record
            .decision
            .as_ref()
            .and_then(|d| d.get("score"))
            .and_then(Value::as_f64);
        self.append(
            json!({
                "event": "emergency_quarantine_deletion",
                "timestamp": timestamp(completion.completed_at),
                "decision_id": record.decision_id,
                "kind": completion.category().map(|c| format!("{c:?}")),
                "reason": "emergency_quarantine_purge",
                "score": score,
                "estimated_bytes": record.size_bytes,
                "mtime": null,
                "quarantine_path": record.quarantine_path.to_string_lossy(),
            }),
            &record.original_path,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn oversized_invocations_keep_a_bounded_explicit_prefix() {
        let (args, bytes) = argv_prefix(vec!["sbh".into(), "x".repeat(50_000).into()].into_iter());
        assert_eq!(bytes, 50_005);
        assert_eq!(args[0], "sbh");
        assert_eq!(args[1].len(), MAX_ARGV_BYTES - 5);
    }


    #[test]
    fn discovery_skips_unsafe_files_and_preserves_intact_records_after_damage() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("receipts");
        let (mut file, path) = open_run(&dir).unwrap();
        let line = br#"{"timestamp":"2026-11-30T00:00:00Z","event":"emergency_deletion","decision_id":"first"}"#;
        file.write_all(line).unwrap();
        file.write_all(b"\n{damaged}\n").unwrap();
        file.write_all(&vec![b'x'; usize::try_from(MAX_RECEIPT_LINE + 10).unwrap()]).unwrap();
        file.write_all(b"\n").unwrap();
        file.write_all(line).unwrap();
        file.write_all(b"\n").unwrap();
        file.write_all(line).unwrap(); // unterminated write is not a completion

        let (mut public, public_path) = open_run(&dir).unwrap();
        public.write_all(line).unwrap();
        public.write_all(b"\n").unwrap();
        fs::set_permissions(public_path, fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&path, dir.join("alias.jsonl")).unwrap();
        nix::unistd::mkfifo(&dir.join("fifo.jsonl"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let mut found = Vec::new();
        visit_receipts_in(&[dir.clone(), dir], |source, _, record| {
            found.push((source.to_owned(), record["decision_id"].clone()));
        })
        .unwrap();
        assert_eq!(found, vec![(path.clone(), json!("first")), (path, json!("first"))]);
    }

    #[test]
    fn a_failed_active_writer_retries_the_same_completion_in_another_directory() {
        use crate::scanner::quarantine::{QuarantineRecord, RecoveryState};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("fallback");
        let bad = tmp.path().join("read-only-descriptor");
        fs::write(&bad, b"sentinel").unwrap();
        let receipts = EmergencyReceipts {
            directories: vec![tmp.path().join("unavailable"), dir.clone()],
            output: Mutex::new(Output {
                file: Some((0, File::open(&bad).unwrap())),
                warned: false,
            }),
            invocation: OnceLock::new(),
        };
        let completion = QuarantineCompletion {
            record: QuarantineRecord {
                decision_id: "Legacy-Entry_1".into(),
                original_path: tmp.path().join("target"),
                quarantine_path: tmp.path().join("held"),
                device_id: 1,
                identity_anchor: None,
                inode: 2,
                size_bytes: 8192,
                quarantined_at: 1,
                expires_at: 2,
                recovery_state: RecoveryState::Intact,
                decision: None,
            },
            completed_at: SystemTime::UNIX_EPOCH,
        };
        assert!(!dir.exists());
        receipts.purge(&completion);
        receipts.purge(&completion);
        let files = fs::read_dir(&dir)
            .unwrap()
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(files.len(), 1);
        let data = fs::read_to_string(files[0].path()).unwrap();
        let records = data
            .lines()
            .map(serde_json::from_str::<Value>)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["decision_id"], "Legacy-Entry_1");
        assert_eq!(records[0]["estimated_bytes"], 8192);
        assert!(records[0]["kind"].is_null());
        assert_eq!(records[1], records[0]);
        assert_eq!(fs::read(&bad).unwrap(), b"sentinel");
    }

    #[test]
    fn creates_distinct_owner_only_files_and_refuses_unsafe_destinations() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("private");
        let (file, path) = open_run(&dir).unwrap();
        assert_ne!(path, open_run(&dir).unwrap().1);
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let link = tmp.path().join("redirect");
        symlink(&dir, &link).unwrap();
        assert!(open_run(&link).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_run(&dir).is_err());
    }
}
