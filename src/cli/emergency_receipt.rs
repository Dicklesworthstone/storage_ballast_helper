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
use crate::scanner::protection::MARKER_FILENAME;
use crate::scanner::quarantine::{QuarantineCompletion, open_beneath};
use crate::scanner::walker::{FsEntryKind, FsIdentity};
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

fn open_store(path: &Path) -> io::Result<File> {
    // Drop a trailing slash or "." so O_NOFOLLOW always applies to the leaf.
    let path: PathBuf = path.components().collect();
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Visit a private receipt directory explicitly named by the operator. Like
/// default discovery, this reads regular, single-link, owner-private files.
pub fn visit_receipt_directory(
    directory: &Path,
    visit: impl FnMut(&Path, DateTime<Utc>, Value),
) -> io::Result<()> {
    let parent = open_store(directory)?;
    if !is_owner_private(&parent.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected an owner-private receipt directory",
        ));
    }
    visit_open_store(&parent, directory, visit)
}

fn visit_open_store(
    parent: &File,
    directory: &Path,
    mut visit: impl FnMut(&Path, DateTime<Utc>, Value),
) -> io::Result<()> {
    let mut first_error = None;
    for entry in Dir::read_from(parent)? {
        let entry = entry?;
        let name = OsStr::from_bytes(entry.file_name().to_bytes());
        if Path::new(name).extension() != Some(OsStr::new("jsonl"))
            || !matches!(entry.file_type(), FileType::RegularFile | FileType::Unknown)
        {
            continue;
        }
        let path = directory.join(name);
        if let Err(error) = visit_private_file(parent, name, |time, record| {
            visit(&path, time, record);
        }) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn visit_receipts_in(
    directories: &[PathBuf],
    mut visit: impl FnMut(&Path, DateTime<Utc>, Value),
) -> io::Result<()> {
    let mut seen = HashSet::new();
    let mut first_error = None;
    for dir in directories {
        let parent = match open_store(dir) {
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
        let result = parent.metadata().and_then(|meta| {
            // XDG_STATE_HOME and HOME can name the same directory.
            if !is_owner_private(&meta) || !seen.insert((meta.dev(), meta.ino())) {
                return Ok(());
            }
            visit_open_store(&parent, dir, &mut visit)
        });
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
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let parent = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir)?;
    open_run_at(&parent, dir)
}

fn open_run_at(parent: &File, dir: &Path) -> io::Result<(File, PathBuf)> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    if !is_owner_private(&parent.metadata()?) {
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
        parent,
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

/// Pin the originally requested directory before creating its single child.
/// The owner and sticky bit must protect that child against unrelated users.
fn open_target_run(target: &Path, expected: FsIdentity) -> io::Result<(File, PathBuf)> {
    let root = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
        .open(target)?;
    let meta = root.metadata()?;
    let uid = Uid::effective().as_raw();
    if expected.kind != FsEntryKind::Directory
        || (meta.dev(), meta.ino()) != (expected.device_id, expected.inode)
        || (meta.uid() != uid && meta.uid() != 0)
        || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "recovery root changed or cannot protect a receipt directory",
        ));
    }
    let name = format!(".sbh-emergency-{uid}");
    match rustix::fs::mkdirat(&root, name.as_str(), Mode::RUSR | Mode::WUSR | Mode::XUSR) {
        Ok(()) => root.sync_all()?,
        Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = File::from(open_beneath(&root, OsStr::new(&name), flags)?);
    let private = dir.metadata()?;
    if private.dev() != meta.dev() || !is_owner_private(&private) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe target receipt directory",
        ));
    }
    // An empty protection marker keeps later walks out of this audit store.
    // Leave an existing marker untouched and refuse a substituted special file.
    match openat(
        &dir,
        MARKER_FILENAME,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    ) {
        Ok(_) => {}
        Err(rustix::io::Errno::EXIST) => {
            let marker = rustix::fs::statat(
                &dir,
                MARKER_FILENAME,
                rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
            )?;
            if FileType::from_raw_mode(marker.st_mode) != FileType::RegularFile {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid target receipt protection marker",
                ));
            }
        }
        Err(error) => return Err(error.into()),
    }
    open_run_at(&dir, &target.join(name))
}

enum Destination {
    State(PathBuf),
    Target(PathBuf, FsIdentity),
}

impl Destination {
    fn open(&self) -> io::Result<(File, PathBuf)> {
        match self {
            Self::State(path) => open_run(path),
            Self::Target(path, identity) => open_target_run(path, *identity),
        }
    }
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
    directories: Vec<Destination>,
    output: Mutex<Output>,
    invocation: OnceLock<Value>,
}

impl EmergencyReceipts {
    /// Resolve destinations without creating files or touching the filesystem.
    pub fn new(directory: Option<PathBuf>) -> Self {
        Self::for_recovery(directory, std::iter::empty())
    }

    /// Try captured recovery roots in request order after the ordinary stores.
    /// An explicit receipt directory always remains the sole destination.
    pub fn for_recovery(
        directory: Option<PathBuf>,
        roots: impl IntoIterator<Item = (PathBuf, FsIdentity)>,
    ) -> Self {
        let directories = if let Some(dir) = directory {
            vec![Destination::State(dir)]
        } else {
            directories()
                .into_iter()
                .map(Destination::State)
                .chain(roots.into_iter().filter_map(|(path, id)| {
                    (id.kind == FsEntryKind::Directory).then_some(Destination::Target(path, id))
                }))
                .collect()
        };
        Self {
            directories,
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
            match dir.open().and_then(|(mut file, path)| {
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
            directories: vec![
                Destination::State(tmp.path().join("unavailable")),
                Destination::State(dir.clone()),
            ],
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
    fn exhausted_state_store_records_each_completion_on_the_recovery_root() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        let id = crate::scanner::walker::identity_for_path(&target, false).unwrap();
        let fallback = target.join(format!(".sbh-emergency-{}", Uid::effective().as_raw()));
        let unavailable = tmp.path().join("state");
        fs::write(&unavailable, b"not a directory").unwrap();

        let mut history = EmergencyReceipts::for_recovery(None, [(target.clone(), id)]);
        // Substitute a failing state path without using the host's real stores.
        history.directories.retain(|d| matches!(d, Destination::Target(..)));
        history.directories.insert(0, Destination::State(unavailable.clone()));
        let record = json!({
            "timestamp": "2026-11-29T00:00:00Z",
            "event": "emergency_deletion",
            "decision_id": "a1b2c3d4e5f6",
        });
        assert!(!fallback.exists());
        let explicit = EmergencyReceipts::for_recovery(Some(unavailable), [(target.clone(), id)]);
        explicit.append(record.clone(), &target.join("declared"));
        assert!(!fallback.exists(), "an explicit destination must be exclusive");

        for artifact in ["one", "two"] {
            history.append(record.clone(), &target.join(artifact));
        }
        let mut paths = Vec::new();
        visit_receipts_in(std::slice::from_ref(&fallback), |_, _, row| {
            paths.push(row["path"].clone());
        })
        .unwrap();
        assert_eq!(paths, [json!(target.join("one")), json!(target.join("two"))]);
        assert!(fallback.join(MARKER_FILENAME).is_file());
        assert_eq!(fs::read_dir(&fallback).unwrap().count(), 2);
    }

    #[test]
    fn target_fallback_refuses_replacement_shared_parents_and_child_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("source");
        let other = tmp.path().join("replacement");
        fs::create_dir(&target).unwrap();
        fs::create_dir(&other).unwrap();
        let id = crate::scanner::walker::identity_for_path(&target, false).unwrap();
        let alias = tmp.path().join("alias");
        symlink(&other, &alias).unwrap();
        assert!(open_target_run(&alias, id).is_err());
        assert_eq!(fs::read_dir(&other).unwrap().count(), 0);

        fs::set_permissions(&target, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open_target_run(&target, id).is_err());
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        fs::set_permissions(&target, fs::Permissions::from_mode(0o1777)).unwrap();
        let child = target.join(format!(".sbh-emergency-{}", Uid::effective().as_raw()));
        symlink(&other, &child).unwrap();
        assert!(open_target_run(&target, id).is_err());
        assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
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
