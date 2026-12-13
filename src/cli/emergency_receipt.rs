//! Append-only receipts for irreversible emergency actions.
//!
//! Artifact removal syncs a checked attempt before appending its outcome.
//! Verified ballast release records completion after unlinking, without a
//! prerequisite write. Recording failures never prevent recovery on a full disk.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use nix::unistd::Uid;
use parking_lot::Mutex;
use rustix::fs::{Dir, FileType, Mode, OFlags, openat};
use serde_json::{Value, json};

use crate::scanner::decision_record::stable_decision_id;
use crate::scanner::deletion::UnlinkReceiptOutcome;
use crate::scanner::protection::{EMERGENCY_RECEIPT_SUFFIX, MARKER_FILENAME};
use crate::scanner::quarantine::{QuarantineReceiptOutcome, QuarantineRecord, open_beneath};
use crate::scanner::scoring::CandidacyScore;
use crate::scanner::walker::{FsEntryKind, FsIdentity};

const MAX_RECEIPT_LINE: u64 = 1024 * 1024;
const MAX_ARGV_BYTES: usize = 32 * 1024;
pub const MAX_PENDING_RECEIPTS: usize = 256;
pub const MAX_PENDING_RECEIPT_BYTES: usize = 4 * 1024 * 1024;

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
/// receipt stores.
///
/// Neither config nor the daemon ledger is needed. Stores and records are
/// visited in filesystem order, without allocating a list.
pub fn visit_default_receipts(visit: impl FnMut(&Path, DateTime<Utc>, Value)) -> io::Result<()> {
    visit_receipts_in(&directories(), is_emergency_completion, visit)
}

/// Stream attempts and outcomes as well as completions. An attempt without an
/// outcome proves only that removal was about to begin, never that it completed.
pub fn visit_default_audit_receipts(
    visit: impl FnMut(&Path, DateTime<Utc>, Value),
) -> io::Result<()> {
    visit_receipts_in(&directories(), is_emergency_receipt, visit)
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
    visit_private_directory(directory, is_emergency_completion, visit)
}

/// Visit attempts and outcomes for retrospective lookup across runs, using the
/// same directory and file checks as the completed-deletion history.
pub fn visit_audit_receipt_directory(
    directory: &Path,
    visit: impl FnMut(&Path, DateTime<Utc>, Value),
) -> io::Result<()> {
    visit_private_directory(directory, is_emergency_receipt, visit)
}

fn visit_private_directory(
    directory: &Path,
    accept: fn(&Value) -> bool,
    visit: impl FnMut(&Path, DateTime<Utc>, Value),
) -> io::Result<()> {
    let parent = open_store(directory)?;
    if !is_owner_private(&parent.metadata()?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "expected an owner-private receipt directory",
        ));
    }
    visit_open_store(&parent, directory, accept, visit)
}

fn visit_open_store(
    parent: &File,
    directory: &Path,
    accept: fn(&Value) -> bool,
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
        if let Err(error) = visit_private_file(parent, name, accept, |time, record| {
            visit(&path, time, record);
        }) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn visit_receipts_in(
    directories: &[PathBuf],
    accept: fn(&Value) -> bool,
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
            visit_open_store(&parent, dir, accept, &mut visit)
        });
        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn is_owner_private(meta: &fs::Metadata) -> bool {
    // No group or other permission bits: `mode & 0o077 == 0`.
    meta.uid() == Uid::effective().as_raw() && meta.mode().trailing_zeros() >= 6
}

fn visit_private_file(
    parent: &File,
    name: &OsStr,
    accept: fn(&Value) -> bool,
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
    read_receipts(file.take(meta.len()), accept, visit)
}

/// Recognize a completed emergency action in both default and imported receipts.
pub fn is_emergency_completion(record: &Value) -> bool {
    record["event"].as_str().is_some_and(|event| {
        event.eq_ignore_ascii_case("emergency_deletion")
            || event.eq_ignore_ascii_case("emergency_quarantine_deletion")
            || event.eq_ignore_ascii_case("emergency_ballast_release")
    }) && record["decision_id"]
        .as_str()
        .is_some_and(|id| !id.is_empty())
        && record.get("ok").is_none_or(|ok| ok.as_bool() == Some(true))
        && record
            .get("quarantined")
            .is_none_or(|held| held.as_bool() == Some(false))
        && record
            .get("completed")
            .is_none_or(|completed| completed.as_bool() == Some(true))
        && record
            .get("outcome")
            .is_none_or(|outcome| outcome.as_str() == Some("completed"))
}

/// Recognize an audit record without promoting attempted or partial removal
/// into successful reclamation. Older completion receipts remain readable.
pub fn is_emergency_receipt(record: &Value) -> bool {
    if is_emergency_completion(record) {
        return true;
    }
    let Some(event) = record["event"].as_str() else {
        return false;
    };
    let outcome = if event.eq_ignore_ascii_case("emergency_deletion_attempt")
        || event.eq_ignore_ascii_case("emergency_quarantine_deletion_attempt")
    {
        "attempted"
    } else if event.eq_ignore_ascii_case("emergency_deletion_failed")
        || event.eq_ignore_ascii_case("emergency_quarantine_deletion_failed")
    {
        "incomplete"
    } else if event.eq_ignore_ascii_case("emergency_deletion_cancelled")
        || event.eq_ignore_ascii_case("emergency_quarantine_deletion_cancelled")
    {
        "cancelled"
    } else {
        return false;
    };
    record["decision_id"]
        .as_str()
        .is_some_and(|id| !id.is_empty())
        && record["attempt_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
        && record["completed"].as_bool() == Some(false)
        && record["outcome"].as_str() == Some(outcome)
        && record
            .get("ok")
            .is_none_or(|ok| ok.as_bool() == Some(false))
}

/// Apply the log's normalized event-name filter to a validated audit phase.
pub fn matches_audit_filter(record: &Value, filter: Option<&str>) -> bool {
    if filter == Some("deletion") {
        return is_emergency_completion(record);
    }
    is_emergency_receipt(record)
        && filter.is_none_or(|kind| {
            record["event"]
                .as_str()
                .is_some_and(|event| event.to_ascii_lowercase().contains(kind))
        })
}

/// Read one file up to its observed EOF. A short write, an oversized line
/// or malformed JSON is never completion evidence. Resume at the next
/// newline so damage to one record cannot hide later intact receipts.
fn read_receipts(
    input: impl Read,
    accept: fn(&Value) -> bool,
    mut visit: impl FnMut(DateTime<Utc>, Value),
) -> io::Result<()> {
    read_framed_receipts(input, accept, |record| {
        if let Some(time) = record["timestamp"]
            .as_str()
            .and_then(|time| time.parse::<DateTime<Utc>>().ok())
        {
            visit(time, record);
        }
    })
}

/// Read an operator-selected copy of a receipt file.
///
/// Unlike discovery, an import can be outside a private store and legacy
/// records can lack a clock. Only complete, bounded JSONL records provide
/// evidence, just as in a store.
pub fn visit_imported_audit_receipts(path: &Path, visit: impl FnMut(Value)) -> io::Result<()> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular emergency receipt file",
        ));
    }
    read_framed_receipts(file.take(meta.len()), is_emergency_receipt, visit)
}

fn read_framed_receipts(
    input: impl Read,
    accept: fn(&Value) -> bool,
    mut visit: impl FnMut(Value),
) -> io::Result<()> {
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
            && accept(&record)
        {
            visit(record);
        }
    }
}

fn open_run(dir: &Path) -> io::Result<(File, PathBuf)> {
    let absolute = std::path::absolute(dir)?;
    let parent = open_durable_directory(&absolute, false, &mut File::sync_all)?;
    open_run_at(&parent, dir)
}

/// Persist each new directory link before extending the store beneath it.
/// Sync the parent even when the directory exists: it may remain from an
/// earlier attempt whose parent sync failed. No receipt can claim durability
/// until that interrupted creation has been repaired.
fn open_durable_directory(
    path: &Path,
    follow_leaf: bool,
    sync: &mut impl FnMut(&File) -> io::Result<()>,
) -> io::Result<File> {
    let flags =
        libc::O_DIRECTORY | libc::O_NONBLOCK | if follow_leaf { 0 } else { libc::O_NOFOLLOW };
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
    {
        Ok(directory) => {
            if let Some(parent) = path.parent() {
                let parent = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NONBLOCK)
                    .open(parent)?;
                sync(&parent)?;
            }
            Ok(directory)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let Some((parent_path, name)) = path.parent().zip(path.file_name()) else {
                return Err(error);
            };
            // Existing ancestor aliases (such as macOS /var) retain their
            // ordinary meaning. A newly created child, including the final
            // store, must open without following a replacement symlink.
            let parent = open_durable_directory(parent_path, true, sync)?;
            match rustix::fs::mkdirat(&parent, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
            sync(&parent)?;
            let flags = OFlags::RDONLY
                | OFlags::DIRECTORY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC;
            openat(&parent, name, flags, Mode::empty())
                .map(File::from)
                .map_err(Into::into)
        }
        Err(error) => Err(error),
    }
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
        "{}-{}-{}{EMERGENCY_RECEIPT_SUFFIX}",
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
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    // EEXIST can be an interrupted creation whose parent sync failed.
    root.sync_all()?;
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
            let marker =
                rustix::fs::statat(&dir, MARKER_FILENAME, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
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
    fn directory(&self) -> PathBuf {
        match self {
            Self::State(path) => path.clone(),
            Self::Target(path, _) => {
                path.join(format!(".sbh-emergency-{}", Uid::effective().as_raw()))
            }
        }
    }

    fn open(&self, blocked: &[&Path], expected: &Path) -> io::Result<(File, PathBuf)> {
        let directory = self.directory();
        validate_destination_binding(&directory, expected)?;
        receipt_destination_outside(&directory, blocked)?;
        match self {
            Self::State(path) => open_run(path),
            Self::Target(path, identity) => open_target_run(path, *identity),
        }
    }
}

/// Resolve aliases in the existing prefix without creating a missing audit
/// directory or recreating an artifact after its completed removal.
fn resolved_with_missing_suffix(path: &Path) -> io::Result<PathBuf> {
    let mut existing = std::path::absolute(path)?;
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(&existing) {
            Ok(mut resolved) => {
                for name in missing.into_iter().rev() {
                    resolved.push(name);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let Some(name) = existing.file_name().map(OsStr::to_os_string) else {
                    return Err(error);
                };
                missing.push(name);
                if !existing.pop() {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn validate_destination_binding(directory: &Path, expected: &Path) -> io::Result<()> {
    if resolved_with_missing_suffix(directory)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "receipt destination changed its resolved location during recovery",
        ));
    }
    Ok(())
}

fn receipt_destination_outside(destination: &Path, blocked: &[&Path]) -> io::Result<()> {
    let lexical = std::path::absolute(destination)?;
    let excluded = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "receipt destination is inside the artifact being removed",
        )
    };
    // Lexical containment is already conclusive, including when a missing or
    // inaccessible ancestor prevents resolving the destination's aliases.
    for path in blocked {
        if lexical.starts_with(std::path::absolute(path)?) {
            return Err(excluded());
        }
    }
    let is_quarantine = |path: &Path| {
        path.ancestors()
            .any(|ancestor| ancestor.ends_with(".sbh/quarantine"))
    };
    if is_quarantine(&lexical) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "receipt destination is inside a managed quarantine",
        ));
    }
    let destination = resolved_with_missing_suffix(destination)?;
    // A later quarantine drain can purge an entirely different held payload
    // without performing a scanner sacred-path check on its contents.
    if is_quarantine(&destination) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "receipt destination is inside a managed quarantine",
        ));
    }
    for path in blocked {
        if destination.starts_with(resolved_with_missing_suffix(path)?) {
            return Err(excluded());
        }
    }
    Ok(())
}

/// An open writer must still be the private file at its recorded name. A
/// moved or replaced store cannot keep accepting writes through a stale fd.
fn validate_named_writer(file: &File, path: &Path) -> io::Result<()> {
    let opened = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !opened.is_file()
        || !named.is_file()
        || !is_owner_private(&opened)
        || opened.nlink() != 1
        || (opened.dev(), opened.ino()) != (named.dev(), named.ino())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "receipt writer was removed, replaced or is no longer private",
        ));
    }
    Ok(())
}

fn timestamp(time: SystemTime) -> String {
    DateTime::<Utc>::from(time).to_rfc3339()
}

// Linux permits an invocation larger than the activity reader's 1 MiB
// record limit. Bound the displayed prefix even for millions of empty argv
// entries, and mark it explicitly when the original command line is larger.
fn argv_prefix(args: impl Iterator<Item = OsString>) -> (Vec<String>, usize) {
    let mut left = MAX_ARGV_BYTES;
    let mut prefix = Vec::new();
    let mut original_bytes = 0;
    for arg in args {
        let bytes = arg.as_os_str().as_bytes();
        original_bytes += bytes.len() + 1;
        if left > 0 {
            let end = bytes.len().min(left - 1);
            prefix.push(String::from_utf8_lossy(&bytes[..end]).into_owned());
            left -= end + 1;
        }
    }
    (prefix, original_bytes)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiptState {
    Attempted,
    Completed,
    Incomplete,
    Cancelled,
}

fn annotate_audit_record(
    record: &mut Value,
    event: &str,
    attempt_id: &str,
    state: ReceiptState,
    at: SystemTime,
) {
    let (suffix, outcome) = match state {
        ReceiptState::Attempted => ("_attempt", "attempted"),
        ReceiptState::Completed => ("", "completed"),
        ReceiptState::Incomplete => ("_failed", "incomplete"),
        ReceiptState::Cancelled => ("_cancelled", "cancelled"),
    };
    record["event"] = json!(format!("{event}{suffix}"));
    record["timestamp"] = json!(timestamp(at));
    record["attempt_id"] = json!(attempt_id);
    record["outcome"] = json!(outcome);
    record["completed"] = json!(state == ReceiptState::Completed);
    // An unmatched attempt can precede any amount of removal. Estimated size
    // cannot establish actual reclaimed space, even for a completed unlink.
    record["may_have_removed_contents"] = json!(state != ReceiptState::Cancelled);
    record["reclaimed_bytes"] = Value::Null;
    if state != ReceiptState::Attempted {
        record["ok"] = json!(state == ReceiptState::Completed);
    }
}

/// Durability observed for the logical audit records of one emergency run.
#[derive(Clone, Default)]
pub struct EmergencyReceiptCoverage {
    /// Records for which at least one destination confirmed the sync.
    pub records_synced: u64,
    /// Records still without a confirmed sync, including buffered and dropped records.
    pub records_unconfirmed: u64,
    /// Unconfirmed records retained for another bounded retry in this run.
    pub records_buffered: u64,
    /// Unconfirmed records exceeding the bounded retry storage or line limit.
    pub records_dropped: u64,
    /// Private directories in which this run successfully synced records.
    pub directories: Vec<PathBuf>,
    /// First exhausted write, retained even if recording subsequently resumes.
    pub first_error: Option<String>,
}

impl EmergencyReceiptCoverage {
    /// Preserve the exact filesystem spelling even when it is not Unicode.
    #[must_use]
    pub fn payload(&self) -> Value {
        let directories: Vec<_> = self
            .directories
            .iter()
            .map(|path| {
                let mut entry = json!({"path": path.to_string_lossy()});
                if path.to_str().is_none() {
                    entry["path_bytes"] = json!(path.as_os_str().as_bytes());
                }
                entry
            })
            .collect();
        json!({
            "records_synced": self.records_synced,
            "records_unconfirmed": self.records_unconfirmed,
            "records_buffered": self.records_buffered,
            "records_dropped": self.records_dropped,
            "directories": directories,
            "first_error": self.first_error,
        })
    }
}

struct PendingReceipt {
    line: Box<[u8]>,
    mutation_root: Box<Path>,
}

impl PendingReceipt {
    fn retained_bytes(&self) -> usize {
        self.line
            .len()
            .saturating_add(self.mutation_root.as_os_str().as_bytes().len())
    }
}

#[derive(Default)]
struct Output {
    file: Option<(usize, File, PathBuf)>,
    pending: VecDeque<PendingReceipt>,
    pending_bytes: usize,
    // A destination inside an earlier mutation must never be recreated by a
    // later receipt, including when the earlier record exceeded retry limits.
    excluded_destinations: HashSet<usize>,
    destination_bindings: HashMap<usize, PathBuf>,
    warned: bool,
    coverage: EmergencyReceiptCoverage,
}

/// One run's receipt stream, shared by ballast, quarantine and artifact removal.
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
        let directories = directory.map_or_else(
            || {
                directories()
                    .into_iter()
                    .map(Destination::State)
                    .chain(roots.into_iter().filter_map(|(path, id)| {
                        (id.kind == FsEntryKind::Directory).then_some(Destination::Target(path, id))
                    }))
                    .collect()
            },
            |dir| vec![Destination::State(dir)],
        );
        Self {
            directories,
            output: Mutex::default(),
            invocation: OnceLock::new(),
        }
    }

    /// Report per-record results without opening or revalidating any stores.
    #[must_use]
    pub fn coverage(&self) -> EmergencyReceiptCoverage {
        let output = self.output.lock();
        let mut coverage = output.coverage.clone();
        coverage.records_buffered = output.pending.len() as u64;
        coverage
    }

    // The receipt lock serializes the whole append, including the final flush.
    #[allow(clippy::significant_drop_tightening)]
    fn append(&self, mut record: Value, path: &Path, mutation_root: &Path) {
        record["path"] = json!(path.to_string_lossy());
        if path.to_str().is_none() {
            record["path_bytes"] = json!(path.as_os_str().as_bytes());
        }
        record["invocation"] = self.invocation.get_or_init(invocation).clone();
        let mut output = self.output.lock();
        self.exclude_mutation_destinations(&mut output, mutation_root);
        output.coverage.records_unconfirmed = output.coverage.records_unconfirmed.saturating_add(1);
        let encoded = serde_json::to_vec(&record).map(|mut line| {
            line.push(b'\n');
            line
        });
        let pending = match encoded {
            Ok(line) if line.len() as u64 <= MAX_RECEIPT_LINE => PendingReceipt {
                line: line.into_boxed_slice(),
                mutation_root: mutation_root.into(),
            },
            result => {
                let error = result.err().map_or_else(
                    || io::Error::other("emergency receipt exceeds the readable line limit"),
                    io::Error::other,
                );
                Self::drop_unbuffered(&mut output, &error);
                return;
            }
        };
        let bytes = pending.retained_bytes();
        let fits = |output: &Output| {
            output.pending.len() < MAX_PENDING_RECEIPTS
                && output.pending_bytes.saturating_add(bytes) <= MAX_PENDING_RECEIPT_BYTES
        };
        if !fits(&output) {
            // Capacity may have recovered since the preceding failed append.
            // Try old records before dropping the new one, retaining order.
            self.flush_output(&mut output, &[mutation_root]);
        }
        if !fits(&output) {
            Self::drop_unbuffered(
                &mut output,
                &io::Error::other("emergency receipt retry buffer is full"),
            );
            return;
        }
        output.pending_bytes = output.pending_bytes.saturating_add(bytes);
        output.pending.push_back(pending);
        self.flush_output(&mut output, &[mutation_root]);
    }

    /// Retry earlier failed records after the final recovery operation. This
    /// performs no work when all records are durable and stops on the first
    /// exhausted write, without changing cleanup success or reclaim accounting.
    pub fn flush_pending(&self) {
        self.flush_output(&mut self.output.lock(), &[]);
    }

    fn flush_output(&self, output: &mut Output, blocked: &[&Path]) {
        // All queued scopes remain protected throughout this pass. Replaying
        // an old attempt must not put its receipt inside a later queued removal.
        let scopes: Vec<_> = output
            .pending
            .iter()
            .map(|pending| pending.mutation_root.clone())
            .collect();
        let blocked: Vec<_> = blocked
            .iter()
            .copied()
            .chain(scopes.iter().map(AsRef::as_ref))
            .collect();
        while let Some(pending) = output.pending.pop_front() {
            if let Err(error) = self.write_record(output, &pending.line, &blocked) {
                output.pending.push_front(pending);
                Self::warn_failure(output, &error);
                break;
            }
            output.pending_bytes = output
                .pending_bytes
                .saturating_sub(pending.retained_bytes());
            output.coverage.records_unconfirmed =
                output.coverage.records_unconfirmed.saturating_sub(1);
            output.coverage.records_synced = output.coverage.records_synced.saturating_add(1);
            output.warned = false;
        }
    }

    fn exclude_mutation_destinations(&self, output: &mut Output, mutation_root: &Path) {
        // Check every store, including unused fallbacks, before this mutation
        // can disappear from the retry queue. A later failover must not recreate
        // a removed artifact. Unresolvable aliases cannot prove containment and
        // stay excluded too. Storage is bounded by the supplied destination list.
        for (index, destination) in self.directories.iter().enumerate() {
            if output.excluded_destinations.contains(&index) {
                continue;
            }
            let directory = destination.directory();
            let resolved = receipt_destination_outside(&directory, &[mutation_root])
                .and_then(|()| resolved_with_missing_suffix(&directory));
            let Ok(resolved) = resolved else {
                output.excluded_destinations.insert(index);
                continue;
            };
            if output
                .destination_bindings
                .get(&index)
                .is_some_and(|expected| *expected != resolved)
            {
                output.excluded_destinations.insert(index);
                continue;
            }
            output.destination_bindings.entry(index).or_insert(resolved);
        }
    }

    fn drop_unbuffered(output: &mut Output, error: &io::Error) {
        output.coverage.records_dropped = output.coverage.records_dropped.saturating_add(1);
        Self::warn_failure(output, error);
    }

    fn warn_failure(output: &mut Output, error: &io::Error) {
        output
            .coverage
            .first_error
            .get_or_insert_with(|| error.to_string());
        if !output.warned {
            let _ = writeln!(
                io::stderr().lock(),
                "[SBH-EMERGENCY] deletion receipt unavailable: {error}; recovery continues"
            );
            output.warned = true;
        }
    }

    fn write_record(&self, output: &mut Output, line: &[u8], blocked: &[&Path]) -> io::Result<()> {
        let write = |file: &mut File, path: &Path, expected: &Path| -> io::Result<()> {
            let directory = path
                .parent()
                .ok_or_else(|| io::Error::other("receipt writer has no parent directory"))?;
            validate_destination_binding(directory, expected)?;
            receipt_destination_outside(path, blocked)?;
            validate_named_writer(file, path)?;
            file.write_all(line)?;
            file.sync_all()
        };
        let mut error = io::Error::new(
            io::ErrorKind::NotFound,
            "no emergency receipt directory available",
        );
        let mut failed = None;
        if let Some((index, mut file, path)) = output.file.take()
            && !output.excluded_destinations.contains(&index)
            && let Some(expected) = output.destination_bindings.get(&index)
        {
            match write(&mut file, &path, expected) {
                Ok(()) => {
                    output.file = Some((index, file, path));
                    return Ok(());
                }
                Err(e) => {
                    // A short write may leave a fragment. Never append another
                    // record to that file; try the same receipt elsewhere.
                    failed = Some(index);
                    if e.kind() == io::ErrorKind::InvalidInput {
                        output.excluded_destinations.insert(index);
                    }
                    error = e;
                }
            }
        }
        // Prefer another store after a write or sync error, then try a new
        // file in the original store. Its writer might have been rotated or
        // unlinked while the directory itself is still healthy. Never append
        // to a descriptor that may already contain a partial record.
        let destinations = (0..self.directories.len())
            .filter(|&index| Some(index) != failed)
            .chain(failed);
        for index in destinations {
            if output.excluded_destinations.contains(&index) {
                continue;
            }
            let Some(expected) = output.destination_bindings.get(&index) else {
                continue;
            };
            let dir = &self.directories[index];
            match dir.open(blocked, expected).and_then(|(mut file, path)| {
                write(&mut file, &path, expected)?;
                Ok((file, path))
            }) {
                Ok((file, path)) => {
                    if let Some(dir) = path.parent()
                        && !output.coverage.directories.iter().any(|known| known == dir)
                    {
                        output.coverage.directories.push(dir.to_owned());
                    }
                    let _ = writeln!(
                        io::stderr().lock(),
                        "[SBH-EMERGENCY] deletion receipts: {}",
                        path.display()
                    );
                    output.file = Some((index, file, path));
                    return Ok(());
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::InvalidInput {
                        output.excluded_destinations.insert(index);
                    }
                    error = e;
                }
            }
        }
        Err(error)
    }

    /// Record a verified reserve slot immediately after its successful unlink.
    /// The supplied metadata belongs to the removed file, even if its path has
    /// since been reused. Allocated bytes are an estimate, not measured recovery.
    pub fn ballast_release(
        &self,
        path: &Path,
        allocated_bytes: u64,
        metadata: &fs::Metadata,
    ) -> String {
        let identity = FsIdentity {
            device_id: metadata.dev(),
            inode: metadata.ino(),
            kind: FsEntryKind::File,
        };
        let id = stable_decision_id(path, Some(identity), allocated_bytes);
        let mut record = json!({
            "decision_id": id,
            "kind": "Ballast",
            "action": "Release",
            "reason": "verified sacrificial reserve",
            "score": null,
            "estimated_bytes": allocated_bytes,
            "bytes_basis": "allocated_estimate",
            "mtime": metadata.modified().ok().map(timestamp),
            "device_id": metadata.dev(),
            "inode": metadata.ino(),
            "is_directory": false,
        });
        let attempt_id = format!("{:032x}", rand::random::<u128>());
        annotate_audit_record(
            &mut record,
            "emergency_ballast_release",
            &attempt_id,
            ReceiptState::Completed,
            SystemTime::now(),
        );
        self.append(record, path, path);
        id
    }

    /// Persist a checked attempt before unlinking, then its actual outcome.
    /// Failure can follow partial removal and never earns completion credit.
    pub fn unlink(
        &self,
        candidate: &CandidacyScore,
        metadata: &fs::Metadata,
        attempt_id: &str,
        outcome: UnlinkReceiptOutcome<'_>,
    ) {
        let id = stable_decision_id(&candidate.path, candidate.identity, candidate.size_bytes);
        let mut record = json!({
            "decision_id": id,
            "kind": format!("{:?}", candidate.classification.category),
            "action": format!("{:?}", candidate.decision.action),
            "reason": candidate.ledger.summary,
            "score": candidate.total_score,
            "estimated_bytes": candidate.size_bytes,
            "mtime": metadata.modified().ok().map(timestamp),
            "device_id": metadata.dev(),
            "inode": metadata.ino(),
            "is_directory": metadata.is_dir(),
        });
        let state = match outcome {
            UnlinkReceiptOutcome::Attempt => ReceiptState::Attempted,
            UnlinkReceiptOutcome::Completed => ReceiptState::Completed,
            UnlinkReceiptOutcome::Failed(error) => {
                record["error"] = json!(error.to_string());
                record["error_code"] = json!(error.code().to_string());
                ReceiptState::Incomplete
            }
            UnlinkReceiptOutcome::Cancelled(reason) => {
                record["skip_reason"] = json!(reason.as_str());
                record["error"] = json!(reason.explanation());
                ReceiptState::Cancelled
            }
        };
        annotate_audit_record(
            &mut record,
            "emergency_deletion",
            attempt_id,
            state,
            SystemTime::now(),
        );
        self.append(record, &candidate.path, &candidate.path);
    }

    /// Quarantine purges use the same attempt/outcome contract. Their original
    /// path is provenance; the held decision directory is the removal scope.
    pub fn purge(
        &self,
        record: &QuarantineRecord,
        attempt_id: &str,
        outcome: QuarantineReceiptOutcome<'_>,
    ) {
        let score = record
            .decision
            .as_ref()
            .and_then(|d| d.get("score"))
            .and_then(Value::as_f64);
        let mut receipt = json!({
            "decision_id": record.decision_id,
            "kind": record.category().map(|c| format!("{c:?}")),
            "reason": "emergency_quarantine_purge",
            "score": score,
            "estimated_bytes": record.size_bytes,
            "mtime": null,
            "device_id": record.device_id,
            "inode": record.inode,
            "quarantine_path": record.quarantine_path.to_string_lossy(),
        });
        if record.quarantine_path.to_str().is_none() {
            receipt["quarantine_path_bytes"] = json!(record.quarantine_path.as_os_str().as_bytes());
        }
        let (state, at) = match outcome {
            QuarantineReceiptOutcome::Attempt => (ReceiptState::Attempted, SystemTime::now()),
            QuarantineReceiptOutcome::Completed(completion) => {
                (ReceiptState::Completed, completion.completed_at)
            }
            QuarantineReceiptOutcome::Incomplete(error) => {
                if let Some(error) = error {
                    receipt["error"] = json!(error.to_string());
                    receipt["error_code"] = json!(error.code().to_string());
                } else {
                    receipt["error"] = json!("purge paused before completion");
                }
                (ReceiptState::Incomplete, SystemTime::now())
            }
            QuarantineReceiptOutcome::Cancelled => {
                receipt["error"] = json!("purge authority changed before mutation");
                (ReceiptState::Cancelled, SystemTime::now())
            }
        };
        annotate_audit_record(
            &mut receipt,
            "emergency_quarantine_deletion",
            attempt_id,
            state,
            at,
        );
        let mutation_root = record
            .quarantine_path
            .parent()
            .unwrap_or(&record.quarantine_path);
        self.append(receipt, &record.original_path, mutation_root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn new_receipt_stores_sync_each_created_directory_link_in_order() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let dir = root.join("state/sbh/emergency");
        let mut synced = Vec::new();
        let directory = open_durable_directory(&dir, false, &mut |parent| {
            let meta = parent.metadata()?;
            synced.push((meta.dev(), meta.ino()));
            parent.sync_all()
        })
        .unwrap();
        let expected: Vec<_> = [&root, &root.join("state"), &root.join("state/sbh")]
            .into_iter()
            .map(|path| {
                let meta = fs::metadata(path).unwrap();
                (meta.dev(), meta.ino())
            })
            .collect();
        assert!(synced.ends_with(&expected));
        let opened = directory.metadata().unwrap();
        let named = fs::metadata(&dir).unwrap();
        assert_eq!((opened.dev(), opened.ino()), (named.dev(), named.ino()));
        assert_eq!(opened.permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }

    #[test]
    fn failed_directory_sync_cannot_create_a_receipt_or_be_bypassed_on_retry() {
        for failed_parent in ["", "state", "state/sbh"] {
            let tmp = tempfile::tempdir().unwrap();
            let root = fs::canonicalize(tmp.path()).unwrap();
            let dir = root.join("state/sbh/emergency");
            let blocked = root.join(failed_parent);
            let created = blocked.join(match failed_parent {
                "" => "state",
                "state" => "sbh",
                _ => "emergency",
            });
            for _ in 0..2 {
                let mut refused = false;
                let error = open_durable_directory(&dir, false, &mut |parent| {
                    let meta = parent.metadata()?;
                    if fs::metadata(&blocked).is_ok_and(|blocked| {
                        (meta.dev(), meta.ino()) == (blocked.dev(), blocked.ino())
                    }) {
                        refused = true;
                        Err(io::Error::from_raw_os_error(libc::EIO))
                    } else {
                        parent.sync_all()
                    }
                })
                .unwrap_err();
                assert!(refused);
                assert_eq!(error.raw_os_error(), Some(libc::EIO));
                assert!(created.is_dir());
                assert_eq!(fs::read_dir(&created).unwrap().count(), 0);
            }
            let artifact = root.join("artifact");
            let history = EmergencyReceipts::new(Some(dir.clone()));
            history.append(json!({}), &artifact, &artifact);
            let coverage = history.coverage();
            assert_eq!(coverage.records_synced, 1);
            assert_eq!(coverage.records_unconfirmed, 0);
            assert_eq!(coverage.directories, std::slice::from_ref(&dir));
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        }
    }

    #[test]
    fn durable_store_creation_preserves_existing_ancestor_aliases() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let alias = tmp.path().join("alias");
        symlink(&real, &alias).unwrap();
        let dir = alias.join("state/emergency");
        let (file, path) = open_run(&dir).unwrap();
        let actual = real.join("state/emergency").join(path.file_name().unwrap());
        let opened = file.metadata().unwrap();
        let named = fs::metadata(actual).unwrap();
        assert_eq!((opened.dev(), opened.ino()), (named.dev(), named.ino()));
        assert!(
            open_run(&alias).is_err(),
            "the final store cannot be a symlink"
        );
    }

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
        file.write_all(&vec![b'x'; usize::try_from(MAX_RECEIPT_LINE + 10).unwrap()])
            .unwrap();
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
        visit_receipts_in(
            &[dir.clone(), dir],
            is_emergency_completion,
            |source, _, record| {
                found.push((source.to_owned(), record["decision_id"].clone()));
            },
        )
        .unwrap();
        assert_eq!(
            found,
            vec![(path.clone(), json!("first")), (path, json!("first"))]
        );
    }

    #[test]
    fn recovered_store_replays_earlier_records_before_the_next_append() {
        let tmp = tempfile::tempdir().unwrap();
        // APFS and HFS+ refuse a name that is not UTF-8 (EILSEQ), so on macOS
        // the store gets a non-ASCII UTF-8 name, reported as text only.
        let name: &[u8] = if cfg!(target_os = "macos") {
            "receipts-\u{e9}".as_bytes()
        } else {
            b"receipts-\xff"
        };
        let dir = tmp.path().join(OsStr::from_bytes(name));
        let receipts = EmergencyReceipts::new(Some(dir.clone()));
        let target = tmp.path().join("target");
        assert_eq!(
            receipts.coverage().payload(),
            json!({
                "records_synced": 0, "records_unconfirmed": 0,
                "records_buffered": 0, "records_dropped": 0,
                "directories": [], "first_error": null
            })
        );
        assert!(!dir.exists());
        fs::write(&dir, b"not a directory").unwrap();
        let record = |id: &str| {
            json!({
                "timestamp": "2026-11-30T00:00:00Z",
                "event": "emergency_deletion",
                "decision_id": id,
            })
        };
        receipts.append(record("first"), &target, &target);
        let first_error = receipts.coverage().first_error.unwrap();
        assert!(!first_error.is_empty());
        assert!(receipts.coverage().directories.is_empty());
        fs::rename(&dir, tmp.path().join("previous")).unwrap();
        receipts.append(record("second"), &target, &target);
        let mut directory = json!({"path": dir.to_string_lossy()});
        if !cfg!(target_os = "macos") {
            // The non-UTF-8 name is also reported as its raw bytes.
            directory["path_bytes"] = json!(dir.as_os_str().as_bytes());
        }
        assert_eq!(
            receipts.coverage().payload(),
            json!({
                "records_synced": 2, "records_unconfirmed": 0,
                "records_buffered": 0, "records_dropped": 0,
                "directories": [directory],
                "first_error": first_error
            })
        );
        let rows = read_store(&dir, is_emergency_completion);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["decision_id"], "first");
        assert_eq!(rows[1]["decision_id"], "second");
    }

    #[test]
    fn final_flush_recovers_failed_attempt_and_completion_without_another_mutation() {
        use crate::scanner::quarantine::QuarantineCompletion;

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("receipts");
        fs::write(&dir, b"temporarily unavailable store").unwrap();
        let receipts = EmergencyReceipts::new(Some(dir.clone()));
        let record = audit_quarantine_record(tmp.path());
        receipts.purge(
            &record,
            "retained-attempt",
            QuarantineReceiptOutcome::Attempt,
        );
        receipts.purge(
            &record,
            "retained-attempt",
            QuarantineReceiptOutcome::Completed(&QuarantineCompletion {
                record: record.clone(),
                completed_at: SystemTime::UNIX_EPOCH,
            }),
        );
        let coverage = receipts.coverage();
        assert_eq!(coverage.records_synced, 0);
        assert_eq!(coverage.records_unconfirmed, 2);
        assert_eq!(coverage.records_buffered, 2);
        assert_eq!(coverage.records_dropped, 0);
        let original: Vec<Value> = receipts
            .output
            .lock()
            .pending
            .iter()
            .map(|pending| serde_json::from_slice(&pending.line).unwrap())
            .collect();

        fs::rename(&dir, tmp.path().join("previous")).unwrap();
        receipts.flush_pending();
        assert_eq!(read_store(&dir, is_emergency_receipt), original);
        let completed = read_store(&dir, is_emergency_completion);
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0]["attempt_id"], "retained-attempt");
        let coverage = receipts.coverage();
        assert_eq!(coverage.records_synced, 2);
        assert_eq!(coverage.records_unconfirmed, 0);
        assert_eq!(coverage.records_buffered, 0);
        assert_eq!(coverage.records_dropped, 0);
        assert!(coverage.first_error.is_some());

        // Finalization can run again without duplicate records or new files.
        receipts.flush_pending();
        assert_eq!(read_store(&dir, is_emergency_receipt), original);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    #[test]
    fn receipt_retry_storage_is_bounded_and_overflow_remains_unconfirmed() {
        for payload_bytes in [0, 512 * 1024] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("receipts");
            let target = tmp.path().join("target");
            fs::write(&dir, b"unavailable store").unwrap();
            let receipts = EmergencyReceipts::new(Some(dir.clone()));
            receipts.invocation.set(json!({})).unwrap();
            let records = if payload_bytes == 0 {
                MAX_PENDING_RECEIPTS + 3
            } else {
                12
            };
            for sequence in 0..records {
                receipts.append(
                    json!({
                        "timestamp": "2026-11-30T00:00:00Z",
                        "event": "emergency_deletion",
                        "decision_id": format!("record-{sequence}"),
                        "reason": "x".repeat(payload_bytes),
                    }),
                    &target,
                    &target,
                );
            }
            let coverage = receipts.coverage();
            assert_eq!(coverage.records_synced, 0);
            assert_eq!(coverage.records_unconfirmed, records as u64);
            assert_eq!(
                coverage.records_buffered + coverage.records_dropped,
                records as u64
            );
            assert!(coverage.records_dropped > 0);
            let buffered = coverage.records_buffered;
            if payload_bytes == 0 {
                assert_eq!(buffered, MAX_PENDING_RECEIPTS as u64);
            } else {
                assert!(buffered < MAX_PENDING_RECEIPTS as u64);
            }
            {
                let output = receipts.output.lock();
                assert!(output.pending_bytes <= MAX_PENDING_RECEIPT_BYTES);
                assert_eq!(
                    output.pending_bytes,
                    output
                        .pending
                        .iter()
                        .map(PendingReceipt::retained_bytes)
                        .sum::<usize>()
                );
            }
            fs::rename(&dir, tmp.path().join("previous")).unwrap();
            receipts.flush_pending();
            let rows = read_store(&dir, is_emergency_completion);
            assert_eq!(rows.len() as u64, buffered);
            for (sequence, row) in rows.iter().enumerate() {
                assert_eq!(row["decision_id"], format!("record-{sequence}"));
            }
            let final_coverage = receipts.coverage();
            assert_eq!(final_coverage.records_synced, buffered);
            assert_eq!(final_coverage.records_buffered, 0);
            assert_eq!(final_coverage.records_unconfirmed, coverage.records_dropped);
            assert_eq!(final_coverage.records_dropped, coverage.records_dropped);
            assert_eq!(receipts.output.lock().pending_bytes, 0);
        }
    }

    #[test]
    fn an_unreadably_large_receipt_is_dropped_without_claiming_durability() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("receipts");
        let target = tmp.path().join("target");
        let receipts = EmergencyReceipts::new(Some(dir.clone()));
        receipts.append(json!({"reason": "x".repeat(1024 * 1024)}), &target, &target);
        receipts.flush_pending();
        let coverage = receipts.coverage();
        assert_eq!(coverage.records_synced, 0);
        assert_eq!(coverage.records_unconfirmed, 1);
        assert_eq!(coverage.records_buffered, 0);
        assert_eq!(coverage.records_dropped, 1);
        assert!(!dir.exists());
    }

    #[test]
    fn replaced_writer_recovers_the_same_record_in_the_only_selected_store() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("receipts");
        let target = tmp.path().join("target");
        let receipts = EmergencyReceipts::new(Some(dir.clone()));
        let make_record = |id: &str| {
            json!({
                "timestamp": "2026-11-30T00:00:00Z",
                "event": "emergency_deletion",
                "decision_id": id,
            })
        };
        receipts.append(make_record("first"), &target, &target);
        let path = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        fs::rename(&path, dir.join("archive.jsonl")).unwrap();
        fs::write(&path, b"replacement").unwrap();
        receipts.append(make_record("second"), &target, &target);
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        let coverage = receipts.coverage();
        assert_eq!(coverage.records_synced, 2);
        assert_eq!(coverage.records_unconfirmed, 0);
        let mut ids = Vec::new();
        visit_receipt_directory(&dir, |_, _, receipt| {
            ids.push(receipt["decision_id"].as_str().unwrap().to_owned());
        })
        .unwrap();
        ids.sort();
        assert_eq!(ids, ["first", "second"]);
    }

    #[test]
    fn a_failed_active_writer_retries_the_same_completion_in_another_directory() {
        use crate::scanner::quarantine::{QuarantineCompletion, QuarantineRecord, RecoveryState};
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("fallback");
        let bad = tmp.path().join("read-only-descriptor");
        fs::write(&bad, b"sentinel").unwrap();
        fs::set_permissions(&bad, fs::Permissions::from_mode(0o600)).unwrap();
        let receipts = EmergencyReceipts {
            directories: vec![
                Destination::State(tmp.path().join("unavailable")),
                Destination::State(dir.clone()),
            ],
            output: Mutex::new(Output {
                file: Some((0, File::open(&bad).unwrap(), bad.clone())),
                ..Output::default()
            }),
            invocation: OnceLock::new(),
        };
        let completion = QuarantineCompletion {
            record: QuarantineRecord {
                decision_id: "Legacy-Entry_1".into(),
                original_path: tmp.path().join("target"),
                quarantine_path: tmp.path().join("held/Legacy-Entry_1/payload"),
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
        receipts.purge(
            &completion.record,
            "attempt-1",
            QuarantineReceiptOutcome::Completed(&completion),
        );
        receipts.purge(
            &completion.record,
            "attempt-1",
            QuarantineReceiptOutcome::Completed(&completion),
        );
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
        assert_eq!(
            receipts.coverage().payload(),
            json!({
                "records_synced": 2, "records_unconfirmed": 0,
                "records_buffered": 0, "records_dropped": 0,
                "directories": [{"path": dir}], "first_error": null
            })
        );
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
        // Ensure a permissive host umask (e.g. 0002 -> 0775) does not mark the
        // fixture root group-writable without a sticky bit.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let id = crate::scanner::walker::identity_for_path(&target, false).unwrap();
        let fallback = target.join(format!(".sbh-emergency-{}", Uid::effective().as_raw()));
        let unavailable = tmp.path().join("state");
        fs::write(&unavailable, b"not a directory").unwrap();

        let mut history = EmergencyReceipts::for_recovery(None, [(target.clone(), id)]);
        // Substitute a failing state path without using the host's real stores.
        history
            .directories
            .retain(|d| matches!(d, Destination::Target(..)));
        history
            .directories
            .insert(0, Destination::State(unavailable.clone()));
        let record = json!({
            "timestamp": "2026-11-29T00:00:00Z",
            "event": "emergency_deletion",
            "decision_id": "a1b2c3d4e5f6",
        });
        assert!(!fallback.exists());
        let explicit = EmergencyReceipts::for_recovery(Some(unavailable), [(target.clone(), id)]);
        let declared = target.join("declared");
        explicit.append(record.clone(), &declared, &declared);
        assert!(
            !fallback.exists(),
            "an explicit destination must be exclusive"
        );

        for artifact in ["one", "two"] {
            let path = target.join(artifact);
            history.append(record.clone(), &path, &path);
        }
        let mut paths = Vec::new();
        visit_receipts_in(
            std::slice::from_ref(&fallback),
            is_emergency_completion,
            |_, _, row| {
                paths.push(row["path"].clone());
            },
        )
        .unwrap();
        assert_eq!(
            paths,
            [json!(target.join("one")), json!(target.join("two"))]
        );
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

    fn audit_quarantine_record(root: &Path) -> QuarantineRecord {
        QuarantineRecord {
            decision_id: "audit-entry".into(),
            original_path: root.join("original/target"),
            quarantine_path: root.join("held/audit-entry/payload"),
            device_id: 1,
            identity_anchor: None,
            inode: 2,
            size_bytes: 8192,
            quarantined_at: 1,
            expires_at: 2,
            recovery_state: crate::scanner::quarantine::RecoveryState::Intact,
            decision: None,
        }
    }

    fn read_store(dir: &Path, accept: fn(&Value) -> bool) -> Vec<Value> {
        let mut rows = Vec::new();
        visit_receipts_in(&[dir.to_owned()], accept, |_, _, record| {
            rows.push(record);
        })
        .unwrap();
        rows
    }

    #[test]
    fn ballast_completion_preserves_released_identity_and_is_visible_to_audit_readers() {
        use crate::ballast::manager::BallastManager;
        use crate::core::config::BallastConfig;

        let tmp = tempfile::tempdir().unwrap();
        let pool = tmp.path().join("ballast");
        let mut manager = BallastManager::new_unfloored(
            pool.clone(),
            BallastConfig {
                file_count: 1,
                file_size_bytes: 12_288,
                ..BallastConfig::default()
            },
        )
        .unwrap();
        assert_eq!(manager.provision(None).unwrap().files_created, 1);
        let slot = pool.join("SBH_BALLAST_FILE_00001.dat");
        // Keep the unlinked inode alive so a replacement cannot reuse it.
        let original = File::open(&slot).unwrap();
        let metadata = original.metadata().unwrap();
        let directory = tmp.path().join("receipts");
        let history = EmergencyReceipts::new(Some(directory.clone()));
        assert!(!directory.exists());

        let release = BallastManager::release_verified_directory(&pool, 1).unwrap();
        assert_eq!(release.files_released, 1);
        assert_eq!(release.bytes_freed, 12_288);
        assert!(release.errors.is_empty());
        assert!(!slot.exists());
        assert!(
            !directory.exists(),
            "release needs no prerequisite receipt write"
        );
        fs::write(&slot, b"replacement data").unwrap();
        assert_ne!(fs::metadata(&slot).unwrap().ino(), metadata.ino());

        let id = history.ballast_release(&slot, release.bytes_freed, &metadata);
        assert_eq!(
            id,
            stable_decision_id(
                &slot,
                Some(FsIdentity {
                    device_id: metadata.dev(),
                    inode: metadata.ino(),
                    kind: FsEntryKind::File,
                }),
                12_288,
            )
        );
        let mut completed = Vec::new();
        visit_receipt_directory(&directory, |_, _, record| completed.push(record)).unwrap();
        let mut audit = Vec::new();
        visit_audit_receipt_directory(&directory, |_, _, record| audit.push(record)).unwrap();
        assert_eq!(completed, audit);
        assert_eq!(completed.len(), 1);
        let record = &completed[0];
        assert_eq!(record["event"], "emergency_ballast_release");
        assert_eq!(record["decision_id"], id);
        assert_eq!(record["kind"], "Ballast");
        assert_eq!(record["action"], "Release");
        assert_eq!(record["reason"], "verified sacrificial reserve");
        assert_eq!(record["outcome"], "completed");
        assert_eq!(record["completed"], true);
        assert_eq!(record["ok"], true);
        assert_eq!(record["estimated_bytes"], 12_288);
        assert_eq!(record["bytes_basis"], "allocated_estimate");
        assert!(record["reclaimed_bytes"].is_null());
        assert!(record["score"].is_null());
        assert_eq!(record["path"], json!(slot));
        assert_eq!(record["device_id"], metadata.dev());
        assert_eq!(record["inode"], metadata.ino());
        assert_eq!(record["mtime"], timestamp(metadata.modified().unwrap()));
        assert_eq!(record["is_directory"], false);
        assert_eq!(record["attempt_id"].as_str().unwrap().len(), 32);
        let coverage = history.coverage();
        assert_eq!(coverage.records_synced, 1);
        assert_eq!(coverage.records_unconfirmed, 0);
        assert_eq!(fs::read(&slot).unwrap(), b"replacement data");
    }

    #[test]
    fn audit_stream_keeps_durable_intents_and_partial_failures_out_of_completions() {
        use crate::scanner::quarantine::QuarantineCompletion;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("receipts");
        let history = EmergencyReceipts::new(Some(dir.clone()));
        let record = audit_quarantine_record(tmp.path());
        assert!(!dir.exists());

        history.purge(
            &record,
            "partial-attempt",
            QuarantineReceiptOutcome::Attempt,
        );
        let pending = read_store(&dir, is_emergency_receipt);
        assert_eq!(pending.len(), 1, "intent is readable before any outcome");
        assert_eq!(pending[0]["outcome"], "attempted");
        assert_eq!(pending[0]["completed"], false);
        assert_eq!(pending[0]["may_have_removed_contents"], true);
        assert!(pending[0]["ok"].is_null(), "an intent has no result");
        assert!(read_store(&dir, is_emergency_completion).is_empty());

        let failure = crate::core::errors::SbhError::Runtime {
            details: "one child removed before the traversal failed".into(),
        };
        history.purge(
            &record,
            "partial-attempt",
            QuarantineReceiptOutcome::Incomplete(Some(&failure)),
        );
        history.purge(
            &record,
            "completed-attempt",
            QuarantineReceiptOutcome::Attempt,
        );
        let completion = QuarantineCompletion {
            record: record.clone(),
            completed_at: SystemTime::now(),
        };
        history.purge(
            &record,
            "completed-attempt",
            QuarantineReceiptOutcome::Completed(&completion),
        );
        history.purge(
            &record,
            "cancelled-attempt",
            QuarantineReceiptOutcome::Attempt,
        );
        history.purge(
            &record,
            "cancelled-attempt",
            QuarantineReceiptOutcome::Cancelled,
        );

        let all = read_store(&dir, is_emergency_receipt);
        assert_eq!(all.len(), 6);
        assert_eq!(all[1]["outcome"], "incomplete");
        assert_eq!(all[1]["ok"], false);
        assert_eq!(all[1]["completed"], false);
        assert_eq!(all[1]["attempt_id"], all[0]["attempt_id"]);
        assert!(all[1]["error"].as_str().unwrap().contains("one child"));
        assert!(!all[1]["error_code"].as_str().unwrap().is_empty());
        assert_eq!(all[5]["may_have_removed_contents"], false);
        for row in &all {
            assert_eq!(row["estimated_bytes"], 8192);
            assert!(row["reclaimed_bytes"].is_null());
            assert_eq!(row["path"], json!(record.original_path));
            assert_eq!(row["quarantine_path"], json!(record.quarantine_path));
        }
        let completed = read_store(&dir, is_emergency_completion);
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0]["attempt_id"], "completed-attempt");
        assert_eq!(completed[0]["outcome"], "completed");

        let mut forged = all[1].clone();
        forged["event"] = json!("emergency_quarantine_deletion");
        assert!(!is_emergency_completion(&forged));
        assert!(!is_emergency_receipt(&forged));
    }

    #[test]
    fn receipt_destinations_inside_the_mutation_cannot_create_or_recreate_it() {
        for through_alias in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let target = tmp.path().join("target");
            fs::create_dir(&target).unwrap();
            let alias = tmp.path().join("alias");
            symlink(&target, &alias).unwrap();
            let destination = if through_alias {
                alias.join("receipts")
            } else {
                target.join("receipts")
            };
            let history = EmergencyReceipts::new(Some(destination));
            let record = json!({
                "timestamp": "2026-11-30T00:00:00Z",
                "event": "emergency_deletion",
                "decision_id": "excluded",
            });
            history.append(record.clone(), &target, &target);
            assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
            fs::remove_dir(&target).unwrap();
            history.append(record, &target, &target);
            assert!(
                !target.exists(),
                "a completion cannot recreate its removed artifact"
            );
            let later = tmp.path().join("later-target");
            history.append(json!({}), &later, &later);
            history.flush_pending();
            assert!(
                !target.exists(),
                "later receipt recovery cannot recreate an earlier removal"
            );
        }
    }

    #[test]
    fn unused_fallback_inside_an_earlier_removal_cannot_recreate_it_after_failover() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        let primary = root.join("primary");
        let fallback = target.join("receipts");
        let history = EmergencyReceipts {
            directories: vec![
                Destination::State(primary.clone()),
                Destination::State(fallback),
            ],
            output: Mutex::default(),
            invocation: OnceLock::new(),
        };
        let record = json!({
            "timestamp": "2026-11-30T00:00:00Z",
            "event": "emergency_deletion",
            "decision_id": "first",
        });
        history.append(record.clone(), &target, &target);
        assert_eq!(history.coverage().records_synced, 1);
        assert_eq!(history.coverage().records_buffered, 0);
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        fs::rename(&target, root.join("removed-target")).unwrap();
        let archived = root.join("archived-primary");
        fs::rename(&primary, &archived).unwrap();
        fs::write(&primary, b"store unavailable").unwrap();

        let next = root.join("next-target");
        history.append(record, &next, &next);
        history.flush_pending();
        assert!(
            !target.exists(),
            "unused fallback must not recreate a removal"
        );
        assert_eq!(read_store(&archived, is_emergency_completion).len(), 1);
        let coverage = history.coverage();
        assert_eq!(coverage.records_synced, 1);
        assert_eq!(coverage.records_unconfirmed, 1);
        assert_eq!(coverage.records_buffered, 1);
    }

    #[test]
    fn unresolved_unused_fallback_stays_excluded_after_its_alias_recovers() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let primary = root.join("primary");
        let alias = root.join("unresolved");
        symlink(&alias, &alias).unwrap();
        let history = EmergencyReceipts {
            directories: vec![
                Destination::State(primary.clone()),
                Destination::State(alias.join("receipts")),
            ],
            output: Mutex::default(),
            invocation: OnceLock::new(),
        };
        let target = root.join("target");
        history.append(json!({}), &target, &target);
        assert_eq!(history.coverage().records_synced, 1);
        fs::rename(&alias, root.join("old-alias")).unwrap();
        let recovered = root.join("resolved");
        fs::create_dir(&recovered).unwrap();
        symlink(&recovered, &alias).unwrap();
        fs::rename(&primary, root.join("archived-primary")).unwrap();
        fs::write(&primary, b"store unavailable").unwrap();

        let next = root.join("next-target");
        history.append(json!({}), &next, &next);
        history.flush_pending();
        assert_eq!(fs::read_dir(&recovered).unwrap().count(), 0);
        assert_eq!(history.coverage().records_unconfirmed, 1);
    }

    #[test]
    fn retargeted_store_alias_cannot_recreate_a_previously_completed_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        let alias = root.join("alias");
        symlink(&outside, &alias).unwrap();
        let history = EmergencyReceipts::new(Some(alias.join("target/receipts")));
        let record = json!({
            "timestamp": "2026-11-30T00:00:00Z",
            "event": "emergency_deletion",
            "decision_id": "first",
        });
        history.append(record.clone(), &target, &target);
        assert_eq!(history.coverage().records_synced, 1);
        assert_eq!(history.coverage().records_buffered, 0);
        fs::rename(&target, root.join("removed-target")).unwrap();
        fs::rename(&alias, root.join("old-alias")).unwrap();
        symlink(&root, &alias).unwrap();

        let next = root.join("next-target");
        history.append(record, &next, &next);
        history.flush_pending();
        assert!(
            !target.exists(),
            "retargeted alias must not recreate a removal"
        );
        assert_eq!(
            read_store(&outside.join("target/receipts"), is_emergency_completion).len(),
            1
        );
        assert_eq!(history.coverage().records_synced, 1);
        assert_eq!(history.coverage().records_unconfirmed, 1);
    }

    #[test]
    fn a_synced_receipt_protects_its_enclosing_artifact_without_pinning_siblings() {
        use crate::platform::sacred_catalog::cross_platform_sacred_paths;
        use crate::scanner::protection::find_sacred_overlaps;

        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let target = fs::canonicalize(tmp.path()).unwrap().join("target");
        let directory = target.join("receipts");
        let other = tmp.path().join("another-target");
        let history = EmergencyReceipts::new(Some(directory.clone()));
        history.append(json!({}), &other, &other);
        drop(history);

        let overlaps = find_sacred_overlaps(&target, cross_platform_sacred_paths()).unwrap();
        assert!(overlaps.iter().any(|witness| {
            witness.pattern == "*.sbh-emergency.jsonl"
                && witness.matched_path.parent() == Some(directory.as_path())
        }));
        let sibling = target.join("unrelated");
        fs::create_dir(&sibling).unwrap();
        fs::write(sibling.join("build.jsonl"), b"ordinary build output").unwrap();
        assert!(
            find_sacred_overlaps(&sibling, cross_platform_sacred_paths())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn receipt_storage_cannot_enter_another_quarantined_payload_through_an_alias() {
        let tmp = tempfile::tempdir().unwrap();
        let held = tmp.path().join(".sbh/quarantine/other-id/payload");
        fs::create_dir_all(&held).unwrap();
        let alias = tmp.path().join("alias");
        symlink(&held, &alias).unwrap();
        let history = EmergencyReceipts::new(Some(alias.join("receipts")));
        let artifact = tmp.path().join("target");
        history.append(json!({}), &artifact, &artifact);
        assert_eq!(fs::read_dir(held).unwrap().count(), 0);
    }

    #[test]
    fn quarantine_receipt_scope_excludes_the_held_decision_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let record = audit_quarantine_record(tmp.path());
        fs::create_dir_all(&record.quarantine_path).unwrap();
        let destination = record.quarantine_path.parent().unwrap().join("receipts");
        let history = EmergencyReceipts::new(Some(destination.clone()));
        history.purge(&record, "attempt", QuarantineReceiptOutcome::Attempt);
        assert!(!destination.exists());
        assert!(record.quarantine_path.is_dir());
    }

    #[test]
    fn active_writer_is_rebound_when_a_later_mutation_encloses_or_moves_its_store() {
        for moved in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let target = tmp.path().join("later-target");
            fs::create_dir(&target).unwrap();
            let primary = if moved {
                tmp.path().join("active-receipts")
            } else {
                target.join("active-receipts")
            };
            let fallback = tmp.path().join("fallback");
            let history = EmergencyReceipts {
                directories: vec![
                    Destination::State(primary.clone()),
                    Destination::State(fallback.clone()),
                ],
                output: Mutex::default(),
                invocation: OnceLock::new(),
            };
            let first = tmp.path().join("first-target");
            let record = json!({
                "timestamp": "2026-11-30T00:00:00Z",
                "event": "emergency_deletion",
                "decision_id": "first",
            });
            history.append(record.clone(), &first, &first);
            let original_path = history.output.lock().file.as_ref().unwrap().2.clone();
            let before = fs::read(&original_path).unwrap();
            let preserved_path = if moved {
                let relocated = target.join("relocated-receipts");
                fs::rename(&primary, &relocated).unwrap();
                relocated.join(original_path.file_name().unwrap())
            } else {
                original_path
            };

            history.append(record, &target, &target);
            assert_eq!(fs::read(&preserved_path).unwrap(), before);
            assert_eq!(history.output.lock().file.as_ref().unwrap().0, 1);
            let fallback_rows = read_store(&fallback, is_emergency_completion);
            assert_eq!(fallback_rows.len(), 1);
            assert_eq!(fallback_rows[0]["path"], json!(target));
            let coverage = history.coverage();
            assert_eq!(coverage.records_synced, 2);
            assert_eq!(coverage.records_unconfirmed, 0);
            assert_eq!(coverage.directories, [primary, fallback]);
            assert!(coverage.first_error.is_none());
        }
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
