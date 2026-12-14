//! Descriptor-relative removal of an approved artifact or quarantine payload.
//!
//! The store lock serializes cooperating daemon/CLI operations. Every child
//! lookup is relative to an opened directory, with no symlink traversal and
//! identity rechecks before descent/unlink. Only the recorded basename is
//! removed; unrelated decision-directory siblings are never enumerated.
//!
//! Linux uses openat2(NO_XDEV) to reject bind mounts as well as device changes.
//! Where a seccomp filter blocks openat2 (ENOSYS), the open falls back to
//! O_NOFOLLOW plus an equal-mount-ID check, which also refuses bind mounts; a
//! kernel without mount IDs fails closed (see `beneath`).
//! Other Unix systems use no-follow opens and device checks. The caller keeps
//! the manifest on any error or budget pause. A partial purge can have removed
//! earlier children already, but the remaining payload stays tracked for retry
//! or undo. A later slice reopens and revalidates every traversed directory.
//!
//! Direct removal uses the same traversal without allocating recovery files.
//! It binds the checked root identity to an opened parent, and only recognized
//! caches may change permissions through verified directory descriptors. A
//! read-open failure remains a refusal; no pathname chmod fallback is used.

use std::fs::File;
use std::io;
use std::path::Path;

use super::{PurgeBudget, QuarantineRecord};

/// A cooperative stop is distinct from a completed root or an I/O failure.
/// Count only successful native unlinks, never attempted or disappeared entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectRemovalOutcome {
    pub completed: bool,
    pub unlinked_entries: usize,
}

type DirectEntryGuard<'a> = dyn Fn(&Path, u64, u64, bool) -> io::Result<()> + 'a;

/// Remove a checked artifact while renewing its caller's live authority.
///
/// The gate runs at traversal and mutation checkpoints. Callers may bound costly
/// renewals inside it, but must retain a refusal for the rest of this operation.
/// A stopped operation leaves the remaining tree in place and reports exactly
/// how many entries this attempt unlinked. The optional inventory guard remains
/// independent: ordinary trees can still contain symlinks and special files.
pub fn remove_direct_with_authority(
    path: &Path,
    expected: &std::fs::Metadata,
    allow_permission_changes: bool,
    guard: Option<&DirectEntryGuard<'_>>,
    gate: &mut impl FnMut() -> bool,
) -> io::Result<DirectRemovalOutcome> {
    #[cfg(unix)]
    {
        unix::remove_direct_with_authority(path, expected, allow_permission_changes, guard, gate)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, expected, allow_permission_changes, guard, gate);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "confined artifact removal requires Unix directory descriptors",
        ))
    }
}

/// Remove exactly the artifact observed by the executor's final safety check.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn remove_direct(
    path: &Path,
    expected: &std::fs::Metadata,
    allow_permission_changes: bool,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        unix::remove_direct(path, expected, allow_permission_changes)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, expected, allow_permission_changes);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "confined artifact removal requires Unix directory descriptors",
        ))
    }
}

/// Remove only entries admitted by the caller's positive inventory.
///
/// `guard` receives the path relative to the artifact root (empty for the root),
/// its device and inode, and whether it is a directory. It is renewed before
/// descending and immediately before unlinking. An error can leave already
/// admitted children removed, but never reports the whole artifact as removed.
/// A concurrent addition is not admitted merely because its parent was.
/// Guarded removal accepts only regular files and directories; a symlink or
/// special file cannot inherit a regular file's permission through the boolean.
#[cfg(test)]
pub fn remove_direct_guarded(
    path: &Path,
    expected: &std::fs::Metadata,
    allow_permission_changes: bool,
    guard: &dyn Fn(&Path, u64, u64, bool) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(unix)]
    {
        unix::remove_direct_guarded(path, expected, allow_permission_changes, guard)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, expected, allow_permission_changes, guard);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "confined artifact removal requires Unix directory descriptors",
        ))
    }
}

pub(super) fn remove_payload(store: &File, record: &QuarantineRecord) -> io::Result<bool> {
    #[cfg(unix)]
    {
        unix::remove_payload(store, record)
    }
    #[cfg(not(unix))]
    {
        let _ = (store, record);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "confined quarantine purge requires Unix directory descriptors",
        ))
    }
}

/// `None` is a cooperative pause, not a filesystem failure or a removed root.
pub(super) fn remove_payload_with_budget_and_gate(
    store: &File,
    record: &QuarantineRecord,
    budget: &mut PurgeBudget,
    gate: &mut impl FnMut() -> bool,
) -> io::Result<Option<bool>> {
    #[cfg(unix)]
    {
        unix::remove_payload_with_budget_and_gate(store, record, budget, gate)
    }
    #[cfg(not(unix))]
    {
        let _ = (store, record, budget, gate);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "confined quarantine purge requires Unix directory descriptors",
        ))
    }
}

#[cfg(unix)]
mod unix {
    use std::ffi::OsStr;
    use std::fs::{File, Metadata, OpenOptions};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Component, Path, PathBuf};

    use rustix::fs::{AtFlags, Dir, FileType, Stat, fstat, statat, unlinkat};
    use rustix::io::Errno;

    use super::{DirectRemovalOutcome, PurgeBudget, QuarantineRecord};

    // Each level owns a directory descriptor and a directory stream. Bound
    // stack/fd consumption independently of adversarial tree depth. A wide
    // directory is streamed, not collected into an unbounded in-memory plan.
    const MAX_DIRECTORY_DEPTH: usize = 64;

    type EntryGuard<'a> = dyn Fn(&Path, u64, u64, bool) -> io::Result<()> + 'a;

    struct RemovalControl<'a, G> {
        budget: &'a mut PurgeBudget,
        gate: &'a mut G,
        guard: Option<&'a EntryGuard<'a>>,
        renew_traversal: bool,
        unlinked_entries: usize,
    }

    impl<G: FnMut() -> bool> RemovalControl<'_, G> {
        fn step(&mut self) -> bool {
            self.budget.take() && (!self.renew_traversal || (self.gate)())
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Identity {
        device: u64,
        inode: u64,
        kind: FileType,
    }

    impl Identity {
        fn from_metadata(metadata: &Metadata) -> io::Result<Self> {
            let kind = if metadata.is_dir() {
                FileType::Directory
            } else if metadata.is_file() {
                FileType::RegularFile
            } else {
                return Err(invalid("artifact root must be a regular file or directory"));
            };
            Ok(Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                kind,
            })
        }

        #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
        fn of(stat: &Stat) -> Self {
            Self {
                // dev_t is signed on some Unix targets; records use u64.
                device: stat.st_dev as u64,
                inode: stat.st_ino as u64,
                kind: FileType::from_raw_mode(stat.st_mode),
            }
        }
    }

    fn invalid(message: &str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    fn validate_name(name: &OsStr) -> io::Result<()> {
        let mut parts = Path::new(name).components();
        if !matches!(parts.next(), Some(Component::Normal(_))) || parts.next().is_some() {
            return Err(invalid("quarantine purge requires a single child name"));
        }
        Ok(())
    }

    fn inspect(parent: &File, name: &OsStr) -> io::Result<Option<Identity>> {
        validate_name(name)?;
        match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(Identity::of(&stat))),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn same_child(parent: &File, name: &OsStr, expected: Identity) -> io::Result<bool> {
        match inspect(parent, name)? {
            Some(current) if current == expected => Ok(true),
            None => Ok(false),
            Some(_) => Err(invalid("quarantine child identity changed during purge")),
        }
    }

    fn open_directory(parent: &File, name: &OsStr, expected: Identity) -> io::Result<File> {
        validate_name(name)?;
        let directory = File::from(super::super::beneath::open_dir_beneath(parent, name)?);
        if Identity::of(&fstat(&directory)?) != expected {
            return Err(invalid("quarantine directory changed while opening it"));
        }
        Ok(directory)
    }

    // Explicit scheduling points for deterministic replacement regressions.
    // Production passes a no-op closure which is monomorphized away.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        ParentOpened,
        Inspected,
        Opened,
        BeforeUnlink,
    }

    pub(super) fn remove_direct(
        path: &Path,
        expected: &Metadata,
        allow_permission_changes: bool,
    ) -> io::Result<()> {
        remove_direct_with_hook(path, expected, allow_permission_changes, &mut |_, _| {})
    }

    #[cfg(test)]
    pub(super) fn remove_direct_guarded(
        path: &Path,
        expected: &Metadata,
        allow_permission_changes: bool,
        guard: &dyn Fn(&Path, u64, u64, bool) -> io::Result<()>,
    ) -> io::Result<()> {
        remove_direct_with_guard_and_hook(
            path,
            expected,
            allow_permission_changes,
            guard,
            &mut |_, _| {},
        )
    }

    pub(super) fn remove_direct_with_authority(
        path: &Path,
        expected: &Metadata,
        allow_permission_changes: bool,
        guard: Option<&EntryGuard<'_>>,
        gate: &mut impl FnMut() -> bool,
    ) -> io::Result<DirectRemovalOutcome> {
        remove_direct_with_optional_guard_and_hook(
            path,
            expected,
            allow_permission_changes,
            guard,
            gate,
            &mut |_, _| {},
        )
    }

    fn require_complete(outcome: DirectRemovalOutcome) -> io::Result<()> {
        if outcome.completed {
            Ok(())
        } else {
            Err(io::Error::other(
                "ungated artifact removal unexpectedly paused",
            ))
        }
    }

    fn remove_direct_with_hook(
        path: &Path,
        expected: &Metadata,
        allow_permission_changes: bool,
        hook: &mut impl FnMut(&OsStr, Step),
    ) -> io::Result<()> {
        remove_direct_with_optional_guard_and_hook(
            path,
            expected,
            allow_permission_changes,
            None,
            &mut || true,
            hook,
        )
        .and_then(require_complete)
    }

    #[cfg(test)]
    fn remove_direct_with_guard_and_hook(
        path: &Path,
        expected: &Metadata,
        allow_permission_changes: bool,
        guard: &EntryGuard<'_>,
        hook: &mut impl FnMut(&OsStr, Step),
    ) -> io::Result<()> {
        remove_direct_with_optional_guard_and_hook(
            path,
            expected,
            allow_permission_changes,
            Some(guard),
            &mut || true,
            hook,
        )
        .and_then(require_complete)
    }

    fn remove_direct_with_optional_guard_and_hook(
        path: &Path,
        expected: &Metadata,
        allow_permission_changes: bool,
        guard: Option<&EntryGuard<'_>>,
        gate: &mut impl FnMut() -> bool,
        hook: &mut impl FnMut(&OsStr, Step),
    ) -> io::Result<DirectRemovalOutcome> {
        let expected = Identity::from_metadata(expected)?;
        let absolute = std::path::absolute(path)?;
        let name = absolute
            .file_name()
            .ok_or_else(|| invalid("artifact root has no basename"))?;
        validate_name(name)?;
        let parent_path = absolute
            .parent()
            .ok_or_else(|| invalid("artifact root has no parent"))?;
        // Parent aliases such as macOS /tmp are resolved on this one open.
        // Check the binding on both sides, then use only the descriptor and
        // basename for traversal and mutations.
        let before = Identity::from_metadata(&std::fs::metadata(parent_path)?)?;
        let parent = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent_path)?;
        let parent_identity = Identity::of(&fstat(&parent)?);
        hook(name, Step::ParentOpened);
        if before != parent_identity
            || Identity::from_metadata(&std::fs::metadata(parent_path)?)? != parent_identity
        {
            return Err(invalid("artifact parent pathname changed before removal"));
        }
        if parent_identity.kind != FileType::Directory || expected.device != parent_identity.device
        {
            return Err(invalid("artifact removal refuses a filesystem boundary"));
        }
        if !same_child(&parent, name, expected)? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "artifact root disappeared",
            ));
        }
        let mut budget = PurgeBudget::unlimited();
        let mut control = RemovalControl {
            budget: &mut budget,
            gate,
            guard,
            renew_traversal: true,
            unlinked_entries: 0,
        };
        let completed = match remove_child(
            &parent,
            name,
            expected,
            &mut PathBuf::new(),
            0,
            allow_permission_changes,
            &mut control,
            hook,
        )? {
            Some(true) => true,
            Some(false) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "artifact root disappeared during removal",
                ));
            }
            None => false,
        };
        Ok(DirectRemovalOutcome {
            completed,
            unlinked_entries: control.unlinked_entries,
        })
    }

    pub(super) fn remove_payload(store: &File, record: &QuarantineRecord) -> io::Result<bool> {
        remove_with_hook(store, record, &mut |_, _| {})
    }

    pub(super) fn remove_payload_with_budget_and_gate(
        store: &File,
        record: &QuarantineRecord,
        budget: &mut PurgeBudget,
        gate: &mut impl FnMut() -> bool,
    ) -> io::Result<Option<bool>> {
        remove_with_budget_and_gate_and_hook(store, record, budget, gate, &mut |_, _| {})
    }

    fn remove_with_hook(
        store: &File,
        record: &QuarantineRecord,
        hook: &mut impl FnMut(&OsStr, Step),
    ) -> io::Result<bool> {
        remove_with_budget_and_hook(store, record, &mut PurgeBudget::unlimited(), hook)?
            .ok_or_else(|| io::Error::other("unlimited quarantine purge unexpectedly paused"))
    }

    fn remove_with_budget_and_hook(
        store: &File,
        record: &QuarantineRecord,
        budget: &mut PurgeBudget,
        hook: &mut impl FnMut(&OsStr, Step),
    ) -> io::Result<Option<bool>> {
        remove_with_budget_and_gate_and_hook(store, record, budget, &mut || true, hook)
    }

    fn remove_with_budget_and_gate_and_hook(
        store: &File,
        record: &QuarantineRecord,
        budget: &mut PurgeBudget,
        gate: &mut impl FnMut() -> bool,
        hook: &mut impl FnMut(&OsStr, Step),
    ) -> io::Result<Option<bool>> {
        if !budget.take() {
            return Ok(None);
        }
        let id = OsStr::new(&record.decision_id);
        let Some(entry_identity) = inspect(store, id)? else {
            // A prior removal may not yet have been persisted.
            store.sync_all()?;
            return Ok(Some(false));
        };
        if entry_identity.kind != FileType::Directory
            || entry_identity.device != record.device_id
            || Identity::of(&fstat(store)?).device != record.device_id
        {
            return Err(invalid("quarantine entry is not a same-device directory"));
        }
        let entry = open_directory(store, id, entry_identity)?;
        let name = record
            .original_path
            .file_name()
            .ok_or_else(|| invalid("quarantine origin has no basename"))?;
        let Some(payload) = inspect(&entry, name)? else {
            entry.sync_all()?;
            return Ok(Some(false));
        };
        if !matches!(payload.kind, FileType::RegularFile | FileType::Directory)
            || !record.matches_payload(
                payload.device,
                payload.inode,
                payload.kind == FileType::Directory,
            )
        {
            return Err(invalid(
                "quarantine payload identity changed; refusing purge",
            ));
        }
        let mut control = RemovalControl {
            budget,
            gate,
            guard: None,
            renew_traversal: false,
            unlinked_entries: 0,
        };
        let Some(removed) = remove_child(
            &entry,
            name,
            payload,
            &mut PathBuf::new(),
            0,
            false,
            &mut control,
            hook,
        )?
        else {
            // The manifest remains the recovery anchor. Never finalize a
            // partially removed payload or give it a failed-deletion cooldown.
            return Ok(None);
        };
        // Once the payload is gone, finish this constant-size transaction even
        // when the last unlink spent the final traversal checkpoint.
        // Sync the SAME opened parent before the caller drops recovery data.
        entry.sync_all()?;
        Ok(Some(removed))
    }

    fn authorize_entry(
        guard: Option<&EntryGuard<'_>>,
        relative: &Path,
        expected: Identity,
    ) -> io::Result<()> {
        if let Some(guard) = guard {
            if !matches!(expected.kind, FileType::RegularFile | FileType::Directory) {
                return Err(invalid(
                    "guarded removal refuses symlinks and special files",
                ));
            }
            guard(
                relative,
                expected.device,
                expected.inode,
                expected.kind == FileType::Directory,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn remove_child(
        parent: &File,
        name: &OsStr,
        expected: Identity,
        relative: &mut PathBuf,
        depth: usize,
        allow_permission_changes: bool,
        control: &mut RemovalControl<'_, impl FnMut() -> bool>,
        hook: &mut impl FnMut(&OsStr, Step),
    ) -> io::Result<Option<bool>> {
        if !control.step() {
            return Ok(None);
        }
        hook(name, Step::Inspected);
        authorize_entry(control.guard, relative, expected)?;
        if expected.kind == FileType::Directory {
            if depth >= MAX_DIRECTORY_DEPTH {
                return Err(invalid("quarantine purge directory depth limit reached"));
            }
            let directory = open_directory(parent, name, expected)?;
            hook(name, Step::Opened);
            if !same_child(parent, name, expected)? {
                return Err(invalid("quarantine directory disappeared before traversal"));
            }
            if allow_permission_changes {
                // Unlink needs write/search access to the directory, never
                // write access to the file. In particular, chmodding a file
                // would also change any surviving hardlinks outside this tree.
                let mut permissions = directory.metadata()?.permissions();
                let mode = permissions.mode();
                if mode & 0o700 != 0o700 {
                    if !(control.gate)() {
                        return Ok(None);
                    }
                    if !same_child(parent, name, expected)? {
                        return Err(invalid(
                            "artifact directory disappeared before permission change",
                        ));
                    }
                    permissions.set_mode(mode | 0o700);
                    directory.set_permissions(permissions)?;
                }
            }
            let mut children = Dir::read_from(&directory)?;
            loop {
                // Check before advancing the stream, including empty/missing
                // entries. A wide or concurrently changing tree cannot bypass
                // the work allowance by avoiding successful unlinks.
                if !control.step() {
                    return Ok(None);
                }
                let Some(child) = children.next() else {
                    break;
                };
                let child = child?;
                let bytes = child.file_name().to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                let child_name = OsStr::from_bytes(bytes);
                let Some(identity) = inspect(&directory, child_name)? else {
                    continue;
                };
                if identity.device != expected.device {
                    return Err(invalid("quarantine purge refuses a nested filesystem"));
                }
                // Ordinary direct removals and recovery purges do not need a
                // relative inventory path or a per-entry inventory callback.
                if control.guard.is_some() {
                    relative.push(child_name);
                }
                let removed = remove_child(
                    &directory,
                    child_name,
                    identity,
                    relative,
                    depth + 1,
                    allow_permission_changes,
                    control,
                    hook,
                );
                if control.guard.is_some() {
                    relative.pop();
                }
                if removed?.is_none() {
                    return Ok(None);
                }
            }
        }
        if !control.budget.take() {
            return Ok(None);
        }
        hook(name, Step::BeforeUnlink);
        if !(control.gate)() {
            return Ok(None);
        }
        authorize_entry(control.guard, relative, expected)?;
        // Capacity and policy checks may block. Revalidate the admitted child
        // after that boundary so a replacement cannot inherit this unlink.
        if !same_child(parent, name, expected)? {
            return Ok(Some(false));
        }
        let flags = if expected.kind == FileType::Directory {
            AtFlags::REMOVEDIR
        } else {
            // Symlinks, sockets and FIFOs are unlinked as directory entries;
            // never open their targets or block waiting for a writer. The
            // kernel refuses unlinking a mount point, including a file bind.
            AtFlags::empty()
        };
        match unlinkat(parent, name, flags) {
            Ok(()) => {
                control.unlinked_entries = control.unlinked_entries.saturating_add(1);
                Ok(Some(true))
            }
            Err(Errno::NOENT) => Ok(Some(false)),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::time::Duration;

        use crate::scanner::quarantine::{QuarantineStore, safety::lock_store};

        fn held_tree(base: &Path, id: &str) -> (QuarantineStore, QuarantineRecord) {
            let source = base.join(format!("artifact-{id}"));
            fs::create_dir_all(source.join("nested")).unwrap();
            fs::write(source.join("nested/leaf"), b"held bytes").unwrap();
            let store = QuarantineStore::under(base);
            let record = store
                .quarantine(&source, id, 100, Duration::ZERO, None)
                .unwrap();
            (store, record)
        }

        fn direct_inventory(
            root: &Path,
            paths: &[&str],
        ) -> impl Fn(&Path, u64, u64, bool) -> io::Result<()> {
            let entries: std::collections::BTreeMap<_, _> = paths
                .iter()
                .map(|relative| {
                    let metadata = fs::symlink_metadata(root.join(relative)).unwrap();
                    (
                        PathBuf::from(relative),
                        (metadata.dev(), metadata.ino(), metadata.is_dir()),
                    )
                })
                .collect();
            move |relative, device, inode, is_directory| {
                if entries.get(relative) == Some(&(device, inode, is_directory)) {
                    Ok(())
                } else {
                    Err(invalid("entry is absent from the approved inventory"))
                }
            }
        }

        #[test]
        fn guarded_direct_removal_removes_the_complete_approved_tree() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            fs::create_dir_all(root.join("crate/session")).unwrap();
            fs::write(root.join("crate/session/payload"), b"cached object").unwrap();
            fs::write(root.join("crate/session.lock"), b"").unwrap();
            let guard = direct_inventory(
                &root,
                &[
                    "",
                    "crate",
                    "crate/session",
                    "crate/session/payload",
                    "crate/session.lock",
                ],
            );

            super::super::remove_direct_guarded(
                &root,
                &fs::symlink_metadata(&root).unwrap(),
                false,
                &guard,
            )
            .unwrap();

            assert!(!root.exists());
            assert!(!temp.path().join(".sbh").exists());
        }

        #[test]
        fn guarded_direct_removal_keeps_a_new_session_after_inventory() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            fs::create_dir_all(root.join("crate/old-session")).unwrap();
            fs::write(root.join("crate/old-session/payload"), b"idle object").unwrap();
            let guard = direct_inventory(
                &root,
                &[
                    "",
                    "crate",
                    "crate/old-session",
                    "crate/old-session/payload",
                ],
            );
            let expected = fs::symlink_metadata(&root).unwrap();
            let live_session = root.join("crate/new-session");
            let mut fired = false;
            let result = remove_direct_with_guard_and_hook(
                &root,
                &expected,
                false,
                &guard,
                &mut |name, step| {
                    if name == "crate" && step == Step::Opened && !fired {
                        fired = true;
                        fs::create_dir(&live_session).unwrap();
                        fs::write(live_session.join("payload"), b"live compiler output").unwrap();
                    }
                },
            );

            assert!(fired);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                fs::read(live_session.join("payload")).unwrap(),
                b"live compiler output"
            );
            assert!(root.is_dir());
        }

        #[test]
        fn guarded_direct_removal_rejects_a_replacement_from_a_fresh_listing() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            fs::create_dir_all(root.join("session")).unwrap();
            let payload = root.join("session/payload");
            fs::write(&payload, b"approved object").unwrap();
            let guard = direct_inventory(&root, &["", "session", "session/payload"]);
            let saved = temp.path().join("saved-object");
            let expected = fs::symlink_metadata(&root).unwrap();
            let mut fired = false;
            let result = remove_direct_with_guard_and_hook(
                &root,
                &expected,
                false,
                &guard,
                &mut |name, step| {
                    if name == "session" && step == Step::Opened && !fired {
                        fired = true;
                        fs::rename(&payload, &saved).unwrap();
                        fs::write(&payload, b"unapproved replacement").unwrap();
                    }
                },
            );

            assert!(fired);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(fs::read(saved).unwrap(), b"approved object");
            assert_eq!(fs::read(payload).unwrap(), b"unapproved replacement");
        }

        #[test]
        fn guarded_direct_removal_refuses_an_unlisted_hardlink_name() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            fs::create_dir(&root).unwrap();
            fs::write(root.join("approved"), b"shared object").unwrap();
            let guard = direct_inventory(&root, &["", "approved"]);
            let expected = fs::symlink_metadata(&root).unwrap();
            let newcomer = root.join("newcomer");
            let mut fired = false;
            let result = remove_direct_with_guard_and_hook(
                &root,
                &expected,
                false,
                &guard,
                &mut |name, step| {
                    if name == "cache" && step == Step::Opened && !fired {
                        fired = true;
                        fs::hard_link(root.join("approved"), &newcomer).unwrap();
                    }
                },
            );

            assert!(fired);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(fs::read(newcomer).unwrap(), b"shared object");
        }

        #[test]
        fn guarded_direct_removal_rejects_special_files_even_with_a_permissive_guard() {
            for kind in ["symlink", "fifo", "socket"] {
                let temp = tempfile::tempdir().unwrap();
                let root = temp.path().join("cache");
                fs::create_dir(&root).unwrap();
                let sentinel = temp.path().join("sentinel");
                fs::write(&sentinel, b"outside bytes").unwrap();
                let special = root.join("special");
                let _listener: Option<std::os::unix::net::UnixListener> = match kind {
                    "symlink" => {
                        symlink(&sentinel, &special).unwrap();
                        None
                    }
                    "fifo" => {
                        nix::unistd::mkfifo(&special, nix::sys::stat::Mode::S_IRUSR).unwrap();
                        None
                    }
                    "socket" => {
                        #[cfg(target_os = "linux")]
                        {
                            use nix::sys::stat::{Mode, SFlag, mknod};

                            // The guard inspects the inode type, so no live
                            // listener or permission to create sockets is needed.
                            mknod(&special, SFlag::S_IFSOCK, Mode::S_IRUSR | Mode::S_IWUSR, 0)
                                .unwrap();
                            None
                        }
                        #[cfg(not(target_os = "linux"))]
                        {
                            Some(std::os::unix::net::UnixListener::bind(&special).unwrap())
                        }
                    }
                    _ => unreachable!(),
                };
                let observed_special = std::cell::Cell::new(false);
                let result = remove_direct_guarded(
                    &root,
                    &fs::symlink_metadata(&root).unwrap(),
                    false,
                    &|relative, _, _, _| {
                        if relative == Path::new("special") {
                            observed_special.set(true);
                        }
                        Ok(())
                    },
                );

                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(
                    !observed_special.get(),
                    "{kind} must not be offered as a file"
                );
                assert!(fs::symlink_metadata(special).is_ok(), "{kind} was removed");
                assert_eq!(fs::read(sentinel).unwrap(), b"outside bytes");
            }
        }

        #[test]
        fn guarded_direct_removal_renews_entry_permission_before_unlink() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            fs::create_dir(&root).unwrap();
            fs::write(root.join("payload"), b"permission revoked").unwrap();
            let inventory = direct_inventory(&root, &["", "payload"]);
            let admitted = std::cell::Cell::new(true);
            let guard = |relative: &Path, device, inode, is_directory| {
                inventory(relative, device, inode, is_directory)?;
                if admitted.get() {
                    Ok(())
                } else {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "revoked"))
                }
            };
            let result = remove_direct_with_guard_and_hook(
                &root,
                &fs::symlink_metadata(&root).unwrap(),
                false,
                &guard,
                &mut |name, step| {
                    if name == "payload" && step == Step::BeforeUnlink {
                        admitted.set(false);
                    }
                },
            );

            assert!(!admitted.get());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                fs::read(root.join("payload")).unwrap(),
                b"permission revoked"
            );
        }

        #[test]
        fn guarded_direct_removal_rechecks_identity_after_the_final_guard() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            fs::create_dir(&root).unwrap();
            let payload = root.join("payload");
            fs::write(&payload, b"original").unwrap();
            let inventory = direct_inventory(&root, &["", "payload"]);
            let saved = temp.path().join("saved-object");
            let checks = std::cell::Cell::new(0);
            let guard = |relative: &Path, device, inode, is_directory| {
                inventory(relative, device, inode, is_directory)?;
                if relative == Path::new("payload") {
                    checks.set(checks.get() + 1);
                    if checks.get() == 2 {
                        fs::rename(&payload, &saved).unwrap();
                        fs::write(&payload, b"replacement").unwrap();
                    }
                }
                Ok(())
            };
            let result =
                remove_direct_guarded(&root, &fs::symlink_metadata(&root).unwrap(), false, &guard);

            assert_eq!(checks.get(), 2);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(fs::read(saved).unwrap(), b"original");
            assert_eq!(fs::read(payload).unwrap(), b"replacement");
        }

        #[test]
        fn pressure_renewal_does_not_authorize_a_leaf_replaced_during_the_probe() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "pressure-swap");
            let leaf = record.quarantine_path.join("nested/leaf");
            let saved = temp.path().join("saved-leaf");
            let lock = lock_store(store.root()).unwrap();
            let mut fired = false;
            let result = remove_payload_with_budget_and_gate(
                &lock,
                &record,
                &mut PurgeBudget::bounded(128),
                &mut || {
                    assert!(!fired, "the first renewal must reach the only leaf");
                    fired = true;
                    fs::rename(&leaf, &saved).unwrap();
                    fs::write(&leaf, b"replacement").unwrap();
                    true
                },
            );

            assert!(fired);
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(fs::read(&leaf).unwrap(), b"replacement");
            assert_eq!(fs::read(&saved).unwrap(), b"held bytes");
            assert!(store.record_path("pressure-swap").exists());
        }

        #[test]
        fn direct_authority_stop_reports_only_successful_native_unlinks() {
            for allow_one in [false, true] {
                let temp = tempfile::tempdir().unwrap();
                let root = temp.path().join("artifact");
                fs::create_dir(&root).unwrap();
                for name in ["first", "second", "third"] {
                    fs::write(root.join(name), b"keep remaining bytes").unwrap();
                }
                let expected = fs::symlink_metadata(&root).unwrap();
                let outcome =
                    remove_direct_with_authority(&root, &expected, false, None, &mut || {
                        allow_one && fs::read_dir(&root).unwrap().count() == 3
                    })
                    .unwrap();

                assert!(!outcome.completed);
                let removed = usize::from(allow_one);
                assert_eq!(outcome.unlinked_entries, removed);
                assert_eq!(fs::read_dir(&root).unwrap().count(), 3 - removed);
                for entry in fs::read_dir(&root).unwrap() {
                    assert_eq!(
                        fs::read(entry.unwrap().path()).unwrap(),
                        b"keep remaining bytes"
                    );
                }
            }
        }

        #[test]
        fn direct_authority_does_not_weaken_the_post_gate_identity_check() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("artifact");
            fs::create_dir(&root).unwrap();
            let leaf = root.join("leaf");
            let saved = temp.path().join("saved-leaf");
            fs::write(&leaf, b"original").unwrap();
            let at_unlink = std::cell::Cell::new(false);
            let swapped = std::cell::Cell::new(false);
            let result = remove_direct_with_optional_guard_and_hook(
                &root,
                &fs::symlink_metadata(&root).unwrap(),
                false,
                None,
                &mut || {
                    if at_unlink.get() && !swapped.replace(true) {
                        fs::rename(&leaf, &saved).unwrap();
                        fs::write(&leaf, b"replacement").unwrap();
                    }
                    true
                },
                &mut |name, step| {
                    if name == "leaf" && step == Step::BeforeUnlink {
                        at_unlink.set(true);
                    }
                },
            );

            assert!(swapped.get());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(fs::read(saved).unwrap(), b"original");
            assert_eq!(fs::read(leaf).unwrap(), b"replacement");
        }

        #[test]
        fn direct_authority_refusal_precedes_cache_permission_changes() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            fs::create_dir(&root).unwrap();
            fs::write(root.join("leaf"), b"keep readonly cache").unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            let opened = std::cell::Cell::new(false);
            let outcome = remove_direct_with_optional_guard_and_hook(
                &root,
                &fs::symlink_metadata(&root).unwrap(),
                true,
                None,
                &mut || !opened.get(),
                &mut |name, step| {
                    if name == "cache" && step == Step::Opened {
                        opened.set(true);
                    }
                },
            )
            .unwrap();

            assert!(opened.get());
            assert!(!outcome.completed);
            assert_eq!(outcome.unlinked_entries, 0);
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o555
            );
            assert_eq!(fs::read(root.join("leaf")).unwrap(), b"keep readonly cache");
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        }

        #[test]
        fn direct_authority_rechecks_cache_identity_before_permission_changes() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            let saved = temp.path().join("saved");
            let outside = temp.path().join("outside");
            fs::create_dir(&root).unwrap();
            fs::create_dir(&outside).unwrap();
            fs::write(root.join("leaf"), b"original").unwrap();
            fs::write(outside.join("precious"), b"outside bytes").unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(&outside, fs::Permissions::from_mode(0o555)).unwrap();
            let opened = std::cell::Cell::new(false);
            let swapped = std::cell::Cell::new(false);
            let result = remove_direct_with_optional_guard_and_hook(
                &root,
                &fs::symlink_metadata(&root).unwrap(),
                true,
                None,
                &mut || {
                    if opened.get() && !swapped.replace(true) {
                        // macOS refuses to rename a directory its caller cannot
                        // write, even within one parent. Open it for the swap
                        // and put back whatever mode it had, so a mode change
                        // by the code under test still shows below.
                        if cfg!(target_os = "macos") {
                            let mode = fs::metadata(&root).unwrap().permissions();
                            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
                            fs::rename(&root, &saved).unwrap();
                            fs::set_permissions(&saved, mode).unwrap();
                        } else {
                            fs::rename(&root, &saved).unwrap();
                        }
                        symlink(&outside, &root).unwrap();
                    }
                    true
                },
                &mut |name, step| {
                    if name == "cache" && step == Step::Opened {
                        opened.set(true);
                    }
                },
            );

            assert!(swapped.get());
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert_eq!(fs::read(saved.join("leaf")).unwrap(), b"original");
            assert_eq!(
                fs::read(outside.join("precious")).unwrap(),
                b"outside bytes"
            );
            for retained in [&saved, &outside] {
                assert_eq!(
                    fs::metadata(retained).unwrap().permissions().mode() & 0o777,
                    0o555
                );
                fs::set_permissions(retained, fs::Permissions::from_mode(0o755)).unwrap();
            }
            assert!(fs::symlink_metadata(root).unwrap().file_type().is_symlink());
        }

        #[test]
        fn ordinary_live_removal_unlinks_special_entries_without_following_them() {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("artifact");
            fs::create_dir(&root).unwrap();
            let sentinel = temp.path().join("sentinel");
            fs::write(&sentinel, b"outside bytes").unwrap();
            fs::write(root.join("object"), b"object").unwrap();
            symlink(&sentinel, root.join("link")).unwrap();
            nix::unistd::mkfifo(&root.join("fifo"), nix::sys::stat::Mode::S_IRUSR).unwrap();
            let outcome = remove_direct_with_authority(
                &root,
                &fs::symlink_metadata(&root).unwrap(),
                false,
                None,
                &mut || true,
            )
            .unwrap();

            assert!(outcome.completed);
            assert_eq!(outcome.unlinked_entries, 4);
            assert!(!root.exists());
            assert_eq!(fs::read(sentinel).unwrap(), b"outside bytes");
        }

        #[test]
        fn direct_removal_rejects_a_replaced_root_using_the_captured_metadata() {
            for is_directory in [false, true] {
                let temp = tempfile::tempdir().unwrap();
                let path = temp.path().join("artifact");
                let saved = temp.path().join("saved");
                if is_directory {
                    fs::create_dir(&path).unwrap();
                    fs::write(path.join("leaf"), b"original").unwrap();
                } else {
                    fs::write(&path, b"original").unwrap();
                }
                let expected = fs::symlink_metadata(&path).unwrap();
                fs::rename(&path, &saved).unwrap();
                if is_directory {
                    fs::create_dir(&path).unwrap();
                    fs::write(path.join("leaf"), b"replacement").unwrap();
                } else {
                    fs::write(&path, b"replacement").unwrap();
                }
                assert!(remove_direct(&path, &expected, true).is_err());
                let leaf = |root: &Path| {
                    if is_directory {
                        root.join("leaf")
                    } else {
                        root.to_path_buf()
                    }
                };
                assert_eq!(fs::read(leaf(&saved)).unwrap(), b"original");
                assert_eq!(fs::read(leaf(&path)).unwrap(), b"replacement");
            }
        }

        #[test]
        fn direct_removal_rejects_parent_replacement_before_mutation() {
            let temp = tempfile::tempdir().unwrap();
            let parent = temp.path().join("parent");
            let path = parent.join("artifact");
            let saved = temp.path().join("saved-parent");
            fs::create_dir_all(&path).unwrap();
            fs::write(path.join("leaf"), b"original").unwrap();
            let expected = fs::symlink_metadata(&path).unwrap();
            let mut fired = false;
            let result = remove_direct_with_hook(&path, &expected, true, &mut |_, step| {
                if step == Step::ParentOpened && !fired {
                    fired = true;
                    fs::rename(&parent, &saved).unwrap();
                    fs::create_dir_all(&path).unwrap();
                    fs::write(path.join("leaf"), b"replacement").unwrap();
                }
            });
            assert!(fired);
            assert!(result.is_err());
            assert_eq!(fs::read(saved.join("artifact/leaf")).unwrap(), b"original");
            assert_eq!(fs::read(path.join("leaf")).unwrap(), b"replacement");
        }

        #[test]
        fn direct_cache_removal_never_chmods_or_traverses_a_replacement_symlink() {
            for boundary in [Step::Inspected, Step::Opened] {
                let temp = tempfile::tempdir().unwrap();
                let path = temp.path().join("artifact");
                let nested = path.join("nested");
                let saved = temp.path().join("saved");
                let outside = temp.path().join("outside");
                fs::create_dir_all(&nested).unwrap();
                fs::create_dir(&outside).unwrap();
                fs::write(nested.join("leaf"), b"original").unwrap();
                fs::write(outside.join("precious"), b"keep").unwrap();
                fs::set_permissions(&outside, fs::Permissions::from_mode(0o555)).unwrap();
                let expected = fs::symlink_metadata(&path).unwrap();
                let mut fired = false;
                let result = remove_direct_with_hook(&path, &expected, true, &mut |name, step| {
                    if name == "nested" && step == boundary && !fired {
                        fired = true;
                        fs::rename(&nested, &saved).unwrap();
                        symlink(&outside, &nested).unwrap();
                    }
                });
                assert!(fired);
                assert!(result.is_err());
                assert_eq!(fs::read(saved.join("leaf")).unwrap(), b"original");
                assert_eq!(fs::read(outside.join("precious")).unwrap(), b"keep");
                assert_eq!(
                    fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
                    0o555
                );
                assert!(
                    fs::symlink_metadata(&nested)
                        .unwrap()
                        .file_type()
                        .is_symlink()
                );
                // Restore the fixture's mode so TempDir can clean up as a non-root user.
                fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        #[test]
        fn direct_removal_preserves_a_leaf_replaced_before_unlink() {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("artifact");
            let leaf = path.join("leaf");
            let saved = temp.path().join("saved");
            fs::create_dir(&path).unwrap();
            fs::write(&leaf, b"original").unwrap();
            let expected = fs::symlink_metadata(&path).unwrap();
            let mut fired = false;
            let result = remove_direct_with_hook(&path, &expected, false, &mut |name, step| {
                if name == "leaf" && step == Step::BeforeUnlink && !fired {
                    fired = true;
                    fs::rename(&leaf, &saved).unwrap();
                    fs::write(&leaf, b"replacement").unwrap();
                }
            });
            assert!(fired);
            assert!(result.is_err());
            assert_eq!(fs::read(saved).unwrap(), b"original");
            assert_eq!(fs::read(leaf).unwrap(), b"replacement");
        }

        #[test]
        fn direct_removal_resolves_parent_aliases_but_refuses_a_symlink_root() {
            let temp = tempfile::tempdir().unwrap();
            let parent = temp.path().join("parent");
            let alias = temp.path().join("alias");
            fs::create_dir(&parent).unwrap();
            symlink(&parent, &alias).unwrap();
            let path = alias.join("artifact");
            fs::create_dir(&path).unwrap();
            fs::write(path.join("leaf"), b"artifact").unwrap();
            remove_direct(&path, &fs::symlink_metadata(&path).unwrap(), false).unwrap();
            assert!(!parent.join("artifact").exists());
            let survivor = parent.join("survivor");
            fs::write(&survivor, b"keep").unwrap();
            symlink(&survivor, &path).unwrap();
            assert!(remove_direct(&path, &fs::symlink_metadata(&path).unwrap(), true).is_err());
            assert_eq!(fs::read(survivor).unwrap(), b"keep");
            assert!(fs::symlink_metadata(path).unwrap().file_type().is_symlink());
            assert!(!temp.path().join(".sbh").exists());
            assert!(!parent.join(".sbh").exists());
        }

        #[test]
        fn direct_removal_does_not_report_success_for_a_vanished_root() {
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("artifact");
            let saved = temp.path().join("saved");
            fs::write(&path, b"keep").unwrap();
            let expected = fs::symlink_metadata(&path).unwrap();
            fs::rename(&path, &saved).unwrap();
            assert_eq!(
                remove_direct(&path, &expected, false).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(fs::read(saved).unwrap(), b"keep");
        }

        #[test]
        fn recursive_purge_preserves_rebuilt_original_and_unrecorded_siblings() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "tree");
            fs::create_dir_all(&record.original_path).unwrap();
            fs::write(record.original_path.join("new-build"), b"keep rebuild").unwrap();
            let sibling = record.quarantine_path.parent().unwrap().join("unrecorded");
            fs::write(&sibling, b"keep sibling").unwrap();
            assert_eq!(store.purge("tree").unwrap(), 100);
            assert!(!record.quarantine_path.exists());
            assert_eq!(fs::read(sibling).unwrap(), b"keep sibling");
            assert_eq!(
                fs::read(record.original_path.join("new-build")).unwrap(),
                b"keep rebuild"
            );
            assert!(store.record("tree").unwrap().is_none());
            assert_eq!(store.purge("tree").unwrap(), 0);
        }

        #[test]
        fn nested_symlink_targets_are_never_opened_or_traversed() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "links");
            let outside = temp.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("precious"), b"untouched").unwrap();
            symlink(&outside, record.quarantine_path.join("directory-link")).unwrap();
            symlink(
                outside.join("precious"),
                record.quarantine_path.join("file-link"),
            )
            .unwrap();
            symlink("absent", record.quarantine_path.join("dangling")).unwrap();
            assert_eq!(store.purge("links").unwrap(), 100);
            assert_eq!(fs::read(outside.join("precious")).unwrap(), b"untouched");
            assert!(!record.quarantine_path.exists());
        }

        #[test]
        fn native_filename_admission_and_purge_preserve_exact_paths() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "bytes");
            let name = OsStr::from_bytes(b"non-utf8-\xff");
            let nested = record.quarantine_path.join(name);
            match fs::create_dir(&nested) {
                Ok(()) => {
                    // Retain the arbitrary-byte directory and child proof on
                    // Linux and any native filesystem admitting these bytes.
                    fs::write(nested.join(name), b"opaque name").unwrap();
                    assert_eq!(fs::read(nested.join(name)).unwrap(), b"opaque name");
                }
                Err(error) => {
                    // APFS refuses this fixture before the executor runs. Do
                    // not replace its bytes with the Unicode replacement
                    // character or claim that rejection proves byte purge.
                    #[cfg(not(target_os = "macos"))]
                    panic!("the raw-byte fixture must be admitted: {error}");
                    #[cfg(target_os = "macos")]
                    {
                        assert_eq!(error.raw_os_error(), Some(libc::EILSEQ));
                        assert!(!nested.exists());
                        assert!(
                            !record
                                .quarantine_path
                                .join(name.to_string_lossy().as_ref())
                                .exists()
                        );
                        assert_eq!(
                            fs::read(record.quarantine_path.join("nested/leaf")).unwrap(),
                            b"held bytes"
                        );
                    }
                }
            }
            // Exercise the actual confined purge on both platforms, with
            // supported non-ASCII directory and child names, plus a survivor.
            let supported = OsStr::from_bytes("native-雪-🦀".as_bytes());
            let supported_dir = record.quarantine_path.join(supported);
            fs::create_dir(&supported_dir).unwrap();
            fs::write(supported_dir.join(supported), b"native path").unwrap();
            assert_eq!(
                fs::read(supported_dir.join(supported)).unwrap(),
                b"native path"
            );
            let outside = temp.path().join(supported);
            fs::write(&outside, b"outside survives").unwrap();
            assert_eq!(store.purge("bytes").unwrap(), 100);
            assert!(!record.quarantine_path.exists());
            assert_eq!(fs::read(outside).unwrap(), b"outside survives");
            assert!(store.record("bytes").unwrap().is_none());
        }

        #[test]
        fn hard_linked_children_only_lose_their_quarantine_name() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "hardlink");
            let outside = temp.path().join("keep");
            fs::hard_link(record.quarantine_path.join("nested/leaf"), &outside).unwrap();
            assert_eq!(store.purge("hardlink").unwrap(), 100);
            assert_eq!(fs::read(outside).unwrap(), b"held bytes");
        }

        #[test]
        fn nested_fifo_is_unlinked_without_opening_or_waiting_for_a_writer() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "fifo");
            nix::unistd::mkfifo(
                &record.quarantine_path.join("pipe"),
                nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
            )
            .unwrap();
            assert_eq!(store.purge("fifo").unwrap(), 100);
            assert!(!record.quarantine_path.exists());
        }

        #[test]
        fn wrong_recorded_identity_refuses_before_removing_any_child() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "identity");
            let lock = lock_store(store.root()).unwrap();
            for wrong_device in [false, true] {
                let mut wrong = record.clone();
                if wrong_device {
                    wrong.device_id ^= 1;
                } else {
                    wrong.inode ^= 1;
                }
                assert!(remove_payload(&lock, &wrong).is_err());
                assert_eq!(
                    fs::read(record.quarantine_path.join("nested/leaf")).unwrap(),
                    b"held bytes"
                );
            }
        }

        #[test]
        fn directory_replaced_by_symlink_after_inspection_is_not_followed() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "swap");
            let outside = temp.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("precious"), b"keep").unwrap();
            let nested = record.quarantine_path.join("nested");
            let saved = temp.path().join("saved");
            let lock = lock_store(store.root()).unwrap();
            let mut fired = false;
            let result = remove_with_hook(&lock, &record, &mut |name, step| {
                if name == "nested" && step == Step::Inspected && !fired {
                    fired = true;
                    fs::rename(&nested, &saved).unwrap();
                    symlink(&outside, &nested).unwrap();
                }
            });
            assert!(fired);
            assert!(result.is_err());
            assert_eq!(fs::read(outside.join("precious")).unwrap(), b"keep");
            assert_eq!(fs::read(saved.join("leaf")).unwrap(), b"held bytes");
            assert!(store.record("swap").unwrap().is_some());
        }

        #[test]
        fn opened_directory_replacement_is_detected_before_traversal() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "opened");
            let nested = record.quarantine_path.join("nested");
            let saved = temp.path().join("saved");
            let lock = lock_store(store.root()).unwrap();
            let mut fired = false;
            let result = remove_with_hook(&lock, &record, &mut |name, step| {
                if name == "nested" && step == Step::Opened && !fired {
                    fired = true;
                    fs::rename(&nested, &saved).unwrap();
                    fs::create_dir(&nested).unwrap();
                    fs::write(nested.join("new"), b"replacement").unwrap();
                }
            });
            assert!(fired);
            assert!(result.is_err());
            assert_eq!(fs::read(saved.join("leaf")).unwrap(), b"held bytes");
            assert_eq!(fs::read(nested.join("new")).unwrap(), b"replacement");
        }

        #[test]
        fn leaf_replacement_at_the_unlink_boundary_is_preserved() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "leaf-swap");
            let leaf = record.quarantine_path.join("nested/leaf");
            let saved = temp.path().join("saved-leaf");
            let lock = lock_store(store.root()).unwrap();
            let mut fired = false;
            let result = remove_with_hook(&lock, &record, &mut |name, step| {
                if name == "leaf" && step == Step::BeforeUnlink && !fired {
                    fired = true;
                    fs::rename(&leaf, &saved).unwrap();
                    fs::write(&leaf, b"replacement").unwrap();
                }
            });
            assert!(fired);
            assert!(result.is_err());
            assert_eq!(fs::read(saved).unwrap(), b"held bytes");
            assert_eq!(fs::read(leaf).unwrap(), b"replacement");
        }

        #[test]
        fn a_vanished_payload_does_not_claim_a_second_release() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "vanished");
            fs::rename(&record.quarantine_path, &record.original_path).unwrap();
            let lock = lock_store(store.root()).unwrap();
            assert!(!remove_payload(&lock, &record).unwrap());
            assert_eq!(
                fs::read(record.original_path.join("nested/leaf")).unwrap(),
                b"held bytes"
            );
        }

        #[test]
        fn excessive_depth_retains_recovery_metadata_and_other_entries_still_drain() {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held_tree(temp.path(), "deep");
            let mut deepest = record.quarantine_path;
            for _ in 0..MAX_DIRECTORY_DEPTH {
                deepest.push("d");
                fs::create_dir(&deepest).unwrap();
            }
            fs::write(deepest.join("keep"), b"not reached").unwrap();
            let error = store.purge("deep").unwrap_err().to_string();
            assert!(error.contains("depth limit"), "{error}");
            assert!(store.record("deep").unwrap().is_some());
            let (_, healthy) = held_tree(temp.path(), "healthy");
            let outcome = store.drain_all().unwrap();
            assert_eq!(outcome.entries, 1);
            assert_eq!(outcome.bytes, 100);
            assert_eq!(outcome.failures.len(), 1);
            assert_eq!(outcome.failures[0].decision_id, "deep");
            assert!(!healthy.quarantine_path.exists());
            assert_eq!(fs::read(deepest.join("keep")).unwrap(), b"not reached");
            assert!(store.record("deep").unwrap().is_some());
        }

        #[test]
        fn descriptor_operations_reject_non_child_names() {
            let temp = tempfile::tempdir().unwrap();
            let parent = File::open(temp.path()).unwrap();
            for name in ["", ".", "..", "../outside", "/absolute", "child/grandchild"] {
                assert!(inspect(&parent, OsStr::new(name)).is_err(), "{name:?}");
            }
        }

        #[cfg(target_os = "linux")]
        mod mount_tests {
            use super::*;
            use std::os::unix::fs::MetadataExt;
            use std::path::PathBuf;

            use crate::core::errors::SbhError;
            use nix::mount::{MntFlags, MsFlags, mount, umount, umount2};

            #[derive(Clone, Copy)]
            enum BoundAt {
                Subtree,
                Payload,
                DecisionDirectory,
                File,
            }

            struct Mounted {
                scratch: Option<tempfile::TempDir>,
                store: QuarantineStore,
                record: QuarantineRecord,
                target: PathBuf,
                retained: PathBuf,
                before: Vec<u8>,
                attached: bool,
            }

            impl Mounted {
                fn bind(at: BoundAt) -> Self {
                    let scratch = tempfile::tempdir().unwrap();
                    let (store, record) = held_tree(scratch.path(), "mounted");
                    let foreign = scratch.path().join("foreign");
                    fs::create_dir(&foreign).unwrap();
                    fs::write(foreign.join("precious"), b"not quarantine data").unwrap();
                    let (source, target, retained) = match at {
                        BoundAt::Subtree => {
                            let target = record.quarantine_path.join("nested/bound");
                            fs::create_dir(&target).unwrap();
                            (foreign.clone(), target, foreign.join("precious"))
                        }
                        BoundAt::Payload => (
                            record.quarantine_path.clone(),
                            record.quarantine_path.clone(),
                            record.quarantine_path.join("nested/leaf"),
                        ),
                        BoundAt::DecisionDirectory => {
                            let target = record.quarantine_path.parent().unwrap().to_path_buf();
                            (
                                target.clone(),
                                target,
                                record.quarantine_path.join("nested/leaf"),
                            )
                        }
                        BoundAt::File => {
                            let target = record.quarantine_path.join("nested/bound-file");
                            fs::write(&target, b"covered file").unwrap();
                            (foreign.join("precious"), target, foreign.join("precious"))
                        }
                    };
                    let before = fs::read(&retained).unwrap();
                    mount(
                        Some(source.as_path()),
                        target.as_path(),
                        None::<&str>,
                        MsFlags::MS_BIND,
                        None::<&str>,
                    )
                    .expect("bind-mount quarantine fixture");
                    // Install the cleanup guard immediately after mount succeeds.
                    Self {
                        scratch: Some(scratch),
                        store,
                        record,
                        target,
                        retained,
                        before,
                        attached: true,
                    }
                }

                fn detach(&mut self) {
                    umount(self.target.as_path()).unwrap();
                    self.attached = false;
                }

                fn assert_preserved(&self) {
                    assert_eq!(fs::read(&self.retained).unwrap(), self.before);
                    assert!(self.store.record("mounted").unwrap().is_some());
                }
            }

            impl Drop for Mounted {
                fn drop(&mut self) {
                    if self.attached
                        && let Err(error) = umount2(self.target.as_path(), MntFlags::MNT_DETACH)
                    {
                        // Never let TempDir's unrestricted recursive cleanup
                        // traverse a fixture mount that could not be detached.
                        if let Some(scratch) = self.scratch.take() {
                            let preserved = scratch.keep();
                            eprintln!(
                                "fixture unmount failed ({error}); retained {}",
                                preserved.display()
                            );
                        }
                    }
                }
            }

            fn assert_errno(error: SbhError, code: i32) {
                match error {
                    SbhError::Io { source, .. } => {
                        assert_eq!(source.raw_os_error(), Some(code), "{source}");
                    }
                    other => panic!("expected a filesystem boundary error, got {other}"),
                }
            }

            #[test]
            fn direct_removal_refuses_nested_root_and_file_bind_mounts() {
                crate::mount_test::isolate!(
                    direct_removal_refuses_nested_root_and_file_bind_mounts
                );
                for (at, errno) in [
                    (BoundAt::Subtree, libc::EXDEV),
                    (BoundAt::Payload, libc::EXDEV),
                    (BoundAt::File, libc::EBUSY),
                ] {
                    let fixture = Mounted::bind(at);
                    let path = &fixture.record.quarantine_path;
                    let metadata = fs::symlink_metadata(path).unwrap();
                    let error = remove_direct(path, &metadata, true).unwrap_err();
                    assert_eq!(error.raw_os_error(), Some(errno), "{error}");
                    fixture.assert_preserved();
                }
            }

            #[test]
            fn same_device_bind_subtree_is_preserved_and_other_entries_drain() {
                crate::mount_test::isolate!(
                    same_device_bind_subtree_is_preserved_and_other_entries_drain
                );
                let mut fixture = Mounted::bind(BoundAt::Subtree);
                assert_eq!(
                    fs::metadata(&fixture.target).unwrap().dev(),
                    fixture.record.device_id
                );
                assert_errno(fixture.store.purge("mounted").unwrap_err(), libc::EXDEV);
                fixture.assert_preserved();
                let (_, healthy) = held_tree(fixture.scratch.as_ref().unwrap().path(), "healthy");
                let drained = fixture.store.drain_all().unwrap();
                assert_eq!(drained.entries, 1);
                assert_eq!(drained.bytes, 100);
                assert_eq!(drained.failures.len(), 1);
                assert!(!healthy.quarantine_path.exists());
                fixture.assert_preserved();
                fixture.detach();
                assert_eq!(fixture.store.purge("mounted").unwrap(), 100);
                assert_eq!(fs::read(&fixture.retained).unwrap(), fixture.before);
                assert!(fixture.store.stuck_entries().unwrap().is_empty());
            }

            #[test]
            fn self_bound_payload_is_refused_even_when_record_identity_still_matches() {
                crate::mount_test::isolate!(
                    self_bound_payload_is_refused_even_when_record_identity_still_matches
                );
                let fixture = Mounted::bind(BoundAt::Payload);
                let metadata = fs::metadata(&fixture.target).unwrap();
                assert_eq!(metadata.dev(), fixture.record.device_id);
                assert_eq!(metadata.ino(), fixture.record.inode);
                assert_errno(fixture.store.purge("mounted").unwrap_err(), libc::EXDEV);
                fixture.assert_preserved();
            }

            #[test]
            fn self_bound_decision_directory_is_refused_before_payload_traversal() {
                crate::mount_test::isolate!(
                    self_bound_decision_directory_is_refused_before_payload_traversal
                );
                let fixture = Mounted::bind(BoundAt::DecisionDirectory);
                assert_errno(fixture.store.purge("mounted").unwrap_err(), libc::EXDEV);
                fixture.assert_preserved();
            }

            #[test]
            fn mounted_file_is_not_unlinked_or_modified() {
                crate::mount_test::isolate!(mounted_file_is_not_unlinked_or_modified);
                let fixture = Mounted::bind(BoundAt::File);
                assert_errno(fixture.store.purge("mounted").unwrap_err(), libc::EBUSY);
                fixture.assert_preserved();
                assert_eq!(fs::read(&fixture.target).unwrap(), fixture.before);
            }

            #[test]
            fn pending_manifest_survives_mount_refusal_and_drains_after_unmount() {
                crate::mount_test::isolate!(
                    pending_manifest_survives_mount_refusal_and_drains_after_unmount
                );
                let mut fixture = Mounted::bind(BoundAt::Subtree);
                let manifest = fixture.store.root().join("mounted.json");
                let pending = fixture.store.root().join("mounted.pending");
                fs::rename(&manifest, &pending).unwrap();
                assert_errno(fixture.store.purge("mounted").unwrap_err(), libc::EXDEV);
                assert!(pending.exists());
                assert!(!manifest.exists());
                fixture.assert_preserved();
                fixture.detach();
                assert_eq!(fixture.store.purge("mounted").unwrap(), 100);
                assert!(!pending.exists());
                assert!(!fixture.record.quarantine_path.exists());
                assert_eq!(fs::read(&fixture.retained).unwrap(), fixture.before);
            }

            #[test]
            fn existing_kernel_mount_boundaries_can_be_checked_without_mount_privileges() {
                let Ok(mounts) = fs::read_to_string("/proc/self/mountinfo") else {
                    eprintln!("TEST SKIP: Linux mount inventory is unavailable");
                    return;
                };
                let mut checked = 0;
                // Read-only opens, never purge these system directories.
                // Container /proc/bus is often a same-device bind mount.
                for (parent_path, name, full_path) in
                    [("/dev", "shm", "/dev/shm"), ("/proc", "bus", "/proc/bus")]
                {
                    if !mounts
                        .lines()
                        .any(|line| line.split_whitespace().nth(4) == Some(full_path))
                    {
                        continue;
                    }
                    let Ok(parent) = File::open(parent_path) else {
                        continue;
                    };
                    let Ok(Some(identity)) = inspect(&parent, OsStr::new(name)) else {
                        continue;
                    };
                    let error = open_directory(&parent, OsStr::new(name), identity).unwrap_err();
                    assert_eq!(
                        error.raw_os_error(),
                        Some(libc::EXDEV),
                        "{full_path}: {error}"
                    );
                    checked += 1;
                }
                if checked == 0 {
                    eprintln!("TEST SKIP: no readable fixture-free mount boundaries found");
                }
            }
        }
    }
}
