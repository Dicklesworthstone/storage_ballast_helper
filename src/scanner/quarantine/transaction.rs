//! Descriptor-relative quarantine transactions and payload transfers.
//!
//! A store lock pins a directory, not its pathname. Reading recovery records or
//! removing them through that pathname after locking can act on a replacement
//! store while the purge itself still operates on the old descriptor. Keep the
//! manifest, payload lookup and finalization in the same opened directory.
//!
//! The lock coordinates cooperating processes. This does not authenticate
//! manifests against a writer with access to the locked directory itself.
//! Original parent aliases are resolved once and rejected if they lead into
//! quarantine. Parent bindings and the captured source identity are rechecked
//! before moving, but the last check and rename are not one conditional syscall.
//! A namespace move after transfer does not rebase the record's stored paths;
//! finalization preserves the record with the opened store, not its replacement.

use std::ffi::{OsStr, OsString};
use std::fs::File;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::io;
#[cfg(unix)]
use std::io::Write;
use std::path::{Component, Path};

use serde::{Serialize, de::DeserializeOwned};

#[cfg(unix)]
use super::decode_json;
use super::{MAX_RECORD_BYTES, QuarantineRecord, invalid};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    File,
    Directory,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Identity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) kind: Kind,
}

impl Identity {
    pub(super) fn matches_record(self, record: &QuarantineRecord) -> bool {
        matches!(self.kind, Kind::File | Kind::Directory)
            && record.matches_payload(self.device, self.inode, self.kind == Kind::Directory)
    }

    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast, clippy::cast_sign_loss)]
    fn of(stat: &rustix::fs::Stat) -> Self {
        use rustix::fs::FileType;
        Self {
            device: stat.st_dev as u64,
            inode: stat.st_ino as u64,
            kind: match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => Kind::File,
                FileType::Directory => Kind::Directory,
                _ => Kind::Other,
            },
        }
    }
}

fn child_name(name: &OsStr) -> io::Result<()> {
    let path = Path::new(name);
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Normal(_)))
        || parts.next().is_some()
        || path.file_name() != Some(name)
    {
        return Err(invalid(
            "quarantine transaction requires a single child name",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "quarantine requires Unix directory descriptors",
    )
}

#[derive(Debug)]
pub(super) struct Directory {
    file: File,
}

impl Directory {
    /// Original-path aliases (including macOS /tmp) are resolved only when
    /// opening the parent. Subsequent operations use this descriptor and one
    /// basename, never the original parent pathname again.
    pub(super) fn parent_of(path: &Path) -> io::Result<(Self, OsString)> {
        let absolute = std::path::absolute(path)?;
        let name = absolute
            .file_name()
            .ok_or_else(|| invalid("payload has no basename"))?;
        child_name(name)?;
        let parent = absolute
            .parent()
            .ok_or_else(|| invalid("payload has no parent"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
                .open(parent)?;
            Ok((Self { file }, name.to_os_string()))
        }
        #[cfg(not(unix))]
        {
            let _ = parent;
            Err(unsupported())
        }
    }

    pub(super) fn open_store(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(unsupported())
        }
    }

    pub(super) fn from_locked(file: &File) -> io::Result<Self> {
        Ok(Self {
            file: file.try_clone()?,
        })
    }

    pub(super) fn identity(&self) -> io::Result<Identity> {
        #[cfg(unix)]
        {
            Ok(Identity::of(&rustix::fs::fstat(&self.file)?))
        }
        #[cfg(not(unix))]
        Err(unsupported())
    }

    pub(super) fn require_path(&self, path: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::metadata(path)?;
            let identity = self.identity()?;
            if !metadata.is_dir()
                || (metadata.dev(), metadata.ino()) != (identity.device, identity.inode)
            {
                return Err(invalid("quarantine transaction parent pathname changed"));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(unsupported())
        }
    }

    fn ancestors(&self, mut visit: impl FnMut(&Self) -> io::Result<()>) -> io::Result<()> {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, openat};
            let mut current = Self::from_locked(&self.file)?;
            // Bound descriptors and namespace churn independently of path
            // length. The literal '..' is internal, never a caller's child name.
            for _ in 0..256 {
                visit(&current)?;
                let parent = Self {
                    file: File::from(openat(
                        &current.file,
                        "..",
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?),
                };
                if parent.identity()? == current.identity()? {
                    return Ok(());
                }
                current = parent;
            }
            Err(invalid("quarantine ancestor traversal limit reached"))
        }
        #[cfg(not(unix))]
        {
            let _ = &mut visit;
            Err(unsupported())
        }
    }

    pub(super) fn require_outside(&self, store: &Self) -> io::Result<()> {
        let forbidden = store.identity()?;
        self.ancestors(|directory| {
            if directory.identity()? == forbidden {
                Err(invalid(
                    "original payload parent resolves inside quarantine",
                ))
            } else {
                Ok(())
            }
        })
    }

    /// Require the opened destination parent to remain inside the exact
    /// restored ancestor, including when an intermediate pathname is aliased.
    pub(super) fn require_ancestor(&self, ancestor: &Self) -> io::Result<()> {
        let required = ancestor.identity()?;
        let mut found = false;
        self.ancestors(|directory| {
            found |= directory.identity()? == required;
            Ok(())
        })?;
        if found {
            Ok(())
        } else {
            Err(invalid("restore destination left its restored ancestor"))
        }
    }

    pub(super) fn sync_ancestors(&self) -> io::Result<()> {
        self.ancestors(Self::sync)
    }

    pub(super) fn create_directory(&self, name: &OsStr) -> io::Result<Self> {
        child_name(name)?;
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, mkdirat};
            mkdirat(&self.file, name, Mode::RUSR | Mode::WUSR | Mode::XUSR)?;
            match self.child(name) {
                Ok(directory) => Ok(directory),
                Err(error) => {
                    // Never recurse or remove an existing nonempty sibling.
                    let _ = self.remove_directory(name);
                    Err(error)
                }
            }
        }
        #[cfg(not(unix))]
        Err(unsupported())
    }

    pub(super) fn write_new_json<E>(
        &self,
        name: &OsStr,
        value: &impl Serialize,
        failure: impl Fn(io::Error) -> E,
    ) -> std::result::Result<(), E> {
        child_name(name).map_err(&failure)?;
        let bytes = serde_json::to_vec_pretty(value)
            .map_err(io::Error::from)
            .map_err(&failure)?;
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return Err(failure(invalid(
                "quarantine metadata exceeds the size limit",
            )));
        }
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, fstat, openat};
            let mut file = File::from(
                openat(
                    &self.file,
                    name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                )
                .map_err(io::Error::from)
                .map_err(&failure)?,
            );
            let identity = Identity::of(&fstat(&file).map_err(io::Error::from).map_err(&failure)?);
            // Capture and publish native failure before even the bounded
            // best-effort cleanup can block on this failing filesystem.
            let result = file
                .write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(failure);
            if result.is_err()
                && self
                    .inspect(name)
                    .is_ok_and(|current| current == Some(identity))
            {
                let _ = self.remove_file(name);
            }
            result
        }
        #[cfg(not(unix))]
        Err(failure(unsupported()))
    }

    /// Replace only the advisory sidecar under the locked descriptor.
    /// Never follow a substituted marker or reopen a renamed store by path.
    pub(super) fn replace_stuck(&self, marker: &super::super::StuckEntry) -> io::Result<()> {
        #[cfg(unix)]
        {
            let name = format!("{}.stuck", marker.decision_id);
            child_name(OsStr::new(&name))?;
            let tmp = format!("{}.{}.tmp", marker.decision_id, rand::random::<u64>());
            self.write_new_json(OsStr::new(&tmp), marker, |error| error)?;
            if let Err(error) = rustix::fs::renameat(&self.file, &tmp, &self.file, &name) {
                let _ = self.remove_file(OsStr::new(&tmp));
                return Err(error.into());
            }
            Ok(())
        }
        #[cfg(not(unix))]
        Err(unsupported())
    }

    /// Add an exclusive, descriptor-relative hard-link witness to an already
    /// written regular manifest. This allocates no additional inode.
    pub(super) fn link_file(&self, name: &OsStr, witness: &OsStr) -> io::Result<()> {
        child_name(name)?;
        child_name(witness)?;
        #[cfg(unix)]
        {
            let expected = self.inspect(name)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "manifest disappeared before linking",
                )
            })?;
            if expected.kind != Kind::File {
                return Err(invalid("intact witness requires a regular manifest"));
            }
            rustix::fs::linkat(
                &self.file,
                name,
                &self.file,
                witness,
                rustix::fs::AtFlags::empty(),
            )?;
            if self.inspect(name)? != Some(expected) || self.inspect(witness)? != Some(expected) {
                return Err(invalid(
                    "manifest changed while creating its intact witness",
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        Err(unsupported())
    }

    pub(super) fn rename_noreplace(
        &self,
        name: &OsStr,
        to: &Self,
        new_name: &OsStr,
    ) -> io::Result<()> {
        child_name(name)?;
        child_name(new_name)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            rustix::fs::renameat_with(
                &self.file,
                name,
                &to.file,
                new_name,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = to;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "atomic no-replace rename is unavailable",
            ))
        }
    }

    pub(super) fn inspect(&self, name: &OsStr) -> io::Result<Option<Identity>> {
        child_name(name)?;
        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, statat};
            match statat(&self.file, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => Ok(Some(Identity::of(&stat))),
                Err(rustix::io::Errno::NOENT) => Ok(None),
                Err(error) => Err(error.into()),
            }
        }
        #[cfg(not(unix))]
        Err(unsupported())
    }

    pub(super) fn child(&self, name: &OsStr) -> io::Result<Self> {
        child_name(name)?;
        #[cfg(unix)]
        {
            use rustix::fs::fstat;
            let expected = self.inspect(name)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "quarantine decision directory is absent",
                )
            })?;
            if expected.kind != Kind::Directory
                || expected.device != Identity::of(&fstat(&self.file)?).device
            {
                return Err(invalid(
                    "quarantine decision is not a same-device directory",
                ));
            }
            let file = File::from(super::beneath::open_dir_beneath(&self.file, name)?);
            if Identity::of(&fstat(&file)?) != expected {
                return Err(invalid(
                    "quarantine decision directory changed while opening",
                ));
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        Err(unsupported())
    }

    pub(super) fn read_json<T: DeserializeOwned>(&self, name: &OsStr) -> io::Result<T> {
        self.read_json_identified(name).map(|(value, _)| value)
    }

    pub(super) fn read_json_identified<T: DeserializeOwned>(
        &self,
        name: &OsStr,
    ) -> io::Result<(T, Identity)> {
        child_name(name)?;
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, fstat, openat};
            let file = File::from(openat(
                &self.file,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let identity = Identity::of(&fstat(&file)?);
            decode_json(file).map(|value| (value, identity))
        }
        #[cfg(not(unix))]
        Err(unsupported())
    }

    pub(super) fn remove_file(&self, name: &OsStr) -> io::Result<()> {
        self.remove(name, false)
    }

    pub(super) fn remove_directory(&self, name: &OsStr) -> io::Result<()> {
        self.remove(name, true)
    }

    fn remove(&self, name: &OsStr, directory: bool) -> io::Result<()> {
        child_name(name)?;
        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, unlinkat};
            let flags = if directory {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            match unlinkat(&self.file, name, flags) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
                Err(error) => Err(error.into()),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = directory;
            Err(unsupported())
        }
    }

    pub(super) fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

/// One observed payload name under an opened parent. No payload file is opened
/// (in particular, no FIFO, device or symlink target). Identity is checked again
/// immediately before rename. This is not an atomic inode-conditional rename:
/// an uncooperative writer to the opened source directory can still race the
/// last check. Descriptor binding prevents ancestor replacement from redirecting
/// the operation; the store lock supplies interoperation exclusion.
#[derive(Debug)]
pub(super) struct Payload {
    pub(super) parent: Directory,
    pub(super) name: OsString,
    pub(super) identity: Identity,
}

impl Payload {
    pub(super) fn observe(parent: Directory, name: OsString) -> io::Result<Option<Self>> {
        let Some(identity) = parent.inspect(&name)? else {
            return Ok(None);
        };
        if !matches!(identity.kind, Kind::File | Kind::Directory) {
            return Err(invalid("candidate is not a regular file or directory"));
        }
        Ok(Some(Self {
            parent,
            name,
            identity,
        }))
    }

    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let (parent, name) = Directory::parent_of(path)?;
        Self::observe(parent, name)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "quarantine source is absent"))
    }

    /// Bind the source without replacing the identity the caller admitted.
    /// Store creation and locking can take time; the expected inode must
    /// already be attached to the transaction before that work begins.
    pub(super) fn open_checked(path: &Path, expected: &std::fs::Metadata) -> io::Result<Self> {
        let source = Self::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let kind = if expected.is_file() {
                Kind::File
            } else if expected.is_dir() {
                Kind::Directory
            } else {
                Kind::Other
            };
            let expected_identity = Identity {
                device: expected.dev(),
                inode: expected.ino(),
                kind,
            };
            if source.identity != expected_identity {
                return Err(invalid("quarantine source changed since admission"));
            }
            Ok(source)
        }
        #[cfg(not(unix))]
        {
            let _ = (source, expected);
            Err(unsupported())
        }
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        if self.parent.inspect(&self.name)? != Some(self.identity) {
            return Err(invalid("quarantine source identity changed before rename"));
        }
        Ok(())
    }

    pub(super) fn move_to(&self, parent: &Directory, name: &OsStr) -> io::Result<()> {
        self.verify()?;
        self.parent.rename_noreplace(&self.name, parent, name)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::super::{
        TransactionStep, confined_purge, lock_store, purge_with, quarantine_with_hook,
        read_record_at, restore_with_hook, revoke_intact_witness,
    };
    use super::*;
    use crate::scanner::quarantine::QuarantineStore;
    use std::fs;
    use std::time::Duration;

    fn held(base: &Path) -> (QuarantineStore, QuarantineRecord) {
        let store = QuarantineStore::under(base);
        let source = base.join("artifact");
        fs::write(&source, b"only copy").unwrap();
        let record = store
            .quarantine(&source, "held", 9, Duration::ZERO, None)
            .unwrap();
        (store, record)
    }

    #[test]
    fn renumbered_device_allows_restore_and_purge_of_current_and_legacy_entries() {
        for legacy in [false, true] {
            for pending in [false, true] {
                for restore in [false, true] {
                    let temp = tempfile::tempdir().unwrap();
                    let (store, record) = held(temp.path());
                    let mut manifest = serde_json::to_value(&record).unwrap();
                    manifest["device_id"] = (record.device_id ^ 1).into();
                    if legacy {
                        manifest.as_object_mut().unwrap().remove("identity_anchor");
                        manifest.as_object_mut().unwrap().remove("recovery_state");
                    }
                    let path = store.record_path("held");
                    fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
                    if pending {
                        fs::rename(path, store.root().join("held.pending")).unwrap();
                    }
                    let selected = store.records().unwrap().pop().unwrap();
                    assert_eq!(selected.device_id, record.device_id);
                    if restore {
                        let result = store.restore("held", false).unwrap();
                        assert_eq!(fs::read(result.restored_to).unwrap(), b"only copy");
                    } else {
                        assert_eq!(store.purge("held").unwrap(), 9);
                    }
                    assert!(store.records().unwrap().is_empty());
                }
            }
        }
    }

    #[test]
    fn renumbering_preserves_substitution_and_store_checks() {
        for mismatch in ["inode", "type", "store"] {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held(temp.path());
            let mut manifest = serde_json::to_value(&record).unwrap();
            manifest["device_id"] = (record.device_id ^ 1).into();
            match mismatch {
                "inode" => {
                    fs::rename(&record.quarantine_path, temp.path().join("retained")).unwrap();
                    fs::write(&record.quarantine_path, b"replacement").unwrap();
                }
                "type" => manifest["identity_anchor"]["is_directory"] = true.into(),
                _ => {
                    manifest["identity_anchor"]["store_inode"] =
                        (record.identity_anchor.unwrap().store_inode ^ 1).into();
                }
            }
            let path = store.record_path("held");
            fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            assert!(store.restore("held", false).is_err(), "{mismatch}");
            assert!(store.purge("held").is_err(), "{mismatch}");
            assert!(path.exists());
            assert!(record.quarantine_path.exists());
            assert!(store.root().join("held.intact").exists());
        }
    }

    fn write_source(path: &Path, directory: bool, contents: &[u8]) -> std::path::PathBuf {
        let payload = if directory {
            fs::create_dir(path).unwrap();
            path.join("payload.o")
        } else {
            path.to_path_buf()
        };
        fs::write(&payload, contents).unwrap();
        payload
    }

    #[test]
    fn quarantine_checked_refuses_a_source_replaced_after_admission() {
        for directory in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let store = QuarantineStore::under(temp.path());
            let source = temp.path().join("artifact");
            let retained = temp.path().join("retained-original");
            write_source(&source, directory, b"admitted source");
            let expected = fs::symlink_metadata(&source).unwrap();
            fs::rename(&source, &retained).unwrap();
            let replacement = write_source(&source, directory, b"unscanned replacement");

            let error = store
                .quarantine_checked(
                    &source,
                    &expected,
                    "move",
                    15,
                    Duration::ZERO,
                    None,
                    None,
                    None,
                )
                .unwrap_err();

            assert!(
                error.to_string().contains("changed since admission"),
                "{error}"
            );
            assert_eq!(fs::read(replacement).unwrap(), b"unscanned replacement");
            let original = if directory {
                retained.join("payload.o")
            } else {
                retained
            };
            assert_eq!(fs::read(original).unwrap(), b"admitted source");
            assert!(
                !store.root().exists(),
                "reject before creating a store or recovery record"
            );
        }
    }

    #[test]
    fn quarantine_recovery_precedes_cleanup_and_keeps_the_native_timestamp() {
        use crate::scanner::quarantine::{
            QuarantineUnavailable, TransferFailurePoint, with_transfer_error,
        };
        use std::cell::RefCell;
        use std::time::Instant;

        for errno in [libc::EROFS, libc::ENOSPC] {
            let temp = tempfile::tempdir().unwrap();
            let store = QuarantineStore::under(temp.path());
            let source = temp.path().join("artifact");
            fs::write(&source, b"admitted source").unwrap();
            let metadata = fs::symlink_metadata(&source).unwrap();
            let observed = RefCell::new(Vec::new());
            let recover = |failure: &crate::scanner::quarantine::QuarantineRecoveryFailure| {
                // Observe the native transaction boundary: recovery must be
                // published before best-effort cleanup removes its evidence.
                assert!(store.root().join("move.pending").exists());
                assert!(store.root().join("move.intact").exists());
                observed.borrow_mut().push(failure.clone());
            };
            let started = Instant::now();
            let error =
                with_transfer_error(&source, TransferFailurePoint::PrepareSync, errno, || {
                    store.quarantine_checked(
                        &source,
                        &metadata,
                        "move",
                        15,
                        Duration::ZERO,
                        None,
                        None,
                        Some(&recover),
                    )
                })
                .unwrap_err();
            let QuarantineUnavailable::FilesystemFailure {
                errno: captured_errno,
                failed_at,
                recovery_cause,
                ..
            } = error
            else {
                panic!("native failure lost its typed evidence: {error}");
            };
            assert_eq!(captured_errno, errno);
            let observed = observed.borrow();
            assert_eq!(observed.len(), 1);
            assert_eq!(observed[0].failed_at, failed_at);
            assert_eq!(Some(observed[0].cause), recovery_cause);
            assert!(failed_at >= started && failed_at <= Instant::now());
            assert!(!store.root().join("move.pending").exists());
            assert!(!store.root().join("move.intact").exists());
            assert_eq!(fs::read(&source).unwrap(), b"admitted source");
        }
    }

    #[test]
    fn quarantine_keeps_the_admitted_source_during_store_preparation() {
        use std::os::unix::fs::MetadataExt;
        for (directory, replace) in [(false, false), (false, true), (true, false), (true, true)] {
            let temp = tempfile::tempdir().unwrap();
            let store = QuarantineStore::under(temp.path());
            let source = temp.path().join("artifact");
            let retained = temp.path().join("retained-original");
            let source_payload = write_source(&source, directory, b"admitted source");
            let expected = fs::symlink_metadata(&source).unwrap();
            let mut prepared = false;
            let result = quarantine_with_hook(
                &store,
                &source,
                &expected,
                "move",
                15,
                Duration::ZERO,
                None,
                None,
                None,
                &mut |step| {
                    if step == TransactionStep::SourcePinned {
                        prepared = true;
                        assert!(
                            !store.root().exists(),
                            "fixture must precede store preparation"
                        );
                        if replace {
                            fs::rename(&source, &retained).unwrap();
                            write_source(&source, directory, b"unscanned replacement");
                        }
                    }
                },
            );
            assert!(prepared);
            if replace {
                let error = result.unwrap_err();
                assert!(
                    error.to_string().contains("source identity changed"),
                    "{error}"
                );
                assert_eq!(fs::read(source_payload).unwrap(), b"unscanned replacement");
                let original = if directory {
                    retained.join("payload.o")
                } else {
                    retained
                };
                assert_eq!(fs::read(original).unwrap(), b"admitted source");
                assert!(!store.root().join("move").exists());
                assert!(!store.root().join("move.pending").exists());
                assert!(!store.root().join("move.json").exists());
                assert!(store.records().unwrap().is_empty());
            } else {
                let record = result.unwrap();
                assert_eq!(
                    (record.device_id, record.inode),
                    (expected.dev(), expected.ino())
                );
                assert!(!source.exists());
                let restored = store.restore("move", false).unwrap();
                assert_eq!(restored.restored_to, source);
                assert_eq!(fs::read(source_payload).unwrap(), b"admitted source");
            }
        }
    }

    #[test]
    fn a_locked_read_uses_the_original_store_after_its_path_is_replaced() {
        for pending in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let (store, record) = held(temp.path());
            if pending {
                fs::rename(
                    store.root().join("held.json"),
                    store.root().join("held.pending"),
                )
                .unwrap();
            }
            let lock = lock_store(store.root()).unwrap();
            let directory = Directory::from_locked(&lock).unwrap();
            let saved = temp.path().join("retained-store");
            fs::rename(store.root(), &saved).unwrap();
            fs::create_dir(store.root()).unwrap();
            fs::write(
                store.root().join("held.json"),
                b"unrelated replacement record",
            )
            .unwrap();
            assert_eq!(
                read_record_at(&store, "held", &directory).unwrap(),
                Some(record)
            );
            assert_eq!(fs::read(saved.join("held/artifact")).unwrap(), b"only copy");
            assert_eq!(
                fs::read(store.root().join("held.json")).unwrap(),
                b"unrelated replacement record"
            );
        }
    }

    #[test]
    fn purge_revocation_and_finalization_preserve_replacement_store_recovery_data() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held(temp.path());
        let saved = temp.path().join("purged-store");
        let foreign_names = [
            "held.json",
            "held.pending",
            "held.intact",
            "held.stuck",
            "held/keep",
        ];
        let result = purge_with(&store, "held", None, |lock, root, selected| {
            // The lock already pins the original store. Both revocation and
            // finalization must ignore this replacement at its old pathname.
            fs::rename(store.root(), &saved)?;
            fs::create_dir_all(store.root().join("held"))?;
            for name in foreign_names {
                fs::write(store.root().join(name), name.as_bytes())?;
            }
            revoke_intact_witness(root, selected)?;
            assert!(!saved.join("held.intact").exists());
            confined_purge::remove_payload(lock, selected).map(Some)
        })
        .unwrap()
        .unwrap();
        assert_eq!(result.bytes, 9);
        assert_eq!(
            result.completed.unwrap().record.recovery_state,
            crate::scanner::quarantine::RecoveryState::PurgeStarted,
        );
        assert!(!saved.join("held.json").exists());
        assert!(!saved.join("held").exists());
        assert!(!record.original_path.exists());
        for name in foreign_names {
            assert_eq!(fs::read(store.root().join(name)).unwrap(), name.as_bytes());
        }
    }

    #[test]
    fn anchored_manifest_reads_refuse_symlinks_fifos_and_non_child_names() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let (store, _) = held(temp.path());
        let lock = lock_store(store.root()).unwrap();
        let directory = Directory::from_locked(&lock).unwrap();
        let outside = temp.path().join("outside.json");
        fs::write(&outside, b"{}\n").unwrap();
        symlink(&outside, store.root().join("link.json")).unwrap();
        nix::unistd::mkfifo(
            &store.root().join("pipe.json"),
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        for name in [
            "link.json",
            "pipe.json",
            "../outside.json",
            "/outside.json",
            "held/../held.json",
        ] {
            assert!(
                directory
                    .read_json::<serde_json::Value>(OsStr::new(name))
                    .is_err()
            );
        }
        assert_eq!(fs::read(outside).unwrap(), b"{}\n");
        assert_eq!(
            directory
                .read_json::<QuarantineRecord>(OsStr::new("held.json"))
                .unwrap()
                .decision_id,
            "held"
        );
    }

    #[test]
    fn quarantine_refuses_a_replaced_store_before_moving_the_source() {
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::under(temp.path());
        let source = temp.path().join("artifact");
        let saved = temp.path().join("original-store");
        fs::write(&source, b"original source").unwrap();
        let result = quarantine_with_hook(
            &store,
            &source,
            &fs::symlink_metadata(&source).unwrap(),
            "move",
            15,
            Duration::ZERO,
            None,
            None,
            None,
            &mut |step| {
                if step == TransactionStep::Prepared {
                    fs::rename(store.root(), &saved).unwrap();
                    fs::create_dir_all(store.root().join("move")).unwrap();
                    fs::write(store.root().join("move.pending"), b"foreign recovery").unwrap();
                    fs::write(store.root().join("move/keep"), b"foreign data").unwrap();
                }
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(source).unwrap(), b"original source");
        assert!(
            !saved.join("move.pending").exists(),
            "definitely unmoved reservation can be cleaned"
        );
        assert!(!saved.join("move").exists());
        assert!(!saved.join("move.intact").exists());
        assert_eq!(
            fs::read(store.root().join("move.pending")).unwrap(),
            b"foreign recovery"
        );
        assert_eq!(
            fs::read(store.root().join("move/keep")).unwrap(),
            b"foreign data"
        );
        assert!(!store.root().join("move/artifact").exists());
    }

    #[test]
    fn quarantine_publication_stays_with_the_moved_payload_after_store_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::under(temp.path());
        let source = temp.path().join("artifact");
        let saved = temp.path().join("original-store");
        fs::write(&source, b"only copy").unwrap();
        let record = quarantine_with_hook(
            &store,
            &source,
            &fs::symlink_metadata(&source).unwrap(),
            "move",
            9,
            Duration::ZERO,
            None,
            None,
            None,
            &mut |step| {
                if step == TransactionStep::Moved {
                    fs::rename(store.root(), &saved).unwrap();
                    fs::create_dir_all(store.root().join("move")).unwrap();
                    fs::write(store.root().join("move.pending"), b"foreign pending").unwrap();
                    fs::write(store.root().join("move/keep"), b"foreign data").unwrap();
                }
            },
        )
        .unwrap();
        assert!(!source.exists());
        assert_eq!(fs::read(saved.join("move/artifact")).unwrap(), b"only copy");
        let persisted: QuarantineRecord =
            serde_json::from_slice(&fs::read(saved.join("move.json")).unwrap()).unwrap();
        assert_eq!(persisted, record);
        assert!(!saved.join("move.pending").exists());
        assert_eq!(
            fs::read(store.root().join("move.pending")).unwrap(),
            b"foreign pending"
        );
        assert_eq!(
            fs::read(store.root().join("move/keep")).unwrap(),
            b"foreign data"
        );
        assert!(
            !store.root().join("move.json").exists(),
            "never publish a foreign pending file"
        );
    }

    #[test]
    fn a_source_replaced_during_write_ahead_preparation_is_not_moved() {
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::under(temp.path());
        let source = temp.path().join("artifact");
        let retained = temp.path().join("retained-original");
        fs::write(&source, b"original source").unwrap();
        let result = quarantine_with_hook(
            &store,
            &source,
            &fs::symlink_metadata(&source).unwrap(),
            "move",
            15,
            Duration::ZERO,
            None,
            None,
            None,
            &mut |step| {
                if step == TransactionStep::Prepared {
                    fs::rename(&source, &retained).unwrap();
                    fs::write(&source, b"replacement source").unwrap();
                }
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&source).unwrap(), b"replacement source");
        assert_eq!(fs::read(retained).unwrap(), b"original source");
        assert!(!store.root().join("move/artifact").exists());
        assert!(
            store.root().join("move.pending").exists(),
            "uncertain ownership retains recovery evidence"
        );
        assert!(
            store.restore("move", false).is_err(),
            "replacement is not a completed undo"
        );
        assert_eq!(fs::read(source).unwrap(), b"replacement source");
    }

    #[test]
    fn restore_refuses_a_replaced_decision_directory_before_rename() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held(temp.path());
        let saved = temp.path().join("retained-decision");
        let result = restore_with_hook(&store, "held", false, None, &mut |step| {
            if step == TransactionStep::Prepared {
                fs::rename(store.root().join("held"), &saved).unwrap();
                fs::create_dir(store.root().join("held")).unwrap();
                fs::write(&record.quarantine_path, b"replacement held data").unwrap();
            }
        });
        assert!(result.is_err());
        assert!(!record.original_path.exists());
        assert_eq!(fs::read(saved.join("artifact")).unwrap(), b"only copy");
        assert_eq!(
            fs::read(&record.quarantine_path).unwrap(),
            b"replacement held data"
        );
        assert_eq!(store.record("held").unwrap(), Some(record));
    }

    #[test]
    fn restore_cannot_be_redirected_through_a_replaced_original_parent() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::under(temp.path());
        let project = temp.path().join("project");
        let outside = temp.path().join("outside");
        let saved = temp.path().join("retained-project");
        fs::create_dir(&project).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(project.join("artifact"), b"only copy").unwrap();
        fs::write(outside.join("artifact"), b"unrelated existing file").unwrap();
        let record = store
            .quarantine(&project.join("artifact"), "held", 9, Duration::ZERO, None)
            .unwrap();
        let result = restore_with_hook(&store, "held", true, None, &mut |step| {
            if step == TransactionStep::Prepared {
                fs::rename(&project, &saved).unwrap();
                symlink(&outside, &project).unwrap();
            }
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&record.quarantine_path).unwrap(), b"only copy");
        assert_eq!(
            fs::read(outside.join("artifact")).unwrap(),
            b"unrelated existing file"
        );
        assert!(!outside.join("artifact.restored-held").exists());
        assert!(!saved.join("artifact").exists());
        assert_eq!(store.record("held").unwrap(), Some(record));
    }

    #[test]
    fn restore_finalization_preserves_replacement_store_records() {
        let temp = tempfile::tempdir().unwrap();
        let (store, record) = held(temp.path());
        let saved = temp.path().join("restored-store");
        let outcome = restore_with_hook(&store, "held", false, None, &mut |step| {
            if step == TransactionStep::Moved {
                fs::rename(store.root(), &saved).unwrap();
                fs::create_dir_all(store.root().join("held")).unwrap();
                for name in ["held.json", "held.pending", "held.stuck", "held/keep"] {
                    fs::write(store.root().join(name), name.as_bytes()).unwrap();
                }
            }
        })
        .unwrap();
        assert_eq!(outcome.restored_to, record.original_path);
        assert_eq!(fs::read(outcome.restored_to).unwrap(), b"only copy");
        assert!(!saved.join("held.json").exists());
        assert!(!saved.join("held").exists());
        for name in ["held.json", "held.pending", "held.stuck", "held/keep"] {
            assert_eq!(fs::read(store.root().join(name)).unwrap(), name.as_bytes());
        }
    }

    #[test]
    fn an_original_parent_alias_into_quarantine_is_not_a_restore_destination() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::under(temp.path());
        let project = temp.path().join("project");
        fs::create_dir(&project).unwrap();
        fs::write(project.join("artifact"), b"only copy").unwrap();
        let record = store
            .quarantine(&project.join("artifact"), "held", 9, Duration::ZERO, None)
            .unwrap();
        let redirected = store.root().join("redirected");
        fs::create_dir(&redirected).unwrap();
        fs::rename(&project, temp.path().join("retained-project")).unwrap();
        symlink(&redirected, &project).unwrap();
        assert!(store.restore("held", true).is_err());
        assert!(!redirected.join("artifact").exists());
        assert_eq!(fs::read(&record.quarantine_path).unwrap(), b"only copy");
        assert_eq!(store.record("held").unwrap(), Some(record));
    }

    #[test]
    fn stable_original_parent_aliases_support_file_and_directory_round_trips() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let actual = temp.path().join("actual");
        let alias = temp.path().join("alias");
        fs::create_dir(&actual).unwrap();
        symlink(&actual, &alias).unwrap();
        let store = QuarantineStore::under(temp.path());
        for directory in [false, true] {
            let name = if directory { "tree" } else { "file" };
            let path = alias.join(name);
            let leaf = if directory {
                fs::create_dir(&path).unwrap();
                path.join("leaf")
            } else {
                path.clone()
            };
            fs::write(&leaf, b"round trip").unwrap();
            let record = store
                .quarantine(&path, name, 10, Duration::ZERO, None)
                .unwrap();
            assert_eq!(record.original_path, path);
            assert!(!path.exists());
            assert_eq!(store.restore(name, false).unwrap().restored_to, path);
            assert_eq!(fs::read(leaf).unwrap(), b"round trip");
            assert!(store.record(name).unwrap().is_none());
        }
    }
}
