//! The quarantines `sbh clean` has filled, so that the daemon finds them.
//!
//! The daemon looks for stores under the folders it watches. `sbh clean PATH`
//! works anywhere, and what it moved aside elsewhere stayed on the disk for
//! good (bd-z1a5). So `sbh clean` leaves a note per store in sbh's own state
//! folder, next to `state.json`. Walking the disk for stores is no option.
//!
//! A note names one store and the directory it was. It opens nothing else: the
//! daemon still removes only entries whose own record says that `sbh clean`
//! made them, and every other check applies to them as before
//! (`QuarantineScope::authorize_record`). Who can write the note can already
//! replace the daemon's state.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{QUARANTINE_DIR_NAME, QuarantineStore, device_of};
use crate::daemon::coverage::ask;
use crate::scanner::deletion::{Writability, writability};

const NOTES_DIR_NAME: &str = "quarantine-stores";

/// Notes read in one go. Each costs a few metadata calls per sweep.
const MAX_NOTES: usize = 256;

/// A note holds one path and two numbers.
const MAX_NOTE_BYTES: u64 = 16 * 1024;

/// A store as `sbh clean` left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredStore {
    /// Resolved path, `<folder>/.sbh/quarantine`.
    pub root: PathBuf,
    /// Filesystem the store was on.
    pub device_id: u64,
    /// Inode of the store directory.
    pub inode: u64,
}

impl RegisteredStore {
    /// A store on a dead server must not hang the daemon for good (bd-2x39).
    fn observe(root: &Path) -> io::Result<Self> {
        ask(root, |root| {
            if !fs::symlink_metadata(root)?.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "quarantine store is not an ordinary directory",
                ));
            }
            let root = fs::canonicalize(root)?;
            let (device_id, inode) = device_of(&root)?;
            Ok(Self {
                root,
                device_id,
                inode,
            })
        })
    }

    /// Whether this path still is that directory. A store that was replaced,
    /// or that is reached through a link by now, is a different one.
    #[must_use]
    pub fn is_current(&self) -> bool {
        self.base().is_some() && Self::observe(&self.root).is_ok_and(|now| now == *self)
    }

    /// The folder that holds `.sbh/quarantine`.
    #[must_use]
    pub fn base(&self) -> Option<&Path> {
        self.root
            .ends_with(Path::new(".sbh").join(QUARANTINE_DIR_NAME))
            .then(|| self.root.parent()?.parent())
            .flatten()
    }

    /// The store itself.
    #[must_use]
    pub fn store(&self) -> QuarantineStore {
        QuarantineStore::at(self.root.clone())
    }
}

fn notes_dir(state_file: &Path) -> PathBuf {
    state_file.with_file_name(NOTES_DIR_NAME)
}

/// Whether this user may leave a note for the daemon that keeps `state_file`.
/// Asked without writing anything, so that a dry run can say so.
#[must_use]
pub fn can_register(state_file: &Path) -> bool {
    notes_dir(state_file)
        .ancestors()
        .find(|folder| folder.is_dir())
        .is_some_and(|folder| writability(folder) == Writability::Writable)
}

/// Leave a note about `store` for the daemon that keeps `state_file`.
///
/// One file per store, replaced as a whole: two runs of `sbh clean` at the
/// same time cannot lose each other's note.
pub fn register(state_file: &Path, store: &QuarantineStore) -> io::Result<()> {
    let seen = RegisteredStore::observe(store.root())?;
    let dir = notes_dir(state_file);
    let digest = Sha256::digest(seen.root.as_os_str().as_encoded_bytes());
    let name = digest[..12].iter().fold(String::new(), |mut name, byte| {
        let _ = write!(name, "{byte:02x}");
        name
    });
    let note = dir.join(format!("{name}.json"));
    if read_note(&note).is_some_and(|known| known == seen) {
        return Ok(());
    }
    let text = serde_json::to_vec(&seen).map_err(io::Error::other)?;
    fs::create_dir_all(&dir)?;
    let unfinished = dir.join(format!("{name}.{}.tmp", std::process::id()));
    let written = fs::File::create(&unfinished)
        .and_then(|mut file| {
            file.write_all(&text)?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&unfinished, &note));
    if written.is_err() {
        let _ = fs::remove_file(&unfinished);
    }
    written
}

/// Every noted store that still is the directory it was, sorted by path.
///
/// An unreadable note is skipped: it can only keep space occupied.
#[must_use]
pub fn registered(state_file: &Path) -> Vec<RegisteredStore> {
    let Ok(entries) = fs::read_dir(notes_dir(state_file)) else {
        return Vec::new();
    };
    let mut stores: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .take(MAX_NOTES)
        .filter_map(|path| read_note(&path))
        .filter(RegisteredStore::is_current)
        .collect();
    stores.sort_by(|a, b| a.root.cmp(&b.root));
    stores.dedup();
    stores
}

fn read_note(path: &Path) -> Option<RegisteredStore> {
    if !fs::symlink_metadata(path).ok()?.file_type().is_file() {
        return None;
    }
    let mut text = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(MAX_NOTE_BYTES)
        .read_to_end(&mut text)
        .ok()?;
    serde_json::from_slice(&text).ok()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn store_under(base: &Path) -> QuarantineStore {
        let store = QuarantineStore::under(base);
        fs::create_dir_all(store.root()).unwrap();
        store
    }

    #[test]
    fn a_registered_store_is_found_until_it_is_another_directory() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let state_file = base.join("state/state.json");
        assert!(registered(&state_file).is_empty());

        let (kept, replaced, linked) = (base.join("a"), base.join("b"), base.join("c"));
        for folder in [&kept, &replaced, &linked] {
            register(&state_file, &store_under(folder)).unwrap();
        }
        register(&state_file, &QuarantineStore::under(&kept)).unwrap();
        let bases = |stores: &[RegisteredStore]| -> Vec<PathBuf> {
            stores
                .iter()
                .map(|known| known.base().unwrap().to_path_buf())
                .collect()
        };
        assert_eq!(
            bases(&registered(&state_file)),
            [kept.clone(), replaced.clone(), linked.clone()]
        );
        // One on a dead server is left alone, and the others are not.
        let on_a_server = crate::daemon::coverage::with_a_network_disk(&kept, || {
            bases(&registered(&state_file)).contains(&kept)
        });
        assert_eq!(on_a_server, [true, false]);
        assert_eq!(registered(&state_file).len(), 3);

        fs::rename(&replaced, base.join("b-old")).unwrap();
        store_under(&replaced);
        fs::rename(&linked, base.join("c-old")).unwrap();
        std::os::unix::fs::symlink(base.join("c-old"), &linked).unwrap();
        assert_eq!(bases(&registered(&state_file)), [kept]);

        // A new run in the replaced folder makes the note true again.
        register(&state_file, &QuarantineStore::under(&replaced)).unwrap();
        assert_eq!(registered(&state_file).len(), 2);
    }

    #[test]
    fn a_note_needs_write_access_to_the_state_folder() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let state_dir = temp.path().join("state");
        let state_file = state_dir.join("state.json");
        assert!(can_register(&state_file), "it would create the folder");
        assert!(!state_dir.exists());

        fs::create_dir(&state_dir).unwrap();
        let mode = |mode| fs::set_permissions(&state_dir, fs::Permissions::from_mode(mode));
        mode(0o555).unwrap();
        let read_only = can_register(&state_file);
        mode(0o755).unwrap();
        assert_eq!(read_only, nix::unistd::geteuid().is_root());
        assert!(can_register(&state_file));
    }

    #[test]
    fn only_a_real_store_can_be_registered_and_a_broken_note_is_skipped() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let state_file = base.join("state.json");
        let missing = register(&state_file, &QuarantineStore::under(&base.join("none")));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);

        let elsewhere = store_under(&base.join("elsewhere"));
        fs::create_dir_all(base.join("alias/.sbh")).unwrap();
        let alias = QuarantineStore::under(&base.join("alias"));
        std::os::unix::fs::symlink(elsewhere.root(), alias.root()).unwrap();
        assert!(register(&state_file, &alias).is_err());

        // A note may only name a `.sbh/quarantine`, whoever wrote it.
        let home = base.join("home");
        fs::create_dir(&home).unwrap();
        let forged = RegisteredStore::observe(&home).unwrap();
        assert!(!forged.is_current());
        fs::create_dir_all(notes_dir(&state_file)).unwrap();
        fs::write(
            notes_dir(&state_file).join("forged.json"),
            serde_json::to_vec(&forged).unwrap(),
        )
        .unwrap();
        fs::write(notes_dir(&state_file).join("half.json"), b"{\"root\":").unwrap();
        assert!(registered(&state_file).is_empty());
    }
}
