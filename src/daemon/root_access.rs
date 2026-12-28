//! Whether the system lets the daemon read the folders it is configured to clean.
//!
//! A folder that cannot be listed looks like an empty one to every scan. macOS
//! refuses an external disk even to a root service without Full Disk Access;
//! on Linux a service account without rights or a restrictive systemd unit
//! does the same. On one Mac sbh called a full disk "nothing to reclaim" for 26
//! days that way (bd-2ehh). This check lists the folders off the monitor thread
//! and keeps what the system refused.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::core::config::ScannerConfig;
use crate::daemon::self_monitor::UnreadableRoot;
use crate::monitor::fs_stats::background::BoundedObserver;

/// Time between two reads of one folder.
const RECHECK_INTERVAL: Duration = Duration::from_mins(5);
/// An answer that took longer to arrive says nothing about now.
const MAX_AGE: Duration = Duration::from_mins(10);
/// One slot is the observer's reserve; a stuck network folder holds one of the
/// other two and the rest are still checked.
const WORKERS: usize = 3;
/// Folders checked at most; further ones count as unknown.
const MAX_FOLDERS: usize = 256;

/// A folder whose answer changed since the last poll.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AccessChange {
    Refused(UnreadableRoot),
    Readable(PathBuf),
}

struct Refusal {
    root: UnreadableRoot,
    announced: bool,
}

/// The daemon's knowledge of which configured folders it cannot read.
pub(super) struct RootAccess {
    observer: BoundedObserver<PathBuf, Option<UnreadableRoot>>,
    refused: BTreeMap<PathBuf, Refusal>,
}

impl RootAccess {
    pub(super) fn new() -> Self {
        Self {
            observer: BoundedObserver::new(
                Arc::new(|folder: &PathBuf| list(folder)),
                RECHECK_INTERVAL,
                MAX_AGE,
                WORKERS,
                MAX_FOLDERS,
            ),
            refused: BTreeMap::new(),
        }
    }

    /// Ask for each folder that is due and take the answers that are ready.
    /// Never waits. No answer changes nothing: a slow disk is neither refused
    /// nor allowed.
    pub(super) fn poll(&mut self, folders: &BTreeSet<PathBuf>) -> Vec<AccessChange> {
        self.refused.retain(|folder, _| folders.contains(folder));
        let mut changes = Vec::new();
        for folder in folders {
            let Ok(answer) = self.observer.observe(folder, false) else {
                continue;
            };
            match answer.value {
                Some(root) => {
                    if self
                        .refused
                        .get(folder)
                        .is_none_or(|known| known.root != root)
                    {
                        self.refused.insert(
                            folder.clone(),
                            Refusal {
                                root: root.clone(),
                                announced: false,
                            },
                        );
                        changes.push(AccessChange::Refused(root));
                    }
                }
                None => {
                    if self.refused.remove(folder).is_some() {
                        changes.push(AccessChange::Readable(folder.clone()));
                    }
                }
            }
        }
        changes
    }

    /// Whether the system refused this configured folder at the last answer.
    pub(super) fn refuses(&self, folder: &Path) -> bool {
        self.refused.contains_key(folder)
    }

    /// The refused folders, in path order.
    pub(super) fn records(&self) -> Vec<UnreadableRoot> {
        self.refused
            .values()
            .map(|refusal| refusal.root.clone())
            .collect()
    }

    /// Offer each refusal nobody was notified of yet; `notify` says whether
    /// the notice was accepted. A rejected one is offered again.
    pub(super) fn announce(&mut self, mut notify: impl FnMut(&UnreadableRoot) -> bool) {
        for refusal in self.refused.values_mut() {
            if !refusal.announced {
                refusal.announced = notify(&refusal.root);
            }
        }
    }

    /// New notification channels have not heard of the ongoing refusals.
    pub(super) fn rearm_notifications(&mut self) {
        for refusal in self.refused.values_mut() {
            refusal.announced = false;
        }
    }
}

/// Every folder a scan or the target-only pass has to list first.
pub(super) fn configured_folders(scanner: &ScannerConfig) -> BTreeSet<PathBuf> {
    scanner
        .root_paths
        .iter()
        .cloned()
        .chain(
            scanner
                .target_only_roots
                .iter()
                .map(|pattern| literal_prefix(pattern)),
        )
        .collect()
}

/// `/data/tmp` for `/data/tmp/claude-*`: the part of a root pattern before its
/// first `*`.
fn literal_prefix(pattern: &Path) -> PathBuf {
    pattern
        .components()
        .take_while(|part| !part.as_os_str().to_string_lossy().contains('*'))
        .collect()
}

/// Read one entry, as a scan would. A folder that does not exist is not
/// refused; it may be made later. Any other failure (out of file handles, an
/// I/O error) is no answer.
fn list(folder: &Path) -> Result<Option<UnreadableRoot>, String> {
    let first = fs::read_dir(folder).and_then(|mut entries| entries.next().transpose());
    let Err(error) = first else {
        return Ok(None);
    };
    let next = match error.kind() {
        io::ErrorKind::NotFound => return Ok(None),
        io::ErrorKind::PermissionDenied => how_to_allow(&error),
        io::ErrorKind::NotADirectory => {
            "name a folder in scanner.root_paths or scanner.target_only_roots".to_string()
        }
        _ => return Err(error.to_string()),
    };
    Ok(Some(UnreadableRoot {
        path: folder.to_string_lossy().into_owned(),
        error: error.to_string(),
        next,
    }))
}

/// macOS answers EPERM when its privacy settings refuse a program, whoever
/// runs it, and EACCES when the folder's own mode does.
fn how_to_allow(error: &io::Error) -> String {
    if cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EPERM) {
        let program = std::env::current_exe().map_or_else(
            |_| "the sbh program the service runs".to_string(),
            |program| program.display().to_string(),
        );
        return format!(
            "in System Settings > Privacy & Security > Full Disk Access, add {program}, switch \
             it on and restart the sbh service"
        );
    }
    "let the service's user read the folder: check its owner and mode, and User=, ProtectHome= \
     and InaccessiblePaths= in the service's unit"
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use super::*;

    fn refusal(path: &str) -> UnreadableRoot {
        UnreadableRoot {
            path: path.to_string(),
            error: "Operation not permitted (os error 1)".to_string(),
            next: "allow it".to_string(),
        }
    }

    /// Poll until a change arrives; the reads run on their own threads.
    fn next_changes(access: &mut RootAccess, folders: &BTreeSet<PathBuf>) -> Vec<AccessChange> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let changes = access.poll(folders);
            if !changes.is_empty() {
                return changes;
            }
            assert!(Instant::now() < deadline, "no answer arrived");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_folder_the_system_refuses_is_reported_once_until_it_can_be_read() {
        let allowed = Arc::new(AtomicBool::new(false));
        let answer = Arc::clone(&allowed);
        let mut access = RootAccess {
            observer: BoundedObserver::new(
                Arc::new(move |folder: &PathBuf| {
                    let refused =
                        folder == Path::new("/disk/build") && !answer.load(Ordering::Acquire);
                    Ok(refused.then(|| refusal("/disk/build")))
                }),
                Duration::ZERO,
                MAX_AGE,
                WORKERS,
                MAX_FOLDERS,
            ),
            refused: BTreeMap::new(),
        };
        let folders = BTreeSet::from([PathBuf::from("/disk/build"), PathBuf::from("/tmp")]);

        assert_eq!(
            next_changes(&mut access, &folders),
            [AccessChange::Refused(refusal("/disk/build"))]
        );
        assert!(access.refuses(Path::new("/disk/build")));
        assert!(!access.refuses(Path::new("/tmp")));
        assert_eq!(access.records(), [refusal("/disk/build")]);

        // A notice nobody took is offered again; an accepted one is not.
        let mut offered = 0;
        for accepted in [false, true, true] {
            access.announce(|_| {
                offered += 1;
                accepted
            });
        }
        assert_eq!(offered, 2);
        access.rearm_notifications();
        access.announce(|_| {
            offered += 1;
            true
        });
        assert_eq!(offered, 3);

        // The same answer again is no news.
        for _ in 0..50 {
            assert!(access.poll(&folders).is_empty());
            std::thread::sleep(Duration::from_millis(1));
        }

        allowed.store(true, Ordering::Release);
        assert_eq!(
            next_changes(&mut access, &folders),
            [AccessChange::Readable(PathBuf::from("/disk/build"))]
        );
        assert!(access.records().is_empty());
    }

    #[test]
    fn a_read_that_fails_for_another_reason_changes_nothing() {
        let broken = Arc::new(AtomicBool::new(false));
        let answer = Arc::clone(&broken);
        let mut access = RootAccess {
            observer: BoundedObserver::new(
                Arc::new(move |_: &PathBuf| {
                    if answer.load(Ordering::Acquire) {
                        Err("Too many open files".to_string())
                    } else {
                        Ok(Some(refusal("/disk/build")))
                    }
                }),
                Duration::ZERO,
                MAX_AGE,
                WORKERS,
                MAX_FOLDERS,
            ),
            refused: BTreeMap::new(),
        };
        let folders = BTreeSet::from([PathBuf::from("/disk/build")]);
        next_changes(&mut access, &folders);
        broken.store(true, Ordering::Release);
        for _ in 0..50 {
            assert!(access.poll(&folders).is_empty());
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(access.refuses(Path::new("/disk/build")));

        // Taken out of the configuration, it is no concern any more.
        assert!(access.poll(&BTreeSet::new()).is_empty());
        assert!(access.records().is_empty());
    }

    #[test]
    fn listing_tells_a_refusal_from_an_empty_and_a_missing_folder() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(list(dir.path()), Ok(None));
        assert_eq!(list(&dir.path().join("not made yet")), Ok(None));

        // Holds for root too, which every mode lets in.
        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        let refused = list(&file).unwrap().unwrap();
        assert_eq!(refused.path, file.to_string_lossy());
        assert!(refused.next.contains("scanner.root_paths"), "{refused:?}");
    }

    #[test]
    fn the_advice_fits_who_refused() {
        let by_mode = how_to_allow(&io::Error::from_raw_os_error(libc::EACCES));
        assert!(by_mode.contains("owner and mode"), "{by_mode}");
        let by_system = how_to_allow(&io::Error::from_raw_os_error(libc::EPERM));
        assert_eq!(
            by_system.contains("Full Disk Access"),
            cfg!(target_os = "macos"),
            "{by_system}"
        );
    }

    #[test]
    fn a_pattern_stands_for_the_folder_it_is_matched_in() {
        let scanner = ScannerConfig {
            root_paths: vec![PathBuf::from("/disk/build")],
            target_only_roots: vec![
                PathBuf::from("/disk/build"),
                PathBuf::from("/disk/tmp/claude-*"),
                PathBuf::from("/disk/*/target"),
            ],
            ..ScannerConfig::default()
        };
        assert_eq!(
            configured_folders(&scanner),
            BTreeSet::from([
                PathBuf::from("/disk"),
                PathBuf::from("/disk/build"),
                PathBuf::from("/disk/tmp"),
            ])
        );
    }
}
