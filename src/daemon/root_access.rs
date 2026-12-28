//! Whether the system lets the daemon read the folders it is configured to clean.
//!
//! A folder that cannot be listed looks like an empty one to every scan. macOS
//! refuses an external disk even to a root service without Full Disk Access;
//! on Linux a service account without rights or a restrictive systemd unit
//! does the same. On one Mac sbh called a full disk "nothing to reclaim" for 26
//! days that way (bd-2ehh). This check lists the folders off the monitor thread
//! and keeps what the system refused.
//!
//! A read can also never come back: macOS holds it while a permission question
//! is open on the screen, and a dead network mount holds it for good. A scan
//! that enters the folder hangs the same way and takes every other folder with
//! it (bd-ntbv), so that is reported too and the daemon works without the
//! folder until it answers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::core::config::ScannerConfig;
use crate::daemon::self_monitor::UnreadableRoot;
use crate::monitor::fs_stats::background::BoundedObserver;

/// Time between two reads of one folder.
const RECHECK_INTERVAL: Duration = Duration::from_mins(5);
/// The same while the scan thread is stuck: one of the folders may be why.
const HURRIED_RECHECK_INTERVAL: Duration = Duration::from_secs(10);
/// An answer that took longer to arrive says nothing about now.
const MAX_AGE: Duration = Duration::from_mins(10);
/// A read that has not come back after this long is reported. A busy disk
/// takes seconds, on a bad day a minute or two.
const NO_ANSWER_AFTER: Duration = Duration::from_mins(5);
/// A folder that gives no answer keeps one for as long, so sixteen can be known
/// at a time; the last slot is the observer's reserve. Idle ones cost nothing.
const WORKERS: usize = 17;
/// One silent folder can catch five: the scanner, the executor and one helper
/// each for quarantine, target folders and ballast.
const MAX_LOST_WORKERS: usize = 16;
/// Folders checked at most; further ones count as unknown.
const MAX_FOLDERS: usize = 256;

/// A folder whose answer changed since the last poll.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum AccessChange {
    Unreadable(UnreadableRoot),
    Readable(PathBuf),
}

struct Unreadable {
    root: UnreadableRoot,
    /// The system said no. Otherwise it has not answered at all.
    refused: bool,
    announced: bool,
}

/// The daemon's knowledge of which configured folders it cannot read.
pub(super) struct RootAccess {
    observer: BoundedObserver<PathBuf, Option<UnreadableRoot>>,
    recheck: Duration,
    no_answer_after: Duration,
    unreadable: BTreeMap<PathBuf, Unreadable>,
}

impl RootAccess {
    pub(super) fn new() -> Self {
        Self::reading_with(list, RECHECK_INTERVAL, NO_ANSWER_AFTER)
    }

    pub(super) fn reading_with(
        read: impl Fn(&Path) -> Result<Option<UnreadableRoot>, String> + Send + Sync + 'static,
        recheck: Duration,
        no_answer_after: Duration,
    ) -> Self {
        Self {
            observer: BoundedObserver::new(
                Arc::new(move |folder: &PathBuf| read(folder)),
                recheck,
                MAX_AGE,
                WORKERS,
                MAX_FOLDERS,
            ),
            recheck,
            no_answer_after,
            unreadable: BTreeMap::new(),
        }
    }

    /// Ask for each folder that is due and take the answers that are ready.
    /// Never waits. Until [`NO_ANSWER_AFTER`], no answer changes nothing: a
    /// slow disk is neither refused nor allowed.
    pub(super) fn poll(&mut self, folders: &BTreeSet<PathBuf>) -> Vec<AccessChange> {
        self.unreadable.retain(|folder, _| folders.contains(folder));
        let mut changes = Vec::new();
        for folder in folders {
            let answer = self.observer.observe(folder, false);
            let hangs = self
                .observer
                .pending_since(folder)
                .is_some_and(|asked| asked.elapsed() >= self.no_answer_after);
            let (problem, refused) = match answer {
                // Also when an earlier answer is not too old yet.
                _ if hangs => (Some(no_answer(folder)), false),
                Ok(answer) => (answer.value, true),
                Err(_) => continue,
            };
            if let Some(root) = problem {
                if self
                    .unreadable
                    .get(folder)
                    .is_none_or(|known| known.root != root)
                {
                    self.unreadable.insert(
                        folder.clone(),
                        Unreadable {
                            root: root.clone(),
                            refused,
                            announced: false,
                        },
                    );
                    changes.push(AccessChange::Unreadable(root));
                }
            } else if self.unreadable.remove(folder).is_some() {
                changes.push(AccessChange::Readable(folder.clone()));
            }
        }
        changes
    }

    /// Whether the system refused this configured folder at the last answer.
    /// One that gives no answer is not refused; see [`Self::silent`].
    pub(super) fn refuses(&self, folder: &Path) -> bool {
        self.unreadable
            .get(folder)
            .is_some_and(|known| known.refused)
    }

    /// The folders that give no answer. A thread that enters one does not come
    /// back, so nothing may be sent there until it answers.
    pub(super) fn silent(&self) -> BTreeSet<PathBuf> {
        self.unreadable
            .iter()
            .filter(|(_, known)| !known.refused)
            .map(|(folder, _)| folder.clone())
            .collect()
    }

    /// Read the folders more often while the scan thread is stuck, so the
    /// folder that holds it is known [`NO_ANSWER_AFTER`] later and not up to
    /// one more [`RECHECK_INTERVAL`].
    pub(super) fn hurry(&self, scanner_is_stuck: bool) {
        self.observer.set_refresh_after(if scanner_is_stuck {
            HURRIED_RECHECK_INTERVAL.min(self.recheck)
        } else {
            self.recheck
        });
    }

    /// The folders the daemon cannot read, in path order.
    pub(super) fn records(&self) -> Vec<UnreadableRoot> {
        self.unreadable
            .values()
            .map(|known| known.root.clone())
            .collect()
    }

    /// Offer each folder nobody was notified of yet; `notify` says whether
    /// the notice was accepted. A rejected one is offered again.
    pub(super) fn announce(&mut self, mut notify: impl FnMut(&UnreadableRoot) -> bool) {
        for known in self.unreadable.values_mut() {
            if !known.announced {
                known.announced = notify(&known.root);
            }
        }
    }

    /// New notification channels have not heard of the folders known so far.
    pub(super) fn rearm_notifications(&mut self) {
        for known in self.unreadable.values_mut() {
            known.announced = false;
        }
    }
}

/// The folders the configuration file names. The daemon works with this list
/// less the folders that give no answer.
#[derive(Debug, Clone)]
pub(super) struct ConfiguredFolders {
    root_paths: Vec<PathBuf>,
    target_only_roots: Vec<PathBuf>,
}

impl ConfiguredFolders {
    pub(super) fn of(scanner: &ScannerConfig) -> Self {
        Self {
            root_paths: scanner.root_paths.clone(),
            target_only_roots: scanner.target_only_roots.clone(),
        }
    }

    /// Every folder a scan or the target-only pass has to list first.
    pub(super) fn all(&self) -> BTreeSet<PathBuf> {
        self.root_paths
            .iter()
            .cloned()
            .chain(
                self.target_only_roots
                    .iter()
                    .map(|pattern| literal_prefix(pattern)),
            )
            .collect()
    }

    /// Make this the list `scanner` works with, less the `silent` folders.
    pub(super) fn put_into(&self, scanner: &mut ScannerConfig, silent: &BTreeSet<PathBuf>) {
        scanner.root_paths.clone_from(&self.root_paths);
        scanner.root_paths.retain(|root| !silent.contains(root));
        scanner
            .target_only_roots
            .clone_from(&self.target_only_roots);
        scanner
            .target_only_roots
            .retain(|pattern| !silent.contains(&literal_prefix(pattern)));
    }
}

/// Threads that hang in a folder which gives no answer and have been replaced.
/// Only the folder's answer ends such a thread, so their number is limited.
#[derive(Default)]
pub(super) struct LostWorkers {
    running: Vec<Box<dyn Fn() -> bool + Send>>,
}

impl LostWorkers {
    /// Take `worker` off its owner's hands, or give it back when there are too
    /// many already: its owner then waits for it.
    pub(super) fn give_up<T: Send + 'static>(
        &mut self,
        name: &str,
        worker: JoinHandle<T>,
    ) -> Result<(), JoinHandle<T>> {
        self.running.retain(|running| running());
        if self.running.len() >= MAX_LOST_WORKERS {
            eprintln!(
                "[SBH-DAEMON] {name} thread hangs and is not replaced: {MAX_LOST_WORKERS} \
                 others hang already"
            );
            return Err(worker);
        }
        eprintln!("[SBH-DAEMON] {name} thread hangs; replaced");
        self.running.push(Box::new(move || !worker.is_finished()));
        Ok(())
    }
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

/// The text stays the same for as long as the read hangs, so it is said once.
fn no_answer(folder: &Path) -> UnreadableRoot {
    let next = if cfg!(target_os = "macos") {
        "look at the Mac's screen: macOS may be waiting for an answer to a permission question. \
         Otherwise check that the folder's disk or server still responds"
    } else {
        "check that the folder's disk or server still responds"
    };
    UnreadableRoot {
        path: folder.to_string_lossy().into_owned(),
        error: format!("no answer after {} minutes", NO_ANSWER_AFTER.as_secs() / 60),
        next: next.to_string(),
    }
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
        let mut access = RootAccess::reading_with(
            move |folder| {
                let refused = folder == Path::new("/disk/build") && !answer.load(Ordering::Acquire);
                Ok(refused.then(|| refusal("/disk/build")))
            },
            Duration::ZERO,
            NO_ANSWER_AFTER,
        );
        let folders = BTreeSet::from([PathBuf::from("/disk/build"), PathBuf::from("/tmp")]);

        assert_eq!(
            next_changes(&mut access, &folders),
            [AccessChange::Unreadable(refusal("/disk/build"))]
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
        let mut access = RootAccess::reading_with(
            move |_| {
                if answer.load(Ordering::Acquire) {
                    Err("Too many open files".to_string())
                } else {
                    Ok(Some(refusal("/disk/build")))
                }
            },
            Duration::ZERO,
            NO_ANSWER_AFTER,
        );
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

    /// macOS kept both threads that read folders in `open` while a permission
    /// question stood unanswered on the screen (mac-mini-max, 2026-12-27).
    #[test]
    fn a_read_that_never_comes_back_is_reported_until_it_does() {
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let gate = std::sync::Mutex::new(gate);
        let mut access = RootAccess::reading_with(
            move |folder| {
                if folder == Path::new("/disk/build") {
                    // Fails once `release` is dropped: every later read is quick.
                    let _ = gate.lock().unwrap().recv();
                }
                Ok(None)
            },
            Duration::ZERO,
            Duration::from_millis(50),
        );
        // The first read still comes back, and its answer stays valid for
        // minutes. It must not hide that the second one hangs.
        release.send(()).unwrap();
        let folders = BTreeSet::from([PathBuf::from("/disk/build"), PathBuf::from("/tmp")]);

        let asked = Instant::now();
        let hangs = no_answer(Path::new("/disk/build"));
        assert_eq!(
            next_changes(&mut access, &folders),
            [AccessChange::Unreadable(hangs.clone())]
        );
        assert!(asked.elapsed() >= Duration::from_millis(50));
        assert_eq!(access.records(), [hangs]);
        // Not a refusal: nothing is sent there until it answers.
        assert!(!access.refuses(Path::new("/disk/build")));
        assert_eq!(
            access.silent(),
            BTreeSet::from([PathBuf::from("/disk/build")])
        );
        for _ in 0..50 {
            assert!(access.poll(&folders).is_empty(), "said once");
            std::thread::sleep(Duration::from_millis(1));
        }

        drop(release);
        assert_eq!(
            next_changes(&mut access, &folders),
            [AccessChange::Readable(PathBuf::from("/disk/build"))]
        );
        assert!(access.records().is_empty() && access.silent().is_empty());
    }

    #[test]
    fn threads_that_hang_are_replaced_only_up_to_a_limit() {
        let mut lost = LostWorkers::default();
        let mut folders = Vec::new();
        let mut hang = || {
            let (answer, silence) = std::sync::mpsc::channel::<()>();
            folders.push(answer);
            std::thread::spawn(move || {
                let _ = silence.recv();
            })
        };
        for _ in 0..MAX_LOST_WORKERS {
            assert!(lost.give_up("test", hang()).is_ok());
        }
        let mut waiting = lost.give_up("test", hang()).unwrap_err();
        // One of them comes back.
        drop(folders.remove(0));
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Err(still) = lost.give_up("test", waiting) {
            assert!(Instant::now() < deadline, "no room was made");
            waiting = still;
            std::thread::sleep(Duration::from_millis(1));
        }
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
        let configured = ConfiguredFolders::of(&scanner);
        assert_eq!(
            configured.all(),
            BTreeSet::from([
                PathBuf::from("/disk"),
                PathBuf::from("/disk/build"),
                PathBuf::from("/disk/tmp"),
            ])
        );

        // A silent folder leaves both lists, and comes back in its old place.
        let mut in_use = scanner.clone();
        for (silent, roots, targets) in [
            (
                "/disk/build",
                vec![],
                vec!["/disk/tmp/claude-*", "/disk/*/target"],
            ),
            (
                "/disk/tmp",
                vec!["/disk/build"],
                vec!["/disk/build", "/disk/*/target"],
            ),
        ] {
            configured.put_into(&mut in_use, &BTreeSet::from([PathBuf::from(silent)]));
            let expected = |paths: Vec<&str>| paths.into_iter().map(PathBuf::from).collect();
            let (roots, targets): (Vec<PathBuf>, Vec<PathBuf>) =
                (expected(roots), expected(targets));
            assert_eq!(in_use.root_paths, roots, "{silent}");
            assert_eq!(in_use.target_only_roots, targets, "{silent}");
        }
        configured.put_into(&mut in_use, &BTreeSet::new());
        assert_eq!(in_use.root_paths, scanner.root_paths);
        assert_eq!(in_use.target_only_roots, scanner.target_only_roots);
    }
}
