//! Parallel directory walker with cross-device, symlink, and protection safety.
//!
//! The walker is the "eyes" of the scanner: it discovers candidate files and
//! directories for cleanup, collects structural markers for the scoring engine,
//! and integrates with the protection system to skip `.sbh-protect`ed subtrees.

#![allow(missing_docs)]
#![allow(clippy::cast_possible_truncation)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel as channel;

use crate::core::errors::{Result, SbhError};
use crate::core::paths::resolve_path_in_use;
use crate::daemon::coverage::{ask, ask_in_time, names_silent_disk, silent_mounts_apart_from};
use crate::platform::pal::Platform;
use crate::scanner::patterns::{
    ArtifactClassification, ArtifactPatternRegistry, OpaqueTreeClassification, OpaqueTreeContext,
    OpaqueTreeDisposition, StructuralSignals, classify_opaque_tree, classify_opaque_tree_at,
    classify_swiftpm_tree, within_protected_swiftpm_store,
};
use crate::scanner::protection::ProtectionRegistry;
use crate::scanner::scoring::{ActiveReferenceSummary, holds_next_sources};

mod build_scopes;
use build_scopes::BuildDirectoryScopes;
mod code_sign_clones;
use code_sign_clones::AppInstance;
mod dispatch_cursor;
use dispatch_cursor::DispatchContext;
mod exclusions;
pub use dispatch_cursor::{
    MAX_DISPATCH_CURSOR_BYTES, MAX_DISPATCH_CURSOR_PATH_BYTES, MAX_DISPATCH_CURSOR_ROWS,
    WalkDispatchCursor, WalkDispatchPosition,
};
pub(crate) use exclusions::other_disks_below;
pub use exclusions::other_disks_to_skip;
use exclusions::{ExclusionRelation, WalkExclusions};
mod gaps;
pub(crate) use gaps::{Below, WalkGaps};
mod read_ahead;

/// Release this thread's retained directory read-ahead outside `roots`.
/// Only speculative enumeration is lost; a later walk reads those names again.
pub fn release_read_ahead_outside(roots: &[PathBuf]) {
    read_ahead::shared().lock().release_outside(roots);
}
use read_ahead::{
    ChildProgress, DirectoryRead, DispatchPermit, DispatchReceipt, ReadAhead, ReadReservation,
};
#[cfg(all(test, unix))]
mod read_ahead_tests;
mod work_queue;
pub use work_queue::MAX_ACTIVE_BTRFS_DIRECTORIES;
use work_queue::{WalkFilesystem, WorkQueue};

pub const DEFAULT_ACTIVE_REFERENCE_CACHE_TTL_SECS: u64 = 30;
pub const DEFAULT_ACTIVE_REFERENCE_MIN_SIZE_BYTES: u64 = 100 * 1024 * 1024;

/// Most entries buffered in the worker → collector result channel.
///
/// The channel holds `RESULT_CHANNEL_CAP / WALK_BATCH_ENTRIES` batches. A
/// worker facing a full channel waits, re-checking cancellation every
/// `SEND_TIMEOUT`.
pub const RESULT_CHANNEL_CAP: usize = 10_000;

/// Most entries a worker sends the collector in one message. One message
/// per entry made the collector's receive spin and yield once per
/// directory, most of a busy Mac daemon's scan CPU (bd-vf9z).
pub const WALK_BATCH_ENTRIES: usize = 64;

/// How long a worker waits for work before re-checking the shutdown flag.
pub const WORK_RECV_TIMEOUT: Duration = Duration::from_millis(50);

/// How long a worker waits on a full work or result channel before checking
/// whether the walk was cancelled; it keeps sending until it is.
pub const SEND_TIMEOUT: Duration = Duration::from_millis(100);
pub const MACOS_USER_SCOPE_ACTIVE_REFERENCE_WARNING: &str =
    "fd check incomplete: other-user processes not visible";

/// Walker configuration derived from `ScannerConfig`.
#[derive(Debug, Clone)]
pub struct WalkerConfig {
    pub root_paths: Vec<PathBuf>,
    pub max_depth: usize,
    pub follow_symlinks: bool,
    pub cross_devices: bool,
    pub parallelism: usize,
    pub excluded_paths: HashSet<PathBuf>,
    pub opaque_pruning: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveReferenceScanConfig {
    pub cache_ttl: Duration,
    pub min_candidate_size_bytes: u64,
}

impl ActiveReferenceScanConfig {
    #[must_use]
    pub fn new(cache_ttl: Duration, min_candidate_size_bytes: u64) -> Self {
        Self {
            cache_ttl,
            min_candidate_size_bytes,
        }
    }

    #[must_use]
    pub fn should_probe(self, candidate_size_bytes: u64) -> bool {
        self.min_candidate_size_bytes == 0 || candidate_size_bytes >= self.min_candidate_size_bytes
    }

    /// Whether a candidate gets the in-use probe. Caches are probed at any
    /// size: a build reads its cargo home and package caches without holding
    /// them open, and in a real-build proof a fresh 15 MB default `~/.cargo`
    /// under a running build was approved for deletion because only
    /// candidates over the size floor were probed (2026-10-14).
    #[must_use]
    pub fn should_probe_candidate(
        self,
        candidate_size_bytes: u64,
        category: crate::scanner::patterns::ArtifactCategory,
    ) -> bool {
        use crate::scanner::patterns::ArtifactCategory;
        matches!(
            category,
            ArtifactCategory::CacheDir | ArtifactCategory::GoCache
        ) || self.should_probe(candidate_size_bytes)
    }
}

impl Default for ActiveReferenceScanConfig {
    fn default() -> Self {
        Self {
            cache_ttl: Duration::from_secs(DEFAULT_ACTIVE_REFERENCE_CACHE_TTL_SECS),
            min_candidate_size_bytes: DEFAULT_ACTIVE_REFERENCE_MIN_SIZE_BYTES,
        }
    }
}

/// Metadata collected for each filesystem entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryMetadata {
    /// Allocated on-disk size (`st_blocks * 512` on Unix), not the apparent
    /// length: sparse files count only the blocks they actually consume.
    pub size_bytes: u64,
    /// Estimated content size for directories: sum of immediate children's file
    /// sizes observed during iteration. A single-file candidate with other
    /// hard links carries zero reclaimable content bytes.
    /// This is a lower bound (capped at `MAX_ENTRIES_PER_DIR` children, does not
    /// recurse into subdirectories), but far more useful for scoring than the
    /// inode entry size (~4096) that `size_bytes` returns for directories.
    pub content_size_bytes: u64,
    pub modified: SystemTime,
    pub created: Option<SystemTime>,
    /// Newest modification time observed anywhere inside a directory tree by
    /// the opaque-tree probe (bounded by its entry budget). `None` when the
    /// tree was not probed; then [`WalkEntry::effective_age_timestamp`] runs
    /// the bounded idle probe on demand for regenerable-tree categories.
    pub tree_last_modified: Option<SystemTime>,
    pub is_dir: bool,
    pub inode: u64,
    pub device_id: u64,
    pub kind: FsEntryKind,
    pub permissions: u32,
}

/// Filesystem object kind used with device/inode identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Stable filesystem identity for a single observed directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FsIdentity {
    pub device_id: u64,
    pub inode: u64,
    pub kind: FsEntryKind,
}

impl EntryMetadata {
    /// Return the timestamp to use for age-based scoring.
    ///
    /// For **directories**, returns the newest of the directory's own `mtime`,
    /// its birth time, and the newest modification time observed inside the
    /// tree (`tree_last_modified`, when a probe ran). Age therefore means
    /// "time since anything in this tree changed". Birth time alone is *not*
    /// used: a warm build cache created days ago and rebuilt into ever since
    /// reported an age of days and was reclaimed while it was busiest (v0.5.1
    /// regression on rch pool dirs); a directory's own `mtime` misses writes
    /// deeper than its direct children.
    ///
    /// For **files**, always returns `modified` (content change is what matters).
    pub fn effective_age_timestamp(&self) -> SystemTime {
        if self.is_dir {
            [self.created, self.tree_last_modified]
                .into_iter()
                .flatten()
                .fold(self.modified, SystemTime::max)
        } else {
            self.modified
        }
    }

    #[must_use]
    pub fn identity(&self) -> FsIdentity {
        FsIdentity {
            device_id: self.device_id,
            inode: self.inode,
            kind: self.kind,
        }
    }
}

/// A single entry discovered during a walk.
#[derive(Debug, Clone)]
pub struct WalkEntry {
    pub path: PathBuf,
    pub metadata: EntryMetadata,
    pub depth: usize,
    pub structural_signals: StructuralSignals,
    pub is_open: bool,
    pub opaque_tree: Option<OpaqueTreeClassification>,
}

/// Scheduling acknowledgements travel with output until the consumer actually
/// receives it. A queued/sent-but-unconsumed result cannot advance priority.
#[derive(Debug)]
struct WalkResult {
    entry: Option<WalkEntry>,
    progress: Vec<ChildProgress>,
    observed: Option<Arc<AtomicBool>>,
}

impl WalkResult {
    fn plain(entry: WalkEntry) -> Self {
        Self {
            entry: Some(entry),
            progress: Vec::new(),
            observed: None,
        }
    }

    fn receive(mut self) -> WalkEntry {
        for progress in &self.progress {
            progress.observed();
        }
        if let Some(observed) = &self.observed {
            observed.store(true, Ordering::Relaxed);
        }
        self.entry
            .take()
            .expect("a result is consumed exactly once")
    }

    fn unfinished(mut self) -> PathBuf {
        for progress in &self.progress {
            progress.unfinished();
        }
        self.entry
            .take()
            .expect("a result is consumed exactly once")
            .path
    }
}

impl Drop for WalkResult {
    fn drop(&mut self) {
        if self.entry.is_some() {
            for progress in &self.progress {
                progress.unfinished();
            }
        }
    }
}

/// Item in the internal work queue.
#[derive(Debug)]
struct WorkItem {
    path: PathBuf,
    depth: usize,
    /// In or below a folder of [`DirectoryWalker::with_whole_folders`].
    whole: bool,
    root_device_id: u64,
    // A wide listing can enqueue a whole window of ordinary directories.
    // Keep the classification payload only for children with a verdict,
    // including while they wait for device admission or a parent turn.
    opaque_tree: Option<Box<OpaqueTreeClassification>>,
    filesystem: WalkFilesystem,
    /// Roots, opaque candidates, and crossed mounts retain their observed
    /// identity while waiting. Admission refuses a changed object.
    expected_metadata: Option<Box<fs::Metadata>>,
    dispatch: Option<Box<DispatchFrame>>,
    completion: TaskCompletion,
}

/// A canceled page changes traversal priority, never coverage evidence. The
/// parent task is absent while this frame itself is queued as that parent,
/// so the ownership chain cannot contain a cycle.
#[derive(Debug)]
struct DispatchFrame {
    path: PathBuf,
    parent: Option<WorkItem>,
    read: Option<DirectoryRead>,
    remaining: usize,
    next_child: usize,
    emitted: bool,
    finished: bool,
    permit: DispatchPermit,
    gaps: Arc<parking_lot::Mutex<WalkGaps>>,
}

impl DispatchFrame {
    fn child_handled(&mut self) {
        let read = self.read.as_ref().expect("a waiting parent owns its page");
        advance_dispatch(
            &mut self.next_child,
            read.children.len(),
            &mut self.remaining,
        );
    }

    fn resume(mut self: Box<Self>) -> WorkItem {
        let mut parent = self.parent.take().expect("a child retains its parent task");
        parent.dispatch = Some(self);
        parent
    }
}

impl Drop for DispatchFrame {
    fn drop(&mut self) {
        if !self.finished {
            // The page was read to its end before this frame existed. A
            // resumed walk may still owe the collector the folder's verdict.
            let below = if self.emitted {
                Below::Separate
            } else {
                Below::Unknown
            };
            self.gaps.lock().leave_unfinished(&self.path, below);
        }
        if let Some(read) = self.read.take() {
            read.dispatch_interrupted.store(true, Ordering::Relaxed);
            self.permit.retain(&self.path, read);
        }
    }
}

/// Kept outside `process_directory` so every early return, cancellation and
/// unwind either handles a child or returns its parent page for a later walk.
#[derive(Debug, Default)]
struct TaskCompletion {
    parent: Option<Box<DispatchFrame>>,
    receipt: Option<DispatchReceipt>,
    /// Ancestor pages can yield their bounded frame/name allowance while
    /// genuine descendant receipts still advance their scheduling priority.
    detached_receipts: Vec<DispatchReceipt>,
    flush: bool,
    interrupted: bool,
    emitted: bool,
}

impl TaskCompletion {
    fn progress(&self) -> Vec<ChildProgress> {
        let mut progress = Vec::new();
        let mut completion = Some(self);
        while let Some(current) = completion {
            progress.extend(
                current
                    .detached_receipts
                    .iter()
                    .filter_map(|receipt| receipt.0.clone()),
            );
            if let Some(receipt) = &current.receipt
                && let Some(child) = &receipt.0
            {
                progress.push(child.clone());
            }
            let Some(parent) = &current.parent else {
                break;
            };
            let read = parent
                .read
                .as_ref()
                .expect("a waiting parent owns its page");
            progress.push(ChildProgress::new(read, parent.next_child));
            completion = parent.parent.as_ref().map(|item| &item.completion);
        }
        progress
    }

    fn defer_to(&mut self, item: &mut WorkItem) {
        item.completion = std::mem::take(self);
    }

    fn release_ancestor_continuations(&mut self) {
        if self.parent.is_none() {
            return;
        }
        let progress = self.progress();
        // Transfer receipt ownership without recording a skip or a result.
        // Ancestor frame drops retain their speculative pages, record every
        // abandoned continuation as unfinished, and release their permits.
        if let Some(receipt) = self.receipt.take() {
            receipt.handled();
        }
        for receipt in self.detached_receipts.drain(..) {
            receipt.handled();
        }
        self.detached_receipts = progress
            .into_iter()
            .map(|progress| DispatchReceipt(Some(progress)))
            .collect();
        drop(self.parent.take());
        self.flush = true;
    }

    fn handled(mut self, work: &WorkQueue, cancel: &AtomicBool) {
        if !self.emitted {
            for progress in self.progress() {
                progress.skipped();
            }
        }
        if let Some(mut parent) = self.parent.take() {
            parent.child_handled();
            if !cancel.load(Ordering::Relaxed) {
                work.enqueue(parent.resume());
            }
        }
        if let Some(receipt) = self.receipt.take() {
            receipt.handled();
        }
        for receipt in self.detached_receipts.drain(..) {
            receipt.handled();
        }
    }
}

fn advance_dispatch(next_child: &mut usize, children: usize, remaining: &mut usize) {
    debug_assert!(*remaining > 0 && children > 0);
    *next_child = (*next_child + 1) % children;
    *remaining -= 1;
}

/// Entries of a running walk, one at a time.
///
/// The workers send them in batches of up to [`WALK_BATCH_ENTRIES`]; the
/// stream ends when every worker has finished or been cancelled. Dropping
/// the stream cancels the walk.
#[derive(Debug)]
pub struct WalkStream {
    rx: channel::Receiver<Vec<WalkResult>>,
    pending: std::vec::IntoIter<WalkResult>,
    /// The walk's work queue: what is still in it was never listed.
    work: Option<Arc<WorkQueue>>,
    /// What the workers left unseen or skipped (see [`ResultBatch`]).
    gaps: Arc<parking_lot::Mutex<WalkGaps>>,
    /// The walk's cancel flag (the walker's [`DirectoryWalker::cancel_token`]).
    cancel: Arc<AtomicBool>,
}

impl WalkStream {
    fn new(
        rx: channel::Receiver<Vec<WalkResult>>,
        work: Option<Arc<WorkQueue>>,
        gaps: Arc<parking_lot::Mutex<WalkGaps>>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self {
            rx,
            pending: Vec::new().into_iter(),
            work,
            gaps,
            cancel,
        }
    }

    /// A stream of entries already in hand, such as a catalog scan's units.
    #[must_use]
    pub fn from_entries(entries: Vec<WalkEntry>) -> Self {
        let (tx, rx) = channel::bounded(1);
        // Room for exactly this batch, and the receiver is alive.
        let _ = tx.send(entries.into_iter().map(WalkResult::plain).collect());
        Self::new(rx, None, Arc::default(), Arc::default())
    }

    /// For a consumer that stopped early and set the walker's cancel flag:
    /// the paths whose subtrees it has not seen. Each returned path and every
    /// directory above it is unfinished, so a directory listed before the
    /// stop is complete only if nothing returned lies at or below it. They
    /// are the entries still in this stream, the parents of directories still
    /// queued, directories a worker was listing or dispatching when it
    /// stopped, entries it had not sent, and directories longer than one
    /// processing window. Waits up to `wait` for the workers to stop, and is
    /// `None` if they have not: until then the answer is not final.
    pub fn unfinished_after_cancel(self, wait: Duration) -> Option<Vec<PathBuf>> {
        self.gaps_after_cancel(wait)
            .map(|gaps| gaps.unfinished_paths())
    }

    /// [`Self::unfinished_after_cancel`] with what each place leaves open
    /// about the folders below it, and the places the walk skipped on
    /// purpose. Cleanup must not infer coverage across either.
    pub(crate) fn gaps_after_cancel(mut self, wait: Duration) -> Option<WalkGaps> {
        let deadline = Instant::now() + wait;
        // The verdict of an entry nobody received may be a veto that reaches
        // into its folder.
        let mut unread: Vec<PathBuf> = self.pending.by_ref().map(WalkResult::unfinished).collect();
        loop {
            match self
                .rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                Ok(batch) => unread.extend(batch.into_iter().map(WalkResult::unfinished)),
                Err(channel::RecvTimeoutError::Disconnected) => break,
                Err(channel::RecvTimeoutError::Timeout) => return None,
            }
        }
        // Every worker has exited, so the queue and the record are final.
        // Emptying the queue drops the frames in it, and those write to the
        // record too: take the record afterwards.
        let queued = self.work.as_ref().map(|work| work.take_unfinished());
        let mut gaps = std::mem::take(&mut *self.gaps.lock());
        for (path, below) in queued.into_iter().flatten() {
            gaps.leave_unfinished(&path, below);
        }
        for path in unread {
            gaps.leave_unfinished(&path, Below::Unknown);
        }
        Some(gaps)
    }

    /// The next entry, waiting up to `timeout` for the workers to send more.
    pub fn recv_timeout(
        &mut self,
        timeout: Duration,
    ) -> std::result::Result<WalkEntry, channel::RecvTimeoutError> {
        loop {
            if let Some(entry) = self.pending.next() {
                return Ok(entry.receive());
            }
            self.pending = self.rx.recv_timeout(timeout)?.into_iter();
        }
    }
}

impl Drop for WalkStream {
    /// Nobody reads what the workers would send. Without this a consumer that
    /// went away without cancelling (a scanner thread that panicked and was
    /// respawned) left its walk listing the rest of the tree in the
    /// background, every batch lost.
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl Iterator for WalkStream {
    type Item = WalkEntry;

    fn next(&mut self) -> Option<WalkEntry> {
        loop {
            if let Some(entry) = self.pending.next() {
                return Some(entry.receive());
            }
            self.pending = self.rx.recv().ok()?.into_iter();
        }
    }
}

/// A worker's results not yet sent to the collector, and its record of what
/// the collector will not see: entries lost to a cancelled or abandoned send
/// (or still held when the worker stops), and directories the worker left
/// part-done. [`WalkStream::unfinished_after_cancel`] reports them.
struct ResultBatch<'a> {
    tx: &'a channel::Sender<Vec<WalkResult>>,
    pending: Vec<WalkResult>,
    capacity: usize,
    gaps: &'a parking_lot::Mutex<WalkGaps>,
}

impl<'a> ResultBatch<'a> {
    fn new(
        tx: &'a channel::Sender<Vec<WalkResult>>,
        capacity: usize,
        gaps: &'a parking_lot::Mutex<WalkGaps>,
    ) -> Self {
        let capacity = capacity.max(1);
        Self {
            tx,
            pending: Vec::with_capacity(capacity),
            capacity,
            gaps,
        }
    }

    /// Record that the collector will not see all of `dir`'s subtree, nor
    /// know enough about `dir` to judge anything in it: its names were not
    /// all read, or its own verdict will not arrive.
    fn mark_unfinished(&self, dir: &Path) {
        self.gaps.lock().leave_unfinished(dir, Below::Unknown);
    }

    /// Record that the walk left some folders below `dir` unvisited, after
    /// reading every name in it without a protection marker and with its
    /// verdict on the way. What it did go through stands on its own.
    fn mark_partly_walked(&self, dir: &Path) {
        self.gaps.lock().leave_unfinished(dir, Below::Separate);
    }

    /// A page that was read, but whose children were not all queued. A scan
    /// root has no verdict of its own that could still be missing.
    fn mark_undispatched(&self, dir: &Path, depth: usize) {
        if depth == 0 {
            self.mark_partly_walked(dir);
        } else {
            self.mark_unfinished(dir);
        }
    }

    fn lose(&self, batch: Vec<WalkResult>) {
        for result in batch {
            self.mark_unfinished(&result.unfinished());
        }
    }

    /// Queue `entry`, sending the batch once it is full. False when the walk
    /// was cancelled or the collector is gone.
    #[cfg(test)]
    fn push(&mut self, entry: WalkEntry, cancel: &AtomicBool) -> bool {
        self.pending.push(WalkResult::plain(entry));
        self.pending.len() < self.capacity || self.flush(cancel)
    }

    fn push_observed(
        &mut self,
        entry: WalkEntry,
        completion: &mut TaskCompletion,
        observed: Option<Arc<AtomicBool>>,
        cancel: &AtomicBool,
    ) -> bool {
        completion.emitted = true;
        self.pending.push(WalkResult {
            entry: Some(entry),
            progress: completion.progress(),
            observed,
        });
        let delivered = self.pending.len() < self.capacity || self.flush(cancel);
        completion.interrupted |= !delivered;
        delivered
    }

    /// Send the queued entries, waiting while the channel is full. False,
    /// with the entries recorded as lost, when the walk was cancelled or the
    /// collector is gone.
    fn flush(&mut self, cancel: &AtomicBool) -> bool {
        if self.pending.is_empty() {
            return true;
        }
        let mut batch = std::mem::replace(&mut self.pending, Vec::with_capacity(self.capacity));
        loop {
            match self.tx.send_timeout(batch, SEND_TIMEOUT) {
                Ok(()) => return true,
                Err(channel::SendTimeoutError::Timeout(unsent)) => {
                    if cancel.load(Ordering::Relaxed) {
                        self.lose(unsent);
                        return false;
                    }
                    batch = unsent;
                }
                Err(channel::SendTimeoutError::Disconnected(unsent)) => {
                    self.lose(unsent);
                    return false;
                }
            }
        }
    }
}

impl Drop for ResultBatch<'_> {
    /// A worker that stops on cancellation holds entries it never sent.
    fn drop(&mut self) {
        if !self.pending.is_empty() {
            let held = std::mem::take(&mut self.pending);
            self.lose(held);
        }
    }
}

pub const OPAQUE_CANDIDATE_SIZE_FLOOR: u64 = 100 * 1_048_576;

/// Entry budget for [`opaque_tree_allocated_size`].
///
/// Opaque trees are cargo targets and build caches: tens of thousands of small
/// files. This bounds a pathological tree from stalling a scan while still
/// completing for essentially every real candidate.
pub const OPAQUE_SIZE_PROBE_BUDGET: usize = 200_000;

/// Measure the allocated size of an opaque (pruned) candidate tree.
///
/// Opaque trees are deliberately not walked by the main scanner — pruning them
/// is the whole point of the classification. But a disk-pressure tool still has
/// to know how big they are. Without a real measurement every opaque candidate
/// reported exactly [`OPAQUE_CANDIDATE_SIZE_FLOOR`], because a pruned directory
/// contributes only its own inode to `content_size_bytes` and the floor then
/// dominates. The floor was intended as "assume at least this much"; in
/// practice it acted as a CEILING, so a 130 GB rch pool and a 100 MB scratch
/// dir were indistinguishable: [`factor_size`] never left its 0.70 bucket,
/// size-ranked eviction had nothing to rank on, and `--target-free` planned
/// against fictional bytes.
///
/// Counts allocated blocks (like `du`, via [`allocated_size`]) rather than
/// apparent length, so "reclaiming this frees N bytes" holds for sparse files.
/// Iterative (no recursion depth risk), never follows symlinks, stays on the
/// starting device unless `cross_devices`, honours `cancel`, and stops after
/// `budget` entries. Returns the bytes counted and whether the walk completed.
/// A partial result is still the best available LOWER BOUND. The call site
/// floors it at [`OPAQUE_CANDIDATE_SIZE_FLOOR`] only when the walk was
/// truncated (budget or cancel): a budget-truncated walk of a huge tree keeps
/// its large partial total, and a walk cut off after seeing almost nothing
/// cannot make that tree look trivial. A walk that only skipped unreadable
/// entries keeps its measured total.
///
/// Production code uses [`opaque_tree_probe`] (same walk, plus the newest
/// mtime); this size-only view is kept for the size-accounting tests.
#[cfg(test)]
fn opaque_tree_allocated_size(
    root: &Path,
    cross_devices: bool,
    root_dev: u64,
    budget: usize,
    cancel: &AtomicBool,
) -> (u64, bool) {
    let probe = opaque_tree_probe(root, cross_devices, root_dev, budget, cancel);
    (probe.allocated_bytes, probe.complete)
}

/// Result of walking an opaque candidate tree once: its allocated size and
/// the newest modification time seen, both bounded by the entry budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueTreeProbe {
    /// Allocated bytes attributable to the visited entries below the root.
    /// Inodes also linked outside the measured set contribute zero. The
    /// caller accounts for the root directory's own blocks.
    pub allocated_bytes: u64,
    /// False when the budget, a cancel, or an unreadable subtree cut the walk
    /// short: `allocated_bytes` is then a lower bound and `newest_mtime` may
    /// miss fresher files.
    pub complete: bool,
    /// True only when the entry budget or a cancel stopped the walk: the
    /// unvisited remainder may be any size. An incomplete walk that merely
    /// skipped unreadable entries is not truncated; its total is a close
    /// lower bound, not a guess.
    pub truncated: bool,
    /// Newest `mtime` among the entries visited (symlinks excluded).
    pub newest_mtime: Option<SystemTime>,
    /// Build markers from the root and its shallow layout, plus any Git
    /// marker encountered while measuring the tree.
    pub signals: StructuralSignals,
}

/// Record structural markers seen while probing an opaque tree, so a pruned
/// tree carries the same evidence a walked one would: root-level tag /
/// manifest markers, and the Rust build layout one or two levels down
/// (`debug/deps`, `debug/incremental`, ...).
fn note_opaque_signal(
    root: &Path,
    signals: &mut StructuralSignals,
    depth: usize,
    entry: &fs::DirEntry,
    is_dir: bool,
    managed_git_deadline: Instant,
) {
    let name = entry.file_name();
    let Some(name) = name.to_str() else {
        return;
    };
    if depth == 0 {
        match name {
            "CACHEDIR.TAG" => {
                if is_valid_cachedir_tag(&entry.path()) {
                    signals.has_cachedir_tag = true;
                }
            }
            "pyvenv.cfg" => signals.has_pyvenv_cfg = true,
            "Cargo.toml" => signals.has_cargo_toml = true,
            name if name.eq_ignore_ascii_case("Package.swift") => {
                signals.has_package_swift = true;
            }
            _ => {}
        }
    }
    // A checkout or linked worktree anywhere in the observed tree protects
    // its ancestor. Only positive build-layout evidence has a depth limit.
    if name.eq_ignore_ascii_case(".git")
        && !crate::scanner::deletion::managed_checkout_marker(
            root,
            &entry.path(),
            managed_git_deadline,
        )
    {
        signals.has_git = true;
    }
    if name.eq_ignore_ascii_case("HEAD")
        && let Some(dir) = entry.path().parent()
        && (dir == root || !dir.ends_with(".git"))
    {
        signals.has_git |= crate::scanner::deletion::standalone_git_database_blocks(
            root,
            dir,
            managed_git_deadline,
        )
        .unwrap_or(true);
    }
    if depth <= 2 && is_dir {
        match name {
            "incremental" => signals.has_incremental = true,
            "deps" => signals.has_deps = true,
            "build" => signals.has_build = true,
            ".fingerprint" => signals.has_fingerprint = true,
            _ => {}
        }
    }
}

/// Walk an opaque candidate tree once, measuring size and the newest `mtime`
/// in the same pass so idleness costs no extra syscalls.
///
/// The probe also collects the structural signals found anywhere under the
/// root: the evidence the walker scores an opaque root with. The scanner
/// index persists those signals so a replay does not repeat this walk.
#[cfg(test)]
pub(crate) fn opaque_tree_probe(
    root: &Path,
    cross_devices: bool,
    root_dev: u64,
    budget: usize,
    cancel: &AtomicBool,
) -> OpaqueTreeProbe {
    opaque_tree_probe_while(root, cross_devices, root_dev, budget, || {
        !cancel.load(Ordering::Relaxed)
    })
}

fn opaque_tree_probe_while(
    root: &Path,
    cross_devices: bool,
    root_dev: u64,
    budget: usize,
    mut permitted: impl FnMut() -> bool,
) -> OpaqueTreeProbe {
    let mut allocation = ReclaimableAllocation::default();
    let mut newest: Option<SystemTime> = None;
    let managed_git_deadline = crate::scanner::deletion::managed_checkout_deadline();
    let mut signals = StructuralSignals::default();
    let mut seen: usize = 0;
    let mut complete = true;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];

    while let Some((dir, depth)) = stack.pop() {
        if !permitted() {
            return OpaqueTreeProbe {
                allocated_bytes: allocation.bytes(),
                complete: false,
                truncated: true,
                newest_mtime: newest,
                signals,
            };
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            // One unreadable subtree must not abandon the whole measurement —
            // that would discard everything already counted and everything
            // still queued. Record it as incomplete and keep going, so the
            // total stays the best available lower bound.
            complete = false;
            continue;
        };
        for entry in entries {
            if !permitted() {
                return OpaqueTreeProbe {
                    allocated_bytes: allocation.bytes(),
                    complete: false,
                    truncated: true,
                    newest_mtime: newest,
                    signals,
                };
            }
            // An iteration error means entries we never saw at all, so the
            // total is a lower bound rather than the tree's true size.
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            seen += 1;
            if seen > budget {
                return OpaqueTreeProbe {
                    allocated_bytes: allocation.bytes(),
                    complete: false,
                    truncated: true,
                    newest_mtime: newest,
                    signals,
                };
            }
            // `DirEntry::metadata` does not traverse symlinks, so a link is
            // sized as the link itself: no double-counting, no escaping the
            // tree via a symlink to somewhere large.
            let meta = match entry.metadata() {
                Ok(meta) => meta,
                Err(err) => {
                    // A file disappearing mid-walk is routine while a build is
                    // writing and does NOT make the total untrustworthy — its
                    // blocks are genuinely gone. Anything else (permissions,
                    // EIO) is a real gap we failed to measure.
                    if err.kind() != ErrorKind::NotFound {
                        complete = false;
                    }
                    continue;
                }
            };
            if !cross_devices && device_id(&meta) != root_dev {
                continue;
            }
            if !meta.file_type().is_symlink()
                && let Ok(modified) = meta.modified()
            {
                newest = Some(newest.map_or(modified, |seen_newest| seen_newest.max(modified)));
            }
            note_opaque_signal(
                root,
                &mut signals,
                depth,
                &entry,
                meta.is_dir(),
                managed_git_deadline,
            );
            allocation.observe(&meta);
            if meta.is_dir() {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    OpaqueTreeProbe {
        allocated_bytes: allocation.bytes(),
        complete,
        truncated: false,
        newest_mtime: newest,
        signals,
    }
}

/// Renew a directory nomination with observed reclaimable blocks and source
/// markers. Callers apply the returned newest mtime using their age policy.
pub fn measure_directory_nomination(
    input: &mut crate::scanner::scoring::CandidateInput,
    metadata: &EntryMetadata,
    cross_devices: bool,
    cancel: &AtomicBool,
) -> OpaqueTreeProbe {
    measure_directory_nomination_while(input, metadata, cross_devices, || {
        !cancel.load(Ordering::Relaxed)
    })
}

/// Apply the scanner's live work allowance during the recursive measurement.
/// An interrupted probe returns the same lower bound as a cancelled CLI probe.
pub(crate) fn measure_directory_nomination_while(
    input: &mut crate::scanner::scoring::CandidateInput,
    metadata: &EntryMetadata,
    cross_devices: bool,
    permitted: impl FnMut() -> bool,
) -> OpaqueTreeProbe {
    let probe = opaque_tree_probe_while(
        &input.path,
        cross_devices,
        metadata.device_id,
        OPAQUE_SIZE_PROBE_BUDGET,
        permitted,
    );
    input.size_bytes = metadata.size_bytes.saturating_add(probe.allocated_bytes);
    input.signals.has_git |= probe.signals.has_git;
    input.signals.has_cargo_toml |= probe.signals.has_cargo_toml;
    input.signals.has_package_swift |= probe.signals.has_package_swift;
    input.signals.has_pyvenv_cfg |= probe.signals.has_pyvenv_cfg;
    // A completed Cargo unit establishes the layout, not the last write
    // anywhere in its profile. Preserve unknown activity as age zero when
    // measurement runs out of evidence; later rescoring may only lower age.
    if input.classification.requires_complete_tree_activity() && !probe.complete {
        input.age = Duration::ZERO;
    }
    probe
}

/// Entry budget for [`tree_newest_mtime`]: enough to see the freshest files of
/// a real build tree without turning every scored directory into a full walk.
pub const TREE_IDLE_PROBE_MAX_ENTRIES: usize = 4096;
/// Depth budget for [`tree_newest_mtime`] (`target/debug/deps/x.rlib` is 3).
pub const TREE_IDLE_PROBE_MAX_DEPTH: usize = 3;

/// Bounded breadth-first sample of a directory tree's newest `mtime`.
///
/// Visits at most `max_entries` entries down to `max_depth` levels below the
/// root and reports the newest modification time seen (symlinks are not
/// followed and not counted). This is what makes "age" mean *idleness* for a
/// build cache: `target/` keeps an old `mtime` while a compiler writes to
/// `target/debug/deps/`, and its birth time is older still. A truncated probe
/// still returns the newest time it saw, which is a lower bound on activity:
/// a fresh file among the sampled entries proves the tree is live; an idle
/// verdict on a truncated sample is only as strong as the sample.
#[must_use]
pub fn tree_newest_mtime(root: &Path, max_entries: usize, max_depth: usize) -> OpaqueTreeProbe {
    sample_tree_activity(root, max_entries, max_depth, |_, _, _| true)
}

/// Renew an indexed opaque candidate's build markers with the same bounded
/// breadth-first pass that measures its idleness. Evidence from descendants
/// on another device cannot qualify a same-filesystem reclaim request.
pub(crate) fn replay_opaque_tree_probe(
    root: &Path,
    root_meta: &fs::Metadata,
    cross_devices: bool,
) -> OpaqueTreeProbe {
    marked_tree_probe(
        root,
        root_meta,
        cross_devices,
        TREE_IDLE_PROBE_MAX_ENTRIES,
        // The same entry budget bounds I/O, while a small, deeply nested
        // cache can contribute the blocks at the bottom of its tree.
        usize::MAX,
    )
}

/// Whether a look through `root` finds less than `bytes` that deleting it frees
/// (bd-psam).
///
/// An ordinary folder shows that much among its first entries. The long look is
/// for one of hard links into a package manager's cache, which free nothing. It
/// ends after ten seconds, and what it has not found by then does not count.
pub(crate) fn frees_less_than(root: &Path, root_meta: &fs::Metadata, bytes: u64) -> bool {
    let first = replay_opaque_tree_probe(root, root_meta, false);
    if first.complete || first.allocated_bytes >= bytes {
        return first.allocated_bytes < bytes;
    }
    let started = Instant::now();
    let device = device_id(root_meta);
    let long = opaque_tree_probe_while(root, false, device, OPAQUE_SIZE_PROBE_BUDGET, || {
        started.elapsed() < Duration::from_secs(10)
    });
    long.allocated_bytes < bytes
}

/// [`tree_newest_mtime`] that also reports the markers the sample passed.
pub(crate) fn marked_tree_probe(
    root: &Path,
    root_meta: &fs::Metadata,
    cross_devices: bool,
    max_entries: usize,
    max_depth: usize,
) -> OpaqueTreeProbe {
    let root_device = device_id(root_meta);
    let managed_git_deadline = crate::scanner::deletion::managed_checkout_deadline();
    let mut signals = StructuralSignals::default();
    let mut probe = sample_tree_activity(root, max_entries, max_depth, |depth, entry, meta| {
        if !cross_devices && device_id(meta) != root_device {
            return false;
        }
        if meta.file_type().is_symlink() {
            // A source marker vetoes by name. A link to a cache tag or
            // other positive marker cannot establish regenerability.
            let name = entry.file_name();
            if [b".git", b"HEAD"]
                .iter()
                .any(|marker| name.as_encoded_bytes().eq_ignore_ascii_case(*marker))
            {
                note_opaque_signal(
                    root,
                    &mut signals,
                    depth,
                    entry,
                    false,
                    managed_git_deadline,
                );
            }
            return false;
        }
        note_opaque_signal(
            root,
            &mut signals,
            depth,
            entry,
            meta.is_dir(),
            managed_git_deadline,
        );
        true
    });
    probe.signals = signals;
    probe
}

fn sample_tree_activity(
    root: &Path,
    max_entries: usize,
    max_depth: usize,
    mut visit: impl FnMut(usize, &fs::DirEntry, &fs::Metadata) -> bool,
) -> OpaqueTreeProbe {
    let mut newest: Option<SystemTime> = None;
    let mut allocation = ReclaimableAllocation::default();
    let mut seen: usize = 0;
    let mut complete = true;
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::from([(root.to_path_buf(), 0)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            complete = false;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                complete = false;
                continue;
            };
            seen += 1;
            if seen > max_entries {
                // Truncated: the size is a lower bound on the sampled tree.
                return OpaqueTreeProbe {
                    allocated_bytes: allocation.bytes(),
                    complete: false,
                    truncated: true,
                    newest_mtime: newest,
                    signals: StructuralSignals::default(),
                };
            }
            let Ok(meta) = entry.metadata() else {
                complete = false;
                continue;
            };
            // A symlink named .git is still a source marker. Inspect the entry's
            // name and own metadata without following it or sampling its target.
            if !visit(depth, &entry, &meta) || meta.file_type().is_symlink() {
                continue;
            }
            allocation.observe(&meta);
            if let Ok(modified) = meta.modified() {
                newest = Some(newest.map_or(modified, |seen_newest| seen_newest.max(modified)));
            }
            if meta.is_dir() && depth + 1 < max_depth {
                queue.push_back((entry.path(), depth + 1));
            }
        }
    }
    OpaqueTreeProbe {
        allocated_bytes: allocation.bytes(),
        complete,
        truncated: false,
        newest_mtime: newest,
        signals: StructuralSignals::default(),
    }
}

/// What reading a whole tree says about its age.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeAge {
    /// Every entry was read and nothing changed after the cutoff.
    Old,
    /// The root or an entry changed after the cutoff, or is dated later, or a
    /// file was read after it. Not every mount records reads, see
    /// [`mount_records_reads`](crate::platform::cleanup_catalog::mount_records_reads).
    Changed,
    /// The walk was stopped, or an entry could not be read.
    Unknown,
}

/// Read a whole tree for anything that changed or was read after `cutoff`.
///
/// [`tree_newest_mtime`] answers from a sample. This answers `Old` only when
/// it has seen every entry, and stops at the first newer one. It follows no
/// symlink. `keep_going` is asked every 256 entries.
pub(crate) fn whole_tree_age(
    root: &Path,
    cutoff: SystemTime,
    mut keep_going: impl FnMut() -> bool,
) -> TreeAge {
    let Ok(top) = fs::symlink_metadata(root) else {
        return TreeAge::Unknown;
    };
    if entry_metadata(&top).effective_age_timestamp() > cutoff {
        return TreeAge::Changed;
    }
    let mut seen = 0usize;
    let mut unread = vec![root.to_path_buf()];
    while let Some(directory) = unread.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            return TreeAge::Unknown;
        };
        for entry in entries {
            if seen.is_multiple_of(256) && !keep_going() {
                return TreeAge::Unknown;
            }
            seen += 1;
            let Ok(entry) = entry else {
                return TreeAge::Unknown;
            };
            let Ok((metadata, modified)) = entry
                .metadata()
                .and_then(|metadata| metadata.modified().map(|modified| (metadata, modified)))
            else {
                return TreeAge::Unknown;
            };
            // A copy or an unpacked archive keeps the old modification time.
            // Its birth, where the filesystem has one, is when it came here.
            if modified > cutoff || metadata.created().is_ok_and(|born| born > cutoff) {
                return TreeAge::Changed;
            }
            // A cache may be read every day and never written. Every scan reads
            // directories, this one too, and whoever verifies a cache tag reads
            // that, so neither says that the cache is in use.
            if metadata.is_file()
                && metadata.accessed().is_ok_and(|read| read > cutoff)
                && !entry.file_name().eq_ignore_ascii_case("CACHEDIR.TAG")
            {
                return TreeAge::Changed;
            }
            if metadata.is_dir() {
                unread.push(entry.path());
            }
        }
    }
    TreeAge::Old
}

impl WalkEntry {
    /// Whether the walk saw a marker immediately inside an ordinary project
    /// container. Only these observations can qualify for a narrower veto.
    #[must_use]
    pub fn is_source_container(&self, classification: &ArtifactClassification) -> bool {
        self.metadata.is_dir
            && self.opaque_tree.is_none()
            && classification.category == crate::scanner::patterns::ArtifactCategory::Unknown
            && (self.structural_signals.has_git
                || self.structural_signals.has_cargo_toml
                || self.structural_signals.has_package_swift)
    }

    /// Direct source markers of an ordinary, unclassified project directory.
    /// Opaque probes may report markers buried inside an artifact, so their
    /// observations can never establish this narrower boundary.
    #[must_use]
    pub fn source_container_markers(
        &self,
        classification: &ArtifactClassification,
    ) -> Vec<(PathBuf, FsIdentity)> {
        if !self.is_source_container(classification) {
            return Vec::new();
        }
        let mut markers = Vec::new();
        if self.structural_signals.has_git {
            let git = self.path.join(".git");
            let Ok(identity) = identity_for_path(&git, false) else {
                return Vec::new();
            };
            markers.push((git, identity));
        }
        if self.structural_signals.has_cargo_toml {
            // A disappeared or unreadable witness cannot narrow the veto.
            let count = markers.len();
            for name in ["Cargo.toml", "cargo.toml"] {
                let path = self.path.join(name);
                match identity_for_path(&path, false) {
                    Ok(id) => markers.push((path, id)),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Vec::new(),
                }
            }
            if markers.len() == count {
                return Vec::new();
            }
        }
        if self.structural_signals.has_package_swift {
            let manifest = self.path.join("Package.swift");
            let Ok(identity) = identity_for_path(&manifest, false) else {
                return Vec::new();
            };
            if identity.kind != FsEntryKind::File {
                return Vec::new();
            }
            markers.push((manifest, identity));
        }
        markers
    }

    /// The timestamp this entry's age is measured from.
    ///
    /// Files use their `mtime`. Directories use the newest of their own
    /// `mtime`, birth time, and any tree modification time the opaque probe
    /// already recorded; when nothing recorded the tree and `probe_tree` is
    /// set (regenerable-tree categories such as cargo targets and caches), a
    /// bounded [`tree_newest_mtime`] sample is taken so files written deep
    /// inside the tree count as activity. `classified_tree_modified` retains
    /// a complete classification inspection's newest member, including ones
    /// a bounded sample would miss.
    #[must_use]
    pub fn effective_age_timestamp(
        &self,
        probe_tree: bool,
        classified_tree_modified: Option<SystemTime>,
    ) -> SystemTime {
        let base = self.metadata.effective_age_timestamp();
        if !self.metadata.is_dir {
            return base;
        }
        let base = classified_tree_modified.map_or(base, |modified| base.max(modified));
        if self
            .opaque_tree
            .as_ref()
            .is_some_and(|opaque| opaque.tree_activity_incomplete)
        {
            // Evaluate unknown activity now, not when the result entered a
            // queue. Waiting cannot make an incomplete observation idle.
            return base.max(SystemTime::now());
        }
        if classified_tree_modified.is_some()
            || self.metadata.tree_last_modified.is_some()
            || !probe_tree
        {
            return base;
        }
        let probe = tree_newest_mtime(
            &self.path,
            TREE_IDLE_PROBE_MAX_ENTRIES,
            TREE_IDLE_PROBE_MAX_DEPTH,
        );
        probe.newest_mtime.map_or(base, |newest| newest.max(base))
    }

    /// Give a walked directory the size a measuring walk would have given it
    /// (its immediate files, when they hold any bytes). Opaque trees, already
    /// measured by their probe, and non-directories are left alone.
    pub fn measure_immediate_files(&mut self) {
        if !self.metadata.is_dir || self.opaque_tree.is_some() {
            return;
        }
        let bytes = immediate_file_bytes(&self.path);
        if bytes > 0 {
            self.metadata.content_size_bytes = bytes;
        }
    }

    /// The class the daemon's walk scores this entry with: an opaque
    /// candidate's own (structural) classification, nothing for a tree the
    /// walker only descends into or protects, and the name registry where
    /// it made no opaque verdict. `sbh scan`, `clean` and `emergency` all
    /// classify through this, so they agree on what is a candidate. The
    /// optional timestamp is freshness from that same classification, to be
    /// passed into [`Self::effective_age_timestamp`].
    #[must_use]
    pub fn walk_classification(
        &self,
        registry: &ArtifactPatternRegistry,
    ) -> Option<(ArtifactClassification, Option<SystemTime>)> {
        self.opaque_tree.as_ref().map_or_else(
            || {
                // Legacy traversal still needs SwiftPM's workspace boundary.
                // Scoring its mixed .build container as Unknown can make a
                // workspace database veto otherwise separate product leaves.
                // Retain registry classification for products and other paths,
                // including its independent registry/source-store protections.
                if self.metadata.is_dir
                    && classify_swiftpm_tree(&self.path).is_some_and(|tree| {
                        tree.disposition != OpaqueTreeDisposition::CandidateOpaque
                    })
                {
                    return None;
                }
                let classification =
                    registry.classify_with_freshness(&self.path, self.structural_signals);
                // The registry has already proved a shared Cargo container.
                // Do not score its aggregate activity or repeat the bounded
                // native proof merely to preserve this traversal boundary.
                (classification.0.pattern_name
                    != crate::scanner::cargo_profile::CONTAINER_PATTERN_NAME)
                    .then_some(classification)
            },
            |opaque| {
                (opaque.disposition == OpaqueTreeDisposition::CandidateOpaque).then(|| {
                    opaque.classify_with_registry(registry, &self.path, self.structural_signals)
                })
            },
        )
    }
}

/// [`WalkEntry::walk_classification`] for a directory looked at outside a
/// walk (the daemon's priority pre-scan and index replay).
///
/// The opaque verdict the walker would give it, from its name and its
/// parent's manifests, comes before the name registry. Without this the
/// pre-scan nominated on the name alone directories the walk declines (a
/// plain `target` with no cargo markers inside an hfdt store, bd-u9ua;
/// `build` without a manifest, bd-8nol), and missed ones only the structure
/// identifies (bd-10yj).
#[must_use]
pub fn classify_dir_as_walked(
    registry: &ArtifactPatternRegistry,
    path: &Path,
    signals: StructuralSignals,
) -> Option<(ArtifactClassification, Option<SystemTime>)> {
    match classify_opaque_tree_at(path) {
        Some(opaque) => (opaque.disposition == OpaqueTreeDisposition::CandidateOpaque)
            .then(|| opaque.classify_with_registry(registry, path, signals)),
        None => Some(registry.classify_with_freshness(path, signals)),
    }
}

/// Count blocks that can be released by removing the entries in one candidate.
/// An inode also linked into a shared store survives removal of the candidate.
#[derive(Default)]
struct ReclaimableAllocation {
    unshared: u64,
    // Only multiply-linked non-directories require bookkeeping. The caller's
    // listing or probe budget bounds the map, including on incomplete scans.
    #[cfg(unix)]
    shared: HashMap<(u64, u64), LinkAllocation>,
}

#[cfg(unix)]
struct LinkAllocation {
    observed: u64,
    required: u64,
    bytes: u64,
}

impl ReclaimableAllocation {
    fn observe(&mut self, meta: &fs::Metadata) {
        let bytes = allocated_size(meta);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // A directory's link count includes its children's parent links.
            if !meta.is_dir() && meta.nlink() > 1 {
                let links = self
                    .shared
                    .entry((meta.dev(), meta.ino()))
                    .or_insert_with(|| LinkAllocation {
                        observed: 0,
                        required: meta.nlink(),
                        bytes,
                    });
                links.observed += 1;
                links.required = links.required.max(meta.nlink());
                links.bytes = bytes;
                return;
            }
        }
        self.unshared = self.unshared.saturating_add(bytes);
    }

    fn bytes(self) -> u64 {
        #[cfg(unix)]
        {
            self.shared
                .into_values()
                .filter(|links| links.observed == links.required)
                .fold(self.unshared, |total, links| {
                    total.saturating_add(links.bytes)
                })
        }
        #[cfg(not(unix))]
        {
            self.unshared
        }
    }
}

/// Parallel directory walker with safety guards.
///
/// Safety invariants:
/// - Honors `follow_symlinks` config during traversal
/// - Never crosses filesystem boundaries unless configured
/// - Skips excluded and protected paths
/// - Bounded by `max_depth` to prevent runaway traversal, except in the
///   folders of [`Self::with_whole_folders`]
pub struct DirectoryWalker {
    // Workers outlive the walker, but all read the same immutable
    // configuration.
    config: Arc<WalkerConfig>,
    /// Folders a recent walk saw in full without finding anything, up to
    /// 50,000 of them in a resumed scan.
    known_empty: Arc<HashSet<PathBuf>>,
    whole_folders: Arc<HashSet<PathBuf>>,
    other_disks: HashSet<PathBuf>,
    protection: Arc<parking_lot::RwLock<ProtectionRegistry>>,
    heartbeat: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Shared cancellation flag. When set to `true`, walker threads exit promptly
    /// instead of blocking on full channels. This prevents thread leaks when the
    /// scanner times out a scan pass.
    cancel: Arc<AtomicBool>,
    /// Optional cooperative CPU-pacing pause flag. While `true`, walker threads
    /// yield in short sleeps (still beating their heartbeat and checking `cancel`)
    /// so CPU-paced passes can finish large trees without burning CPU during waits.
    pause: Arc<AtomicBool>,
    /// Entries of one directory processed per pass.
    dir_window: u32,
    /// Names read from one directory per pass.
    name_budget: u32,
    only_child: Option<OsString>,
    /// Whether a walked directory's entry carries its immediate files' size.
    measure_files: bool,
    /// Optional durable branch priority; current traversal still supplies all
    /// metadata, protection, depth and device context.
    dispatch_cursor: Option<Arc<parking_lot::Mutex<WalkDispatchCursor>>>,
    #[cfg(test)]
    btrfs_devices: HashSet<u64>,
}

impl DirectoryWalker {
    pub fn new(config: WalkerConfig, protection: ProtectionRegistry) -> Self {
        Self {
            config: Arc::new(config),
            known_empty: Arc::default(),
            whole_folders: Arc::default(),
            other_disks: HashSet::new(),
            protection: Arc::new(parking_lot::RwLock::new(protection)),
            heartbeat: None,
            cancel: Arc::new(AtomicBool::new(false)),
            pause: Arc::new(AtomicBool::new(false)),
            dir_window: MAX_ENTRIES_PER_DIR,
            name_budget: MAX_NAMES_READ_PER_DIR,
            only_child: None,
            measure_files: true,
            dispatch_cursor: None,
            #[cfg(test)]
            btrfs_devices: HashSet::new(),
        }
    }

    /// Walk without stat-ing files: a walked directory's entry then carries
    /// only its own inode's size, and a consumer that needs the size of a
    /// directory it scores reads it with [`immediate_file_bytes`]. Stat-ing
    /// every file of every listed directory was most of a daemon pass's
    /// syscalls, and on a single-subvolume btrfs each cold one spins on the
    /// root's inode lock (ts2: 84% of the daemon's samples, bd-gh0x), while
    /// only the few entries that classify as candidates ever use the size.
    /// Opaque trees are still measured by their probe.
    #[must_use]
    pub fn without_file_sizes(mut self) -> Self {
        self.measure_files = false;
        self
    }

    /// Do not enter these folders, which a recent walk of the same roots saw in
    /// full without finding anything. They are a gap like any other ground
    /// this walk does not see.
    ///
    /// That is progress, not policy, so the folders around them are judged as
    /// usual. As excluded paths they made every such folder one that is only
    /// passed through: it was never deleted, and what spoke against deleting
    /// it no longer spoke for the folders inside it (bd-brq6).
    #[must_use]
    pub fn with_known_empty(mut self, folders: HashSet<PathBuf>) -> Self {
        self.known_empty = Arc::new(folders);
        self
    }

    /// Read these folders to the end, also below `max_depth`. A folder that
    /// goes on past the limit is never seen in full, and so it was never
    /// deleted: on hz4 that kept 1,659 finished test folders, 18 GiB, all of
    /// them exactly at the limit (bd-brq6).
    ///
    /// Everything else that ends a walk still does, and what lies below the
    /// limit is emitted with its true depth. Without effect while links are
    /// followed: there the limit is what ends a cycle.
    #[must_use]
    pub fn with_whole_folders(mut self, folders: HashSet<PathBuf>) -> Self {
        self.whole_folders = Arc::new(if self.config.follow_symlinks {
            HashSet::new()
        } else {
            folders
        });
        self
    }

    /// Do not touch these mount points of other filesystems, see
    /// [`other_disks_to_skip`]. Without effect when the walk crosses devices.
    #[must_use]
    pub fn with_other_disks(mut self, folders: HashSet<PathBuf>) -> Self {
        if !self.config.cross_devices {
            self.other_disks = folders;
        }
        self
    }

    /// Resume recursive branch priority through freshly examined ancestors.
    ///
    /// This only applies to name-only, no-follow walks. Restored priorities
    /// reorder a full circular child page and rotate oversized-directory
    /// windows after received work. Every name and protection marker is still
    /// examined afresh after restart. Partial name enumeration remains volatile.
    #[must_use]
    pub fn with_dispatch_cursor(
        mut self,
        cursor: Arc<parking_lot::Mutex<WalkDispatchCursor>>,
    ) -> Self {
        self.dispatch_cursor = Some(cursor);
        self
    }

    /// Process every entry of a listing, however long, for a walk that no
    /// other one follows. The daemon takes such a directory a window at a time
    /// and goes on where its last pass stopped. A command that walks once
    /// started at the top each time, and never saw the rest: of ts2's
    /// `/build/tmp`, 306,000 of 371,707 entries (bd-cv0w).
    #[must_use]
    pub fn with_whole_listings(mut self) -> Self {
        self.dir_window = u32::MAX;
        self.without_name_budget()
    }

    /// Read every name of a listing, but process only one window of it, for a
    /// single walk with limits of its own. A walk that measures files gives up
    /// a listing longer than the name budget: it cannot resume it, and an
    /// unread name might be a marker. The walk's gaps name the folders whose
    /// window left something out.
    #[must_use]
    pub fn without_name_budget(mut self) -> Self {
        self.name_budget = u32::MAX;
        self
    }

    /// Of what the roots hold, look at this one child. The names beside it are
    /// still read, for a marker and for what they say about the root, but
    /// nothing else about them is asked.
    #[must_use]
    pub fn with_only_child(mut self, name: &OsStr) -> Self {
        self.only_child = Some(name.to_os_string());
        self
    }

    #[cfg(test)]
    fn with_dir_window(mut self, entries: u32) -> Self {
        self.dir_window = entries.max(1);
        self
    }

    #[cfg(test)]
    fn with_name_budget(mut self, names: u32) -> Self {
        self.name_budget = names;
        self
    }

    #[cfg(test)]
    fn with_btrfs_device(mut self, device: u64) -> Self {
        self.btrfs_devices.insert(device);
        self
    }

    /// Return a handle to the cancellation flag.
    ///
    /// The caller (scanner) keeps this and sets it to `true` when the scan
    /// budget expires. Walker threads check the flag periodically and exit
    /// instead of blocking on full channels.
    pub fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    /// Share a cooperative pause token with worker threads for CPU pacing.
    #[must_use]
    pub fn with_pause_token(mut self, pause: Arc<AtomicBool>) -> Self {
        self.pause = pause;
        self
    }

    /// Set a heartbeat callback to be called periodically by worker threads.
    #[must_use]
    pub fn with_heartbeat<F>(mut self, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.heartbeat = Some(Arc::new(callback));
        self
    }

    /// Perform a full parallel walk of all root paths.
    ///
    /// Returns all discovered entries. The caller (scanner) will classify and
    /// score them. Open-file set should be collected separately and matched
    /// against results afterward.
    pub fn walk(&self) -> Result<Vec<WalkEntry>> {
        Ok(self.stream()?.collect())
    }

    /// Stream entries as they are discovered.
    ///
    /// The walk runs in background threads. Dropping the stream sets the
    /// walker's cancel flag, so one walker serves one stream.
    pub fn stream(&self) -> Result<WalkStream> {
        let mut exclusions = WalkExclusions::new(&self.config)?;
        exclusions.end_at_other_disks(&self.other_disks);
        let dispatch_cursor = self
            .dispatch_cursor
            .as_ref()
            .filter(|_| !self.measure_files && !self.config.follow_symlinks && cfg!(unix))
            .map(|cursor| DispatchContext::new(Arc::clone(cursor)));

        // Work is unbounded: a bounded queue can deadlock when every worker
        // enqueues children and none can drain it. Device admission keeps
        // blocked btrfs work outside the ready channel; unrelated filesystems
        // retain this worker pool's configured concurrency.
        //
        // Per-directory iteration cap (MAX_ENTRIES_PER_DIR) prevents any single huge
        // directory (e.g. /data/tmp with 60K+ children) from monopolizing traversal.
        // Result channel bounded to 10,000 entries, in batches, to prevent unbounded
        // memory growth on large trees (previously unbounded, causing 14GB+ RSS on trj).
        let work = Arc::new(WorkQueue::new());
        #[cfg(test)]
        for device in &self.btrfs_devices {
            work.mark_btrfs(*device);
        }
        let (result_tx, result_rx) =
            channel::bounded::<Vec<WalkResult>>(RESULT_CHANNEL_CAP / WALK_BATCH_ENTRIES);
        let gaps = Arc::new(parking_lot::Mutex::new(WalkGaps::of_walk(
            &self.config.root_paths,
        )));
        let unseen_root = |root: &Path| gaps.lock().leave_unfinished(root, Below::Unknown);

        // Seed work queue with root paths.
        for root in &self.config.root_paths {
            if exclusions.root_is_unresolved(root) {
                unseen_root(root);
                continue;
            }
            // The walk of a root around this one saw it in full. An empty
            // folder in between says nothing: this root may be another disk,
            // where that walk did not go.
            if self.known_empty.contains(root) {
                gaps.lock().skip(root, Below::Unknown);
                continue;
            }
            let Some(meta) = root_metadata(root)? else {
                unseen_root(root);
                continue;
            };
            let dev = device_id(&meta);
            work.enqueue(WorkItem {
                path: root.clone(),
                depth: 0,
                // A root can lie in such a folder of the root around it.
                whole: root
                    .ancestors()
                    .any(|folder| self.whole_folders.contains(folder)),
                root_device_id: dev,
                opaque_tree: None,
                filesystem: work.filesystem(root, dev),
                expected_metadata: Some(Box::new(meta)),
                dispatch: None,
                completion: TaskCompletion::default(),
            });
        }

        let windows = Arc::new(DirWindows {
            size: self.dir_window,
            names: self.name_budget,
            only_child: self.only_child.clone(),
            // A walk that takes everything starts at the top.
            starts: if self.dir_window == u32::MAX {
                HashMap::new()
            } else {
                oversized_window_starts().lock().clone()
            },
            reads: read_ahead::shared(),
            gaps: Arc::clone(&gaps),
            dispatch_cursor,
            exclusions,
            known_empty: Arc::clone(&self.known_empty),
            whole_folders: Arc::clone(&self.whole_folders),
        });
        // Clone sender for workers; drop original so channel closes when workers finish.
        for _ in 0..work.worker_count(self.config.parallelism, self.config.cross_devices) {
            let work = Arc::clone(&work);
            let result_tx = result_tx.clone();
            let config = Arc::clone(&self.config);
            let protection = Arc::clone(&self.protection);
            let heartbeat = self.heartbeat.clone();
            let cancel = Arc::clone(&self.cancel);
            let pause = Arc::clone(&self.pause);
            let windows = Arc::clone(&windows);
            let measure_files = self.measure_files;

            thread::spawn(move || {
                walker_thread(
                    &work,
                    &result_tx,
                    &config,
                    &windows,
                    &protection,
                    heartbeat.as_ref(),
                    &cancel,
                    &pause,
                    measure_files,
                );
            });
        }

        // Retain ready and deferred work so cancellation can report every
        // directory the workers never listed.
        Ok(WalkStream::new(
            result_rx,
            Some(work),
            gaps,
            Arc::clone(&self.cancel),
        ))
    }

    /// Access the protection registry (e.g. to list discovered markers).
    pub fn protection(&self) -> &parking_lot::RwLock<ProtectionRegistry> {
        &self.protection
    }
}

/// The directory a configured root names, or `None` where a walk sees none.
///
/// A root is followed even when it is a symlink: on macOS the default `/tmp` is
/// a link to `/private/tmp`, and the no-follow stat skipped it silently, so the
/// daemon never walked it (a Mac at 95% with 160 GB of stale target dirs
/// there). Paths keep the configured spelling; links inside the tree still obey
/// `follow_symlinks`.
fn root_metadata(root: &Path) -> Result<Option<fs::Metadata>> {
    match fs::metadata(root) {
        Ok(meta) => Ok(meta.is_dir().then_some(meta)),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            Ok(None)
        }
        Err(source) => Err(SbhError::Io {
            path: root.to_path_buf(),
            source,
        }),
    }
}

/// Yield cooperatively while the scanner's CPU pacer pauses workers.
/// Returns `true` if cancellation was requested.
fn wait_while_paused(
    pause: &AtomicBool,
    cancel: &AtomicBool,
    heartbeat: Option<&Arc<dyn Fn() + Send + Sync>>,
) -> bool {
    if !pause.load(Ordering::Relaxed) {
        return cancel.load(Ordering::Relaxed);
    }
    while pause.load(Ordering::Acquire) {
        if cancel.load(Ordering::Relaxed) {
            return true;
        }
        if let Some(hb) = heartbeat {
            hb();
        }
        thread::sleep(Duration::from_millis(25));
    }
    cancel.load(Ordering::Relaxed)
}

/// Worker thread function: pulls directories from work channel, processes them,
/// sends results and new subdirectories back.
#[allow(clippy::too_many_arguments)]
fn walker_thread(
    work: &WorkQueue,
    result_tx: &channel::Sender<Vec<WalkResult>>,
    config: &WalkerConfig,
    windows: &DirWindows,
    protection: &parking_lot::RwLock<ProtectionRegistry>,
    heartbeat: Option<&Arc<dyn Fn() + Send + Sync>>,
    cancel: &AtomicBool,
    pause: &AtomicBool,
    measure_files: bool,
) {
    let mut results = ResultBatch::new(result_tx, WALK_BATCH_ENTRIES, &windows.gaps);
    loop {
        // Check cancellation flag (and cooperative CPU-budget pause) before doing any work.
        if wait_while_paused(pause, cancel, heartbeat) {
            results.flush(cancel);
            return;
        }

        // Beat the heart if configured.
        if let Some(hb) = heartbeat {
            hb();
        }
        if cancel.load(Ordering::Relaxed) {
            results.flush(cancel);
            return;
        }

        // Send what this worker holds before waiting for work, so the
        // collector never waits on entries an idle worker is sitting on.
        if work.ready_is_empty() && !results.flush(cancel) {
            return;
        }

        match work.recv_timeout(WORK_RECV_TIMEOUT) {
            Ok(mut item) => {
                let filesystem = item.filesystem;
                let mut completion = std::mem::take(&mut item.completion);
                completion.flush |= completion.parent.is_some() || item.dispatch.is_some();
                process_directory(
                    item,
                    work,
                    &mut results,
                    config,
                    windows,
                    protection,
                    heartbeat,
                    cancel,
                    pause,
                    measure_files,
                    &mut completion,
                );
                // A short funded slice must publish the real child result,
                // not only advance a cursor while its batch is later lost.
                let delivered = !completion.flush || results.flush(cancel);
                if delivered && !completion.interrupted {
                    completion.handled(work, cancel);
                }
                work.complete(filesystem);
                if !delivered {
                    return;
                }
            }
            Err(channel::RecvTimeoutError::Timeout) => {
                // Check cancel on timeout too, so threads don't linger waiting for work.
                if cancel.load(Ordering::Relaxed) {
                    results.flush(cancel);
                    return;
                }
                // Another worker may have taken the item this one saw queued,
                // so entries can still be held here when the walk finishes.
                if work.is_finished() {
                    results.flush(cancel);
                    return;
                }
            }
            Err(channel::RecvTimeoutError::Disconnected) => {
                results.flush(cancel);
                return;
            }
        }
    }
}

/// Process one directory: read entries, emit WalkEntry results, enqueue subdirectories.
///
/// Performance: the hot path avoids per-child stat() calls. The directory is stat'd
/// once at the start for device-check and WalkEntry metadata. Child directories are
/// dispatched without stat — the device check is deferred to when each child is
/// processed. On directories with 60K+ children (e.g. /data/tmp), this eliminates
/// tens of thousands of syscalls per scan pass.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_directory(
    item: WorkItem,
    work: &WorkQueue,
    results: &mut ResultBatch<'_>,
    config: &WalkerConfig,
    windows: &DirWindows,
    protection: &parking_lot::RwLock<ProtectionRegistry>,
    heartbeat: Option<&Arc<dyn Fn() + Send + Sync>>,
    cancel: &AtomicBool,
    pause: &AtomicBool,
    measure_files: bool,
    completion: &mut TaskCompletion,
) {
    let WorkItem {
        path,
        depth,
        whole,
        root_device_id: root_dev,
        mut opaque_tree,
        filesystem,
        expected_metadata,
        mut dispatch,
        completion: _,
    } = item;
    let dir_path = path.as_path();
    let enters_children = whole || depth < config.max_depth;
    match windows
        .exclusions
        .relation(dir_path, config.follow_symlinks)
    {
        ExclusionRelation::Excluded => {
            windows.omit(dir_path);
            windows.reads.lock().forget(dir_path);
            return;
        }
        ExclusionRelation::ContainsExcluded => {
            opaque_tree = Some(Box::new(excluded_descendant_signal()));
        }
        ExclusionRelation::OtherDisk if depth > 0 => {
            windows.omit_beyond(dir_path);
            windows.reads.lock().forget(dir_path);
            return;
        }
        // The other disk can be a scan root of its own.
        ExclusionRelation::OtherDisk | ExclusionRelation::Clear => {}
    }

    // Check protection registry (covers config patterns and previously discovered markers).
    // Note: .sbh-protect marker files are detected during child iteration below,
    // avoiding a separate lstat per directory.
    if protection.read().is_protected(dir_path) {
        windows.omit(dir_path);
        windows.reads.lock().forget(dir_path);
        return;
    }

    // The usual child gets its existing single metadata read. A configured
    // root, opaque candidate, or crossed-mount handoff also refreshes metadata
    // after waiting: cached evidence cannot authorize a replaced object.
    // Root aliases are intentionally followed, as they are at seed time.
    let current = if depth == 0 {
        fs::metadata(dir_path)
    } else {
        metadata_for_path(dir_path, config.follow_symlinks)
    };
    let Ok(meta) = current else {
        windows.reads.lock().forget(dir_path);
        results.mark_unfinished(dir_path);
        return;
    };
    if !meta.is_dir()
        || expected_metadata.as_ref().is_some_and(|expected| {
            entry_metadata(expected).identity() != entry_metadata(&meta).identity()
        })
    {
        windows.reads.lock().forget(dir_path);
        results.mark_unfinished(dir_path);
        return;
    }

    // Dependency storage stays outside both walkers' candidate discovery.
    // A configured root can start below the protected boundary, and root
    // aliases (or explicitly followed child links) can hide that ancestry.
    // Record the omission rather than letting coverage certify this subtree.
    let protected_swiftpm_store = if depth == 0 || config.follow_symlinks {
        let Ok(resolved) = fs::canonicalize(dir_path) else {
            windows.reads.lock().forget(dir_path);
            results.mark_unfinished(dir_path);
            return;
        };
        within_protected_swiftpm_store(dir_path) || within_protected_swiftpm_store(&resolved)
    } else {
        within_protected_swiftpm_store(dir_path)
    };
    if protected_swiftpm_store {
        windows.omit(dir_path);
        windows.reads.lock().forget(dir_path);
        return;
    }
    let dir_meta = Some(meta);

    // Cross-device guard: if this directory is on a different filesystem than
    // its root path, skip the entire subtree. This catches mount points that
    // were queued by the parent (which doesn't per-child stat for device).
    if !config.cross_devices
        && let Some(ref meta) = dir_meta
        && device_id(meta) != root_dev
    {
        windows.omit_beyond(dir_path);
        return;
    }

    // A child inherits its parent's admission until the existing metadata
    // read identifies a crossed mount. Hand it off once, retaining its
    // expected identity. The rare handoff revalidates after admission; a
    // changed path stops above instead of entering a requeue loop.
    if let Some(ref meta) = dir_meta
        && device_id(meta) != filesystem.device_id
    {
        let actual = work.filesystem(dir_path, device_id(meta));
        let mut handoff = WorkItem {
            path,
            depth,
            whole,
            root_device_id: root_dev,
            opaque_tree,
            filesystem: actual,
            expected_metadata: dir_meta.map(Box::new),
            dispatch,
            completion: TaskCompletion::default(),
        };
        completion.defer_to(&mut handoff);
        work.enqueue(handoff);
        return;
    }

    // Opaque-tree sizing is directory work too. Giving it its own task
    // keeps probes on their actual device's admission, including a child
    // that is a mount point, without occupying the parent device's slot.
    if opaque_tree
        .as_ref()
        .is_some_and(|opaque| opaque.disposition == OpaqueTreeDisposition::CandidateOpaque)
    {
        if let Some(meta) = dir_meta {
            emit_opaque_candidate(
                path,
                depth,
                root_dev,
                opaque_tree.map(|tree| *tree),
                &meta,
                config,
                results,
                heartbeat,
                cancel,
                pause,
                completion,
            );
        }
        return;
    }

    // The entries this pass processes; every name is still checked. An active
    // child/parent frame keeps its own window even after a collector receipt
    // advances the next pass's priority. Cursor-backed walks never inherit
    // speculative global progress from an abandoned or unrelated walk.
    let window_start = dispatch
        .as_ref()
        .and_then(|frame| frame.read.as_ref())
        .map_or_else(
            || {
                windows.dispatch_cursor.as_ref().map_or_else(
                    || windows.starts.get(dir_path).copied().unwrap_or(0),
                    |cursor| cursor.window_start(dir_path),
                )
            },
            |read| read.window_start,
        );
    let window = window_start..window_start.saturating_add(windows.size);
    // Only name-only, no-follow walks retain read-ahead. File sizes and a
    // symlink target's type can change without changing the parent stamp;
    // those opt-in observations must be collected anew each pass.
    let retain_reads = !measure_files && !config.follow_symlinks && cfg!(unix);
    let Some(meta) = dir_meta.as_ref() else {
        results.mark_unfinished(dir_path);
        return;
    };
    let retained = dispatch
        .as_mut()
        .and_then(|frame| frame.read.take())
        .map(|mut read| {
            read.reused = true;
            read
        })
        .or_else(|| {
            retain_reads
                .then(|| {
                    windows.reads.lock().take(
                        dir_path,
                        meta,
                        window_start,
                        windows.size,
                        config.follow_symlinks,
                    )
                })
                .flatten()
        });
    let mut read = if let Some(read) = retained {
        read
    } else {
        let Ok(mut read) = DirectoryRead::open(
            dir_path,
            meta.clone(),
            window_start,
            windows.size,
            config.follow_symlinks,
        ) else {
            results.mark_unfinished(dir_path);
            return;
        };
        if retain_reads {
            windows.reads.lock().admit(dir_path, &mut read);
        }
        read
    };
    let reservation = ReadReservation::new(&windows.reads, dir_path, &read);
    let mut allocation = ReclaimableAllocation::default();
    let mut names_this_visit = 0;
    while !read.is_exhausted() {
        // Large flat directories can take a long time to iterate. Honor
        // cancellation during the hot loop so the daemon can stop promptly
        // when a scan budget expires instead of waiting for the entire
        // directory to finish.
        if wait_while_paused(pause, cancel, heartbeat) {
            results.mark_unfinished(dir_path);
            completion.interrupted = true;
            if retain_reads {
                windows.reads.lock().retain(dir_path, read);
            }
            return;
        }

        // A name budget is a yield, never proof that a marker is absent.
        // The retained reader continues beyond this prefix on a later pass.
        // A file-sizing or follow-symlink walk cannot retain observations;
        // it leaves this directory unfinished and emits no children at the
        // cap, rather than treating a potentially unseen marker as absent.
        if names_this_visit >= windows.names {
            results.mark_unfinished(dir_path);
            completion.interrupted = true;
            if retain_reads {
                windows.reads.lock().retain(dir_path, read);
            }
            return;
        }

        // Keep the daemon heartbeat alive while iterating a huge directory.
        if read.total_count.is_multiple_of(256)
            && let Some(hb) = heartbeat
        {
            hb();
        }

        // Check before taking another entry, so cancellation cannot consume
        // and lose the next name from a reader that will be resumed.
        if wait_while_paused(pause, cancel, heartbeat) {
            results.mark_unfinished(dir_path);
            completion.interrupted = true;
            if retain_reads {
                windows.reads.lock().retain(dir_path, read);
            }
            return;
        }
        let Some(entry_result) = read.next_entry() else {
            break;
        };
        let Ok(entry) = entry_result else {
            // A failed name read could conceal a protection marker. Keep
            // this ground unfinished and restart its observation later.
            results.mark_unfinished(dir_path);
            windows.reads.lock().discard(dir_path, &read);
            return;
        };

        // Per-directory budget: names are cheap to read, so every one is
        // checked (up to the walk's name budget), and a `.sbh-protect` marker
        // anywhere in the listing protects the directory. Stats and queueing
        // are bounded to this pass's window; later passes move it on.
        let index = read.total_count;
        read.total_count = read.total_count.saturating_add(1);
        names_this_visit += 1;

        // ─── Incremental Signal Collection ───
        // We can check signals purely from the name without stat-ing the file.
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        match name.as_ref() {
            // Detect .sbh-protect marker during iteration. If found,
            // register the marker and bail — no children get queued.
            ".sbh-protect" => {
                windows.omit(dir_path);
                protection.write().register_marker(dir_path);
                windows.reads.lock().discard(dir_path, &read);
                return; // Skip rest of directory — protected subtree.
            }
            ".git" => read.signals.has_git = true,
            // Root-level cache-directory tag (Cache Directory Tagging
            // Standard, case-sensitive uppercase per the spec). This is the
            // one signal that identifies an arbitrarily-named build cache —
            // whose deps/incremental/.fingerprint markers live one level
            // deeper under debug/ and release/ — without a name match.
            // Validate the signature line so an unrelated file that merely
            // shares the name cannot mark a directory reclaimable.
            "CACHEDIR.TAG" => {
                read.has_cache_tag_name = true;
                if is_valid_cachedir_tag(&entry.path()) {
                    read.signals.has_cachedir_tag = true;
                }
            }
            "pyvenv.cfg" => read.signals.has_pyvenv_cfg = true,
            "cargo.toml" | "Cargo.toml" => read.signals.has_cargo_toml = true,
            name if name.eq_ignore_ascii_case("Package.swift") => {
                read.signals.has_package_swift = true;
            }
            "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb" => {
                read.parent_has_node_manifest = true;
            }
            _ => note_build_marker(&mut read.signals, &name),
        }

        // Check extension for object file heuristics.
        if is_object_name(&name_os) {
            read.object_count = read.object_count.saturating_add(1);
        }

        if !window.contains(&index) {
            continue;
        }
        if depth == 0
            && windows
                .only_child
                .as_ref()
                .is_some_and(|only| *only != name_os)
        {
            continue;
        }

        // ─── Type Check & Symlink Handling ───
        // Use file_type() which is often free (cached in directory entry).
        let Ok(ft) = entry.file_type() else {
            read.entries_incomplete = true;
            continue;
        };

        // Skip symlinks entirely unless following symlinks is explicitly enabled.
        // We do this AFTER collecting signals so that a symlinked .git or Cargo.toml
        // still counts as a signal for the parent directory.
        if !config.follow_symlinks && ft.is_symlink() {
            continue;
        }

        // Determine if we should recurse.
        // If following symlinks, we must stat to see if the target is a dir.
        let is_dir = if config.follow_symlinks && ft.is_symlink() {
            if let Ok(meta) = metadata_for_path(&entry.path(), true) {
                meta.is_dir()
            } else {
                read.entries_incomplete = true;
                continue;
            }
        } else {
            ft.is_dir()
        };

        // ─── Accumulate Content Size ───
        // For files: lstat to get actual size. On ext4 this is ~1μs per call,
        // so 2000 children ≈ 2ms — acceptable for accurate scoring.
        // For child dirs: skip (their recursive size will be computed when they
        // are processed as their own WalkEntry). A walk without file sizes
        // skips this (see `DirectoryWalker::without_file_sizes`).
        if measure_files && !is_dir {
            match entry.metadata() {
                Ok(child_meta) => allocation.observe(&child_meta),
                Err(_) => read.entries_incomplete = true,
            }
        }

        // ─── Collect Child Dirs ───
        // Deferred dispatch: collect child dirs but don't queue yet. Queueing
        // happens after the loop, ensuring .sbh-protect markers are discovered
        // before any children are dispatched to other worker threads.
        if is_dir {
            // These names do not carry the caller's depth/exclusion policy.
            // Apply it below, every time a retained listing is dispatched.
            Arc::make_mut(&mut read.children).push(name_os);
        }
    }

    if measure_files {
        read.content_size = allocation.bytes();
    }

    if read.reused {
        // Retained enumeration is speculative. Reusing it across passes
        // requires the same directory and unchanged membership, then one
        // final marker check before any child is queued. The tag's contents
        // can change without changing its parent directory's timestamps.
        let current = if depth == 0 {
            fs::metadata(dir_path)
        } else {
            metadata_for_path(dir_path, config.follow_symlinks)
        };
        if !current.as_ref().is_ok_and(|meta| read.same_stamp(meta)) {
            // A name came or went since this walk's last turn here. All names
            // were read by then and the verdict was on the way, so the page is
            // finished: each child is looked up afresh, a marker is looked for
            // below, and only the folder itself has ground nobody saw. The
            // walk of it used to end here with everything in it held, and
            // `/data/tmp` on a busy host changes about once a second (bd-brq6).
            let in_turns = dispatch.as_ref().is_some_and(|frame| frame.emitted);
            if !in_turns || !current.as_ref().is_ok_and(|meta| read.lists(meta)) {
                results.mark_unfinished(dir_path);
                windows.reads.lock().discard(dir_path, &read);
                return;
            }
            results.mark_partly_walked(dir_path);
        }
        match fs::symlink_metadata(dir_path.join(".sbh-protect")) {
            Ok(_) => {
                windows.omit(dir_path);
                protection.write().register_marker(dir_path);
                windows.reads.lock().discard(dir_path, &read);
                return;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                results.mark_unfinished(dir_path);
                windows.reads.lock().discard(dir_path, &read);
                return;
            }
        }
        let tagged =
            read.has_cache_tag_name && is_valid_cachedir_tag(&dir_path.join("CACHEDIR.TAG"));
        if tagged != read.signals.has_cachedir_tag {
            read.observed.store(false, Ordering::Relaxed);
        }
        read.signals.has_cachedir_tag = tagged;
    }

    // A listing longer than one window still leaves ground unseen. A stale
    // window beyond fresh EOF also leaves the earlier names unvisited, even
    // when the shrunken directory now fits one window.
    let next_start = next_window_start(window_start, read.total_count, windows.size);
    if !enters_children && !read.children.is_empty() {
        windows.omit_beyond(dir_path);
    }
    if next_start.is_some() {
        windows.gaps.lock().cut_short(dir_path);
    }
    if next_start.is_some() || read.entries_incomplete {
        // A window or failed child observation left part of this ground
        // unseen. Its names are all read, so what the window does cover is
        // judged on its own; the folder's own verdict follows below, and
        // every way of losing it records that.
        results.mark_partly_walked(dir_path);
    }

    if read.total_count > 0 && read.object_count > 0 {
        read.signals.mostly_object_files = read.object_count.saturating_mul(2) >= read.total_count;
    }

    if dispatch.is_none() {
        // Register a fresh page after every ancestor and marker check. A
        // bookmark changes only the circular starting child, preserving the
        // normal root-relative depth, device and opaque-classification path.
        // Reused pages keep their existing order while receipts may refer to
        // its indices; a first dispatch uses stable raw basename order.
        read.priority = None;
        if retain_reads
            && enters_children
            && (!read.children.is_empty() || next_start.is_some())
            && let Some(cursor) = &windows.dispatch_cursor
        {
            if !read.dispatch_started {
                Arc::make_mut(&mut read.children).sort_unstable();
                read.next_child.store(0, Ordering::Relaxed);
            }
            if let Some(priority) = cursor.register(
                dir_path,
                window_start,
                (!read.entries_incomplete).then_some(next_start).flatten(),
                Arc::clone(&read.children),
            ) {
                if let Some(start) = priority.start {
                    read.next_child.store(start, Ordering::Relaxed);
                    read.dispatch_interrupted.store(true, Ordering::Relaxed);
                }
                if !read.entries_incomplete && !cancel.load(Ordering::Relaxed) {
                    // A fully inspected window containing no eligible child
                    // directories is an explicit skip, not queued discovery.
                    // Ordinary empty leaves never register a page above.
                    priority.skip_empty_window();
                }
                read.priority = Some(priority);
            }
        }
        read.dispatch_started = true;
    }

    // A finite, cursor-backed walk must reach a descendant before filling
    // its work queue with siblings. Waiting for the first cancellation to
    // switch to child/parent turns repeatedly spends a cold slice on the
    // breadth-first prefix, and wide pages can evict each other's read-ahead
    // before any useful deep result reaches the collector. Start those
    // bounded continuations immediately. Roots and devices still interleave;
    // a one-shot walk without a cursor retains parallel sibling dispatch.
    let serial_dispatch = read.priority.is_some();
    if dispatch.is_none()
        && retain_reads
        && enters_children
        && !read.children.is_empty()
        && (serial_dispatch
            || read.dispatch_interrupted.load(Ordering::Relaxed)
            || completion.parent.is_some())
    {
        let mut permit = DispatchPermit::reserve(&windows.reads, read.children.len());
        if permit.is_none() && windows.dispatch_cursor.is_some() && completion.parent.is_some() {
            // A full window needs the whole name allowance; retaining even
            // one serialized ancestor would starve it on every restart.
            // Release only our own continuation frames, keeping compact
            // collector receipts and this task's current traversal context.
            completion.release_ancestor_continuations();
            permit = DispatchPermit::reserve(&windows.reads, read.children.len());
        }
        if let Some(permit) = permit {
            dispatch = Some(Box::new(DispatchFrame {
                path: path.clone(),
                parent: None,
                read: None,
                remaining: read.children.len(),
                next_child: read.next_child.load(Ordering::Relaxed) % read.children.len(),
                emitted: false,
                finished: false,
                permit,
                gaps: Arc::clone(&windows.gaps),
            }));
        } else if serial_dispatch {
            // Parallel fallback would reintroduce the unbounded sibling
            // queue and could receive a window boundary before its earlier
            // siblings. Keep this page for another finite opportunity.
            results.mark_undispatched(dir_path, depth);
            completion.interrupted = true;
            read.dispatch_interrupted.store(true, Ordering::Relaxed);
            windows.reads.lock().retain(dir_path, read);
            return;
        }
    }
    if let Some(frame) = dispatch {
        drop(reservation);
        dispatch_turn(
            WorkItem {
                path,
                depth,
                whole,
                root_device_id: root_dev,
                opaque_tree,
                filesystem,
                expected_metadata: dir_meta.map(Box::new),
                dispatch: None,
                completion: TaskCompletion::default(),
            },
            read,
            frame,
            work,
            results,
            config,
            windows,
            heartbeat,
            cancel,
            completion,
        );
        return;
    }

    // ─── Deferred Recursion Dispatch ───
    // No .sbh-protect marker was in the listing (we would have returned
    // above), so queue collected child dirs for worker threads.
    // Enqueue is unbounded and does not wait for a device's admission. A
    // parent and its children therefore cannot deadlock on the same slot.
    for (child_index, child_name) in read.children.iter().enumerate() {
        if !enters_children {
            break;
        }
        if child_index.is_multiple_of(256)
            && let Some(hb) = heartbeat
        {
            hb();
        }
        if cancel.load(Ordering::Relaxed) {
            results.mark_undispatched(dir_path, depth);
            completion.interrupted = true;
            read.dispatch_interrupted.store(true, Ordering::Relaxed);
            if retain_reads {
                windows.reads.lock().retain(dir_path, read);
            }
            return;
        }
        let child_path = dir_path.join(child_name);
        if let Some(mut child) = child_work_item(
            child_path,
            depth + 1,
            whole,
            root_dev,
            filesystem,
            OpaqueTreeContext {
                parent_has_cargo_toml: read.signals.has_cargo_toml,
                parent_has_node_manifest: read.parent_has_node_manifest,
            },
            config,
            windows,
            results,
        ) {
            if retain_reads {
                child.completion.receipt = Some(DispatchReceipt::new(&read, child_index));
            }
            work.enqueue(child);
        }
    }

    // Emit a WalkEntry for this directory itself (reuse stat from top of function).
    if depth > 0
        && let Some(meta) = dir_meta
    {
        let mut emeta = entry_metadata(&meta);
        // Override content_size_bytes with the sum of immediate children's file
        // sizes. This is a lower bound (doesn't recurse into subdirs, capped at
        // MAX_ENTRIES_PER_DIR children) but vastly better than the inode entry
        // size (~4096) for scoring purposes.
        if emeta.is_dir && read.content_size > 0 {
            emeta.content_size_bytes = read.content_size;
        }
        let walk_entry = WalkEntry {
            path: dir_path.to_path_buf(),
            metadata: emeta,
            depth,
            structural_signals: read.signals,
            is_open: false, // Caller sets this after walk using /proc scan.
            opaque_tree: opaque_tree.map(|tree| *tree),
        };

        if !results.push_observed(
            walk_entry,
            completion,
            retain_reads.then(|| Arc::clone(&read.observed)),
            cancel,
        ) {
            if retain_reads {
                read.dispatch_interrupted.store(true, Ordering::Relaxed);
                windows.reads.lock().retain(dir_path, read);
            }
            return;
        }
    }
    if cancel.load(Ordering::Relaxed) {
        // Its entry is on the way; its children may still be queued.
        results.mark_partly_walked(dir_path);
        read.dispatch_interrupted.store(true, Ordering::Relaxed);
    } else if windows.dispatch_cursor.is_none() && (next_start.is_some() || window_start > 0) {
        let mut starts = oversized_window_starts().lock();
        match next_start {
            Some(start) => starts.insert(dir_path.to_path_buf(), start),
            None => starts.remove(dir_path),
        };
    }
    if retain_reads {
        // Completing a listing does not complete its subtree. Reuse the
        // parent names so the next funded slice can reach queued deep work.
        windows.reads.lock().retain(dir_path, read);
    }
}

/// Dispatch one child before returning to the parent. The frame carries the
/// current child until its task is handled, including a crossed-mount handoff.
/// Across walks only the read page survives; current roots/policy are reapplied
/// by the normal root-to-child traversal, never by replaying queued work.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn dispatch_turn(
    mut parent: WorkItem,
    read: DirectoryRead,
    mut frame: Box<DispatchFrame>,
    work: &WorkQueue,
    results: &mut ResultBatch<'_>,
    config: &WalkerConfig,
    windows: &DirWindows,
    heartbeat: Option<&Arc<dyn Fn() + Send + Sync>>,
    cancel: &AtomicBool,
    completion: &mut TaskCompletion,
) {
    completion.flush = true;
    // A completed listing is useful discovery even when its child cycle
    // needs several slices. It is not a completed subtree: frame and queue
    // receipts keep every unfinished descendant visible to the collector.
    // A scan root owes no verdict, also when an earlier walk came to the same
    // folder from a root above it and observed it there.
    if !frame.emitted && (parent.depth == 0 || !read.observed.load(Ordering::Relaxed)) {
        frame.emitted = true;
        if !emit_dispatch_parent(&parent, &read, results, completion, cancel) {
            frame.read = Some(read);
            return;
        }
    }

    let mut skipped = 0usize;
    while frame.remaining > 0 && (parent.whole || parent.depth < config.max_depth) {
        if skipped.is_multiple_of(256)
            && let Some(beat) = heartbeat
        {
            beat();
        }
        if cancel.load(Ordering::Relaxed) {
            completion.interrupted = true;
            frame.read = Some(read);
            return;
        }
        let child_path = parent.path.join(&read.children[frame.next_child]);
        if let Some(mut child) = child_work_item(
            child_path,
            parent.depth + 1,
            parent.whole,
            parent.root_device_id,
            parent.filesystem,
            OpaqueTreeContext {
                parent_has_cargo_toml: read.signals.has_cargo_toml,
                parent_has_node_manifest: read.parent_has_node_manifest,
            },
            config,
            windows,
            results,
        ) {
            completion.defer_to(&mut parent);
            completion.flush = true;
            frame.parent = Some(parent);
            frame.read = Some(read);
            child.completion.parent = Some(frame);
            work.enqueue(child);
            return;
        }
        ChildProgress::new(&read, frame.next_child).skipped();
        advance_dispatch(
            &mut frame.next_child,
            read.children.len(),
            &mut frame.remaining,
        );
        skipped += 1;
    }
    if cancel.load(Ordering::Relaxed) {
        completion.interrupted = true;
        frame.read = Some(read);
        return;
    }
    // Resumed short walks need not repeat a parent already observed before
    // reaching its children. An uninterrupted walk still emits that parent
    // exactly once, after completing this pass's child cycle.
    if !frame.emitted && !emit_dispatch_parent(&parent, &read, results, completion, cancel) {
        frame.read = Some(read);
        return;
    }

    // Only this pass's full circular cycle can finish dispatch. The saved
    // starting index is scheduling priority, not cumulative coverage.
    frame.finished = true;
    read.dispatch_interrupted.store(false, Ordering::Relaxed);
    let window_start = read.window_start;
    let next_start = next_window_start(window_start, read.total_count, windows.size);
    if windows.dispatch_cursor.is_none() && (next_start.is_some() || window_start > 0) {
        let mut starts = oversized_window_starts().lock();
        match next_start {
            Some(start) => starts.insert(parent.path.clone(), start),
            None => starts.remove(&parent.path),
        };
    }
    windows.reads.lock().retain(&parent.path, read);
}

fn emit_dispatch_parent(
    parent: &WorkItem,
    read: &DirectoryRead,
    results: &mut ResultBatch<'_>,
    completion: &mut TaskCompletion,
    cancel: &AtomicBool,
) -> bool {
    if parent.depth == 0 {
        return true;
    }
    let Some(meta) = parent.expected_metadata.as_deref() else {
        return true;
    };
    let mut metadata = entry_metadata(meta);
    if read.content_size > 0 {
        metadata.content_size_bytes = read.content_size;
    }
    results.push_observed(
        WalkEntry {
            path: parent.path.clone(),
            metadata,
            depth: parent.depth,
            structural_signals: read.signals,
            is_open: false,
            opaque_tree: parent.opaque_tree.as_deref().cloned(),
        },
        completion,
        Some(Arc::clone(&read.observed)),
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn child_work_item(
    path: PathBuf,
    depth: usize,
    parent_whole: bool,
    root_device_id: u64,
    filesystem: WalkFilesystem,
    context: OpaqueTreeContext,
    config: &WalkerConfig,
    windows: &DirWindows,
    results: &ResultBatch<'_>,
) -> Option<WorkItem> {
    let exclusion = windows.exclusions.relation(&path, config.follow_symlinks);
    if exclusion == ExclusionRelation::Excluded || windows.known_empty.contains(&path) {
        windows.omit(&path);
        return None;
    }
    if exclusion == ExclusionRelation::OtherDisk {
        windows.omit_beyond(&path);
        return None;
    }
    let mut opaque_tree = if config.opaque_pruning {
        classify_opaque_tree(&path, context)
    } else {
        // V1 recursively measures products, but dependency storage is a
        // protection boundary rather than an optional traversal shortcut.
        classify_swiftpm_tree(&path)
            .filter(|tree| tree.disposition == OpaqueTreeDisposition::ProtectedOpaque)
    };
    if opaque_tree
        .as_ref()
        .is_some_and(|opaque| opaque.disposition == OpaqueTreeDisposition::ProtectedOpaque)
    {
        windows.omit(&path);
        return None;
    }
    if exclusion == ExclusionRelation::ContainsExcluded {
        opaque_tree = Some(excluded_descendant_signal());
    }
    let expected_metadata = if opaque_tree
        .as_ref()
        .is_some_and(|opaque| opaque.disposition == OpaqueTreeDisposition::CandidateOpaque)
    {
        // Bind structural classification to this object before admission.
        let Ok(meta) = metadata_for_path(&path, config.follow_symlinks) else {
            results.mark_unfinished(&path);
            return None;
        };
        if !config.cross_devices && device_id(&meta) != root_device_id {
            windows.omit_beyond(&path);
            return None;
        }
        Some(Box::new(meta))
    } else {
        None
    };
    Some(WorkItem {
        whole: parent_whole || windows.whole_folders.contains(&path),
        path,
        depth,
        root_device_id,
        opaque_tree: opaque_tree.map(Box::new),
        filesystem,
        expected_metadata,
        dispatch: None,
        completion: TaskCompletion::default(),
    })
}

/// A folder with an excluded path or another disk in it is passed through, like
/// any ordinary folder. It never becomes a candidate, so it gets no veto of its
/// own either, and what else lies in it is judged by itself (bd-0hvg). That loses
/// nothing: a `target` in such a folder is as safe to delete as one in any
/// project, and the executor looks again for markers above and exclusions inside.
fn excluded_descendant_signal() -> OpaqueTreeClassification {
    OpaqueTreeClassification {
        disposition: OpaqueTreeDisposition::SignalOnly,
        reason: "contains an excluded path or another disk".into(),
        classification: ArtifactClassification::unknown(),
        registry_classification: false,
        tree_last_modified: None,
        tree_activity_incomplete: false,
    }
}

/// Preserve the opaque probe's allocated-byte, freshness, and structural
/// evidence while running it under the candidate's device admission.
#[allow(clippy::too_many_arguments)]
fn emit_opaque_candidate(
    path: PathBuf,
    depth: usize,
    root_dev: u64,
    mut opaque_tree: Option<OpaqueTreeClassification>,
    meta: &fs::Metadata,
    config: &WalkerConfig,
    results: &mut ResultBatch<'_>,
    heartbeat: Option<&Arc<dyn Fn() + Send + Sync>>,
    cancel: &AtomicBool,
    pause: &AtomicBool,
    completion: &mut TaskCompletion,
) {
    let mut emeta = entry_metadata(meta);
    let mut probe_signals = StructuralSignals::default();
    if emeta.is_dir {
        let probe = opaque_tree_probe_while(
            &path,
            config.cross_devices,
            root_dev,
            OPAQUE_SIZE_PROBE_BUDGET,
            || !wait_while_paused(pause, cancel, heartbeat),
        );
        emeta.tree_last_modified = probe.newest_mtime.max(
            opaque_tree
                .as_ref()
                .and_then(|opaque| opaque.tree_last_modified),
        );
        if let Some(opaque) = opaque_tree.as_mut() {
            // The normal walk has a larger allowance than index replay,
            // but its own partial sample still cannot establish idleness.
            opaque.tree_activity_incomplete =
                opaque.classification.requires_complete_tree_activity() && !probe.complete;
        }
        probe_signals = probe.signals;
        let measured = emeta
            .content_size_bytes
            .saturating_add(probe.allocated_bytes);
        // Only a budget- or cancellation-truncated probe retains the size
        // floor. Flooring an otherwise complete small tree invents bytes.
        emeta.content_size_bytes = if probe.truncated {
            measured.max(OPAQUE_CANDIDATE_SIZE_FLOOR)
        } else {
            measured
        };
    }
    let walk_entry = WalkEntry {
        path,
        metadata: emeta,
        depth,
        structural_signals: probe_signals,
        is_open: false,
        opaque_tree,
    };
    results.push_observed(walk_entry, completion, None, cancel);
}

/// The parent-directory context [`classify_opaque_tree`] needs for `path`,
/// read the way the walker reads it while descending: a Cargo manifest or a
/// Node manifest/lockfile beside the candidate.
#[must_use]
pub fn opaque_context_for_path(path: &Path) -> OpaqueTreeContext {
    let mut context = OpaqueTreeContext::default();
    let Some(parent) = path.parent() else {
        return context;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return context;
    };
    for entry in entries.flatten() {
        match entry.file_name().to_string_lossy().as_ref() {
            "cargo.toml" | "Cargo.toml" => context.parent_has_cargo_toml = true,
            "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb" => context.parent_has_node_manifest = true,
            _ => {}
        }
    }
    context
}

/// Allocated bytes of `dir`'s immediate regular files.
///
/// Read much as a measuring walk reads them: up to [`MAX_ENTRIES_PER_DIR`]
/// entries (the first ones; the walk reads its current window of a longer
/// listing), with subdirectories and symlinks adding nothing. For a consumer
/// of a walk
/// [without file sizes](DirectoryWalker::without_file_sizes). An unreadable
/// directory yields 0.
#[must_use]
pub fn immediate_file_bytes(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut allocation = ReclaimableAllocation::default();
    for meta in entries
        .take(MAX_ENTRIES_PER_DIR as usize)
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|ft| ft.is_file()))
        .filter_map(|entry| entry.metadata().ok())
    {
        allocation.observe(&meta);
    }
    allocation.bytes()
}

/// Structural signals for one directory from its immediate children, for
/// callers that re-examine a single path outside a walk (index replay).
/// A non-directory or unreadable path yields no signals.
#[must_use]
pub fn structural_signals_for_path(path: &Path) -> StructuralSignals {
    let Ok(entries) = fs::read_dir(path) else {
        return StructuralSignals::default();
    };
    signals_from_children(entries.flatten().map(|entry| entry.file_name()), path)
}

/// A priority nomination needs a complete listing: a source marker can be
/// the last entry in a wide cache. Discard the prefix on read error or yield.
pub(crate) fn read_structural_signals_while(
    path: &Path,
    mut permitted: impl FnMut() -> bool,
) -> std::io::Result<StructuralSignals> {
    let entries = fs::read_dir(path)?;
    try_signals_from_children(
        entries.map(|entry| {
            if !permitted() {
                return Err(ErrorKind::Interrupted.into());
            }
            entry.map(|entry| entry.file_name())
        }),
        path,
    )
}

/// Positive build-layout evidence uses the spelling observed by the live walk.
fn note_build_marker(signals: &mut StructuralSignals, name: &str) {
    match name {
        "incremental" => signals.has_incremental = true,
        "deps" => signals.has_deps = true,
        "build" => signals.has_build = true,
        ".fingerprint" => signals.has_fingerprint = true,
        _ => {}
    }
}

fn is_object_name(name: &std::ffi::OsStr) -> bool {
    Path::new(name)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| {
            ["o", "rlib", "rmeta", "d"]
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

pub(crate) fn signals_from_children(
    child_names: impl IntoIterator<Item = impl AsRef<std::ffi::OsStr>>,
    path: &Path,
) -> StructuralSignals {
    let Ok(signals) = try_signals_from_children(
        child_names
            .into_iter()
            .map(Ok::<_, std::convert::Infallible>),
        path,
    );
    signals
}

fn try_signals_from_children<E>(
    child_names: impl IntoIterator<Item = std::result::Result<impl AsRef<std::ffi::OsStr>, E>>,
    path: &Path,
) -> std::result::Result<StructuralSignals, E> {
    let mut signals = StructuralSignals::default();
    let mut object_count = 0u64;
    let mut total_count = 0u64;

    for name in child_names {
        let name = name?;
        total_count += 1;
        let name = name.as_ref();
        let spelling = name.to_string_lossy();
        // Keep replay's conservative source and venv vetoes, including on
        // case-insensitive volumes. Case-folding may suppress cleanup, but
        // must never manufacture affirmative build or cache evidence.
        if spelling.eq_ignore_ascii_case(".git") {
            signals.has_git = true;
        } else if spelling.eq_ignore_ascii_case("cargo.toml") {
            signals.has_cargo_toml = true;
        } else if spelling.eq_ignore_ascii_case("Package.swift") {
            signals.has_package_swift = true;
        } else if spelling.eq_ignore_ascii_case("pyvenv.cfg") {
            signals.has_pyvenv_cfg = true;
        } else if spelling == "CACHEDIR.TAG" {
            signals.has_cachedir_tag = is_valid_cachedir_tag(&path.join("CACHEDIR.TAG"));
        } else {
            note_build_marker(&mut signals, &spelling);
        }
        if is_object_name(name) {
            object_count += 1;
        }
    }

    if total_count > 0 && object_count > 0 {
        signals.mostly_object_files = object_count * 2 >= total_count;
    }

    Ok(signals)
}

/// The mandatory signature line that opens a `CACHEDIR.TAG` file, per the Cache
/// Directory Tagging Standard (<https://bford.info/cachedir/>). A conforming
/// file's contents begin with exactly these 43 bytes.
const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Returns true when `path` is a valid `CACHEDIR.TAG` file — i.e. its contents
/// begin with the standard signature line. The read is bounded to the signature
/// length so a large or adversarial file that merely shares the name cannot cost
/// more than a couple of hundred bytes of I/O, and cannot falsely mark a
/// directory as a reclaimable cache.
pub(crate) fn is_valid_cachedir_tag(path: &Path) -> bool {
    use std::io::Read;

    // A cache tag is an ordinary file, never a link or special file. Precheck
    // to avoid opening devices, then check the opened descriptor as well: the
    // pathname can change between the two observations.
    let Ok(before) = fs::symlink_metadata(path) else {
        return false;
    };
    if !before.is_file() {
        return false;
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // NONBLOCK also covers replacement by a FIFO after the precheck.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let Ok(mut file) = options.open(path) else {
        return false;
    };
    let Ok(opened) = file.metadata() else {
        return false;
    };
    if !same_tag_observation(&before, &opened) {
        return false;
    }
    let mut buf = [0u8; CACHEDIR_TAG_SIGNATURE.len()];
    if file.read_exact(&mut buf).is_err() || buf != CACHEDIR_TAG_SIGNATURE {
        return false;
    }
    // Do not publish positive evidence for a tag that was replaced or changed
    // while its signature was read. This is observation, not a deletion lease.
    file.metadata()
        .is_ok_and(|after| same_tag_observation(&opened, &after))
        && fs::symlink_metadata(path).is_ok_and(|current| same_tag_observation(&opened, &current))
}

fn same_tag_observation(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    if !after.is_file()
        || before.len() != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        before.created().ok() == after.created().ok()
    }
}

/// Allocated on-disk size of an entry in bytes.
///
/// On Unix this is `st_blocks * 512` (POSIX defines `st_blocks` in 512-byte
/// units regardless of the filesystem block size), which reflects the space
/// actually consumed on the volume. This is what a disk-pressure tool must
/// score and rank on: a sparse file contributes only its allocated blocks
/// (possibly 0), not its apparent logical length, so "reclaiming this frees
/// N bytes" holds. On non-Unix platforms falls back to the apparent length.
fn allocated_size(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// Extract `EntryMetadata` from `fs::Metadata` (Unix-specific fields via MetadataExt).
/// Entry metadata for a stat result (allocated size on Unix, no tree probe).
pub(crate) fn entry_metadata(meta: &fs::Metadata) -> EntryMetadata {
    let file_type = meta.file_type();
    let kind = if file_type.is_symlink() {
        FsEntryKind::Symlink
    } else if meta.is_dir() {
        FsEntryKind::Directory
    } else if meta.is_file() {
        FsEntryKind::File
    } else {
        FsEntryKind::Other
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let size = allocated_size(meta);
        EntryMetadata {
            size_bytes: size,
            // Removing one of several names releases no file blocks. Directory
            // link counts have different semantics; the walker sizes their contents.
            content_size_bytes: if !meta.is_dir() && meta.nlink() > 1 {
                0
            } else {
                size
            },
            modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            created: meta.created().ok(),
            tree_last_modified: None,
            is_dir: meta.is_dir(),
            inode: meta.ino(),
            device_id: meta.dev(),
            kind,
            permissions: meta.mode(),
        }
    }
    #[cfg(not(unix))]
    {
        let size = meta.len();
        EntryMetadata {
            size_bytes: size,
            content_size_bytes: size,
            modified: meta.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            created: meta.created().ok(),
            tree_last_modified: None,
            is_dir: meta.is_dir(),
            inode: 0,
            device_id: 0,
            kind,
            permissions: 0,
        }
    }
}

fn metadata_for_path(path: &Path, follow_symlinks: bool) -> std::io::Result<fs::Metadata> {
    if follow_symlinks {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
}

pub fn identity_for_path(path: &Path, follow_symlinks: bool) -> std::io::Result<FsIdentity> {
    metadata_for_path(path, follow_symlinks).map(|meta| entry_metadata(&meta).identity())
}

/// Get device ID from metadata (for cross-device detection).
pub(crate) fn device_id(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.dev()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// Collect all open files as (device, inode) pairs.
///
/// On Linux, scans /proc. Returns an empty set on non-Linux
/// or if /proc is unavailable.
pub fn collect_open_files() -> HashSet<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        collect_open_files_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        HashSet::new()
    }
}

#[cfg(target_os = "linux")]
fn collect_open_files_linux() -> HashSet<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::time::Instant;

    let mut open = HashSet::with_capacity(4096);

    let Ok(proc_dir) = fs::read_dir("/proc") else {
        return open;
    };

    let deadline = Instant::now() + OPEN_FILES_SCAN_BUDGET;
    let mut pids_scanned: usize = 0;

    for proc_entry in proc_dir.flatten() {
        // Budget checks: stop if we've exceeded time or PID limits.
        if pids_scanned >= OPEN_FILES_MAX_PIDS || Instant::now() >= deadline {
            // We do not log here to avoid spamming stderr every batch.
            // The logic fails conservative (partial set = some open files might be missed),
            // but this prevents the daemon from hanging the system.
            break;
        }

        let pid_name = proc_entry.file_name();
        let pid_bytes = pid_name.as_bytes();

        // Only numeric directories (PIDs).
        if pid_bytes.is_empty() || !pid_bytes.iter().all(u8::is_ascii_digit) {
            continue;
        }

        pids_scanned += 1;

        let Ok(fd_entries) = fs::read_dir(proc_entry.path().join("fd")) else {
            continue;
        };

        for fd_entry in fd_entries.flatten() {
            // DirEntry::metadata follows the /proc/<pid>/fd symlink to the target.
            if let Ok(meta) = fd_entry.metadata() {
                open.insert((meta.dev(), meta.ino()));
            }
        }
    }

    open
}

/// Maximum child entries of one directory a pass processes (stats, queues).
///
/// Large enough to cover big project directories in full (node_modules,
/// flat object directories). A directory listing more is processed one
/// window of this many entries per pass, the window moving on each pass, so
/// a huge temp root has no permanent blind spot.
pub const MAX_ENTRIES_PER_DIR: u32 = 65_536;

/// Maximum names read from one directory per pass. Past the processing
/// window only names are checked, for a `.sbh-protect` marker and structural
/// signals; this bounds even that.
pub const MAX_NAMES_READ_PER_DIR: u32 = 16 * MAX_ENTRIES_PER_DIR;

/// The next pass's window start, per directory that listed more entries than
/// its window. Process-wide, so the daemon's successive passes take turns
/// through a large directory. A command that walks once has no next pass, see
/// [`DirectoryWalker::with_whole_listings`].
static OVERSIZED_WINDOW_STARTS: OnceLock<parking_lot::Mutex<HashMap<PathBuf, u32>>> =
    OnceLock::new();

fn oversized_window_starts() -> &'static parking_lot::Mutex<HashMap<PathBuf, u32>> {
    OVERSIZED_WINDOW_STARTS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

/// Which entries of each directory listing a walk processes.
struct DirWindows {
    /// Entries processed per directory per pass.
    size: u32,
    /// Names read per directory per pass.
    names: u32,
    /// See [`DirectoryWalker::with_only_child`].
    only_child: Option<OsString>,
    /// Window starts as of the walk's start, read without locking.
    starts: HashMap<PathBuf, u32>,
    /// Speculative name enumeration, never subtree-completion evidence.
    reads: Arc<parking_lot::Mutex<ReadAhead>>,
    /// Shared receipt also used by queued dispatch frames on cancellation.
    gaps: Arc<parking_lot::Mutex<WalkGaps>>,
    /// Per-walk registration epoch for durable branch-priority cells.
    dispatch_cursor: Option<DispatchContext>,
    /// Root-mapped exclusions, renewed before this walk begins.
    exclusions: WalkExclusions,
    /// See [`DirectoryWalker::with_known_empty`].
    known_empty: Arc<HashSet<PathBuf>>,
    /// See [`DirectoryWalker::with_whole_folders`].
    whole_folders: Arc<HashSet<PathBuf>>,
}

impl DirWindows {
    /// Policy keeps the walk out of `path` and everything in it.
    fn omit(&self, path: &Path) {
        self.gaps.lock().skip(path, Below::Unknown);
    }

    /// The walk ends at `path`: a mount boundary, or the depth limit. Another
    /// scan root may lie beyond it and be walked in its own right, as ts2's
    /// `/data/tmp/cargo-target` on its own disk below `/data/tmp`.
    fn omit_beyond(&self, path: &Path) {
        self.gaps.lock().skip(path, Below::Separate);
    }
}

/// Where the next pass's window starts, after a pass that processed
/// `start..start + size` of a listing of `read` names; `None` when the whole
/// listing fits one window. Windows run to the end of the listing, then
/// start over from the top.
fn next_window_start(start: u32, read: u32, size: u32) -> Option<u32> {
    if start > 0 && start >= read {
        return Some(0);
    }
    if start == 0 && read <= size {
        return None;
    }
    let next = start.saturating_add(size);
    Some(if next >= read { 0 } else { next })
}

/// Maximum wall time to spend scanning /proc for open file ancestors.
///
/// The budget is wall time, but the daemon runs at `Nice=19` under the
/// unit's `CPUQuota=10%`: it gets at most 0.1 CPU-second per wall second,
/// less on a loaded host. At 5 s the sweep had ~0.5 CPU-s, which a busy agent
/// host (1,600 processes, 40k fds, load 64) could not fit, so every deletion
/// batch failed closed (logged then as SBH-3003, now SBH-3005) while the disk
/// sat at 100% (css,
/// 2026-09-24). 30 s keeps the sweep bounded and fail-closed with room to
/// finish under the quota.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const OPEN_FILES_SCAN_BUDGET: Duration = Duration::from_secs(30);

/// Maximum number of PIDs to scan before bailing out.
/// Increased to 50,000 to handle busy swarm machines without false-negative open checks.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const OPEN_FILES_MAX_PIDS: usize = 50_000;

/// Collect absolute open-path ancestors for open file descriptors under `root_paths`.
///
/// For each open file path, all ancestors are inserted, allowing O(1) subtree-open
/// checks with `is_path_open_by_ancestor`.
///
/// Returns `(ancestors, is_complete)`. If `is_complete` is false, scanning was
/// truncated due to budget limits, and open checks may yield false negatives.
pub fn collect_open_path_ancestors(root_paths: &[PathBuf]) -> (HashSet<PathBuf>, bool) {
    #[cfg(target_os = "linux")]
    {
        collect_open_path_ancestors_linux(root_paths)
    }
    #[cfg(not(target_os = "linux"))]
    {
        collect_open_path_ancestors_platform(root_paths)
    }
}

#[derive(Debug, Clone)]
struct CachedOpenPathAncestors {
    roots: Vec<PathBuf>,
    collected_at: Instant,
    paths: Arc<HashSet<PathBuf>>,
    complete: bool,
}

static OPEN_PATH_ANCESTOR_CACHE: parking_lot::Mutex<Option<CachedOpenPathAncestors>> =
    parking_lot::Mutex::new(None);

/// Owned snapshot for callers that need to modify the set. Read-only scans
/// can avoid copying every path with [`collect_open_path_ancestors_shared`].
#[must_use]
pub fn collect_open_path_ancestors_cached(
    root_paths: &[PathBuf],
    cache_ttl: Duration,
) -> (HashSet<PathBuf>, bool) {
    let (paths, complete) = collect_open_path_ancestors_shared(root_paths, cache_ttl);
    (Arc::unwrap_or_clone(paths), complete)
}

/// Share the resolved ancestor set and its coverage verdict across scan passes.
/// A zero TTL bypasses the cache. Mutation checks still require fresh evidence.
#[must_use]
pub fn collect_open_path_ancestors_shared(
    root_paths: &[PathBuf],
    cache_ttl: Duration,
) -> (Arc<HashSet<PathBuf>>, bool) {
    open_path_snapshot(
        &OPEN_PATH_ANCESTOR_CACHE,
        root_paths,
        cache_ttl,
        Instant::now(),
        collect_open_path_ancestors,
    )
}

/// Share an ancestor snapshot with its original collection start time.
/// A caller retaining the snapshot must measure freshness from this time,
/// including when this lookup reused evidence from another scan.
#[must_use]
pub fn collect_open_path_ancestors_shared_with_timestamp(
    root_paths: &[PathBuf],
    cache_ttl: Duration,
) -> (Arc<HashSet<PathBuf>>, bool, Instant) {
    open_path_snapshot_with_timestamp(
        &OPEN_PATH_ANCESTOR_CACHE,
        root_paths,
        cache_ttl,
        Instant::now(),
        collect_open_path_ancestors,
    )
}

fn open_path_snapshot(
    cache: &parking_lot::Mutex<Option<CachedOpenPathAncestors>>,
    root_paths: &[PathBuf],
    cache_ttl: Duration,
    now: Instant,
    collect: impl FnOnce(&[PathBuf]) -> (HashSet<PathBuf>, bool),
) -> (Arc<HashSet<PathBuf>>, bool) {
    let (paths, complete, _) =
        open_path_snapshot_with_timestamp(cache, root_paths, cache_ttl, now, collect);
    (paths, complete)
}

fn open_path_snapshot_with_timestamp(
    cache: &parking_lot::Mutex<Option<CachedOpenPathAncestors>>,
    root_paths: &[PathBuf],
    cache_ttl: Duration,
    now: Instant,
    collect: impl FnOnce(&[PathBuf]) -> (HashSet<PathBuf>, bool),
) -> (Arc<HashSet<PathBuf>>, bool, Instant) {
    if cache_ttl.is_zero() {
        let (paths, complete) = collect(root_paths);
        return (Arc::new(paths), complete, now);
    }

    let roots = normalized_root_cache_key(root_paths);
    if let Some(cached) = cache.lock().as_ref()
        && cached.roots == roots
        && now.duration_since(cached.collected_at) <= cache_ttl
    {
        return (
            Arc::clone(&cached.paths),
            cached.complete,
            cached.collected_at,
        );
    }

    let (paths, complete) = collect(&roots);
    let paths = Arc::new(paths);
    let previous = cache.lock().replace(CachedOpenPathAncestors {
        roots,
        collected_at: now,
        paths: Arc::clone(&paths),
        complete,
    });
    // Releasing the last reader can free thousands of paths. Unlock first.
    drop(previous);
    (paths, complete, now)
}

fn normalized_open_roots(root_paths: &[PathBuf]) -> Vec<(PathBuf, usize)> {
    root_paths
        .iter()
        .map(|path| {
            let normalized = crate::core::paths::resolve_absolute_path(path);
            let depth = normalized.components().count();
            (normalized, depth)
        })
        .collect()
}

fn common_open_file_probe_root(normalized_roots: &[(PathBuf, usize)]) -> Option<PathBuf> {
    let (first, _) = normalized_roots.first()?;
    let mut candidate = first.as_path();

    while !normalized_roots
        .iter()
        .all(|(root, _)| root.starts_with(candidate))
    {
        candidate = candidate.parent()?;
    }

    // Do not collapse unrelated roots to the filesystem root. A root-wide
    // process-fd query is broader than the per-candidate fallback and can be
    // prohibitively expensive on busy developer machines.
    candidate.parent()?;
    Some(candidate.to_path_buf())
}

fn add_open_path_ancestor_chain(
    ancestors: &mut HashSet<PathBuf>,
    target: &Path,
    normalized_roots: &[(PathBuf, usize)],
) {
    if !target.is_absolute() {
        return;
    }
    let normalized_target = resolve_path_in_use(target);
    let stop_at = if normalized_roots.is_empty() {
        None
    } else {
        normalized_roots
            .iter()
            .filter(|(root, _)| normalized_target.starts_with(root))
            // Stop at the outermost matching root so nested-root callers
            // still get ancestor coverage for parent candidates.
            .min_by_key(|(_, depth)| *depth)
            .map(|(root, _)| root.as_path())
    };
    if !normalized_roots.is_empty() && stop_at.is_none() {
        return;
    }

    let mut current = Some(normalized_target.as_path());
    while let Some(path) = current {
        if !ancestors.insert(path.to_path_buf()) {
            break; // Already seen this ancestor chain — skip rest.
        }
        if Some(path) == stop_at {
            break;
        }
        let Some(parent) = path.parent() else {
            break;
        };
        if parent == path {
            break;
        }
        current = Some(parent);
    }
}

#[cfg(target_os = "linux")]
fn collect_open_path_ancestors_linux(root_paths: &[PathBuf]) -> (HashSet<PathBuf>, bool) {
    let (targets, complete) = collect_open_file_targets_linux();
    checked_open_path_ancestors_for_roots(&targets, complete, root_paths)
}

/// Every absolute path some process holds open, from one walk of
/// `/proc/*/fd`, plus whether its visible scope was completely inspected.
/// Permission, I/O and budget failures all revoke complete coverage.
///
/// This is the expensive part of an open-file check and does not depend on
/// which candidates are being checked, so one fresh walk serves a mutation
/// batch. Across batches, deletion may reuse positive observations only to
/// keep candidates; an earlier absence never authorizes a later removal
/// (see `deletion::OPEN_SWEEP_REUSE_WINDOW`).
#[cfg(target_os = "linux")]
pub(crate) fn collect_open_file_targets_linux() -> (Vec<PathBuf>, bool) {
    crate::platform::linux::process::read_open_file_targets()
        .unwrap_or_else(|_| (Vec::new(), false))
}

/// The open-path ancestor index for `root_paths`, built from a list of open
/// file targets (see [`collect_open_file_targets_linux`]).
#[cfg(target_os = "linux")]
pub(crate) fn open_path_ancestors_for_roots(
    targets: &[PathBuf],
    root_paths: &[PathBuf],
) -> HashSet<PathBuf> {
    let normalized_roots = normalized_open_roots(root_paths);
    let mut ancestors = HashSet::with_capacity(4096);
    if normalized_roots.is_empty() {
        return ancestors;
    }
    for target in targets {
        add_open_path_ancestor_chain(&mut ancestors, target, &normalized_roots);
    }
    ancestors
}

/// File descriptors, executable images, and memory mappings have different
/// lifetimes. A process can close its last descriptor and keep using the
/// bytes. Refresh executable and mapping evidence for the remaining mutation
/// candidates; positive directory references already protect their scope.
pub(crate) fn mutation_reference_paths(
    platform: &dyn crate::platform::pal::Platform,
    roots: &[PathBuf],
    (mut paths, complete): (HashSet<PathBuf>, bool),
    continue_scan: &dyn Fn() -> bool,
) -> (HashSet<PathBuf>, bool) {
    if !complete || !continue_scan() {
        return (paths, false);
    }
    let mut unchecked: Vec<_> = roots
        .iter()
        .filter(|root| !is_path_open_by_ancestor(root, &paths))
        .cloned()
        .collect();
    if unchecked.is_empty() {
        return (paths, true);
    }

    let normalized = normalized_open_roots(&unchecked);
    if !continue_scan() {
        return (paths, false);
    }
    let Ok(images) = platform.executables_under_roots(&unchecked) else {
        return (paths, false);
    };
    for process in images.processes {
        if !continue_scan() {
            return (paths, false);
        }
        let Some(image) = process.executable.filter(|path| path.is_absolute()) else {
            return (paths, false);
        };
        add_open_path_ancestor_chain(&mut paths, &image, &normalized);
    }
    if !images.complete || !continue_scan() {
        return (paths, false);
    }
    unchecked.retain(|root| !is_path_open_by_ancestor(root, &paths));
    if unchecked.is_empty() {
        return (paths, true);
    }
    if !continue_scan() {
        return (paths, false);
    }
    let Ok(regions) = platform.mmap_regions_under_roots_fresh(&unchecked) else {
        return (paths, false);
    };
    // One shared library can occur in thousands of regions across processes.
    let files: HashSet<_> = regions.into_iter().map(|region| region.path).collect();
    for file in files {
        if !continue_scan() {
            return (paths, false);
        }
        if !file.is_absolute() {
            return (paths, false);
        }
        add_open_path_ancestor_chain(&mut paths, &file, &normalized);
    }
    (paths, continue_scan())
}

/// Refresh build declarations independently of a reusable descriptor snapshot.
/// Incomplete fresh discovery must never inherit a cached complete verdict.
#[cfg(target_os = "linux")]
pub(crate) fn checked_open_path_ancestors_for_roots(
    targets: &[PathBuf],
    descriptor_complete: bool,
    root_paths: &[PathBuf],
) -> (HashSet<PathBuf>, bool) {
    checked_open_path_ancestors_with_builds(
        targets,
        descriptor_complete,
        root_paths,
        crate::platform::linux::process::read_build_directory_snapshot,
    )
}

#[cfg(target_os = "linux")]
fn checked_open_path_ancestors_with_builds(
    targets: &[PathBuf],
    descriptor_complete: bool,
    root_paths: &[PathBuf],
    build_snapshot: impl FnOnce() -> (Vec<(i32, PathBuf)>, bool),
) -> (HashSet<PathBuf>, bool) {
    let mut ancestors = open_path_ancestors_for_roots(targets, root_paths);
    if root_paths.is_empty() {
        return (ancestors, descriptor_complete);
    }
    let (directories, build_complete) = build_snapshot();
    let all_known = build_scopes::add_candidate_scopes(
        directories,
        &normalized_open_roots(root_paths),
        &mut ancestors,
    );
    let complete = descriptor_complete && build_complete && all_known;
    (ancestors, complete)
}

/// Collect open path ancestors using a specific platform implementation.
pub fn collect_open_path_ancestors_with_platform(
    platform: &dyn crate::platform::pal::Platform,
    root_paths: &[PathBuf],
) -> (HashSet<PathBuf>, bool) {
    collect_open_path_ancestors_with_check(platform, root_paths, &|| true)
}

/// The mutation observer retains its own deadline and cancellation permit.
/// Check it between native phases; a stopped worker must not begin another
/// whole-process survey after the caller has already retained the candidates.
pub(crate) fn collect_open_path_ancestors_with_check(
    platform: &dyn crate::platform::pal::Platform,
    root_paths: &[PathBuf],
    continue_scan: &dyn Fn() -> bool,
) -> (HashSet<PathBuf>, bool) {
    if !continue_scan() {
        return (HashSet::new(), false);
    }
    let normalized_roots = normalized_open_roots(root_paths);
    if normalized_roots.is_empty() {
        return (HashSet::new(), true);
    }

    let mut ancestors = HashSet::with_capacity(4096);
    // Preserve positive build-scope evidence even when its own observation or
    // a later fd query is incomplete. Either missing source revokes coverage.
    let (build_directories, build_complete) = platform.build_directories_in_use_checked();
    let all_known =
        build_scopes::add_candidate_scopes(build_directories, &normalized_roots, &mut ancestors);
    if !continue_scan() {
        return (ancestors, false);
    }
    let mut incomplete = !build_complete || !all_known;
    // A process working inside a tree uses it, whatever it holds open. The
    // Linux sweep counts it too, in `reference_scan::open_targets_with`.
    if let Ok(processes) = platform.process_list_without_command_lines() {
        for cwd in processes.iter().filter_map(others_working_directory) {
            add_open_path_ancestor_chain(&mut ancestors, cwd, &normalized_roots);
        }
    } else {
        incomplete = true;
    }
    if !continue_scan() {
        return (ancestors, false);
    }
    let probe_roots = common_open_file_probe_root(&normalized_roots).map_or_else(
        || {
            normalized_roots
                .iter()
                .map(|(root, _)| root.clone())
                .collect::<Vec<_>>()
        },
        |root| vec![root],
    );
    if !continue_scan() {
        return (ancestors, false);
    }
    let Ok(result) = platform.open_files_under_roots(&probe_roots) else {
        return (ancestors, false);
    };
    if !result.complete {
        incomplete = true;
    }
    for open_file in result.files {
        if !continue_scan() {
            return (ancestors, false);
        }
        if own_directory_handle(&open_file) {
            continue;
        }
        add_open_path_ancestor_chain(&mut ancestors, &open_file.path, &normalized_roots);
    }

    (ancestors, !incomplete && continue_scan())
}

#[cfg(not(target_os = "linux"))]
fn collect_open_path_ancestors_platform(root_paths: &[PathBuf]) -> (HashSet<PathBuf>, bool) {
    collect_open_path_ancestors_with_platform(&crate::platform::current(), root_paths)
}

#[derive(Debug, Clone)]
struct CachedActiveReferenceIndex {
    platform_name: &'static str,
    roots: Vec<PathBuf>,
    // A scope snapshot binds the supplied aliases too. Equal resolved roots
    // must not reuse a snapshot that only knows a different input spelling.
    input_roots: Vec<PathBuf>,
    collected_at: Instant,
    index: ActiveReferenceIndex,
}

static ACTIVE_REFERENCE_INDEX_CACHE: OnceLock<
    parking_lot::Mutex<Option<CachedActiveReferenceIndex>>,
> = OnceLock::new();

fn normalized_root_cache_key(root_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots = root_paths
        .iter()
        .map(|path| crate::core::paths::resolve_absolute_path(path))
        .collect::<Vec<_>>();
    roots.sort();
    roots.dedup();
    roots
}

/// The folder whose use keeps `candidate`: the project for what its programs
/// load while they run, for anything else the candidate itself (bd-huis,
/// bd-7ou5).
///
/// `next start` works in the project folder and opens a file of `.next` only for
/// as long as it reads it, so a running site shows no use of `.next` itself. Any
/// other server reads its `node_modules` and its own bundle that way, too.
pub(crate) fn use_scope(candidate: &Path) -> &Path {
    candidate
        .parent()
        .filter(|_| super::protection::is_loaded_by_its_project(candidate))
        .unwrap_or(candidate)
}

/// Whether `process` is a Next.js server with no site in the folder it works in.
///
/// `next start DIR` does not go to DIR, and opens a file of the build only
/// while it reads it. So the server may run on any `.next`, and keeps them all.
/// Next.js gives its servers this name. One whose folder has been deleted has
/// lost its build with it.
fn is_next_server_elsewhere(process: &crate::platform::types::ProcessInfo) -> bool {
    let Some(folder) = others_working_directory(process)
        .filter(|_| process.name.starts_with("next-server"))
        .filter(|folder| {
            let shown = folder.as_os_str().as_encoded_bytes();
            !shown.ends_with(b" (deleted)")
        })
    else {
        return false;
    };
    // The build can be a link to a disk that its folder is not on.
    let build = folder.join(".next");
    let is_built = ask(&build, |build| Ok(build.is_dir()));
    let has_sources = || ask(folder, |folder| Ok(holds_next_sources(folder)));
    match is_built.and_then(|built| Ok(built || has_sources()?)) {
        Ok(true) => return false,
        Ok(false) => {}
        // It is on a disk that does not answer.
        Err(_) => return true,
    }
    // The folder of a container may be one that sbh does not have, even on a
    // server that only the container knows.
    let own = PathBuf::from(format!("/proc/{}/cwd", process.pid));
    let there = own.clone();
    let has_a_site = move || Ok(there.join(".next").is_dir() || holds_next_sources(&there));
    !ask_in_time(&own, has_a_site).unwrap_or(false)
}

/// Whether a process may run on any Next.js build, see
/// [`is_next_server_elsewhere`].
pub(crate) fn serves_an_unknown_next_build(platform: &dyn Platform) -> Result<bool> {
    let processes = platform.process_list_without_command_lines()?;
    Ok(processes.iter().any(is_next_server_elsewhere))
}

// The cache and its consumers read the same snapshot. Share all three
// projections together so a cache fill or hit never copies every path,
// process name, identity and declared build directory under the cache lock.
#[derive(Debug, Clone, Default)]
struct ReferenceEvidence {
    references: HashMap<PathBuf, ActiveReferenceSummary>,
    references_by_identity: HashMap<FsIdentity, ActiveReferenceSummary>,
    build_scopes: BuildDirectoryScopes,
    /// The first Next.js server that may run on any build.
    next_server_elsewhere: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ActiveReferenceIndex {
    evidence: Arc<ReferenceEvidence>,
    complete: bool,
    incomplete_reason: Option<String>,
}

impl Default for ActiveReferenceIndex {
    fn default() -> Self {
        Self::empty()
    }
}

impl ActiveReferenceIndex {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            evidence: Arc::default(),
            complete: true,
            incomplete_reason: None,
        }
    }

    #[must_use]
    pub fn incomplete(reason: impl Into<String>) -> Self {
        Self {
            evidence: Arc::default(),
            complete: false,
            incomplete_reason: Some(reason.into()),
        }
    }

    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.complete
    }

    /// Record that one reference source fell short. The first source to
    /// fall short names the reason, so a held candidate (and the daemon's
    /// "visibility incomplete" log line) says which sweep to look at.
    fn note_incomplete(&mut self, reason: impl FnOnce() -> String) {
        self.complete = false;
        if self.incomplete_reason.is_none() {
            self.incomplete_reason = Some(reason());
        }
    }

    #[must_use]
    pub fn incomplete_reason(&self) -> Option<&str> {
        self.incomplete_reason.as_deref().or_else(|| {
            (!self.complete)
                .then_some("active-reference inspection did not cover every visible process")
        })
    }

    #[must_use]
    pub fn summary_for(&self, path: &Path) -> ActiveReferenceSummary {
        let mut summary = self
            .evidence
            .references
            .get(path)
            .cloned()
            .unwrap_or_default();
        self.evidence
            .build_scopes
            .extend_summary(path, &mut summary);
        if let Some(reason) = self.incomplete_reason() {
            summary.mark_incomplete(reason.to_string());
        }
        summary
    }

    #[must_use]
    pub fn summary_for_identity(&self, identity: FsIdentity) -> ActiveReferenceSummary {
        self.point_summary(self.evidence.references_by_identity.get(&identity))
    }

    fn point_summary(&self, known: Option<&ActiveReferenceSummary>) -> ActiveReferenceSummary {
        let mut summary = known.cloned().unwrap_or_default();
        if let Some(reason) = self.incomplete_reason() {
            summary.mark_incomplete(reason.to_string());
        }
        summary
    }

    /// Combine point references through any observed spelling of this object
    /// with live build declarations covering its path. A build can own an
    /// entire cache without opening a single file below the candidate.
    #[must_use]
    pub fn summary_for_candidate(
        &self,
        path: &Path,
        identity: FsIdentity,
    ) -> ActiveReferenceSummary {
        // Path and identity summaries can contain the same descriptor or
        // mapping. Only add the build flags, which merge by process ID.
        let scope = use_scope(path);
        let evidence = &self.evidence;
        let used = |path: &Path, identity| {
            // On a disk that may never answer, a use is known by its path alone.
            if evidence.references_by_identity.contains_key(&identity) {
                self.summary_for_identity(identity)
            } else {
                self.point_summary(evidence.references.get(path))
            }
        };
        let mut summary = if scope == path {
            used(path, identity)
        } else {
            identity_for_path(scope, true).map_or_else(
                |error| {
                    let mut unknown = used(path, identity);
                    unknown.mark_incomplete(format!(
                        "cannot tell whether {} is in use: {error}",
                        scope.display()
                    ));
                    unknown
                },
                |identity| used(scope, identity),
            )
        };
        if super::protection::is_next_build(path)
            && let Some(server) = &self.evidence.next_server_elsewhere
        {
            summary.mark_incomplete(server.clone());
        }
        self.evidence
            .build_scopes
            .extend_summary(path, &mut summary);
        summary
    }

    fn add_reference<F>(&mut self, roots: &[PathBuf], reference_path: &Path, mut add: F)
    where
        F: FnMut(&mut ActiveReferenceSummary),
    {
        let normalized = resolve_path_in_use(reference_path);
        let stop_at = roots
            .iter()
            .filter(|root| normalized.starts_with(root))
            .min_by_key(|root| root.components().count())
            .map(PathBuf::as_path);
        let Some(stop_at) = stop_at else {
            return;
        };

        // No candidate is on another disk mounted below the root.
        let silent = silent_mounts_apart_from([stop_at]);
        let evidence = Arc::make_mut(&mut self.evidence);
        let mut current = Some(normalized.as_path());
        while let Some(path) = current {
            // Busy ancestors recur across descriptors, executables and
            // mappings. Own each spelling only on its first observation.
            if let Some(summary) = evidence.references.get_mut(path) {
                add(summary);
            } else {
                let mut summary = ActiveReferenceSummary::default();
                add(&mut summary);
                evidence.references.insert(path.to_path_buf(), summary);
            }
            if !names_silent_disk(path, &silent)
                && let Ok(meta) = fs::symlink_metadata(path)
            {
                add(evidence
                    .references_by_identity
                    .entry(entry_metadata(&meta).identity())
                    .or_default());
            }
            if path == stop_at {
                break;
            }
            let Some(parent) = path.parent() else {
                break;
            };
            if parent == path {
                break;
            }
            current = Some(parent);
        }
    }
}

/// Where a process works. It uses that tree even without an open handle
/// (bd-d1kt). sbh's own working directory does not count.
fn others_working_directory(process: &crate::platform::types::ProcessInfo) -> Option<&Path> {
    let own = i32::try_from(std::process::id()).is_ok_and(|own| own == process.pid);
    process.cwd.as_deref().filter(|_| !own)
}

fn collect_process_owners(
    platform: &dyn Platform,
    roots: &[PathBuf],
    index: &mut ActiveReferenceIndex,
) -> HashMap<i32, String> {
    let mut process_names = HashMap::new();
    let mut app_instances = Vec::new();
    // Names and working directories only: an argv read can block behind a
    // process wedged in mmap, and that would hold the scan with it.
    match platform.process_list_without_command_lines() {
        Ok(processes) => {
            for process in processes {
                if let Some(cwd) = others_working_directory(&process) {
                    index.add_reference(roots, cwd, |summary| {
                        summary
                            .indexed_process_mut(process.pid, Some(&process.name))
                            .working_directory = true;
                    });
                }
                // One is enough, and each can be a wait for a dead server.
                if index.evidence.next_server_elsewhere.is_none()
                    && is_next_server_elsewhere(&process)
                {
                    let (pid, name) = (process.pid, &process.name);
                    Arc::make_mut(&mut index.evidence).next_server_elsewhere = Some(format!(
                        "pid {pid} ({name}) may run on this build: it works in a folder without one"
                    ));
                }
                app_instances.extend(AppInstance::of_process(&process));
                process_names.insert(process.pid, process.name);
            }
        }
        Err(error) => index.note_incomplete(|| format!("process list unavailable: {error}")),
    }
    code_sign_clones::add_owners(index, roots, &app_instances);
    process_names
}

/// A build that an installed program runs from is in use between two runs, too.
fn add_installed_programs(roots: &[PathBuf], index: &mut ActiveReferenceIndex) {
    let known = super::installed_programs::known();
    if let Some(why) = &known.incomplete {
        index
            .note_incomplete(|| format!("cannot tell which builds hold installed programs: {why}"));
    }
    for installed in &known.programs {
        index.add_reference(roots, &installed.program, |summary| {
            summary
                .installed_at
                .get_or_insert_with(|| installed.installed_at.clone());
        });
    }
}

/// Collect structured active-reference evidence under scan roots using the PAL.
///
/// Unsupported PAL methods are treated as incomplete evidence rather than scan
/// failures; callers should keep any cheaper platform-specific fallback checks.
#[must_use]
pub fn collect_active_reference_index(
    platform: &dyn Platform,
    root_paths: &[PathBuf],
) -> ActiveReferenceIndex {
    let roots = root_paths
        .iter()
        .map(|path| crate::core::paths::resolve_absolute_path(path))
        .collect::<Vec<_>>();
    if roots.is_empty() {
        return ActiveReferenceIndex::empty();
    }

    let mut index = ActiveReferenceIndex {
        evidence: Arc::new(ReferenceEvidence {
            build_scopes: BuildDirectoryScopes::new(root_paths),
            ..ReferenceEvidence::default()
        }),
        complete: true,
        incomplete_reason: active_reference_visibility_warning(platform).map(str::to_string),
    };
    if index.incomplete_reason.is_some() {
        index.complete = false;
    }
    let process_names = collect_process_owners(platform, &roots, &mut index);
    add_installed_programs(&roots, &mut index);

    // The cargo home and target directory a live build names are in use for
    // as long as it runs, whatever it holds open (bd-d1kt). Coverage matters:
    // missing build metadata is unknown use, not proof that a path is idle.
    let (build_directories, build_complete) = platform.build_directories_in_use_checked();
    if !build_complete {
        index.note_incomplete(|| fell_short("build-directory sweep"));
    }
    let (build_directories, unknown) = build_scopes::where_they_lead(build_directories);
    if let Some(why) = unknown {
        index.note_incomplete(|| why);
    }
    for (pid, directory) in build_directories {
        let name = process_names.get(&pid);
        index.add_reference(&roots, &directory, |summary| {
            summary
                .indexed_process_mut(pid, name.map(String::as_str))
                .build_directory = true;
        });
        // Unlike an open-file point, a cache declaration also protects every
        // candidate below it, even when the scan root is itself inside it.
        Arc::make_mut(&mut index.evidence)
            .build_scopes
            .insert(pid, &directory, name.cloned());
    }

    // One query for all roots: a catalog pass hands over ~170 of them, and
    // asking per root swept every process once per root (bd-om52).
    match platform.open_files_under_roots(&roots) {
        Ok(result) => {
            if !result.complete {
                index.note_incomplete(|| {
                    result.incomplete_reason.as_deref().map_or_else(
                        || fell_short("open-file sweep"),
                        |reason| format!("open-file sweep incomplete: {reason}"),
                    )
                });
            }
            for open_file in result.files {
                if own_directory_handle(&open_file) {
                    continue;
                }
                let name = process_names.get(&open_file.pid).map(String::as_str);
                index.add_reference(&roots, &open_file.path, |summary| {
                    summary
                        .indexed_process_mut(open_file.pid, name)
                        .open_file_descriptors += 1;
                });
            }
        }
        Err(error) => index.note_incomplete(|| format!("open-file sweep failed: {error}")),
    }

    match platform.executables_under_roots(&roots) {
        Ok(result) => {
            if !result.complete {
                index.note_incomplete(|| fell_short("executable sweep"));
            }
            for process in result.processes {
                if let Some(executable) = process.executable.as_deref() {
                    index.add_reference(&roots, executable, |summary| {
                        summary
                            .indexed_process_mut(process.pid, Some(&process.name))
                            .running_executable = true;
                    });
                }
            }
        }
        Err(error) => index.note_incomplete(|| format!("executable sweep failed: {error}")),
    }

    match platform.mmap_regions_under_roots(&roots) {
        Ok(regions) => {
            for region in regions {
                let name = process_names.get(&region.pid).map(String::as_str);
                index.add_reference(&roots, &region.path, |summary| {
                    summary.indexed_process_mut(region.pid, name).mmap_regions += 1;
                });
            }
        }
        Err(error) => index.note_incomplete(|| format!("memory-map sweep failed: {error}")),
    }

    index
}

/// The reason a sweep that inspected fewer than every visible process gives.
fn fell_short(sweep: &str) -> String {
    format!("{sweep} did not cover every visible process")
}

/// sbh's own directory handles are its scanner walking a tree (or the
/// executor and quarantine at work), not a user of what is below them.
/// Counting them made a candidate look in use to the very pass that was
/// examining it: scoring vetoed it as open, or the executor skipped it as
/// FileOpen, and the mount could then sit idle for a rescan interval. sbh's
/// own regular files (logs, databases) and every other process's handles
/// still count. The Linux executor sweep applies the same rule in
/// `reference_scan::open_targets_with`.
fn own_directory_handle(open_file: &crate::platform::types::OpenFile) -> bool {
    open_file.kind == crate::platform::types::OpenFileKind::Directory
        && i32::try_from(std::process::id()).is_ok_and(|own| own == open_file.pid)
}

/// Why this process cannot see every process's references, if it cannot:
/// a user-scoped macOS daemon is not shown other users' file handles.
#[must_use]
pub fn active_reference_visibility_warning(platform: &dyn Platform) -> Option<&'static str> {
    if platform.name() == "macos" && !process_can_inspect_all_users() {
        Some(MACOS_USER_SCOPE_ACTIVE_REFERENCE_WARNING)
    } else {
        None
    }
}

#[cfg(unix)]
fn process_can_inspect_all_users() -> bool {
    // A root-scoped LaunchDaemon can inspect system-wide process state; a
    // user-scoped LaunchAgent generally cannot see other users' file handles.
    nix::unistd::Uid::effective().is_root()
}

#[cfg(not(unix))]
fn process_can_inspect_all_users() -> bool {
    true
}

#[must_use]
pub fn collect_active_reference_index_cached(
    platform: &dyn Platform,
    root_paths: &[PathBuf],
    cache_ttl: Duration,
) -> ActiveReferenceIndex {
    collect_active_reference_index_cached_with_timestamp(platform, root_paths, cache_ttl).0
}

/// Return the shared process evidence and its original collection start time.
///
/// Cache hits preserve that timestamp, so retaining callers cannot extend an
/// older snapshot's lifetime by starting a second TTL at lookup time.
#[must_use]
pub fn collect_active_reference_index_cached_with_timestamp(
    platform: &dyn Platform,
    root_paths: &[PathBuf],
    cache_ttl: Duration,
) -> (ActiveReferenceIndex, Instant) {
    let now = Instant::now();
    let cache = ACTIVE_REFERENCE_INDEX_CACHE.get_or_init(|| parking_lot::Mutex::new(None));
    active_reference_snapshot(
        cache,
        platform.name(),
        root_paths,
        cache_ttl,
        now,
        |roots| collect_active_reference_index(platform, roots),
    )
}

fn active_reference_snapshot(
    cache: &parking_lot::Mutex<Option<CachedActiveReferenceIndex>>,
    platform_name: &'static str,
    root_paths: &[PathBuf],
    cache_ttl: Duration,
    now: Instant,
    collect: impl FnOnce(&[PathBuf]) -> ActiveReferenceIndex,
) -> (ActiveReferenceIndex, Instant) {
    if cache_ttl.is_zero() {
        return (collect(root_paths), now);
    }

    let roots = normalized_root_cache_key(root_paths);
    if roots.is_empty() {
        return (ActiveReferenceIndex::empty(), now);
    }

    if let Some(cached) = cache.lock().as_ref()
        && cached.platform_name == platform_name
        && cached.roots == roots
        && cached.input_roots.as_slice() == root_paths
        && now.duration_since(cached.collected_at) <= cache_ttl
    {
        return (cached.index.clone(), cached.collected_at);
    }

    let index = collect(root_paths);
    let snapshot = CachedActiveReferenceIndex {
        platform_name,
        roots,
        input_roots: root_paths.to_vec(),
        collected_at: now,
        index: index.clone(),
    };
    // The last owner may release many allocations. Do so after unlocking.
    let previous = cache.lock().replace(snapshot);
    drop(previous);
    (index, now)
}

/// Check if `path` is present in the open-ancestor index.
#[must_use]
pub fn is_path_open_by_ancestor<S: std::hash::BuildHasher>(
    path: &Path,
    open_ancestors: &HashSet<PathBuf, S>,
) -> bool {
    // The set holds resolved paths (`add_open_path_ancestor_chain`), but a
    // candidate keeps the spelling of its scan root. Through a symlinked
    // component (macOS `/tmp`, `/var` -> `/private/...`) the plain lookup can
    // never match, which silently disabled the executor's open-file refusal
    // for every candidate under `/var/tmp` or `$TMPDIR` on a Mac.
    open_ancestors.contains(path) || {
        let resolved = crate::core::paths::resolve_absolute_path(path);
        resolved != path && open_ancestors.contains(&resolved)
    }
}

/// Memoized open-file detector for repeated path checks during one scan pass.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct OpenPathCache<'a, S = std::collections::hash_map::RandomState> {
    open_inodes: &'a HashSet<(u64, u64), S>,
    dir_cache: HashMap<PathBuf, bool>,
}

impl<'a, S: std::hash::BuildHasher> OpenPathCache<'a, S> {
    #[must_use]
    pub fn new(open_inodes: &'a HashSet<(u64, u64), S>) -> Self {
        Self {
            open_inodes,
            dir_cache: HashMap::new(),
        }
    }

    #[must_use]
    pub fn is_path_open(&mut self, path: &Path) -> bool {
        #[cfg(unix)]
        {
            self.is_path_open_unix(path)
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            false
        }
    }

    #[cfg(unix)]
    fn is_path_open_unix(&mut self, path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        const MAX_SCAN: usize = 20_000;

        if let Some(cached) = self.dir_cache.get(path).copied() {
            return cached;
        }

        let mut stack = vec![path.to_path_buf()];
        let mut checked = 0usize;
        let mut visited_dirs: Vec<PathBuf> = Vec::new();

        while let Some(p) = stack.pop() {
            if let Some(cached) = self.dir_cache.get(&p).copied() {
                if cached {
                    self.dir_cache.insert(path.to_path_buf(), true);
                    return true;
                }
                continue;
            }

            // Use symlink_metadata to avoid following symlinks. Following symlinks
            // can lead to infinite recursion on loops and escapes the directory tree.
            // If the symlink points to a directory, is_dir() will be false, so we
            // won't recurse, which is correct (we don't delete through symlinks).
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };

            if self.open_inodes.contains(&(meta.dev(), meta.ino())) {
                self.dir_cache.insert(path.to_path_buf(), true);
                return true;
            }

            checked += 1;
            if checked >= MAX_SCAN {
                // Limit reached, assume unsafe.
                self.dir_cache.insert(path.to_path_buf(), true);
                return true;
            }

            if meta.is_dir() {
                visited_dirs.push(p.clone());
                if let Ok(entries) = fs::read_dir(&p) {
                    for entry in entries.flatten() {
                        stack.push(entry.path());
                    }
                }
            }
        }

        // Fully explored with no open inode hit: every visited directory is safe to cache false.
        for dir in visited_dirs {
            self.dir_cache.insert(dir, false);
        }
        self.dir_cache.insert(path.to_path_buf(), false);
        false
    }
}

/// Check if any file under `path` is currently open (inode match).
///
/// Returns `true` if an open file is found OR if the scan limit is reached
/// (fail conservative).
pub fn is_path_open<S: std::hash::BuildHasher>(
    path: &Path,
    open_inodes: &HashSet<(u64, u64), S>,
) -> bool {
    let mut checker = OpenPathCache::new(open_inodes);
    checker.is_path_open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::ScoringConfig;
    use crate::daemon::coverage::with_a_network_disk;
    use crate::platform::pal::MountPoint;
    use crate::scanner::patterns::ArtifactPatternRegistry;
    use crate::scanner::protection;
    use crate::scanner::scoring::{
        ActiveReferenceSummary, CandidateInput, DecisionAction, ScoringEngine,
    };
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn open_path_snapshot_shares_coverage_until_expiry_and_bypasses_zero_ttl() {
        let tmp = TempDir::new().unwrap();
        let roots = [fs::canonicalize(tmp.path()).unwrap()];
        let active = roots[0].join("active");
        let cache = parking_lot::Mutex::new(None);
        let now = Instant::now();
        let ttl = Duration::from_secs(30);
        let (first, complete, first_at) =
            open_path_snapshot_with_timestamp(&cache, &roots, ttl, now, |_| {
                (HashSet::from([active.clone()]), false)
            });
        assert!(!complete);
        assert_eq!(first_at, now);

        let (uncached, complete) = open_path_snapshot(&cache, &roots, Duration::ZERO, now, |_| {
            (HashSet::new(), true)
        });
        assert!(complete && uncached.is_empty());
        let (hit, complete, hit_at) =
            open_path_snapshot_with_timestamp(&cache, &roots, ttl, now + ttl, |_| {
                panic!("a zero TTL read must leave the cached observation alone")
            });
        assert!(Arc::ptr_eq(&first, &hit));
        assert!(!complete);
        assert_eq!(hit_at, first_at, "a cache hit must not restart the TTL");

        let later = now + ttl + Duration::from_nanos(1);
        let (fresh, complete, fresh_at) =
            open_path_snapshot_with_timestamp(&cache, &roots, ttl, later, |_| {
                (HashSet::new(), true)
            });
        assert!(complete && fresh.is_empty());
        assert!(!Arc::ptr_eq(&first, &fresh));
        assert_eq!(fresh_at, later);
        assert!(
            hit.contains(&active),
            "an ongoing scan keeps its observation"
        );
    }

    #[test]
    fn active_reference_snapshot_preserves_collection_time_and_partial_evidence() {
        let tmp = TempDir::new().unwrap();
        let roots = [tmp.path().to_path_buf()];
        let cache = parking_lot::Mutex::new(None);
        let now = Instant::now();
        let ttl = Duration::from_secs(30);
        let (first, first_at) = active_reference_snapshot(&cache, "test", &roots, ttl, now, |_| {
            ActiveReferenceIndex::incomplete("process survey incomplete")
        });
        assert_eq!(first_at, now);
        assert!(!first.is_complete());

        let (uncached, uncached_at) =
            active_reference_snapshot(&cache, "test", &roots, Duration::ZERO, now + ttl, |_| {
                ActiveReferenceIndex::empty()
            });
        assert!(uncached.is_complete());
        assert_eq!(uncached_at, now + ttl);

        let (hit, hit_at) =
            active_reference_snapshot(&cache, "test", &roots, ttl, now + ttl, |_| {
                panic!("a zero TTL read must leave shared evidence alone")
            });
        assert!(Arc::ptr_eq(&first.evidence, &hit.evidence));
        assert_eq!(hit_at, first_at, "shared hits keep the original expiry");
        assert_eq!(hit.incomplete_reason(), Some("process survey incomplete"));

        let later = now + ttl + Duration::from_nanos(1);
        let (fresh, fresh_at) =
            active_reference_snapshot(&cache, "test", &roots, ttl, later, |_| {
                ActiveReferenceIndex::empty()
            });
        assert!(fresh.is_complete());
        assert_eq!(fresh_at, later);
        assert!(!Arc::ptr_eq(&first.evidence, &fresh.evidence));
        assert!(
            !hit.is_complete(),
            "readers keep their original coverage verdict"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_path_snapshot_keys_aliases_by_the_current_resolved_scope() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let real = root.join("build");
        let other = root.join("other");
        let alias = root.join("alias");
        fs::create_dir_all(real.join("target")).unwrap();
        fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let cache = parking_lot::Mutex::new(None);
        let now = Instant::now();
        let ttl = Duration::from_secs(30);
        let aliases = [alias.clone(), real.clone()];
        let (first, _) = open_path_snapshot(&cache, &aliases, ttl, now, |roots| {
            assert_eq!(roots, std::slice::from_ref(&real));
            (HashSet::from([real.join("target")]), true)
        });
        let roots = std::slice::from_ref(&alias);
        let (hit, _) = open_path_snapshot(&cache, roots, ttl, now, |_| {
            panic!("equivalent spellings should share the resolved snapshot")
        });
        assert!(Arc::ptr_eq(&first, &hit));
        assert!(is_path_open_by_ancestor(
            &alias.join("target"),
            hit.as_ref()
        ));

        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&other, &alias).unwrap();
        let (next, complete) = open_path_snapshot(&cache, roots, ttl, now, |resolved| {
            assert_eq!(resolved, std::slice::from_ref(&other));
            (HashSet::new(), false)
        });
        assert!(!complete && next.is_empty());
        assert!(!Arc::ptr_eq(&hit, &next));
    }

    #[test]
    fn owned_open_path_snapshot_can_be_modified_without_changing_shared_evidence() {
        let tmp = TempDir::new().unwrap();
        let roots = [tmp.path().to_path_buf()];
        let ttl = Duration::from_secs(30);
        let private = roots[0].join("only-in-owned-copy");
        let (mut owned, _) = collect_open_path_ancestors_cached(&roots, ttl);
        owned.insert(private.clone());
        let (shared, _) = collect_open_path_ancestors_shared(&roots, ttl);
        assert!(owned.contains(&private));
        assert!(!shared.contains(&private));
    }

    #[test]
    fn open_path_ancestor_chain_stops_at_outermost_matching_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let nested_root = root.join("project");
        let leaf_dir = nested_root.join("target").join("debug");
        fs::create_dir_all(&leaf_dir).unwrap();
        let open_file = leaf_dir.join("build.log");
        fs::write(&open_file, "active").unwrap();

        let roots = normalized_open_roots(&[root.clone(), nested_root.clone()]);
        let mut ancestors = HashSet::new();
        add_open_path_ancestor_chain(&mut ancestors, &open_file, &roots);
        let normalized_open_file = crate::core::paths::resolve_absolute_path(&open_file);
        let normalized_leaf_dir = crate::core::paths::resolve_absolute_path(&leaf_dir);
        let normalized_nested_root = crate::core::paths::resolve_absolute_path(&nested_root);
        let normalized_root = crate::core::paths::resolve_absolute_path(&root);
        let normalized_tmp = crate::core::paths::resolve_absolute_path(dir.path());

        assert!(ancestors.contains(&normalized_open_file));
        assert!(ancestors.contains(&normalized_leaf_dir));
        assert!(ancestors.contains(&normalized_nested_root));
        assert!(ancestors.contains(&normalized_root));
        assert!(
            !ancestors.contains(&normalized_tmp),
            "ancestor chain should stop at the outermost matching scan root"
        );
    }

    #[test]
    fn common_open_file_probe_root_groups_related_candidates() {
        let roots = normalized_open_roots(&[
            PathBuf::from("/tmp/sbh-run/scan-root/project-a/target"),
            PathBuf::from("/tmp/sbh-run/scan-root/project-b/target"),
        ]);
        let expected =
            crate::core::paths::resolve_absolute_path(Path::new("/tmp/sbh-run/scan-root"));

        assert_eq!(
            common_open_file_probe_root(&roots).as_deref(),
            Some(expected.as_path())
        );
    }

    #[test]
    fn common_open_file_probe_root_does_not_collapse_to_filesystem_root() {
        let roots = normalized_open_roots(&[
            PathBuf::from("/tmp/sbh-run/target"),
            PathBuf::from("/Users/example/project/target"),
        ]);

        assert_eq!(common_open_file_probe_root(&roots), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn open_path_ancestors_uses_platform_collector_on_macos() {
        let dir = tempfile::tempdir().unwrap();
        // The kernel reports /private/var/..., not the /var symlink.
        let root = fs::canonicalize(dir.path()).unwrap();
        let active_dir = root.join("active-target");
        fs::create_dir(&active_dir).unwrap();
        let active_file = active_dir.join("in-use.bin");
        fs::write(&active_file, "payload").unwrap();
        let handle = fs::File::open(&active_file).unwrap();

        let (ancestors, complete) = collect_open_path_ancestors(std::slice::from_ref(&root));
        // Only root can read every process's descriptors: as a user, other
        // users' processes fail with EPERM, which correctly leaves coverage
        // incomplete (the same rule as a non-root daemon on Linux).
        if nix::unistd::geteuid().is_root() {
            assert!(
                complete,
                "macOS PAL open-file preflight should complete for a temp root"
            );
        }
        // This process's own descriptor is readable either way.
        assert!(
            ancestors.contains(&active_file),
            "the open file was not found: {ancestors:?}"
        );
        assert!(ancestors.contains(&active_dir));
        assert!(is_path_open_by_ancestor(&active_dir, &ancestors));
        drop(handle);
    }

    #[derive(Debug, Default)]
    struct TestActiveRefPlatform {
        processes: Vec<crate::platform::types::ProcessInfo>,
        open_files: Vec<crate::platform::types::OpenFile>,
        executables: Vec<crate::platform::types::ProcessInfo>,
        mmap_regions: Vec<crate::platform::types::MappedRegion>,
        build_directories: Vec<(i32, PathBuf)>,
        probe_calls: AtomicUsize,
    }

    impl Platform for TestActiveRefPlatform {
        fn name(&self) -> &'static str {
            "test-active-ref"
        }

        fn fs_stats(&self, path: &Path) -> Result<crate::platform::pal::FsStats> {
            Ok(crate::platform::pal::FsStats {
                total_bytes: 1,
                free_bytes: 1,
                available_bytes: 1,
                fs_type: "test".to_string(),
                mount_point: path.to_path_buf(),
                is_readonly: false,
            })
        }

        fn mount_points(&self) -> Result<Vec<crate::platform::pal::MountPoint>> {
            Ok(Vec::new())
        }

        fn is_ram_backed(&self, _path: &Path) -> Result<bool> {
            Ok(false)
        }

        fn default_paths(&self) -> crate::platform::pal::PlatformPaths {
            crate::platform::pal::PlatformPaths::default()
        }

        fn memory_info(&self) -> Result<crate::platform::pal::MemoryInfo> {
            Ok(crate::platform::pal::MemoryInfo {
                total_bytes: 1,
                available_bytes: 1,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            })
        }

        fn service_manager(&self) -> Box<dyn crate::platform::pal::ServiceManager> {
            Box::<crate::platform::pal::NoopServiceManager>::default()
        }

        fn process_list(&self) -> Result<Vec<crate::platform::types::ProcessInfo>> {
            self.probe_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.processes.clone())
        }

        fn open_files_under(
            &self,
            _path: &Path,
        ) -> Result<crate::platform::types::OpenFilesResult> {
            Ok(crate::platform::types::OpenFilesResult::complete(
                self.open_files.clone(),
            ))
        }

        fn build_directories_in_use(&self) -> Vec<(i32, PathBuf)> {
            self.build_directories.clone()
        }

        fn executables_under(
            &self,
            _path: &Path,
        ) -> Result<crate::platform::types::ExecutablesResult> {
            Ok(crate::platform::types::ExecutablesResult::complete(
                self.executables.clone(),
            ))
        }

        fn mmap_regions_under(
            &self,
            _path: &Path,
        ) -> Result<Vec<crate::platform::types::MappedRegion>> {
            Ok(self.mmap_regions.clone())
        }
    }

    fn process(
        pid: i32,
        name: &str,
        executable: Option<PathBuf>,
    ) -> crate::platform::types::ProcessInfo {
        crate::platform::types::ProcessInfo {
            pid,
            parent_pid: None,
            name: name.to_string(),
            command_line: Vec::new(),
            executable,
            cwd: None,
            start_time_unix_ms: None,
            virtual_memory_bytes: None,
            resident_memory_bytes: None,
            cpu_user_micros: None,
            cpu_system_micros: None,
        }
    }

    struct PartialActiveRefPlatform {
        inner: TestActiveRefPlatform,
        failed_source: usize,
    }

    impl Platform for PartialActiveRefPlatform {
        fn name(&self) -> &'static str {
            "partial-active-ref-test"
        }

        fn fs_stats(&self, path: &Path) -> Result<crate::platform::pal::FsStats> {
            self.inner.fs_stats(path)
        }

        fn mount_points(&self) -> Result<Vec<crate::platform::pal::MountPoint>> {
            self.inner.mount_points()
        }

        fn is_ram_backed(&self, path: &Path) -> Result<bool> {
            self.inner.is_ram_backed(path)
        }

        fn default_paths(&self) -> crate::platform::pal::PlatformPaths {
            self.inner.default_paths()
        }

        fn memory_info(&self) -> Result<crate::platform::pal::MemoryInfo> {
            self.inner.memory_info()
        }

        fn service_manager(&self) -> Box<dyn crate::platform::pal::ServiceManager> {
            self.inner.service_manager()
        }

        fn process_list(&self) -> Result<Vec<crate::platform::types::ProcessInfo>> {
            if self.failed_source == 0 {
                return Err(crate::core::errors::SbhError::Runtime {
                    details: "injected process enumeration failure".to_string(),
                });
            }
            self.inner.process_list()
        }

        fn open_files_under(&self, path: &Path) -> Result<crate::platform::types::OpenFilesResult> {
            let mut result = self.inner.open_files_under(path)?;
            result.complete = self.failed_source != 1;
            Ok(result)
        }

        fn executables_under(
            &self,
            path: &Path,
        ) -> Result<crate::platform::types::ExecutablesResult> {
            let mut result = self.inner.executables_under(path)?;
            result.complete = self.failed_source != 2;
            Ok(result)
        }

        fn mmap_regions_under(
            &self,
            path: &Path,
        ) -> Result<Vec<crate::platform::types::MappedRegion>> {
            if self.failed_source == 3 {
                return Err(crate::core::errors::SbhError::Runtime {
                    details: "injected maps access failure".to_string(),
                });
            }
            self.inner.mmap_regions_under(path)
        }

        fn build_directories_in_use_checked(&self) -> (Vec<(i32, PathBuf)>, bool) {
            let (directories, complete) = self.inner.build_directories_in_use_checked();
            (directories, complete && self.failed_source != 4)
        }
    }

    #[test]
    fn partial_pal_coverage_reaches_both_candidate_summary_projections() {
        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let active = root.join("active");
        let unobserved = root.join("unobserved");
        fs::create_dir(&active).unwrap();
        fs::create_dir(&unobserved).unwrap();
        let held = active.join("object");
        fs::write(&held, b"keep").unwrap();
        for failed_source in 0..5 {
            let platform = PartialActiveRefPlatform {
                failed_source,
                inner: TestActiveRefPlatform {
                    open_files: vec![crate::platform::types::OpenFile {
                        pid: 42,
                        path: held.clone(),
                        fd: Some(7),
                        kind: crate::platform::types::OpenFileKind::Regular,
                        mode: crate::platform::types::OpenFileMode::Read,
                    }],
                    ..Default::default()
                },
            };
            let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
            assert!(!index.is_complete(), "source {failed_source}");
            // The reason names the sweep that fell short, not only that one did.
            let named = [
                "process list unavailable",
                "open-file sweep",
                "executable sweep",
                "memory-map sweep failed",
                "build-directory sweep",
            ][failed_source];
            let reason = index.incomplete_reason().unwrap();
            assert!(reason.contains(named), "source {failed_source}: {reason}");
            for path in [&active, &unobserved] {
                let identity = identity_for_path(path, false).unwrap();
                for summary in [
                    index.summary_for(path),
                    index.summary_for_identity(identity),
                    index.summary_for_candidate(path, identity),
                ] {
                    assert!(
                        summary.incomplete_reason.is_some(),
                        "source {failed_source}"
                    );
                    assert!(summary.safe_reclaim_reason().is_some());
                    assert!(!summary.is_empty());
                    if path == &active {
                        assert!(summary.processes.iter().any(|process| {
                            process.pid == 42 && process.open_file_descriptors == 1
                        }));
                    } else {
                        assert!(summary.processes.is_empty());
                    }
                }
            }
        }
        assert_eq!(fs::read(held).unwrap(), b"keep");
    }

    #[test]
    fn complete_reference_coverage_does_not_manufacture_a_veto() {
        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let index = collect_active_reference_index(
            &TestActiveRefPlatform::default(),
            std::slice::from_ref(&root),
        );
        assert!(index.is_complete());
        assert!(index.incomplete_reason().is_none());
        let identity = identity_for_path(&root, false).unwrap();
        for summary in [
            index.summary_for(&root),
            index.summary_for_identity(identity),
        ] {
            assert!(summary.is_empty());
            assert!(summary.safe_reclaim_reason().is_none());
        }
    }

    #[test]
    fn specific_reference_coverage_reason_is_not_replaced_by_generic_fallback() {
        let dir = TempDir::new().unwrap();
        let identity = identity_for_path(dir.path(), false).unwrap();
        let index = ActiveReferenceIndex::incomplete("process visibility limited by policy");
        assert_eq!(
            index.incomplete_reason(),
            Some("process visibility limited by policy")
        );
        for summary in [
            index.summary_for(dir.path()),
            index.summary_for_identity(identity),
        ] {
            assert_eq!(
                summary.incomplete_reason.as_deref(),
                index.incomplete_reason()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_cleanup_veto_keeps_a_live_directory_with_a_literal_deleted_suffix() {
        use std::os::unix::ffi::OsStringExt as _;
        let dir = TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        for name in [
            std::ffi::OsString::from("target (deleted)"),
            std::ffi::OsString::from_vec(b"target-\xff (deleted)".to_vec()),
        ] {
            let candidate = root.join(name);
            fs::create_dir(&candidate).unwrap();
            fs::write(candidate.join("retained"), b"keep").unwrap();
            // Another process holds the directory. sbh's own directory
            // handles are its scanner at work and are not counted.
            let mut holder = std::process::Command::new("sleep")
                .arg("30")
                .stdin(fs::File::open(&candidate).unwrap())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let (ancestors, _) = collect_open_path_ancestors(std::slice::from_ref(&root));
            let held = is_path_open_by_ancestor(&candidate, &ancestors);
            let unrelated = is_path_open_by_ancestor(&root.join("unrelated"), &ancestors);
            holder.kill().unwrap();
            holder.wait().unwrap();
            // Other PIDs may be unreadable; positive evidence must survive
            // irrespective of completeness of the host-wide observation.
            assert!(held);
            assert!(!unrelated);
            assert_eq!(fs::read(candidate.join("retained")).unwrap(), b"keep");
        }
    }

    fn test_config(root: &Path) -> WalkerConfig {
        WalkerConfig {
            root_paths: vec![root.to_path_buf()],
            max_depth: 10,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 2,
            excluded_paths: HashSet::new(),
            opaque_pruning: false,
        }
    }

    /// Regression test for GH#17: the scanner must size entries by allocated
    /// blocks (`st_blocks * 512`), not apparent length (`st_size`). A sparse
    /// file created via `set_len` has a huge logical size but allocates no
    /// data blocks, so it must contribute (almost) nothing to `size_bytes`
    /// or to its parent directory's `content_size_bytes`.
    #[cfg(unix)]
    #[test]
    fn sparse_files_are_sized_by_allocated_blocks_not_apparent_length() {
        const APPARENT: u64 = 1 << 30; // 1 GiB logical size, zero data written.
        // Allow generous slack (metadata/indirect blocks), but far below 1 GiB.
        const ALLOCATED_CEILING: u64 = 16 * 1024 * 1024;

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("scratch-build");
        fs::create_dir_all(&dir).unwrap();
        let sparse_path = dir.join("disk.img");
        let file = fs::File::create(&sparse_path).unwrap();
        file.set_len(APPARENT).unwrap();
        drop(file);

        // Sanity: the filesystem really reports the full apparent length.
        let meta = fs::metadata(&sparse_path).unwrap();
        assert_eq!(meta.len(), APPARENT);
        // Skip (vacuously pass) only if the filesystem doesn't support sparse
        // files at all and actually allocated the full gigabyte.
        {
            use std::os::unix::fs::MetadataExt;
            if meta.blocks().saturating_mul(512) >= APPARENT {
                eprintln!("filesystem does not support sparse files; skipping");
                return;
            }
        }

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        // `entry_metadata` (the path CandidateOpaque emission also takes) must
        // report the allocated size, not the 1 GiB apparent length.
        let emeta = entry_metadata(&meta);
        assert_eq!(emeta.size_bytes, allocated_size(&meta));
        assert!(
            emeta.size_bytes < ALLOCATED_CEILING,
            "sparse file size_bytes should reflect allocated blocks, got {} (apparent {})",
            emeta.size_bytes,
            APPARENT
        );

        // The walker emits directory entries; the sparse file must not inflate
        // its parent's accumulated content size.
        let dir_entry = entries.iter().find(|e| e.path == dir).unwrap();
        assert!(
            dir_entry.metadata.content_size_bytes < ALLOCATED_CEILING,
            "directory content_size_bytes should sum allocated blocks, got {} (apparent {})",
            dir_entry.metadata.content_size_bytes,
            APPARENT
        );
        assert!(immediate_file_bytes(&dir) < ALLOCATED_CEILING);
    }

    /// bd-gh0x: a walk without file sizes stats no files, so its directory
    /// entries carry only their own inode's size; a consumer that measures an
    /// entry gets exactly what a measuring walk reported. Subdirectories and
    /// symlinks add nothing either way.
    #[test]
    fn a_walk_without_file_sizes_leaves_the_size_to_the_consumer_and_it_matches() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("build-out");
        fs::create_dir_all(dir.join("nested")).unwrap();
        for (name, len) in [("a.o", 70_000usize), ("b.o", 9_000), ("c.log", 1)] {
            fs::write(dir.join(name), vec![7u8; len]).unwrap();
        }
        fs::write(dir.join("nested").join("deep.bin"), vec![1u8; 300_000]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("a.o"), dir.join("link.o")).unwrap();

        let entry_for = |walker: DirectoryWalker| {
            walker
                .walk()
                .unwrap()
                .into_iter()
                .find(|entry| entry.path == dir)
                .unwrap()
        };
        let measured = entry_for(DirectoryWalker::new(
            test_config(tmp.path()),
            ProtectionRegistry::marker_only(),
        ));
        let mut unmeasured = entry_for(
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .without_file_sizes(),
        );

        let files: u64 = ["a.o", "b.o", "c.log"]
            .iter()
            .map(|name| allocated_size(&fs::symlink_metadata(dir.join(name)).unwrap()))
            .sum();
        assert!(files >= 79_001, "the fixture allocated its files: {files}");
        assert_eq!(measured.metadata.content_size_bytes, files);
        assert_eq!(immediate_file_bytes(&dir), files);
        let inode_only = entry_metadata(&fs::metadata(&dir).unwrap()).content_size_bytes;
        assert_eq!(unmeasured.metadata.content_size_bytes, inode_only);
        assert!(inode_only < files);
        // The rest of the entry is the same walk.
        assert_eq!(unmeasured.structural_signals, measured.structural_signals);
        assert_eq!(unmeasured.depth, measured.depth);

        unmeasured.measure_immediate_files();
        assert_eq!(unmeasured.metadata.content_size_bytes, files);
    }

    /// bd-d1kt: every rustc on an rch worker names the shared cargo cache as
    /// its CARGO_HOME and works from the workspace, holding nothing open in
    /// the cache. sbh deleted that cache's registry/ under running builds.
    #[test]
    fn a_live_builds_cargo_home_and_target_are_active_references() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let home = root.join("rch-cargo-cache");
        let target = root.join("pooled-target");
        let idle = root.join("idle-cargo-home/registry");
        for dir in [
            &home.join("registry/src"),
            &home.join("git/db"),
            &target,
            &idle,
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        let platform = TestActiveRefPlatform {
            processes: vec![process(42, "rustc", None)],
            build_directories: vec![
                (42, home.join("registry/src")),
                (42, home.join("git/db")),
                (42, target.clone()),
            ],
            ..Default::default()
        };

        let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
        let resolve = |path: &Path| crate::core::paths::resolve_absolute_path(path);
        for in_use in [&home.join("registry"), &home.join("git"), &home, &target] {
            let summary = index.summary_for(&resolve(in_use));
            assert!(!summary.is_empty(), "{}", in_use.display());
            let reason = summary.safe_reclaim_reason().unwrap();
            assert!(
                reason.contains("pid 42 (rustc) has its cargo home or target directory here"),
                "{reason}"
            );
        }
        assert!(index.summary_for(&resolve(&idle)).is_empty());
    }

    /// sbh's own directory handles are its scanner mid-walk: a candidate must
    /// not look in use to the pass that is examining it. Its own regular
    /// files, and another process's directory handle, still count.
    #[test]
    fn own_directory_handles_are_not_active_references() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let walked = root.join("walked/target");
        let logged = root.join("state/sbh.jsonl");
        let used = root.join("used/target");
        for dir in [&walked, &used, &logged.parent().unwrap().to_path_buf()] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(&logged, b"log").unwrap();
        let own = i32::try_from(std::process::id()).unwrap();
        let open = |pid, path: &Path, kind| crate::platform::types::OpenFile {
            pid,
            path: path.to_path_buf(),
            fd: Some(7),
            kind,
            mode: crate::platform::types::OpenFileMode::Read,
        };
        let platform = TestActiveRefPlatform {
            processes: vec![process(own, "sbh", None), process(42, "rustc", None)],
            open_files: vec![
                open(
                    own,
                    &walked,
                    crate::platform::types::OpenFileKind::Directory,
                ),
                open(own, &logged, crate::platform::types::OpenFileKind::Regular),
                open(42, &used, crate::platform::types::OpenFileKind::Directory),
            ],
            ..Default::default()
        };

        let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
        let resolve = |path: &Path| crate::core::paths::resolve_absolute_path(path);
        assert!(index.summary_for(&resolve(&walked)).is_empty());
        assert!(!index.summary_for(&resolve(&logged)).is_empty());
        assert!(!index.summary_for(&resolve(&used)).is_empty());

        let (ancestors, complete) =
            collect_open_path_ancestors_with_platform(&platform, std::slice::from_ref(&root));
        assert!(complete);
        assert!(!is_path_open_by_ancestor(&walked, &ancestors));
        assert!(is_path_open_by_ancestor(&used, &ancestors));
        assert!(is_path_open_by_ancestor(
            logged.parent().unwrap(),
            &ancestors
        ));
    }

    /// bd-d1kt: rustc compiles a registry crate from that crate's source
    /// directory and holds no descriptor there between reads. The cargo home
    /// it is building from is in use.
    #[test]
    fn a_process_working_inside_a_tree_is_an_active_reference() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let registry = root.join("job/cargo-home/registry");
        let crate_dir = registry.join("src/index.crates.io-0000/serde-1.0.0");
        let idle = root.join("idle/cargo-home/registry");
        fs::create_dir_all(&crate_dir).unwrap();
        fs::create_dir_all(&idle).unwrap();
        let own = i32::try_from(std::process::id()).unwrap();
        let working_in = |pid, name: &str, cwd: &Path| crate::platform::types::ProcessInfo {
            cwd: Some(cwd.to_path_buf()),
            ..process(pid, name, None)
        };
        let platform = TestActiveRefPlatform {
            processes: vec![
                working_in(42, "rustc", &crate_dir),
                // sbh's own working directory is not a reference.
                working_in(own, "sbh", &idle),
            ],
            ..Default::default()
        };

        let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
        let resolve = |path: &Path| crate::core::paths::resolve_absolute_path(path);
        let summary = index.summary_for(&resolve(&registry));
        assert!(!summary.is_empty());
        let reason = summary.safe_reclaim_reason().unwrap();
        assert!(
            reason.contains("pid 42 (rustc) has its working directory here"),
            "{reason}"
        );
        assert!(index.summary_for(&resolve(&idle)).is_empty());
    }

    /// bd-huis, bd-7ou5: a server runs in the project folder and holds nothing
    /// open in `.next` between two requests, nor in `node_modules`.
    #[test]
    fn a_process_in_the_project_folder_uses_what_the_project_loads() {
        let tmp = TempDir::new().unwrap();
        let root = crate::core::paths::resolve_absolute_path(tmp.path());
        let loaded = [".next", "node_modules", "dist", "build"];
        for name in loaded.into_iter().chain(["target"]) {
            fs::create_dir_all(root.join("site").join(name)).unwrap();
            fs::create_dir_all(root.join("idle").join(name)).unwrap();
        }
        // One package of a workspace is at work, so the whole workspace is.
        fs::create_dir_all(root.join("site/apps/web")).unwrap();
        let platform = TestActiveRefPlatform {
            processes: vec![crate::platform::types::ProcessInfo {
                cwd: Some(root.join("site/apps/web")),
                ..process(42, "node", None)
            }],
            ..Default::default()
        };
        let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
        let used = |folder: &str| {
            let path = root.join(folder);
            let identity = identity_for_path(&path, false).unwrap();
            index
                .summary_for_candidate(&path, identity)
                .safe_reclaim_reason()
        };
        for name in loaded {
            let reason = used(&format!("site/{name}")).unwrap();
            assert!(
                reason.contains("pid 42 (node) has its working directory here"),
                "{name}: {reason}"
            );
            assert_eq!(used(&format!("idle/{name}")), None);
        }
        assert_eq!(used("site/target"), None);

        // A project folder that cannot be looked at may be in use.
        let identity = identity_for_path(&root, false).unwrap();
        let gone = index.summary_for_candidate(&root.join("gone/.next"), identity);
        assert!(gone.safe_reclaim_reason().is_some(), "{gone:?}");
    }

    /// bd-huis: `next start DIR` works where somebody typed it, and nothing
    /// there says which build it runs on.
    #[test]
    fn a_next_server_without_a_site_where_it_works_keeps_every_next_build() {
        let tmp = TempDir::new().unwrap();
        let root = crate::core::paths::resolve_absolute_path(tmp.path());
        for folder in ["idle/.next", "idle/dist", "home", "other/app"] {
            fs::create_dir_all(root.join(folder)).unwrap();
        }
        let server = "next-server (v1";
        let cases = [
            (server, "home", true),
            // It shows its site, whatever that calls its build folder.
            (server, "other", false),
            (server, "home (deleted)", false),
            ("node", "home", false),
        ];
        for (name, folder, keeps) in cases {
            let platform = TestActiveRefPlatform {
                processes: vec![crate::platform::types::ProcessInfo {
                    cwd: Some(root.join(folder)),
                    ..process(i32::MAX, name, None)
                }],
                ..Default::default()
            };
            let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
            let used = |folder: &str| {
                let path = root.join(folder);
                let identity = identity_for_path(&path, false).unwrap();
                let summary = index.summary_for_candidate(&path, identity);
                summary.safe_reclaim_reason().map(String::from)
            };
            let reason = keeps.then(|| {
                let pid = i32::MAX;
                format!(
                    "pid {pid} ({name}) may run on this build: it works in a folder without one"
                )
            });
            assert_eq!(used("idle/.next"), reason, "{name} {folder}");
            assert_eq!(used("idle/dist"), None, "{name} {folder}");
            assert_eq!(serves_an_unknown_next_build(&platform).unwrap(), keeps);
        }
        // Only the server knows about a site on its disk, and it can be gone.
        // The folder of the second one has nothing but a link to its build.
        std::os::unix::fs::symlink(root.join("other/app"), root.join("home/.next")).unwrap();
        for folder in ["other", "home"] {
            let platform = TestActiveRefPlatform {
                processes: vec![crate::platform::types::ProcessInfo {
                    cwd: Some(root.join(folder)),
                    ..process(i32::MAX, server, None)
                }],
                ..Default::default()
            };
            let keeps = || serves_an_unknown_next_build(&platform).unwrap();
            let far = with_a_network_disk(&root.join("other"), keeps);
            assert_eq!(far, [false, true], "{folder}");
        }
    }

    /// A home on a server often has its caches on a local disk. Only the server
    /// knows that, so without it any candidate can be the cache of a build.
    #[cfg(unix)]
    #[test]
    fn a_cache_behind_a_link_in_a_network_home_is_in_use() {
        let tmp = TempDir::new().unwrap();
        let host = crate::core::paths::resolve_absolute_path(tmp.path());
        let (home, root) = (host.join("home"), host.join("scratch"));
        let (cache, idle) = (root.join("cargo"), root.join("idle"));
        for folder in [&home, &cache, &idle] {
            fs::create_dir_all(folder).unwrap();
        }
        let named = home.join(".cargo");
        std::os::unix::fs::symlink(&cache, &named).unwrap();
        let platform = TestActiveRefPlatform {
            build_directories: vec![(42, named.clone())],
            ..Default::default()
        };
        let batch = [cache.clone(), idle.clone()];
        let [there, gone] = with_a_network_disk(&home, || {
            let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
            let used = |folder: &Path| {
                let identity = identity_for_path(folder, false).unwrap();
                let summary = index.summary_for_candidate(folder, identity);
                !summary.processes.is_empty()
            };
            let why = index.incomplete_reason().map(String::from);
            let (open, complete) = collect_open_path_ancestors_with_platform(&platform, &batch);
            (
                (used(&cache), used(&idle), why),
                (open.contains(&cache), open.contains(&idle), complete),
            )
        });
        assert_eq!(there, ((true, false, None), (true, false, true)));
        let why = format!(
            "cannot tell where {} of the build with pid 42 leads: no answer from {}",
            named.display(),
            home.display()
        );
        assert_eq!(gone, ((false, false, Some(why)), (false, false, false)));

        #[cfg(target_os = "linux")]
        {
            let complete = with_a_network_disk(&home, || {
                let builds = || (platform.build_directories.clone(), true);
                checked_open_path_ancestors_with_builds(&[], true, &batch, builds).1
            });
            assert_eq!(complete, [true, false]);
        }
    }

    /// A lookup there can hang. A candidate on such a disk below its root, which
    /// takes `cross_devices` or a second root in there, is known by its path.
    #[test]
    fn the_folders_of_a_network_disk_are_not_looked_up() {
        let tmp = TempDir::new().unwrap();
        let root = crate::core::paths::resolve_absolute_path(tmp.path());
        let nas = root.join("nas");
        fs::create_dir(&nas).unwrap();
        fs::write(nas.join("log"), b"open").unwrap();
        let platform = TestActiveRefPlatform {
            open_files: vec![crate::platform::types::OpenFile {
                pid: 42,
                path: nas.join("log"),
                fd: Some(3),
                kind: crate::platform::types::OpenFileKind::Regular,
                mode: crate::platform::types::OpenFileMode::Read,
            }],
            ..Default::default()
        };
        let looked_up = with_a_network_disk(&nas, || {
            let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
            [&nas, &root].map(|folder| {
                let identity = identity_for_path(folder, false).unwrap();
                let summary = index.summary_for_candidate(folder, identity);
                assert_eq!(summary.processes.len(), 1, "{}", folder.display());
                assert_eq!(summary.processes[0].open_file_descriptors, 1);
                index
                    .evidence
                    .references_by_identity
                    .contains_key(&identity)
            })
        });
        assert_eq!(looked_up, [[false, true]; 2]);
    }

    #[test]
    fn active_reference_index_maps_fd_exec_and_mmap_to_ancestors() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let candidate = root.join("target");
        let open_file_path = candidate.join("debug").join("object.o");
        let executable_path = candidate.join("debug").join("tool");
        let mmap_path = candidate.join("incremental").join("cache.bin");
        fs::create_dir_all(open_file_path.parent().unwrap()).unwrap();
        fs::create_dir_all(executable_path.parent().unwrap()).unwrap();
        fs::create_dir_all(mmap_path.parent().unwrap()).unwrap();
        fs::write(&open_file_path, b"object").unwrap();
        fs::write(&executable_path, b"tool").unwrap();
        fs::write(&mmap_path, b"cache").unwrap();

        let platform = TestActiveRefPlatform {
            processes: vec![process(42, "rustc", None)],
            open_files: vec![crate::platform::types::OpenFile {
                pid: 42,
                path: open_file_path,
                fd: Some(9),
                kind: crate::platform::types::OpenFileKind::Regular,
                mode: crate::platform::types::OpenFileMode::ReadWrite,
            }],
            executables: vec![process(42, "rustc", Some(executable_path))],
            mmap_regions: vec![crate::platform::types::MappedRegion {
                pid: 42,
                path: mmap_path,
                start_address: Some(0x1000),
                end_address: Some(0x2000),
                protection: Some("r--".to_string()),
            }],
            ..Default::default()
        };

        let index = collect_active_reference_index(&platform, std::slice::from_ref(&root));
        assert!(index.is_complete());

        let normalized_candidate = crate::core::paths::resolve_absolute_path(&candidate);
        let summary = index.summary_for(&normalized_candidate);
        let process = summary
            .processes
            .iter()
            .find(|process| process.pid == 42)
            .expect("candidate should inherit active references from children");
        assert_eq!(process.name.as_deref(), Some("rustc"));
        assert_eq!(process.open_file_descriptors, 1);
        assert!(process.running_executable);
        assert_eq!(process.mmap_regions, 1);

        let reason = summary
            .safe_reclaim_reason()
            .expect("active summary should explain safety veto");
        assert!(reason.contains("open file descriptor"));
        assert!(reason.contains("running executable"));
        assert!(reason.contains("mmap region"));

        let identity_summary =
            index.summary_for_identity(identity_for_path(&candidate, false).unwrap());
        assert_eq!(
            identity_summary, summary,
            "candidate root identity should provide the same O(1) active-reference answer"
        );
    }

    #[test]
    fn incomplete_active_reference_index_marks_candidate_summaries() {
        let index = ActiveReferenceIndex::incomplete(MACOS_USER_SCOPE_ACTIVE_REFERENCE_WARNING);
        let summary = index.summary_for(Path::new("/tmp/cargo-target-active"));

        assert!(!index.is_complete());
        assert_eq!(
            index.incomplete_reason(),
            Some(MACOS_USER_SCOPE_ACTIVE_REFERENCE_WARNING)
        );
        assert_eq!(
            summary.safe_reclaim_reason().as_deref(),
            Some(MACOS_USER_SCOPE_ACTIVE_REFERENCE_WARNING)
        );
    }

    #[test]
    fn active_reference_scan_config_gates_small_candidates() {
        use crate::scanner::patterns::ArtifactCategory;
        let config = ActiveReferenceScanConfig::new(Duration::from_secs(30), 100 * 1024 * 1024);

        assert!(!config.should_probe(100 * 1024 * 1024 - 1));
        assert!(config.should_probe(100 * 1024 * 1024));
        assert!(ActiveReferenceScanConfig::new(Duration::ZERO, 0).should_probe(1));
        // Caches are probed whatever their size; build output keeps the floor.
        assert!(config.should_probe_candidate(15 * 1024 * 1024, ArtifactCategory::CacheDir));
        assert!(config.should_probe_candidate(1, ArtifactCategory::GoCache));
        assert!(!config.should_probe_candidate(15 * 1024 * 1024, ArtifactCategory::RustTarget));
        assert!(config.should_probe_candidate(100 * 1024 * 1024, ArtifactCategory::RustTarget));
    }

    /// The release proof's shape on a real Mac: a live process whose working
    /// directory is inside a cache holds that cache in the active-reference
    /// index the scanner and `sbh explain` read.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_live_process_working_in_a_cache_holds_it_on_macos() {
        let dir = TempDir::new().unwrap();
        let registry = dir.path().join("home/.cargo/registry");
        let package = registry.join("src/index.crates.io-x/quote-1.0.47");
        fs::create_dir_all(&package).unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .current_dir(&package)
            .spawn()
            .unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        let platform = crate::platform::macos::MacOsPal::new();
        let index = collect_active_reference_index(&platform, std::slice::from_ref(&registry));
        let summary =
            index.summary_for_identity(identity_for_path(&registry.join("src"), false).unwrap());
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            summary
                .processes
                .iter()
                .any(|process| process.pid == pid && process.working_directory),
            "{summary:?}"
        );
    }

    #[test]
    fn cached_active_reference_collection_reuses_snapshot_within_ttl() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let candidate = root.join("target");
        let open_file_path = candidate.join("debug").join("object.o");
        fs::create_dir_all(open_file_path.parent().unwrap()).unwrap();
        fs::write(&open_file_path, b"object").unwrap();

        let platform = TestActiveRefPlatform {
            processes: vec![process(42, "rustc", None)],
            open_files: vec![crate::platform::types::OpenFile {
                pid: 42,
                path: open_file_path,
                fd: Some(9),
                kind: crate::platform::types::OpenFileKind::Regular,
                mode: crate::platform::types::OpenFileMode::ReadWrite,
            }],
            ..Default::default()
        };

        let candidate_identity = identity_for_path(&candidate, false).unwrap();
        // The cache is one process-wide slot, and tests running in parallel
        // replace it between two calls. A disturbed pair proves nothing, so
        // try again; without the cache every pair would probe twice.
        let mut shared = false;
        for _ in 0..20 {
            platform.probe_calls.store(0, Ordering::SeqCst);
            let first = collect_active_reference_index_cached(
                &platform,
                std::slice::from_ref(&root),
                Duration::from_secs(30),
            );
            let second = collect_active_reference_index_cached(
                &platform,
                std::slice::from_ref(&root),
                Duration::from_secs(30),
            );
            assert!(!first.summary_for_identity(candidate_identity).is_empty());
            assert!(!second.summary_for_identity(candidate_identity).is_empty());
            if platform.probe_calls.load(Ordering::SeqCst) <= 1 {
                assert!(Arc::ptr_eq(&first.evidence, &second.evidence));
                shared = true;
                break;
            }
        }
        assert!(
            shared,
            "two collections within the TTL never shared a probe"
        );
    }

    #[test]
    fn additional_references_and_visibility_failures_stay_local_to_one_snapshot() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let path = root.join("object.o");
        fs::write(&path, b"object").unwrap();
        let identity = identity_for_path(&path, false).unwrap();
        let mut index = ActiveReferenceIndex::empty();
        index.add_reference(std::slice::from_ref(&root), &path, |summary| {
            summary.add_open_file_descriptor(42, None);
        });
        let snapshot = index.clone();
        assert!(Arc::ptr_eq(&index.evidence, &snapshot.evidence));

        index.add_reference(std::slice::from_ref(&root), &path, |summary| {
            summary.add_mmap_region(77, None);
        });
        index.note_incomplete(|| "later sweep failed".to_string());
        assert!(snapshot.is_complete());
        assert!(!index.is_complete());
        for summary in [
            snapshot.summary_for(&root),
            snapshot.summary_for_identity(identity),
        ] {
            assert_eq!(summary.processes.len(), 1);
            assert_eq!(summary.processes[0].pid, 42);
        }
        assert_eq!(index.summary_for(&root).processes.len(), 2);
        assert_eq!(index.summary_for_identity(identity).processes.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn active_reference_summary_uses_inode_identity_for_alias_paths() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let real_root = tmp.path().join("real");
        let alias_root = tmp.path().join("alias");
        let candidate = real_root.join("target");
        let open_file_path = candidate.join("debug").join("object.o");
        fs::create_dir_all(open_file_path.parent().unwrap()).unwrap();
        fs::write(&open_file_path, b"object").unwrap();
        symlink(&real_root, &alias_root).unwrap();

        let platform = TestActiveRefPlatform {
            processes: vec![process(42, "rustc", None)],
            open_files: vec![crate::platform::types::OpenFile {
                pid: 42,
                path: open_file_path,
                fd: Some(9),
                kind: crate::platform::types::OpenFileKind::Regular,
                mode: crate::platform::types::OpenFileMode::ReadWrite,
            }],
            ..Default::default()
        };

        let index = collect_active_reference_index(&platform, std::slice::from_ref(&real_root));
        let alias_candidate = alias_root.join("target");
        let alias_meta = entry_metadata(&fs::symlink_metadata(&alias_candidate).unwrap());

        assert!(
            index.summary_for(&alias_candidate).is_empty(),
            "path lookup should not canonicalize candidate aliases in the hot path"
        );
        assert!(
            !index.summary_for_identity(alias_meta.identity()).is_empty(),
            "identity lookup should preserve alias safety without per-candidate realpath"
        );
    }

    #[test]
    fn walks_simple_tree() {
        let tmp = TempDir::new().unwrap();

        // root/
        //   a/
        //     b/
        //   c/
        fs::create_dir_all(tmp.path().join("a").join("b")).unwrap();
        fs::create_dir_all(tmp.path().join("c")).unwrap();

        let config = test_config(tmp.path());
        let protection = ProtectionRegistry::marker_only();
        let walker = DirectoryWalker::new(config, protection);
        let entries = walker.walk().unwrap();

        let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
        assert!(paths.contains(&tmp.path().join("a")));
        assert!(paths.contains(&tmp.path().join("a").join("b")));
        assert!(paths.contains(&tmp.path().join("c")));
    }

    #[cfg(unix)]
    #[test]
    fn an_open_file_protects_a_candidate_spelled_through_a_symlink() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("private-tmp");
        let open_file = real.join("target").join("debug").join("lib.rlib");
        fs::create_dir_all(open_file.parent().unwrap()).unwrap();
        fs::write(&open_file, b"x").unwrap();
        let alias = tmp.path().join("tmp");
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        // Ancestors are recorded under the resolved path, as the platform
        // reports open files; the candidate keeps its root's spelling.
        let roots = normalized_open_roots(std::slice::from_ref(&alias));
        let mut ancestors = HashSet::new();
        add_open_path_ancestor_chain(&mut ancestors, &open_file, &roots);

        assert!(is_path_open_by_ancestor(&alias.join("target"), &ancestors));
        assert!(is_path_open_by_ancestor(&real.join("target"), &ancestors));
        fs::create_dir_all(real.join("idle")).unwrap();
        assert!(!is_path_open_by_ancestor(&alias.join("idle"), &ancestors));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_root_is_walked_under_its_configured_spelling() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("private-tmp");
        fs::create_dir_all(real.join("build").join("cache")).unwrap();
        let link = tmp.path().join("tmp");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        // A link inside the tree is still not followed.
        let elsewhere = tmp.path().join("elsewhere");
        fs::create_dir_all(elsewhere.join("secret")).unwrap();
        std::os::unix::fs::symlink(&elsewhere, real.join("escape")).unwrap();

        let walker = DirectoryWalker::new(test_config(&link), ProtectionRegistry::marker_only());
        let paths: Vec<_> = walker.walk().unwrap().into_iter().map(|e| e.path).collect();
        assert!(paths.contains(&link.join("build")), "{paths:?}");
        assert!(
            paths.contains(&link.join("build").join("cache")),
            "{paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.ends_with("secret")),
            "a link inside the tree was followed: {paths:?}"
        );
    }

    #[test]
    fn respects_max_depth() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("a").join("b").join("c").join("d")).unwrap();

        let mut config = test_config(tmp.path());
        config.max_depth = 2;
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        // Depth 0 = root (not emitted), depth 1 = a, depth 2 = b, depth 3 = c (not reached)
        let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
        assert!(paths.contains(&tmp.path().join("a")));
        assert!(paths.contains(&tmp.path().join("a").join("b")));
        assert!(!paths.contains(&tmp.path().join("a").join("b").join("c")));
    }

    #[test]
    fn skips_excluded_paths() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("keep")).unwrap();
        fs::create_dir_all(tmp.path().join("skip")).unwrap();

        let mut config = test_config(tmp.path());
        config.excluded_paths.insert(tmp.path().join("skip"));
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
        assert!(paths.contains(&tmp.path().join("keep")));
        assert!(!paths.contains(&tmp.path().join("skip")));
    }

    #[test]
    fn workers_share_exclusions_after_the_walker_is_dropped() {
        let tmp = TempDir::new().unwrap();
        let keep = tmp.path().join("keep");
        let skip = tmp.path().join("skip");
        fs::create_dir(&keep).unwrap();
        fs::create_dir_all(skip.join("nested")).unwrap();
        let mut config = test_config(tmp.path());
        config.excluded_paths.insert(skip);
        config.parallelism = 4;
        // Use every configured worker even on a single btrfs device.
        config.cross_devices = true;
        let pause = Arc::new(AtomicBool::new(true));
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
            .with_pause_token(Arc::clone(&pause));
        let stream = walker.stream().unwrap();
        // Paused workers cannot finish before we inspect their ownership.
        assert_eq!(
            Arc::strong_count(&walker.config),
            1 + walker.config.parallelism
        );
        drop(walker);
        pause.store(false, Ordering::Release);
        assert_eq!(stream.map(|entry| entry.path).collect::<Vec<_>>(), [keep]);
    }

    #[cfg(unix)]
    #[test]
    fn exclusion_preparation_keeps_unresolved_roots_from_stalling_healthy_roots() {
        let tmp = TempDir::new().unwrap();
        let healthy = tmp.path().join("healthy");
        fs::create_dir_all(healthy.join("cache/leaf")).unwrap();
        fs::create_dir_all(healthy.join("skip/nested")).unwrap();
        let unavailable = tmp.path().join("unavailable-root");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &unavailable).unwrap();
        for opaque_pruning in [false, true] {
            let mut config = test_config(&unavailable);
            config.root_paths.push(healthy.clone());
            config.excluded_paths.insert(PathBuf::from("/"));
            config.excluded_paths.insert(healthy.join("skip"));
            config.opaque_pruning = opaque_pruning;
            let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
            let mut stream = walker.stream().unwrap();
            let entries: Vec<_> = stream.by_ref().collect();
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.path == healthy.join("cache/leaf"))
            );
            assert!(entries.iter().all(|entry| {
                !entry.path.starts_with(&unavailable)
                    && !entry.path.starts_with(healthy.join("skip"))
            }));
            assert_eq!(
                stream.unfinished_after_cancel(Duration::ZERO).unwrap(),
                vec![unavailable.clone()]
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn exclusion_preparation_still_refuses_unknown_excluded_scope() {
        let tmp = TempDir::new().unwrap();
        let healthy = tmp.path().join("healthy");
        fs::create_dir_all(healthy.join("cache")).unwrap();
        let excluded = tmp.path().join("excluded-alias");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &excluded).unwrap();
        let mut config = test_config(&healthy);
        config.excluded_paths.insert(excluded.clone());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let Err(SbhError::Io { path, source }) = walker.stream() else {
            panic!("an unresolved exclusion must prevent traversal of any root");
        };
        assert_eq!(path, excluded);
        assert_eq!(source.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn exclusion_ancestors_cover_explicit_roots_without_hiding_siblings() {
        let tmp = TempDir::new().unwrap();
        let excluded = tmp.path().join("skip");
        let nested_root = excluded.join("nested");
        let sibling_root = tmp.path().join("skip-other");
        fs::create_dir_all(nested_root.join("cache")).unwrap();
        fs::create_dir_all(sibling_root.join("cache")).unwrap();
        for opaque_pruning in [false, true] {
            let mut config = test_config(&nested_root);
            config.root_paths.push(sibling_root.clone());
            config.excluded_paths.insert(excluded.clone());
            config.excluded_paths.insert(PathBuf::from("/"));
            config.opaque_pruning = opaque_pruning;
            let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .walk()
                .unwrap();
            assert!(
                entries
                    .iter()
                    .all(|entry| !entry.path.starts_with(&excluded))
            );
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.path == sibling_root.join("cache"))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn exclusion_aliases_and_root_aliases_have_the_same_scope() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir_all(real.join("skip/nested")).unwrap();
        fs::create_dir_all(real.join("skip-other/cache")).unwrap();
        let root_alias = tmp.path().join("root-alias");
        let excluded_alias = tmp.path().join("excluded-alias");
        std::os::unix::fs::symlink(&real, &root_alias).unwrap();
        std::os::unix::fs::symlink(real.join("skip"), &excluded_alias).unwrap();
        for root in [&real, &root_alias] {
            for excluded in [real.join("skip"), excluded_alias.clone()] {
                let mut config = test_config(root);
                config.excluded_paths.insert(excluded);
                let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                    .walk()
                    .unwrap();
                assert!(
                    entries
                        .iter()
                        .all(|entry| !entry.path.starts_with(root.join("skip")))
                );
                assert!(
                    entries
                        .iter()
                        .any(|entry| entry.path == root.join("skip-other/cache"))
                );
            }
        }
    }

    #[test]
    fn exclusion_relative_paths_cover_absolute_roots_and_the_reverse() {
        let current = std::env::current_dir().unwrap();
        let tmp = TempDir::new_in(&current).unwrap();
        fs::create_dir_all(tmp.path().join("skip/nested")).unwrap();
        fs::create_dir_all(tmp.path().join("safe/cache")).unwrap();
        let relative = tmp.path().strip_prefix(&current).unwrap();
        for (root, excluded) in [
            (tmp.path(), relative.join("skip")),
            (relative, tmp.path().join("skip")),
        ] {
            let mut config = test_config(root);
            config.excluded_paths.insert(excluded);
            let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .walk()
                .unwrap();
            assert!(
                entries
                    .iter()
                    .all(|entry| !entry.path.starts_with(root.join("skip")))
            );
            assert!(
                entries
                    .iter()
                    .any(|entry| entry.path == root.join("safe/cache"))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn exclusion_applies_to_followed_child_aliases_and_root_alias_sentinels() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("scan");
        let excluded = tmp.path().join("private");
        fs::create_dir_all(root.join("safe")).unwrap();
        fs::create_dir_all(excluded.join("cache")).unwrap();
        std::os::unix::fs::symlink(&excluded, root.join("link")).unwrap();
        let mut config = test_config(&root);
        config.follow_symlinks = true;
        config.excluded_paths.insert(excluded);
        let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
            .walk()
            .unwrap();
        assert!(
            entries
                .iter()
                .all(|entry| !entry.path.starts_with(root.join("link")))
        );
        assert!(entries.iter().any(|entry| entry.path == root.join("safe")));

        let root_alias = tmp.path().join("filesystem-root");
        std::os::unix::fs::symlink("/", &root_alias).unwrap();
        let aliased_root = root_alias.join(root.strip_prefix("/").unwrap());
        let mut config = test_config(&aliased_root);
        config.excluded_paths.insert(root_alias);
        let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
            .walk()
            .unwrap();
        assert!(
            entries
                .iter()
                .any(|entry| entry.path == aliased_root.join("safe"))
        );
    }

    #[test]
    fn exclusion_inside_opaque_artifact_keeps_parent_signal_only_and_discovers_safe_children() {
        let tmp = TempDir::new().unwrap();
        let cache = tmp.path().join("cache");
        let excluded = cache.join("keep");
        let safe = cache.join("safe-cache");
        fs::create_dir_all(excluded.join("nested")).unwrap();
        fs::create_dir_all(safe.join("payload")).unwrap();
        fs::write(cache.join("CACHEDIR.TAG"), VALID_CACHEDIR_TAG).unwrap();
        fs::write(safe.join("CACHEDIR.TAG"), VALID_CACHEDIR_TAG).unwrap();
        let registry = ArtifactPatternRegistry::default();
        for opaque_pruning in [false, true] {
            let mut config = test_config(tmp.path());
            config.excluded_paths.insert(excluded.clone());
            config.opaque_pruning = opaque_pruning;
            let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .walk()
                .unwrap();
            assert!(
                entries
                    .iter()
                    .all(|entry| !entry.path.starts_with(&excluded))
            );
            let parent = entries.iter().find(|entry| entry.path == cache).unwrap();
            assert!(parent.walk_classification(&registry).is_none());
            assert_eq!(
                parent.opaque_tree.as_ref().unwrap().disposition,
                OpaqueTreeDisposition::SignalOnly
            );
            let safe = entries.iter().find(|entry| entry.path == safe).unwrap();
            assert!(safe.walk_classification(&registry).is_some());
        }
    }

    /// bd-brq6: passed as exclusions, the folders an earlier pass saw empty
    /// made every folder around them one that is only passed through.
    #[test]
    fn a_known_empty_folder_is_a_gap_and_no_exclusion() {
        let tmp = TempDir::new().unwrap();
        let cache = tmp.path().join("cache");
        let empty = cache.join("empty");
        let other = cache.join("other");
        fs::create_dir_all(empty.join("leaf")).unwrap();
        fs::create_dir(&other).unwrap();
        fs::write(cache.join("CACHEDIR.TAG"), VALID_CACHEDIR_TAG).unwrap();
        let mut stream =
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .with_known_empty(HashSet::from([empty.clone()]))
                .stream()
                .unwrap();
        let entries: Vec<_> = stream.by_ref().collect();
        assert!(!entries.iter().any(|entry| entry.path.starts_with(&empty)));
        assert!(entries.iter().any(|entry| entry.path == other));
        let around = entries.iter().find(|entry| entry.path == cache).unwrap();
        assert!(around.opaque_tree.is_none());
        let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
        assert!(gaps.is_finished());
        assert_eq!(
            gaps.iter().collect::<Vec<_>>(),
            [(empty.as_path(), Below::Unknown)],
        );
    }

    /// bd-ntbv: a folder that hangs whoever opens it lay below a healthy root,
    /// and the walk opened it before it compared the devices.
    #[test]
    fn a_walk_ends_before_another_disk_and_only_passes_through_around_it() {
        let tmp = TempDir::new().unwrap();
        let cache = tmp.path().join("cache");
        let disk = cache.join("disk");
        fs::create_dir_all(disk.join("leaf")).unwrap();
        fs::create_dir(cache.join("other")).unwrap();
        fs::write(cache.join("CACHEDIR.TAG"), VALID_CACHEDIR_TAG).unwrap();
        for cross_devices in [false, true] {
            let mut config = test_config(tmp.path());
            config.cross_devices = cross_devices;
            // A disk can be a root as well: that one is walked.
            let own_root = tmp.path().join("own-root");
            fs::create_dir_all(own_root.join("found")).unwrap();
            config.root_paths.push(own_root.clone());
            let mut stream = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .with_other_disks(HashSet::from([disk.clone(), own_root.clone()]))
                .stream()
                .unwrap();
            let entries: HashMap<_, _> = stream
                .by_ref()
                .map(|entry| (entry.path.clone(), entry))
                .collect();
            assert!(entries.contains_key(&cache.join("other")));
            assert!(entries.contains_key(&own_root.join("found")));
            assert_eq!(entries.contains_key(&disk), cross_devices);
            assert_eq!(entries.contains_key(&disk.join("leaf")), cross_devices);
            // Nothing sizes or deletes the folder around it as a whole.
            assert_eq!(entries[&cache].opaque_tree.is_some(), !cross_devices);
            let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
            let ends = (!cross_devices).then_some(Below::Separate);
            assert_eq!(gaps.skipped(&disk), ends);
        }
    }

    #[test]
    fn the_mount_table_tells_which_folders_below_a_root_are_other_disks() {
        let mount = |path: &str, device: &str, fs_type: &str| MountPoint {
            path: path.into(),
            device: device.into(),
            fs_type: fs_type.into(),
            is_ram_backed: false,
        };
        let mounts = [
            mount("/", "/dev/a", "btrfs"),
            mount("/sbh-t/work", "/dev/a", "btrfs"),
            mount("/sbh-t/work/usb", "/dev/b", "ext4"),
            mount("/sbh-t/work/usb/again", "/dev/b", "ext4"),
            mount("/sbh-t/work/net", "server:/share", "nfs4"),
            mount("/sbh-t/work/net", "auto", "autofs"),
            mount("/sbh-t/workshop", "/dev/c", "xfs"),
        ];
        let below = |roots: &[&str]| {
            let roots: Vec<PathBuf> = roots.iter().map(PathBuf::from).collect();
            let mut found: Vec<_> = other_disks_below(&roots, &mounts).into_iter().collect();
            found.sort();
            found
        };
        // Not the root itself, not the subvolume, and not what lies on the
        // same second disk once more: nobody gets there without passing `usb`.
        assert_eq!(
            below(&["/sbh-t/work"]),
            [PathBuf::from("/sbh-t/work/net"), "/sbh-t/work/usb".into()]
        );
        assert_eq!(
            below(&["/sbh-t/work/usb", "/sbh-t/workshop"]),
            Vec::<PathBuf>::new()
        );
        // A Mac's list of its own disks has none of another machine.
        let mac = crate::platform::pal::MockPlatform::new(
            vec![mount("/", "/dev/a", "apfs")],
            HashMap::new(),
            crate::platform::pal::MemoryInfo {
                total_bytes: 1,
                available_bytes: 1,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            crate::platform::pal::PlatformPaths::default(),
        )
        .with_network_mounts(vec![mount("/sbh-t/work/net", "server:/share", "nfs")]);
        let roots = ["/sbh-t/work".into()];
        assert_eq!(
            other_disks_to_skip(&mac, &roots, false),
            HashSet::from(["/sbh-t/work/net".into()])
        );
        assert!(other_disks_to_skip(&mac, &roots, true).is_empty());
    }

    /// The pass that saw a folder empty did not enter another disk below it,
    /// so a scan root there is still walked.
    #[test]
    fn a_known_empty_folder_stops_the_root_it_names_and_none_below_it() {
        let tmp = TempDir::new().unwrap();
        let outer = tmp.path().join("outer");
        let empty = outer.join("disks");
        let inner = empty.join("a");
        let empty_root = tmp.path().join("empty-root");
        fs::create_dir_all(inner.join("found")).unwrap();
        fs::create_dir_all(empty_root.join("leaf")).unwrap();
        let mut config = test_config(&outer);
        config.root_paths.push(inner.clone());
        config.root_paths.push(empty_root.clone());
        let mut stream = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
            .with_known_empty(HashSet::from([empty.clone(), empty_root.clone()]))
            .stream()
            .unwrap();
        let seen: HashSet<_> = stream.by_ref().map(|entry| entry.path).collect();
        assert!(seen.contains(&inner.join("found")));
        assert!(!seen.iter().any(|path| path.starts_with(&empty_root)));
        let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
        assert_eq!(gaps.skipped(&empty), Some(Below::Unknown));
        assert_eq!(gaps.skipped(&empty_root), Some(Below::Unknown));
        assert_eq!(gaps.iter().count(), 2);
    }

    /// bd-brq6: a folder that goes on past the depth limit is never seen in
    /// full, so it was kept for good.
    #[test]
    fn a_whole_folder_is_read_past_the_depth_limit() {
        let tmp = TempDir::new().unwrap();
        let held = tmp.path().join("a/held");
        let deepest = held.join("b/c/d/e/f");
        let excluded = held.join("b/excluded");
        let protected = held.join("b/protected");
        let other = tmp.path().join("a/other");
        for folder in [
            deepest.clone(),
            excluded.join("leaf"),
            protected.join("leaf"),
            other.join("b"),
        ] {
            fs::create_dir_all(folder).unwrap();
        }
        protection::create_marker(&protected, None).unwrap();
        let walk = |whole: &[&PathBuf], resumable: bool| {
            let mut config = test_config(tmp.path());
            config.max_depth = 2;
            config.excluded_paths.insert(excluded.clone());
            // A second root can lie in such a folder and has a limit of its own.
            config.root_paths.push(held.join("b/c"));
            let mut walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .without_file_sizes()
                .with_whole_folders(whole.iter().copied().cloned().collect());
            if resumable {
                walker = walker.with_dispatch_cursor(Arc::default());
            }
            let mut stream = walker.stream().unwrap();
            let depths: HashMap<_, _> = stream
                .by_ref()
                .filter(|entry| entry.path.starts_with(tmp.path().join("a")))
                .map(|entry| (entry.path, entry.depth))
                .collect();
            let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
            assert!(gaps.is_finished());
            let gaps: HashMap<_, _> = gaps
                .iter()
                .map(|(path, below)| (path.to_owned(), below))
                .collect();
            (depths, gaps)
        };
        for resumable in [false, true] {
            let (depths, gaps) = walk(&[], resumable);
            assert!(!depths.contains_key(&deepest));
            assert_eq!(
                gaps,
                HashMap::from([
                    (held.clone(), Below::Separate),
                    (held.join("b/c/d/e"), Below::Separate),
                    (other.clone(), Below::Separate),
                ]),
            );

            let (depths, gaps) = walk(&[&held], resumable);
            assert!(depths.contains_key(&deepest));
            assert_eq!(depths[&held.join("b")], 3, "the true depth");
            assert!(!depths.contains_key(&protected.join("leaf")));
            assert!(!depths.contains_key(&excluded.join("leaf")));
            assert_eq!(
                gaps,
                HashMap::from([
                    (excluded.clone(), Below::Unknown),
                    (protected.clone(), Below::Unknown),
                    (other.clone(), Below::Separate),
                ]),
            );
        }
    }

    /// The depth limit is what ends a cycle of links.
    #[cfg(unix)]
    #[test]
    fn a_walk_that_follows_links_reads_no_folder_past_the_depth_limit() {
        let tmp = TempDir::new().unwrap();
        let held = tmp.path().join("held");
        fs::create_dir(&held).unwrap();
        std::os::unix::fs::symlink(&held, held.join("again")).unwrap();
        let mut config = test_config(tmp.path());
        config.max_depth = 3;
        config.follow_symlinks = true;
        let mut stream = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
            .with_whole_folders(HashSet::from([held.clone()]))
            .stream()
            .unwrap();
        assert_eq!(stream.by_ref().map(|entry| entry.depth).max(), Some(3));
        let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
        assert_eq!(
            gaps.skipped(&held.join("again/again")),
            Some(Below::Separate)
        );
    }

    #[test]
    fn skips_protected_directories() {
        let tmp = TempDir::new().unwrap();
        let protected_dir = tmp.path().join("critical");
        let unprotected_dir = tmp.path().join("disposable");
        fs::create_dir_all(protected_dir.join("subdir")).unwrap();
        fs::create_dir_all(&unprotected_dir).unwrap();

        // Create a .sbh-protect marker.
        protection::create_marker(&protected_dir, None).unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
        assert!(paths.contains(&unprotected_dir));
        // Protected dir and its children should not appear.
        assert!(!paths.iter().any(|p| p.starts_with(&protected_dir)));
    }

    #[test]
    fn collects_structural_signals() {
        let tmp = TempDir::new().unwrap();
        let target_dir = tmp.path().join("target");
        fs::create_dir_all(target_dir.join("incremental")).unwrap();
        fs::create_dir_all(target_dir.join("deps")).unwrap();
        fs::create_dir_all(target_dir.join(".fingerprint")).unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let target_entry = entries.iter().find(|e| e.path == target_dir).unwrap();
        assert!(target_entry.structural_signals.has_incremental);
        assert!(target_entry.structural_signals.has_deps);
        assert!(target_entry.structural_signals.has_fingerprint);
    }

    const VALID_CACHEDIR_TAG: &str = "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by cargo.\n# For information about cache directory tags see https://bford.info/cachedir/\n";

    /// A uv venv (`pyvenv.cfg` beside uv's `CACHEDIR.TAG`) is seen as a venv
    /// by the walk, the opaque probe and the single-path replay alike.
    #[test]
    fn a_uv_venv_records_its_pyvenv_cfg_beside_the_tag() {
        let tmp = TempDir::new().unwrap();
        let venv = tmp.path().join("venv-tools");
        fs::create_dir_all(venv.join("lib").join("python3.13").join("site-packages")).unwrap();
        fs::create_dir_all(venv.join("bin")).unwrap();
        fs::write(venv.join("CACHEDIR.TAG"), VALID_CACHEDIR_TAG).unwrap();
        fs::write(
            venv.join("pyvenv.cfg"),
            "home = /usr/bin\nimplementation = CPython\nuv = 0.9.0\nversion_info = 3.13.0\n",
        )
        .unwrap();

        let walker =
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();
        let entry = entries.iter().find(|e| e.path == venv).unwrap();
        assert!(entry.structural_signals.has_pyvenv_cfg);
        assert!(!entry.structural_signals.regenerable_cache_tag());

        let replayed = structural_signals_for_path(&venv);
        assert!(replayed.has_cachedir_tag && replayed.has_pyvenv_cfg);
        assert!(!replayed.regenerable_cache_tag());

        let root_dev = device_id(&fs::metadata(&venv).unwrap());
        let probe = opaque_tree_probe(
            &venv,
            false,
            root_dev,
            OPAQUE_SIZE_PROBE_BUDGET,
            &AtomicBool::new(false),
        );
        assert!(probe.signals.has_pyvenv_cfg, "{:?}", probe.signals);
        assert!(!probe.signals.regenerable_cache_tag());
    }

    #[test]
    fn collects_cachedir_tag_signal_on_arbitrarily_named_dir() {
        // The whole point of bd-k0t3r: a build cache under an arbitrary name
        // (here "srw", which matches no `rch_target_*`/target pattern) whose
        // real cargo markers live one level down under debug/ and release/ must
        // still be detected — via the root CACHEDIR.TAG cargo writes.
        let tmp = TempDir::new().unwrap();
        let cache_dir = tmp.path().join("srw");
        fs::create_dir_all(cache_dir.join("debug").join("deps")).unwrap();
        fs::create_dir_all(cache_dir.join("release")).unwrap();
        fs::write(cache_dir.join("CACHEDIR.TAG"), VALID_CACHEDIR_TAG).unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let cache_entry = entries.iter().find(|e| e.path == cache_dir).unwrap();
        assert!(
            cache_entry.structural_signals.has_cachedir_tag,
            "root CACHEDIR.TAG should set has_cachedir_tag regardless of dir name"
        );
        assert!(
            cache_entry.structural_signals.has_strong_signal(),
            "a validated CACHEDIR.TAG is a strong build/cache signal on its own"
        );
    }

    #[test]
    fn cachedir_tag_with_wrong_signature_is_ignored() {
        // A file that merely shares the name CACHEDIR.TAG but lacks the standard
        // signature must NOT mark the directory reclaimable.
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("looks-tagged");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("CACHEDIR.TAG"), "not the real signature\n").unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let entry = entries.iter().find(|e| e.path == dir).unwrap();
        assert!(
            !entry.structural_signals.has_cachedir_tag,
            "a CACHEDIR.TAG without the standard signature must be ignored"
        );
    }

    #[test]
    fn is_valid_cachedir_tag_checks_signature() {
        let tmp = TempDir::new().unwrap();
        let good = tmp.path().join("good.tag");
        fs::write(&good, VALID_CACHEDIR_TAG).unwrap();
        assert!(is_valid_cachedir_tag(&good));

        let bad = tmp.path().join("bad.tag");
        fs::write(&bad, "Signature: deadbeef\n").unwrap();
        assert!(!is_valid_cachedir_tag(&bad));

        let short = tmp.path().join("short.tag");
        fs::write(&short, "Signature:").unwrap();
        assert!(!is_valid_cachedir_tag(&short));

        assert!(!is_valid_cachedir_tag(&tmp.path().join("absent.tag")));
    }

    #[test]
    fn opaque_pruning_emits_target_once_without_descending() {
        let tmp = TempDir::new().unwrap();
        let project = tmp.path().join("project");
        let target_dir = project.join("target");
        fs::create_dir_all(target_dir.join("debug").join("deps")).unwrap();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

        let mut config = test_config(tmp.path());
        config.opaque_pruning = true;
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let target_entries: Vec<_> = entries
            .iter()
            .filter(|entry| entry.path == target_dir)
            .collect();
        assert_eq!(target_entries.len(), 1);
        assert_eq!(
            target_entries[0]
                .opaque_tree
                .as_ref()
                .map(|opaque| opaque.disposition),
            Some(OpaqueTreeDisposition::CandidateOpaque)
        );
        assert!(
            !entries
                .iter()
                .any(|entry| entry.path.starts_with(target_dir.join("debug")))
        );
    }

    fn synthetic_large_cargo_tree(root: &Path, crate_count: usize) -> PathBuf {
        let project = root.join("project");
        let target_dir = project.join("target");
        fs::create_dir_all(&project).unwrap();
        fs::write(project.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();

        for index in 0..crate_count {
            let crate_dir = target_dir
                .join("debug")
                .join("deps")
                .join(format!("crate_{index:03}"));
            fs::create_dir_all(crate_dir.join("src")).unwrap();
            fs::create_dir_all(crate_dir.join("incremental")).unwrap();
            fs::write(crate_dir.join("src").join("lib.rs"), b"pub fn demo() {}\n").unwrap();
        }

        target_dir
    }

    /// Opaque trees are pruned from the main walk, so their size has to come
    /// from the dedicated probe. Before it, every opaque candidate reported
    /// exactly `OPAQUE_CANDIDATE_SIZE_FLOOR`, which made a 130 GB rch pool and
    /// a 100 MB scratch dir score and rank identically.
    /// Build a `target/`-shaped tree whose directories and most files carry an
    /// old mtime while one file deep inside is fresh: the shape of a warm cache
    /// between two build phases.
    fn idle_tree_with_one_fresh_deep_file(tmp: &TempDir) -> (PathBuf, SystemTime, SystemTime) {
        let tree = tmp.path().join("target");
        let deps = tree.join("debug").join("deps");
        fs::create_dir_all(&deps).unwrap();
        for index in 0..5 {
            fs::write(deps.join(format!("old{index}.rlib")), b"old").unwrap();
        }
        fs::write(
            tree.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        let fresh = SystemTime::now();
        let old = fresh - Duration::from_hours(6);
        let old_ft = filetime::FileTime::from_system_time(old);
        for path in [
            deps.join("old0.rlib"),
            deps.join("old1.rlib"),
            deps.join("old2.rlib"),
            deps.join("old3.rlib"),
            deps.join("old4.rlib"),
            tree.join("CACHEDIR.TAG"),
        ] {
            filetime::set_file_mtime(&path, old_ft).unwrap();
        }
        // The fresh write happens after the old stamps so parent mtimes are
        // then stamped old too (directory mtime bumps on child creation).
        fs::write(deps.join("fresh.rlib"), b"fresh").unwrap();
        for dir in [&deps, &tree.join("debug"), &tree] {
            filetime::set_file_mtime(dir, old_ft).unwrap();
        }
        (tree, old, fresh)
    }

    #[test]
    fn opaque_replay_renews_nested_markers_and_linked_worktree_veto() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        let profile = target.join("debug");
        for marker in ["deps", "incremental"] {
            fs::create_dir_all(profile.join(marker)).unwrap();
        }
        let before = fs::metadata(&target).unwrap();
        let observe = || replay_opaque_tree_probe(&target, &before, false);
        assert!(observe().signals.has_strong_signal());

        // Descendant changes need not touch the indexed root or its mtime.
        fs::rename(profile.join("deps"), profile.join("Deps-old")).unwrap();
        fs::rename(profile.join("incremental"), profile.join("sources")).unwrap();
        fs::write(profile.join("sources/.git"), "gitdir: /elsewhere").unwrap();
        assert_eq!(
            fs::metadata(&target).unwrap().modified().unwrap(),
            before.modified().unwrap()
        );
        let renewed = observe();
        assert!(renewed.complete);
        assert!(!renewed.signals.has_strong_signal());
        assert!(renewed.signals.has_git);
    }

    #[test]
    fn opaque_measurement_and_replay_keep_deep_git_markers_scoped_to_their_tree() {
        let tmp = TempDir::new().unwrap();
        let cancel = AtomicBool::new(false);
        for case in [
            "checkout",
            "linked-worktree",
            "bare-repository",
            "worktree-admin",
            "artifacts",
        ] {
            let root = tmp.path().join(case);
            let nested = root.join("debug/deps/generated/one/two/three");
            fs::create_dir_all(nested.join("incremental")).unwrap();
            match case {
                "checkout" => fs::create_dir(nested.join(".git")).unwrap(),
                "linked-worktree" => {
                    fs::write(nested.join(".GIT"), "gitdir: /worktrees/example").unwrap();
                }
                "bare-repository" => {
                    fs::write(nested.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
                    fs::create_dir(nested.join("objects")).unwrap();
                    fs::create_dir(nested.join("refs")).unwrap();
                }
                "worktree-admin" => {
                    fs::write(nested.join("HEAD"), b"ref: refs/heads/local\n").unwrap();
                    fs::write(nested.join("gitdir"), b"/other/checkout/.git\n").unwrap();
                    fs::write(nested.join("commondir"), b"../..\n").unwrap();
                }
                _ => fs::write(nested.join("objects.rlib"), b"compiled").unwrap(),
            }

            let meta = fs::metadata(&root).unwrap();
            for probe in [
                opaque_tree_probe(
                    &root,
                    false,
                    device_id(&meta),
                    OPAQUE_SIZE_PROBE_BUDGET,
                    &cancel,
                ),
                replay_opaque_tree_probe(&root, &meta, false),
            ] {
                assert!(probe.complete);
                assert_eq!(probe.signals.has_git, case != "artifacts", "{case}");
                assert!(probe.signals.has_deps);
                assert!(!probe.signals.has_incremental);
            }
        }
    }

    #[test]
    fn opaque_probe_reports_the_newest_mtime_inside_the_tree() {
        let tmp = TempDir::new().unwrap();
        let (tree, old, fresh) = idle_tree_with_one_fresh_deep_file(&tmp);
        let root_dev = device_id(&fs::metadata(&tree).unwrap());
        let cancel = AtomicBool::new(false);

        let probe = opaque_tree_probe(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);
        assert!(probe.complete);
        let newest = probe.newest_mtime.expect("a populated tree has an mtime");
        assert!(
            newest >= fresh - Duration::from_secs(2),
            "newest={newest:?} fresh={fresh:?}"
        );
        assert!(newest > old + Duration::from_hours(1));
        // The pruned tree carries the same structural evidence a walked one
        // would, so the definite-artifact fast lane sees it.
        assert!(
            probe.signals.has_cachedir_tag,
            "validated root CACHEDIR.TAG"
        );
        assert!(probe.signals.has_deps, "debug/deps two levels down");
        assert!(!probe.signals.has_git);
        assert!(!probe.signals.has_cargo_toml);
    }

    #[test]
    fn tree_newest_mtime_sees_deep_fresh_files_and_respects_its_budget() {
        let tmp = TempDir::new().unwrap();
        let (tree, old, fresh) = idle_tree_with_one_fresh_deep_file(&tmp);

        let probe = tree_newest_mtime(
            &tree,
            TREE_IDLE_PROBE_MAX_ENTRIES,
            TREE_IDLE_PROBE_MAX_DEPTH,
        );
        assert!(probe.complete);
        let newest = probe.newest_mtime.expect("populated tree");
        assert!(newest >= fresh - Duration::from_secs(2));
        assert!(
            probe.allocated_bytes > 0,
            "the probe sizes the sampled tree (catalog roots rely on it)"
        );

        // Depth 1 only sees `CACHEDIR.TAG` and `debug/` (both stamped old).
        let shallow = tree_newest_mtime(&tree, TREE_IDLE_PROBE_MAX_ENTRIES, 1);
        let shallow_newest = shallow.newest_mtime.expect("root children have mtimes");
        assert!(
            shallow_newest < old + Duration::from_hours(1),
            "{shallow_newest:?}"
        );

        // A budget of one entry truncates and says so; its size is a lower bound.
        let truncated = tree_newest_mtime(&tree, 1, TREE_IDLE_PROBE_MAX_DEPTH);
        assert!(!truncated.complete);
        assert!(truncated.allocated_bytes <= probe.allocated_bytes);
    }

    #[test]
    fn a_whole_tree_is_old_only_when_every_entry_was_read_and_is_old() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("cache");
        let deep = tree.join("a/b/c/d/e/f/g/h");
        fs::create_dir_all(&deep).unwrap();
        for index in 0..600 {
            fs::write(tree.join(format!("entry-{index}")), b"").unwrap();
        }
        let next_month = SystemTime::now() + Duration::from_hours(30 * 24);
        let cutoff = next_month - Duration::from_hours(14 * 24);
        let age = |path: &Path| whole_tree_age(path, cutoff, || true);
        let used = filetime::FileTime::from_system_time(next_month);
        assert_eq!(age(&tree), TreeAge::Old);
        assert_eq!(
            whole_tree_age(&tree, SystemTime::UNIX_EPOCH, || true),
            TreeAge::Changed,
            "the root's own age counts"
        );

        // Told to stop partway, it cannot answer for the rest.
        let mut asked = 0;
        let stopped = whole_tree_age(&tree, cutoff, || {
            asked += 1;
            asked < 2
        });
        assert_eq!((stopped, asked), (TreeAge::Unknown, 2));
        assert_eq!(age(&tmp.path().join("missing")), TreeAge::Unknown);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};

            // A link is an entry of its own; what it points to is not inside.
            let outside = tmp.path().join("outside");
            fs::write(&outside, b"").unwrap();
            filetime::set_file_mtime(&outside, used).unwrap();
            let link = deep.join("link");
            symlink(&outside, &link).unwrap();
            assert_eq!(age(&tree), TreeAge::Old);
            filetime::set_symlink_file_times(&link, used, used).unwrap();
            assert_eq!(age(&tree), TreeAge::Changed);
            fs::remove_file(&link).unwrap();

            let closed = tree.join("closed");
            fs::create_dir(&closed).unwrap();
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o000)).unwrap();
            let blind = fs::read_dir(&closed).is_err();
            let answer = age(&tree);
            fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
            let expected = if blind {
                TreeAge::Unknown
            } else {
                TreeAge::Old
            };
            assert_eq!(answer, expected);
        }

        fs::write(deep.join("used"), b"").unwrap();
        filetime::set_file_mtime(deep.join("used"), used).unwrap();
        assert_eq!(age(&tree), TreeAge::Changed);
    }

    #[test]
    fn a_file_read_lately_keeps_a_tree_that_was_written_long_ago() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("cache");
        let inside = tree.join("models");
        fs::create_dir_all(&inside).unwrap();
        let (model, tag) = (inside.join("model.bin"), tree.join("CACHEDIR.TAG"));
        fs::write(&model, b"").unwrap();
        fs::write(&tag, b"").unwrap();
        let next_month = SystemTime::now() + Duration::from_hours(30 * 24);
        let age = || whole_tree_age(&tree, next_month - Duration::from_hours(14 * 24), || true);
        let read = |path: &Path| {
            let yesterday = next_month - Duration::from_hours(24);
            filetime::set_file_atime(path, yesterday.into()).unwrap();
        };
        assert_eq!(age(), TreeAge::Old);
        // Scans read these, whether or not anybody uses the cache.
        read(&inside);
        read(&tag);
        assert_eq!(age(), TreeAge::Old);
        read(&model);
        assert_eq!(age(), TreeAge::Changed);
    }

    /// macOS moves a birth time back along with the modification time, so only
    /// Linux can show this.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_copy_that_arrived_lately_keeps_a_tree_whatever_its_modification_time() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("cache");
        fs::create_dir(&tree).unwrap();
        let untouched = fs::symlink_metadata(&tree).unwrap();
        if untouched.created().is_err() {
            eprintln!("skipped: this filesystem has no birth times");
            return;
        }
        // The kernel stamps files with a coarse clock.
        std::thread::sleep(Duration::from_millis(50));
        let cutoff = SystemTime::now();
        std::thread::sleep(Duration::from_millis(50));

        let copied = tree.join("model.bin");
        fs::write(&copied, b"").unwrap();
        for (path, dated) in [
            (
                &copied,
                filetime::FileTime::from_unix_time(1_000_000_000, 0),
            ),
            (
                &tree,
                filetime::FileTime::from_last_modification_time(&untouched),
            ),
        ] {
            filetime::set_file_times(path, dated, dated).unwrap();
        }
        assert_eq!(whole_tree_age(&tree, cutoff, || true), TreeAge::Changed);
        fs::remove_file(&copied).unwrap();
        filetime::set_file_mtime(
            &tree,
            filetime::FileTime::from_last_modification_time(&untouched),
        )
        .unwrap();
        assert_eq!(whole_tree_age(&tree, cutoff, || true), TreeAge::Old);
    }

    #[test]
    fn walk_entry_age_means_tree_idleness_for_regenerable_categories() {
        let tmp = TempDir::new().unwrap();
        let (tree, old, fresh) = idle_tree_with_one_fresh_deep_file(&tmp);
        // Synthetic metadata: an old birth time and old mtime, no probe recorded.
        let stale_looking = EntryMetadata {
            size_bytes: 4096,
            content_size_bytes: 4096,
            modified: old,
            created: Some(old - Duration::from_hours(48)),
            tree_last_modified: None,
            is_dir: true,
            inode: 1,
            device_id: 1,
            kind: FsEntryKind::Directory,
            permissions: 0o755,
        };
        let entry = WalkEntry {
            path: tree,
            metadata: stale_looking.clone(),
            depth: 1,
            structural_signals: StructuralSignals::default(),
            is_open: false,
            opaque_tree: None,
        };

        // Without the probe the directory looks six hours idle (the v0.5.1
        // regression); with it, the fresh deep file makes it young.
        assert_eq!(entry.effective_age_timestamp(false, None), old);
        let probed = entry.effective_age_timestamp(true, None);
        assert!(probed >= fresh - Duration::from_secs(2), "{probed:?}");

        // A recorded opaque-probe result wins without re-walking.
        let recorded = EntryMetadata {
            tree_last_modified: Some(fresh),
            ..stale_looking
        };
        assert_eq!(recorded.effective_age_timestamp(), fresh);
        let recorded_entry = WalkEntry {
            metadata: recorded,
            ..entry
        };
        assert_eq!(recorded_entry.effective_age_timestamp(false, None), fresh);
        assert_eq!(
            recorded_entry.effective_age_timestamp(true, Some(old)),
            fresh,
            "a complete classification must not erase a newer probe observation"
        );
        let newer = fresh + Duration::from_secs(30);
        assert_eq!(
            recorded_entry.effective_age_timestamp(true, Some(newer)),
            newer,
            "a stale recorded sample must not erase a newer complete observation"
        );

        // Birth time is only a lower bound: newest of the three wins.
        let young_birth = EntryMetadata {
            created: Some(fresh),
            ..stale_looking
        };
        assert_eq!(young_birth.effective_age_timestamp(), fresh);
        // Files always use their own mtime.
        let file = EntryMetadata {
            is_dir: false,
            kind: FsEntryKind::File,
            tree_last_modified: Some(fresh),
            ..young_birth
        };
        assert_eq!(file.effective_age_timestamp(), old);
    }

    /// The complete compiler-layout proof sees members past the ordinary
    /// 4,096-entry idle sample. Both scanner modes and outside-walk discovery
    /// must keep that observation instead of reporting an actively modified
    /// cache as old enough for maintenance cleanup.
    #[cfg(unix)]
    #[test]
    fn standalone_incremental_freshness_survives_a_truncated_idle_probe() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join("compiler-data");
        let crate_dir = root.join("example-0123456789abc");
        let session = crate_dir.join("s-0123456789-0123456-0123456789abcdefghijklmno");
        fs::create_dir_all(&session).unwrap();
        let lock = crate_dir.join("s-0123456789-0123456.lock");
        fs::write(&lock, []).unwrap();
        for name in ["dep-graph.bin", "query-cache.bin", "work-products.bin"] {
            fs::write(session.join(name), b"RSIC\0\0\x04test\x01").unwrap();
        }
        for index in 0..TREE_IDLE_PROBE_MAX_ENTRIES + 32 {
            fs::write(session.join(format!("unit-{index}.o")), b"object").unwrap();
        }
        let old = SystemTime::now() - Duration::from_hours(48);
        let stamp = filetime::FileTime::from_system_time(old);
        let members: Vec<_> = fs::read_dir(&session)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        for member in &members {
            filetime::set_file_mtime(member, stamp).unwrap();
        }
        for path in [&root, &crate_dir, &session, &lock] {
            filetime::set_file_mtime(path, stamp).unwrap();
        }
        // Keep the directory inventory unchanged and modify the last member
        // in its enumeration order, beyond the probe's entry budget.
        let fresh = SystemTime::now() - Duration::from_secs(30);
        filetime::set_file_mtime(
            members.last().unwrap(),
            filetime::FileTime::from_system_time(fresh),
        )
        .unwrap();
        let sample = tree_newest_mtime(
            &root,
            TREE_IDLE_PROBE_MAX_ENTRIES,
            TREE_IDLE_PROBE_MAX_DEPTH,
        );
        assert!(!sample.complete);
        assert!(sample.newest_mtime.unwrap() < fresh);

        let registry = ArtifactPatternRegistry::default();
        for opaque_pruning in [false, true] {
            let mut entry = bare_entry(root.to_str().unwrap());
            // Model the existing root from the incident. A new tempfile's
            // birth time would otherwise conceal the lost-proof regression.
            entry.metadata.modified = old;
            entry.metadata.created = Some(old);
            if opaque_pruning {
                entry.opaque_tree = classify_opaque_tree(&root, OpaqueTreeContext::default());
                entry.metadata.tree_last_modified = sample.newest_mtime;
            }
            assert!(
                entry.effective_age_timestamp(true, None).elapsed().unwrap()
                    > Duration::from_hours(47),
                "without the classification proof the old age path misses the fresh member"
            );
            let (classification, modified) = entry.walk_classification(&registry).unwrap();
            assert_eq!(
                classification.pattern_name,
                crate::scanner::rustc_incremental::PATTERN_NAME
            );
            assert!(modified.unwrap() >= fresh - Duration::from_secs(1));
            let timestamp = entry.effective_age_timestamp(true, modified);
            assert!(timestamp >= fresh - Duration::from_secs(1));
            assert!(timestamp.elapsed().unwrap() < Duration::from_secs(60));
        }
        let (_, outside_walk_modified) =
            classify_dir_as_walked(&registry, &root, StructuralSignals::default()).unwrap();
        assert!(outside_walk_modified.unwrap() >= fresh - Duration::from_secs(1));
    }

    #[test]
    fn opaque_candidate_reports_measured_size_not_just_the_floor() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("opaque-target");
        fs::create_dir_all(tree.join("debug").join("deps")).unwrap();
        // Enough real bytes to be unambiguously distinguishable from an empty
        // tree, while staying small enough for a unit test.
        let payload = vec![b'x'; 64 * 1024];
        for index in 0..40 {
            fs::write(
                tree.join("debug")
                    .join("deps")
                    .join(format!("a{index}.rlib")),
                &payload,
            )
            .unwrap();
        }
        let root_dev = device_id(&fs::metadata(&tree).unwrap());
        let cancel = AtomicBool::new(false);

        let (measured, complete) =
            opaque_tree_allocated_size(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);

        assert!(complete, "probe should complete on a small tree");
        // ~2.5 MiB of payload; assert it tracks real bytes, not a constant.
        assert!(
            measured >= 2 * 1024 * 1024,
            "expected the probe to sum real file bytes, got {measured}"
        );
        // An empty tree must NOT report the same as a populated one.
        let empty = tmp.path().join("empty-target");
        fs::create_dir_all(&empty).unwrap();
        let (empty_measured, _) =
            opaque_tree_allocated_size(&empty, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);
        assert!(
            empty_measured < measured,
            "sizes must discriminate: empty={empty_measured} populated={measured}"
        );
    }

    /// The probe's number is consumed as "bytes freed if removed", and every
    /// other size in the pipeline (deletion report, rch's reaper) comes from
    /// `du -sk`. Validate the two agree on a tree with subdirectories, nested
    /// files, and hardlinks rather than asserting the property in the abstract.
    #[test]
    fn opaque_size_probe_agrees_with_du() {
        use std::process::Command;

        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("du-parity");
        let nested = tree.join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(tree.join("c")).unwrap();
        let payload = vec![b'x'; 128 * 1024];
        for index in 0..12 {
            fs::write(nested.join(format!("f{index}")), &payload).unwrap();
        }
        fs::write(tree.join("c").join("solo"), &payload).unwrap();
        let _ = fs::hard_link(nested.join("f0"), tree.join("c").join("hardlink"));

        let Ok(out) = Command::new("du").arg("-sk").arg(&tree).output() else {
            return; // no du on this platform: nothing to compare against
        };
        if !out.status.success() {
            return;
        }
        let du_kb: u64 = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if du_kb == 0 {
            return;
        }

        let root_meta = fs::metadata(&tree).unwrap();
        let root_dev = device_id(&root_meta);
        let cancel = AtomicBool::new(false);
        let (measured, complete) =
            opaque_tree_allocated_size(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);
        assert!(complete);

        // The probe excludes the root's own blocks (the call site adds them
        // from the dir's own metadata), so add them back for the comparison.
        let probe_kb = measured.saturating_add(allocated_size(&root_meta)) / 1024;

        // Allow one block of slack for filesystem accounting differences.
        let diff = probe_kb.abs_diff(du_kb);
        assert!(
            diff <= 8,
            "probe and du must agree: probe={probe_kb}KB du={du_kb}KB diff={diff}KB"
        );
    }

    /// A hardlinked file frees nothing when its second link is removed, so it
    /// must be counted once — the same rule `du` follows, and the rule the
    /// deletion report's `du -sk` numbers already assume.
    #[test]
    fn opaque_size_probe_counts_hardlinks_once() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("linked");
        fs::create_dir_all(&tree).unwrap();
        let payload = vec![b'x'; 256 * 1024];
        let original = tree.join("original.bin");
        fs::write(&original, &payload).unwrap();
        let root_dev = device_id(&fs::metadata(&tree).unwrap());
        let cancel = AtomicBool::new(false);

        let (before, _) =
            opaque_tree_allocated_size(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);

        // Ten extra links to the SAME inode consume no additional blocks.
        for index in 0..10 {
            if fs::hard_link(&original, tree.join(format!("link{index}.bin"))).is_err() {
                return; // filesystem without hardlink support: nothing to assert
            }
        }
        let (after, complete) =
            opaque_tree_allocated_size(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);

        assert!(complete);
        assert_eq!(
            before, after,
            "hardlinks must not inflate the total: {before} -> {after}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn shared_store_links_are_excluded_from_live_and_replayed_reclaim_estimates() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("cache");
        let nested = tree.join("nested");
        fs::create_dir_all(&nested).unwrap();
        let file = tree.join("object");
        fs::write(&file, vec![1u8; 256 * 1024]).unwrap();
        fs::hard_link(&file, nested.join("alias")).unwrap();
        let file_bytes = allocated_size(&fs::metadata(&file).unwrap());
        let dir_bytes = allocated_size(&fs::metadata(&nested).unwrap());
        let root_meta = fs::metadata(&tree).unwrap();
        let cancel = AtomicBool::new(false);
        let check = |expected| {
            let probe = opaque_tree_probe(
                &tree,
                false,
                device_id(&root_meta),
                OPAQUE_SIZE_PROBE_BUDGET,
                &cancel,
            );
            let replay = replay_opaque_tree_probe(&tree, &root_meta, false);
            assert!(probe.complete && replay.complete);
            assert_eq!(probe.allocated_bytes, expected);
            assert_eq!(replay.allocated_bytes, expected);
        };
        assert!(file_bytes > 0);
        check(dir_bytes + file_bytes);
        // A new link outside the candidate retains all the file's blocks.
        fs::hard_link(&file, tmp.path().join("store-object")).unwrap();
        check(dir_bytes);
        assert_eq!(immediate_file_bytes(&tree), 0);
    }

    #[cfg(unix)]
    #[test]
    fn partial_probes_only_credit_a_hardlinked_file_after_seeing_every_link() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("build-out");
        fs::create_dir(&tree).unwrap();
        let file = tree.join("a");
        fs::write(&file, vec![2u8; 64 * 1024]).unwrap();
        fs::hard_link(&file, tree.join("b")).unwrap();
        let dir_meta = fs::metadata(&tree).unwrap();
        let root_dev = device_id(&dir_meta);
        let cancel = AtomicBool::new(false);
        let allocated = allocated_size(&fs::metadata(&file).unwrap());
        assert!(allocated > 0);

        let cut = opaque_tree_probe(&tree, false, root_dev, 1, &cancel);
        let sample = tree_newest_mtime(&tree, 1, TREE_IDLE_PROBE_MAX_DEPTH);
        assert!(cut.truncated && sample.truncated);
        assert_eq!(cut.allocated_bytes, 0);
        assert_eq!(sample.allocated_bytes, 0);

        let walked = || {
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .walk()
                .unwrap()
                .into_iter()
                .find(|entry| entry.path == tree)
                .unwrap()
        };
        assert_eq!(immediate_file_bytes(&tree), allocated);
        assert_eq!(walked().metadata.content_size_bytes, allocated);
        let file_entry = entry_metadata(&fs::metadata(&file).unwrap());
        assert_eq!(file_entry.size_bytes, allocated);
        assert_eq!(file_entry.content_size_bytes, 0);
        fs::hard_link(&file, tmp.path().join("external")).unwrap();
        assert_eq!(immediate_file_bytes(&tree), 0);
        // With no attributable file bytes the ordinary walk uses the
        // candidate directory's own allocation.
        assert_eq!(
            walked().metadata.content_size_bytes,
            allocated_size(&dir_meta)
        );
    }

    /// One unreadable subdirectory must not discard the whole measurement:
    /// everything readable still counts, and the result is flagged incomplete
    /// so the call site keeps the floor semantics.
    #[test]
    fn opaque_size_probe_survives_an_unreadable_subdir() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("partly-readable");
        let good = tree.join("good");
        let blocked = tree.join("blocked");
        fs::create_dir_all(&good).unwrap();
        fs::create_dir_all(&blocked).unwrap();
        let payload = vec![b'x'; 256 * 1024];
        for index in 0..8 {
            fs::write(good.join(format!("f{index}")), &payload).unwrap();
        }
        fs::write(blocked.join("hidden"), &payload).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();

        let root_dev = device_id(&fs::metadata(&tree).unwrap());
        let cancel = AtomicBool::new(false);
        let (measured, complete) =
            opaque_tree_allocated_size(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);

        // Restore permissions so TempDir cleanup can remove the tree.
        let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));

        // Running as root ignores the permission bits; then nothing is
        // unreadable and the walk legitimately completes.
        if complete {
            assert!(
                crate::platform::running_as_root(),
                "an unprivileged walk must report the unreadable subdir"
            );
            eprintln!("SKIP: running as root (opaque_size_probe_survives_an_unreadable_subdir)");
            return;
        }
        assert!(
            measured >= 2 * 1024 * 1024,
            "readable siblings must still be counted, got {measured}"
        );
    }

    /// A truncated probe must not under-report a big tree into looking
    /// trivial — the floor is the fallback exactly when measurement is partial.
    #[test]
    fn opaque_size_probe_reports_incomplete_when_budget_exhausted() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("wide");
        fs::create_dir_all(&tree).unwrap();
        for index in 0..16 {
            fs::write(tree.join(format!("f{index}")), b"x").unwrap();
        }
        let root_dev = device_id(&fs::metadata(&tree).unwrap());
        let cancel = AtomicBool::new(false);

        let (_, complete) = opaque_tree_allocated_size(&tree, false, root_dev, 4, &cancel);
        assert!(
            !complete,
            "exceeding the entry budget must report incomplete"
        );
        let probe = opaque_tree_probe(&tree, false, root_dev, 4, &cancel);
        assert!(probe.truncated, "a budget stop is a truncation");
    }

    /// Skipping an unreadable entry leaves the probe incomplete but NOT
    /// truncated: the measured total stands, it is not replaced by the
    /// 100 MiB floor that only a truncated walk deserves.
    #[cfg(unix)]
    #[test]
    fn unreadable_entries_are_incomplete_but_not_truncated() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("small-fixture");
        let blocked = tree.join("blocked");
        fs::create_dir_all(&blocked).unwrap();
        fs::write(tree.join("f"), b"x").unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
        let root_dev = device_id(&fs::metadata(&tree).unwrap());
        let cancel = AtomicBool::new(false);

        let probe = opaque_tree_probe(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);
        let _ = fs::set_permissions(&blocked, fs::Permissions::from_mode(0o755));

        assert!(!probe.truncated);
        if probe.complete {
            assert!(crate::platform::running_as_root());
            eprintln!(
                "SKIP: running as root (unreadable_entries_are_incomplete_but_not_truncated)"
            );
            return;
        }
        assert!(
            probe.allocated_bytes < OPAQUE_CANDIDATE_SIZE_FLOOR,
            "a tiny tree measures tiny: {}",
            probe.allocated_bytes
        );
    }

    /// Cancellation during a probe must stop promptly and report incomplete.
    #[test]
    fn opaque_size_probe_honours_cancellation() {
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("cancelled");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("f"), b"x").unwrap();
        let root_dev = device_id(&fs::metadata(&tree).unwrap());
        let cancel = AtomicBool::new(true);

        let (bytes, complete) =
            opaque_tree_allocated_size(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);
        assert!(!complete);
        assert_eq!(bytes, 0);
        let probe = opaque_tree_probe(&tree, false, root_dev, OPAQUE_SIZE_PROBE_BUDGET, &cancel);
        assert!(probe.truncated, "a cancel is a truncation");
    }

    #[test]
    fn opaque_probe_checks_live_permission_inside_a_wide_directory() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        for i in 0..16 {
            fs::write(root.join(format!("item-{i}")), b"x").unwrap();
        }
        let device = device_id(&fs::metadata(root).unwrap());
        let mut checks = 0;
        let probe = opaque_tree_probe_while(root, false, device, OPAQUE_SIZE_PROBE_BUDGET, || {
            checks += 1;
            checks < 5
        });
        assert_eq!(checks, 5);
        assert!(
            probe.newest_mtime.is_some(),
            "visited a prefix of the directory"
        );
        assert!(probe.truncated);
        assert!(!probe.complete);
    }

    fn walk_fixture(root: &Path, opaque_pruning: bool) -> Vec<WalkEntry> {
        let mut config = test_config(root);
        config.parallelism = 1;
        config.opaque_pruning = opaque_pruning;

        DirectoryWalker::new(config, ProtectionRegistry::marker_only())
            .walk()
            .unwrap()
    }

    #[derive(Debug)]
    struct ScannerValidationReport {
        entries_visited: usize,
        opaque_pruned_dirs: usize,
        delete_paths: HashSet<PathBuf>,
        hard_veto_paths: HashMap<PathBuf, String>,
        delete_candidate_bytes: u64,
        elapsed: Duration,
        process_cpu_micros: Option<u64>,
    }

    impl ScannerValidationReport {
        fn deterministic_effort_ratio_against(&self, other: &Self) -> usize {
            other.entries_visited / self.entries_visited.max(1)
        }

        fn elapsed_wall_seconds(&self) -> f64 {
            self.elapsed.as_secs_f64()
        }
    }

    #[derive(Debug, serde::Serialize)]
    struct ScannerValidationMetrics {
        engine: &'static str,
        dispatch: &'static str,
        entries_visited: usize,
        opaque_pruned_dirs: usize,
        delete_candidates: usize,
        hard_vetoes: usize,
        delete_candidate_bytes: u64,
        elapsed_wall_seconds: f64,
        process_cpu_micros: Option<u64>,
    }

    #[derive(Debug, serde::Serialize)]
    struct ScannerValidationArtifact {
        schema_version: u32,
        scenario: &'static str,
        v1: ScannerValidationMetrics,
        v2: ScannerValidationMetrics,
        deterministic_effort_ratio: usize,
        observed_cpu_ratio: Option<f64>,
        v2_delete_subset_of_v1: bool,
        v2_approves_v1_hard_vetoes: Vec<String>,
    }

    fn current_process_cpu_micros() -> Option<u64> {
        let stats = crate::platform::current().self_stats().ok()?;
        Some(
            stats
                .cpu_user_micros
                .saturating_add(stats.cpu_system_micros),
        )
    }

    fn scanner_validation_metrics(
        report: &ScannerValidationReport,
        engine: &'static str,
        dispatch: &'static str,
    ) -> ScannerValidationMetrics {
        ScannerValidationMetrics {
            engine,
            dispatch,
            entries_visited: report.entries_visited,
            opaque_pruned_dirs: report.opaque_pruned_dirs,
            delete_candidates: report.delete_paths.len(),
            hard_vetoes: report.hard_veto_paths.len(),
            delete_candidate_bytes: report.delete_candidate_bytes,
            elapsed_wall_seconds: report.elapsed_wall_seconds(),
            process_cpu_micros: report.process_cpu_micros,
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn observed_cpu_ratio(v1: Option<u64>, v2: Option<u64>) -> Option<f64> {
        let (v1, v2) = v1.zip(v2)?;
        if v1 == 0 || v2 == 0 {
            return None;
        }
        Some(v1 as f64 / v2 as f64)
    }

    fn scanner_validation_artifact(
        scenario: &'static str,
        v1: &ScannerValidationReport,
        v2: &ScannerValidationReport,
    ) -> ScannerValidationArtifact {
        let mut veto_violations = v2
            .delete_paths
            .iter()
            .filter(|path| v1.hard_veto_paths.contains_key(*path))
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();
        veto_violations.sort();

        ScannerValidationArtifact {
            schema_version: 1,
            scenario,
            v1: scanner_validation_metrics(v1, "v1", "v1_directory_walker"),
            v2: scanner_validation_metrics(v2, "v2", "v2_opaque_pruning_walker"),
            deterministic_effort_ratio: v2.deterministic_effort_ratio_against(v1),
            observed_cpu_ratio: observed_cpu_ratio(v1.process_cpu_micros, v2.process_cpu_micros),
            v2_delete_subset_of_v1: v2.delete_paths.is_subset(&v1.delete_paths),
            v2_approves_v1_hard_vetoes: veto_violations,
        }
    }

    fn scanner_validation_report(
        root: &Path,
        opaque_pruning: bool,
        open_ancestors: &HashSet<PathBuf>,
    ) -> ScannerValidationReport {
        let start_cpu = current_process_cpu_micros();
        let start = Instant::now();
        let entries = walk_fixture(root, opaque_pruning);
        let elapsed = start.elapsed();
        let process_cpu_micros = start_cpu
            .zip(current_process_cpu_micros())
            .map(|(start, end)| end.saturating_sub(start));
        let registry = ArtifactPatternRegistry::default();
        let scoring = ScoringEngine::from_config(&ScoringConfig::default(), 0);
        let mut delete_paths = HashSet::new();
        let mut hard_veto_paths = HashMap::new();
        let mut opaque_pruned_dirs = 0usize;
        let mut delete_candidate_bytes = 0u64;

        for entry in &entries {
            let classification = if let Some(opaque_tree) = &entry.opaque_tree {
                match opaque_tree.disposition {
                    OpaqueTreeDisposition::CandidateOpaque => {
                        opaque_pruned_dirs += 1;
                        opaque_tree.classification.clone()
                    }
                    OpaqueTreeDisposition::ProtectedOpaque | OpaqueTreeDisposition::SignalOnly => {
                        continue;
                    }
                }
            } else {
                registry.classify(&entry.path, entry.structural_signals)
            };

            if classification.category == crate::scanner::patterns::ArtifactCategory::Unknown {
                continue;
            }

            let input = CandidateInput {
                path: entry.path.clone(),
                size_bytes: entry.metadata.content_size_bytes,
                age: Duration::from_hours(48),
                classification,
                signals: entry.structural_signals,
                active_references: ActiveReferenceSummary::default(),
                is_open: is_path_open_by_ancestor(&entry.path, open_ancestors),
                excluded: false,
            };
            let score = scoring.score_candidate(&input, 0.9);
            if score.vetoed {
                hard_veto_paths.insert(
                    entry.path.clone(),
                    score
                        .veto_reason
                        .unwrap_or_else(|| "vetoed".into())
                        .into_owned(),
                );
            } else if score.decision.action == DecisionAction::Delete {
                delete_candidate_bytes =
                    delete_candidate_bytes.saturating_add(entry.metadata.content_size_bytes);
                delete_paths.insert(entry.path.clone());
            }
        }

        ScannerValidationReport {
            entries_visited: entries.len(),
            opaque_pruned_dirs,
            delete_paths,
            hard_veto_paths,
            delete_candidate_bytes,
            elapsed,
            process_cpu_micros,
        }
    }

    #[test]
    fn scanner_v2_validation_prunes_synthetic_cargo_tree_by_more_than_50x() {
        let tmp = TempDir::new().unwrap();
        let target_dir = synthetic_large_cargo_tree(tmp.path(), 120);

        let v1_entries = walk_fixture(tmp.path(), false);
        let v2_entries = walk_fixture(tmp.path(), true);

        let v1_effort = v1_entries.len();
        let v2_effort = v2_entries.len().max(1);
        let effort_ratio = v1_effort / v2_effort;

        assert!(
            v1_effort >= 300,
            "fixture should force v1 to descend a large synthetic target tree; v1_entries={v1_effort}"
        );
        assert!(
            effort_ratio >= 50,
            "v2 should reduce deterministic walk effort by >=50x; v1_entries={v1_effort} v2_entries={} ratio={effort_ratio}",
            v2_entries.len()
        );

        let target_entries = v2_entries
            .iter()
            .filter(|entry| entry.path == target_dir)
            .collect::<Vec<_>>();
        assert_eq!(
            target_entries.len(),
            1,
            "v2 should emit the target root as one opaque candidate"
        );
        assert_eq!(
            target_entries[0]
                .opaque_tree
                .as_ref()
                .map(|opaque| opaque.disposition),
            Some(OpaqueTreeDisposition::CandidateOpaque)
        );
        assert!(
            !v2_entries
                .iter()
                .any(|entry| entry.path.starts_with(target_dir.join("debug"))),
            "v2 must not descend into the opaque target tree"
        );
    }

    #[test]
    fn scanner_v2_validation_ab_report_records_effort_and_shadow_parity() {
        let tmp = TempDir::new().unwrap();
        let target_dir = synthetic_large_cargo_tree(tmp.path(), 160);
        let open_ancestors = HashSet::new();

        let v1 = scanner_validation_report(tmp.path(), false, &open_ancestors);
        let v2 = scanner_validation_report(tmp.path(), true, &open_ancestors);

        assert!(
            v1.entries_visited >= 400,
            "fixture should force substantial v1 traversal; v1={v1:?}"
        );
        assert_eq!(
            v2.opaque_pruned_dirs, 1,
            "v2 should record the target root as the single opaque-pruned directory"
        );
        assert!(
            v2.deterministic_effort_ratio_against(&v1) >= 50,
            "v2 deterministic effort must be >=50x lower; v1={v1:?} v2={v2:?}"
        );
        assert!(v1.elapsed_wall_seconds().is_finite());
        assert!(v2.elapsed_wall_seconds().is_finite());
        assert!(
            v2.delete_paths.contains(&target_dir),
            "v2 should retain the same target-root deletion candidate"
        );
        assert!(
            v2.delete_paths.is_subset(&v1.delete_paths),
            "v2 shadow candidates must be a subset of v1-approved candidates; v1={v1:?} v2={v2:?}"
        );
    }

    #[test]
    fn scanner_v2_validation_artifact_is_machine_readable() {
        let tmp = TempDir::new().unwrap();
        let target_dir = synthetic_large_cargo_tree(tmp.path(), 160);
        let open_ancestors = HashSet::new();

        let v1 = scanner_validation_report(tmp.path(), false, &open_ancestors);
        let v2 = scanner_validation_report(tmp.path(), true, &open_ancestors);
        let artifact = scanner_validation_artifact("synthetic-cargo-tree", &v1, &v2);
        let payload = serde_json::to_value(&artifact).unwrap();

        assert_eq!(payload["schema_version"].as_u64(), Some(1));
        assert_eq!(payload["scenario"].as_str(), Some("synthetic-cargo-tree"));
        assert_eq!(
            payload["v1"]["dispatch"].as_str(),
            Some("v1_directory_walker")
        );
        assert_eq!(
            payload["v2"]["dispatch"].as_str(),
            Some("v2_opaque_pruning_walker")
        );
        assert!(
            artifact.deterministic_effort_ratio >= 50,
            "validation artifact must preserve the >=50x deterministic effort proof: {artifact:?}"
        );
        assert!(artifact.v2_delete_subset_of_v1);
        assert!(
            artifact.v2_approves_v1_hard_vetoes.is_empty(),
            "v2 must never approve a candidate v1 hard-vetoes, got {:?}",
            artifact.v2_approves_v1_hard_vetoes
        );
        assert!(
            artifact.v2.delete_candidate_bytes > 0,
            "opaque root should retain reclaimable candidate bytes for {}",
            target_dir.display()
        );
        eprintln!(
            "scanner_v2_validation_artifact={}",
            serde_json::to_string(&artifact).unwrap()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scanner_v2_validation_deep_open_file_vetoes_opaque_candidate() {
        let tmp = TempDir::new().unwrap();
        let target_dir = synthetic_large_cargo_tree(tmp.path(), 4);
        let open_file = target_dir
            .join("debug")
            .join("deps")
            .join("crate_000")
            .join("src")
            .join("lib.rs");
        let open_handle = fs::File::open(&open_file).unwrap();

        let entries = walk_fixture(tmp.path(), true);
        let target_entry = entries
            .iter()
            .find(|entry| entry.path == target_dir)
            .expect("v2 should emit opaque target candidate");

        let (open_ancestors, _complete) = collect_open_path_ancestors(&[tmp.path().to_path_buf()]);

        // Containers or hidepid settings can hide even our own fd. Keep the
        // fixture non-flaky there; normal Linux workers exercise the assertion.
        if !open_ancestors.contains(&open_file) {
            drop(open_handle);
            return;
        }

        // The open file was found. Whether every other user's process was
        // readable (`complete`) does not bear on the veto under test.
        assert!(
            is_path_open_by_ancestor(&target_dir, &open_ancestors),
            "an open descendant must mark the opaque candidate root busy"
        );

        let classification = target_entry
            .opaque_tree
            .as_ref()
            .expect("target should have opaque classification")
            .classification
            .clone();
        let input = CandidateInput {
            path: target_dir,
            size_bytes: target_entry.metadata.content_size_bytes,
            age: Duration::from_hours(48),
            classification,
            signals: StructuralSignals::default(),
            active_references: ActiveReferenceSummary::default(),
            is_open: true,
            excluded: false,
        };
        let score =
            ScoringEngine::from_config(&ScoringConfig::default(), 0).score_candidate(&input, 0.9);

        assert!(score.vetoed, "deep open-file evidence must hard-veto v2");
        assert_eq!(score.decision.action, DecisionAction::Keep);
        assert_eq!(
            score.veto_reason.as_deref(),
            Some("currently open by another process")
        );
        drop(open_handle);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scanner_v2_validation_ab_shadow_never_approves_v1_open_file_veto() {
        let tmp = TempDir::new().unwrap();
        let target_dir = synthetic_large_cargo_tree(tmp.path(), 16);
        let open_file = target_dir
            .join("debug")
            .join("deps")
            .join("crate_000")
            .join("src")
            .join("lib.rs");
        let open_handle = fs::File::open(&open_file).unwrap();
        let (open_ancestors, _complete) = collect_open_path_ancestors(&[tmp.path().to_path_buf()]);

        if !open_ancestors.contains(&open_file) {
            drop(open_handle);
            return;
        }

        // The open file was found. Whether every other user's process was
        // readable (`complete`) does not bear on the vetoes compared here.
        let v1 = scanner_validation_report(tmp.path(), false, &open_ancestors);
        let v2 = scanner_validation_report(tmp.path(), true, &open_ancestors);

        assert!(
            v1.hard_veto_paths.contains_key(&target_dir),
            "v1 should hard-veto the target root while a descendant file is open; v1={v1:?}"
        );
        assert!(
            v2.hard_veto_paths.contains_key(&target_dir),
            "v2 should hard-veto the opaque target root while a descendant file is open; v2={v2:?}"
        );
        for candidate in &v2.delete_paths {
            assert!(
                !v1.hard_veto_paths.contains_key(candidate),
                "v2 approved a path that v1 hard-vetoed: {} v1={v1:?} v2={v2:?}",
                candidate.display()
            );
        }
        drop(open_handle);
    }

    #[test]
    fn opaque_pruning_protects_git_without_emitting_candidate() {
        let tmp = TempDir::new().unwrap();
        let project = tmp.path().join("project");
        let git_dir = project.join(".git");
        fs::create_dir_all(git_dir.join("objects")).unwrap();

        let mut config = test_config(tmp.path());
        config.opaque_pruning = true;
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let project_entry = entries.iter().find(|entry| entry.path == project).unwrap();
        assert!(project_entry.structural_signals.has_git);
        assert!(!entries.iter().any(|entry| entry.path.starts_with(&git_dir)));
    }

    #[test]
    fn swiftpm_store_omissions_preserve_legacy_product_traversal() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("Package.swift"), "// package").unwrap();
        let workspace = tmp.path().join(".build");
        let products = workspace.join("arm64-apple-macosx/debug");
        fs::create_dir_all(products.join("Modules")).unwrap();
        fs::write(workspace.join("debug.yaml"), "").unwrap();
        fs::write(products.join("description.json"), "{}").unwrap();
        let stores: Vec<_> = ["checkouts", "repositories", "artifacts", "plugins"]
            .into_iter()
            .map(|name| workspace.join(name))
            .collect();
        for store in &stores {
            fs::create_dir_all(store.join("nested/node_modules/generated")).unwrap();
        }
        // A similarly named tree without its own package manifest is not
        // SwiftPM dependency storage and keeps its prior traversal behavior.
        let lookalike = tmp.path().join("ordinary/.build/artifacts");
        fs::create_dir_all(lookalike.join("nested")).unwrap();

        for opaque_pruning in [false, true] {
            let mut config = test_config(tmp.path());
            config.opaque_pruning = opaque_pruning;
            let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
            let mut stream = walker.stream().unwrap();
            let entries: Vec<_> = stream.by_ref().collect();
            let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
            for store in &stores {
                assert!(!entries.iter().any(|entry| entry.path.starts_with(store)));
                assert_eq!(gaps.skipped(store), Some(Below::Unknown));
            }
            assert!(entries.iter().any(|entry| entry.path == lookalike));
            let product = entries.iter().find(|entry| entry.path == products).unwrap();
            assert_eq!(product.opaque_tree.is_some(), opaque_pruning);
            assert_eq!(
                entries
                    .iter()
                    .any(|entry| entry.path == products.join("Modules")),
                !opaque_pruning,
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn swiftpm_store_alias_roots_and_followed_children_are_omitted() {
        let tmp = TempDir::new().unwrap();
        let package = tmp.path().join("package");
        fs::create_dir(&package).unwrap();
        fs::write(package.join("Package.swift"), "// package").unwrap();
        let links = tmp.path().join("links");
        fs::create_dir(&links).unwrap();
        let mut aliases = Vec::new();
        for name in ["checkouts", "repositories", "artifacts", "plugins"] {
            let nested = package.join(".build").join(name).join("nested");
            fs::create_dir_all(nested.join("node_modules/generated")).unwrap();
            let alias = links.join(name);
            std::os::unix::fs::symlink(&nested, &alias).unwrap();
            aliases.push(alias);
        }

        for opaque_pruning in [false, true] {
            for root in &aliases {
                let mut config = test_config(root);
                config.opaque_pruning = opaque_pruning;
                let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
                let mut stream = walker.stream().unwrap();
                assert!(stream.next().is_none());
                let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
                assert_eq!(gaps.skipped(root), Some(Below::Unknown));
            }

            let mut config = test_config(&links);
            config.opaque_pruning = opaque_pruning;
            config.follow_symlinks = true;
            let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
            let mut stream = walker.stream().unwrap();
            assert!(stream.next().is_none());
            let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
            for alias in &aliases {
                assert_eq!(gaps.skipped(alias), Some(Below::Unknown));
            }
        }
    }

    #[test]
    fn opaque_signal_only_dependency_dir_is_not_marked_candidate() {
        let tmp = TempDir::new().unwrap();
        let vendor_dir = tmp.path().join("project").join("vendor");
        fs::create_dir_all(vendor_dir.join("nested")).unwrap();

        let mut config = test_config(tmp.path());
        config.opaque_pruning = true;
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let vendor_entry = entries
            .iter()
            .find(|entry| entry.path == vendor_dir)
            .unwrap();
        assert_eq!(
            vendor_entry
                .opaque_tree
                .as_ref()
                .map(|opaque| opaque.disposition),
            Some(OpaqueTreeDisposition::SignalOnly)
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.path == vendor_dir.join("nested")),
            "signal-only dependency dirs should keep normal traversal"
        );
    }

    #[test]
    fn detects_git_structural_signal() {
        let tmp = TempDir::new().unwrap();
        let project = tmp.path().join("myproject");
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::create_dir_all(project.join("src")).unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let proj_entry = entries.iter().find(|e| e.path == project).unwrap();
        assert!(proj_entry.structural_signals.has_git);
    }

    #[test]
    fn does_not_follow_symlinks() {
        let tmp = TempDir::new().unwrap();
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link");
        fs::create_dir_all(real_dir.join("nested")).unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
        // "real" and "real/nested" should be found, but "link" should not.
        assert!(paths.contains(&real_dir));
        assert!(!paths.contains(&link_dir));
    }

    #[cfg(unix)]
    #[test]
    fn follows_symlinks_when_enabled() {
        let tmp = TempDir::new().unwrap();
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link");
        fs::create_dir_all(real_dir.join("nested")).unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let mut config = test_config(tmp.path());
        config.follow_symlinks = true;
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
        assert!(paths.contains(&real_dir));
        assert!(paths.contains(&link_dir));
        assert!(paths.contains(&link_dir.join("nested")));
    }

    #[test]
    fn handles_empty_directory() {
        let tmp = TempDir::new().unwrap();
        fs::create_dir_all(tmp.path().join("empty")).unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let empty_dir = tmp.path().join("empty");
        assert!(entries.iter().map(|e| &e.path).any(|p| p == &empty_dir));
    }

    #[test]
    fn nonexistent_root_is_skipped() {
        let config = WalkerConfig {
            root_paths: vec![PathBuf::from("/definitely/does/not/exist")],
            max_depth: 5,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 1,
            excluded_paths: HashSet::new(),
            opaque_pruning: false,
        };
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn walk_completes_when_workers_enqueue_many_child_directories() {
        use std::sync::atomic::Ordering;
        use std::thread;
        use std::time::Duration;

        let tmp = TempDir::new().unwrap();
        let parent_count = 8;
        let children_per_parent = 1024;

        for parent_index in 0..parent_count {
            let parent = tmp.path().join(format!("parent-{parent_index}"));
            fs::create_dir(&parent).unwrap();
            for child_index in 0..children_per_parent {
                fs::create_dir(parent.join(format!("child-{child_index}"))).unwrap();
            }
        }

        let mut config = test_config(tmp.path());
        config.max_depth = 2;
        config.parallelism = parent_count;
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let cancel = walker.cancel_token();
        let (done_tx, done_rx) = channel::bounded(1);

        let join = thread::spawn(move || {
            let result = walker.walk().map(|entries| entries.len());
            let _ = done_tx.send(result);
        });

        let entries_len = match done_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(result) => result.unwrap(),
            Err(err) => {
                cancel.store(true, Ordering::Relaxed);
                join.join().unwrap();
                panic!("walker did not finish under heavy child-directory fanout: {err}");
            }
        };
        join.join().unwrap();

        let expected_dirs = parent_count + (parent_count * children_per_parent);
        assert!(
            entries_len >= expected_dirs,
            "walker should visit all generated directories"
        );
    }

    #[test]
    fn process_directory_exits_when_result_channel_is_backpressured_and_cancelled() {
        use crossbeam_channel as channel;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::thread;
        use std::time::{Duration, Instant};

        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("artifacts");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.bin"), b"payload").unwrap();

        let work = WorkQueue::new();
        let (result_tx, result_rx) = channel::bounded::<Vec<WalkResult>>(1);

        // Fill the result channel so the directory emitter must wait.
        result_tx
            .send(vec![WalkResult::plain(WalkEntry {
                path: tmp.path().join("placeholder"),
                metadata: EntryMetadata {
                    size_bytes: 0,
                    content_size_bytes: 0,
                    modified: SystemTime::UNIX_EPOCH,
                    created: None,
                    tree_last_modified: None,
                    is_dir: true,
                    inode: 0,
                    device_id: 0,
                    kind: FsEntryKind::Directory,
                    permissions: 0,
                },
                depth: 1,
                structural_signals: StructuralSignals::default(),
                is_open: false,
                opaque_tree: None,
            })])
            .unwrap();

        let protection = parking_lot::RwLock::new(ProtectionRegistry::marker_only());
        let config = WalkerConfig {
            root_paths: vec![tmp.path().to_path_buf()],
            max_depth: 4,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 1,
            excluded_paths: HashSet::new(),
            opaque_pruning: false,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);

        let gaps = Arc::new(parking_lot::Mutex::new(WalkGaps::default()));
        let worker_gaps = Arc::clone(&gaps);

        // The directory's own device: with any other, the cross-device guard
        // returns before the listing and nothing below is exercised.
        let root_dev = device_id(&fs::metadata(&dir).unwrap());
        let dir_clone = dir.clone();
        let start = Instant::now();
        let join = thread::spawn(move || {
            // A one-entry batch sends on every push, so the emitter blocks.
            let mut results = ResultBatch::new(&result_tx, 1, &worker_gaps);
            let windows = DirWindows {
                size: MAX_ENTRIES_PER_DIR,
                names: MAX_NAMES_READ_PER_DIR,
                only_child: None,
                starts: HashMap::new(),
                reads: Arc::default(),
                gaps: Arc::clone(&worker_gaps),
                dispatch_cursor: None,
                exclusions: WalkExclusions::new(&config).unwrap(),
                known_empty: Arc::default(),
                whole_folders: Arc::default(),
            };
            process_directory(
                WorkItem {
                    filesystem: work.filesystem(&dir_clone, root_dev),
                    path: dir_clone,
                    depth: 1,
                    whole: false,
                    root_device_id: root_dev,
                    opaque_tree: None,
                    expected_metadata: None,
                    dispatch: None,
                    completion: TaskCompletion::default(),
                },
                &work,
                &mut results,
                &config,
                &windows,
                &protection,
                None,
                &worker_cancel,
                &AtomicBool::new(false),
                true,
                &mut TaskCompletion::default(),
            );
        });

        thread::sleep(Duration::from_millis(150));
        cancel.store(true, Ordering::Relaxed);
        join.join().unwrap();

        assert!(
            start.elapsed() < Duration::from_secs(2),
            "process_directory should stop promptly when cancellation is requested",
        );
        assert_eq!(result_rx.len(), 1, "no extra entries should be emitted");
        assert_eq!(
            gaps.lock().iter().collect::<Vec<_>>(),
            [(dir.as_path(), Below::Unknown)],
            "the entry the cancel kept from the collector is recorded as unfinished"
        );
    }

    fn bare_entry(path: &str) -> WalkEntry {
        WalkEntry {
            path: PathBuf::from(path),
            metadata: EntryMetadata {
                size_bytes: 0,
                content_size_bytes: 0,
                modified: SystemTime::UNIX_EPOCH,
                created: None,
                tree_last_modified: None,
                is_dir: true,
                inode: 0,
                device_id: 0,
                kind: FsEntryKind::Directory,
                permissions: 0,
            },
            depth: 1,
            structural_signals: StructuralSignals::default(),
            is_open: false,
            opaque_tree: None,
        }
    }

    /// bd-vf9z: a worker sends full batches as it goes and the rest when it
    /// flushes; an empty flush sends nothing.
    #[test]
    fn result_batches_send_full_batches_then_the_remainder_on_flush() {
        use crossbeam_channel as channel;

        let (tx, rx) = channel::unbounded::<Vec<WalkResult>>();
        let cancel = AtomicBool::new(false);
        let gaps = parking_lot::Mutex::new(WalkGaps::default());
        let mut results = ResultBatch::new(&tx, 4, &gaps);
        for i in 0..10 {
            assert!(results.push(bare_entry(&format!("/d{i}")), &cancel));
        }
        let sizes = |rx: &channel::Receiver<Vec<WalkResult>>| {
            rx.try_iter().map(|batch| batch.len()).collect::<Vec<_>>()
        };
        assert_eq!(sizes(&rx), [4, 4]);
        assert!(results.flush(&cancel));
        assert_eq!(sizes(&rx), [2]);
        assert!(results.flush(&cancel));
        assert_eq!(sizes(&rx), [0; 0]);
    }

    /// bd-vf9z: the stream hands out batched entries one at a time, in order,
    /// and ends when the senders are gone; a catalog stream works the same.
    #[test]
    fn a_walk_stream_yields_batched_entries_one_at_a_time_then_ends() {
        use crossbeam_channel as channel;

        let (tx, rx) = channel::unbounded::<Vec<WalkResult>>();
        tx.send(vec![
            WalkResult::plain(bare_entry("/a")),
            WalkResult::plain(bare_entry("/b")),
        ])
        .unwrap();
        tx.send(vec![WalkResult::plain(bare_entry("/c"))]).unwrap();
        drop(tx);
        let mut stream = WalkStream::new(rx, None, Arc::default(), Arc::default());
        let wait = Duration::from_secs(1);
        assert_eq!(stream.recv_timeout(wait).unwrap().path, Path::new("/a"));
        assert_eq!(stream.next().unwrap().path, Path::new("/b"));
        assert_eq!(stream.recv_timeout(wait).unwrap().path, Path::new("/c"));
        assert!(matches!(
            stream.recv_timeout(wait),
            Err(channel::RecvTimeoutError::Disconnected)
        ));

        let catalog: Vec<_> = WalkStream::from_entries(vec![bare_entry("/x"), bare_entry("/y")])
            .map(|entry| entry.path)
            .collect();
        assert_eq!(catalog, [PathBuf::from("/x"), PathBuf::from("/y")]);
    }

    #[test]
    fn only_received_results_advance_dispatch_priority() {
        let temp = TempDir::new().unwrap();
        let mut page = DirectoryRead::open(
            temp.path(),
            fs::metadata(temp.path()).unwrap(),
            0,
            MAX_ENTRIES_PER_DIR,
            false,
        )
        .unwrap();
        page.children = Arc::new(vec!["first".into(), "second".into()]);
        let mut first = WalkResult::plain(bare_entry("/parent/first"));
        first.progress.push(ChildProgress::new(&page, 0));
        first.observed = Some(Arc::clone(&page.observed));
        let mut second = WalkResult::plain(bare_entry("/parent/second"));
        second.progress.push(ChildProgress::new(&page, 1));
        let (tx, rx) = channel::unbounded();
        tx.send(vec![first, second]).unwrap();
        drop(tx);
        assert_eq!(page.next_child.load(Ordering::Relaxed), 0);

        let mut stream = WalkStream::new(rx, None, Arc::default(), Arc::default());
        assert_eq!(
            stream.recv_timeout(Duration::ZERO).unwrap().path,
            Path::new("/parent/first")
        );
        assert_eq!(page.next_child.load(Ordering::Relaxed), 1);
        assert!(page.observed.load(Ordering::Relaxed));
        // Its verdict never arrived, so nothing in it may be judged (bd-brq6).
        let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
        assert_eq!(
            gaps.iter().collect::<Vec<_>>(),
            [(Path::new("/parent/second"), Below::Unknown)]
        );
        assert_eq!(
            page.next_child.load(Ordering::Relaxed),
            1,
            "draining is not discovery"
        );
        assert!(page.dispatch_interrupted.load(Ordering::Relaxed));
    }

    /// bd-brq6: a stopped walk may leave a child in the queue. The folder that
    /// waits for it is written down when the queue is emptied, and hides what
    /// lies in it for as long as its own verdict is not on the way.
    #[test]
    fn a_folder_waiting_for_a_queued_child_says_whether_its_verdict_is_out() {
        for (emitted, below) in [(true, Below::Separate), (false, Below::Unknown)] {
            let gaps: Arc<parking_lot::Mutex<WalkGaps>> = Arc::default();
            let work = Arc::new(WorkQueue::new());
            let filesystem = work.filesystem(Path::new("/"), 1);
            let item = |path: &str, completion: TaskCompletion| WorkItem {
                path: PathBuf::from(path),
                depth: 2,
                whole: false,
                root_device_id: 1,
                opaque_tree: None,
                filesystem,
                expected_metadata: None,
                dispatch: None,
                completion,
            };
            let waiting = DispatchFrame {
                path: PathBuf::from("/r/parent"),
                parent: Some(item("/r/parent", TaskCompletion::default())),
                read: None,
                remaining: 1,
                next_child: 0,
                emitted,
                finished: false,
                permit: DispatchPermit::reserve(&Arc::default(), 1).unwrap(),
                gaps: Arc::clone(&gaps),
            };
            work.enqueue(item(
                "/r/parent/child",
                TaskCompletion {
                    parent: Some(Box::new(waiting)),
                    ..TaskCompletion::default()
                },
            ));
            let (tx, rx) = channel::unbounded();
            drop(tx);
            let stream = WalkStream::new(rx, Some(work), gaps, Arc::default());
            let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
            assert_eq!(
                gaps.iter().collect::<Vec<_>>(),
                [(Path::new("/r/parent"), below)],
                "emitted {emitted}"
            );
        }
    }

    /// bd-brq6: wherever a stop falls, also in a walk that takes up the pages
    /// an earlier one left, a folder counts as heard only if its entry came
    /// out of *this* walk. A scan root has no entry, and hides nothing once
    /// anything in it came out.
    #[test]
    fn a_folder_counts_as_heard_only_if_its_entry_came_out_of_this_walk() {
        let tmp = TempDir::new().unwrap();
        for a in 0..3 {
            for b in 0..3 {
                fs::create_dir_all(tmp.path().join(format!("a{a}/b{b}/c"))).unwrap();
            }
        }
        let inner = tmp.path().join("a1");
        let cursor = Arc::default();
        // Ends the walk at its `last`-th sign of life.
        let walk = |root: &Path, durable: bool, last: usize| {
            let mut config = test_config(root);
            config.parallelism = 1;
            let mut walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .without_file_sizes();
            if durable {
                walker = walker.with_dispatch_cursor(Arc::clone(&cursor));
            }
            let cancel = walker.cancel_token();
            let beats = AtomicUsize::new(0);
            let mut stream = walker
                .with_heartbeat(move || {
                    if beats.fetch_add(1, Ordering::Relaxed) + 1 == last {
                        cancel.store(true, Ordering::Relaxed);
                    }
                })
                .stream()
                .unwrap();
            let heard: HashSet<PathBuf> = stream.by_ref().map(|entry| entry.path).collect();
            let gaps = stream.gaps_after_cancel(Duration::from_secs(10)).unwrap();
            for (gap, below) in gaps.iter() {
                let place = format!("{} at {last}, durable {durable}", gap.display());
                if gap == root {
                    assert!(below == Below::Separate || heard.is_empty(), "{place}");
                } else if below == Below::Separate {
                    assert!(heard.contains(gap), "{place}: nothing was heard about it");
                }
            }
            gaps.is_finished()
        };
        for durable in [false, true] {
            // Each stop leaves its pages to the walks after it. The inner
            // root's page was read, and its entry heard, from the root above.
            let mut stops = 0;
            for last in 1..200 {
                let above = walk(tmp.path(), durable, last);
                let within = walk(&inner, durable, last);
                if above && within {
                    break;
                }
                stops += 1;
            }
            assert!((10..199).contains(&stops), "durable {durable}: {stops}");
        }
    }

    #[test]
    fn only_receiving_a_window_boundary_advances_its_durable_offset() {
        for receive_boundary in [false, true] {
            let temp = TempDir::new().unwrap();
            let cursor = Arc::new(parking_lot::Mutex::new(
                WalkDispatchCursor::from_positions(vec![WalkDispatchPosition {
                    directory: temp.path().to_path_buf(),
                    window_start: 0,
                    next_child: Some("second".into()),
                }])
                .unwrap(),
            ));
            let context = DispatchContext::new(Arc::clone(&cursor));
            let mut page =
                DirectoryRead::open(temp.path(), fs::metadata(temp.path()).unwrap(), 0, 2, false)
                    .unwrap();
            page.children = Arc::new(vec!["first".into(), "second".into()]);
            let names = Arc::downgrade(&page.children);
            page.priority = context.register(temp.path(), 0, Some(2), Arc::clone(&page.children));
            page.next_child.store(1, Ordering::Relaxed);
            let mut boundary = WalkResult::plain(bare_entry("/parent/second"));
            boundary.progress.push(ChildProgress::new(&page, 1));
            let mut wrapped = WalkResult::plain(bare_entry("/parent/first"));
            wrapped.progress.push(ChildProgress::new(&page, 0));
            let (tx, rx) = channel::unbounded();
            tx.send(vec![boundary, wrapped]).unwrap();
            drop(tx);
            drop(page);
            assert!(
                names.upgrade().is_none(),
                "buffered collector receipts must not pin a full child-name page"
            );
            assert_eq!(cursor.lock().snapshot()[0].window_start, 0);

            let mut stream = WalkStream::new(rx, None, Arc::default(), Arc::default());
            if receive_boundary {
                assert_eq!(stream.next().unwrap().path, Path::new("/parent/second"));
                assert_eq!(cursor.lock().snapshot()[0].window_start, 2);
                assert_eq!(stream.next().unwrap().path, Path::new("/parent/first"));
            }
            let unfinished = stream.unfinished_after_cancel(Duration::ZERO).unwrap();
            let position = cursor.lock().snapshot().pop().unwrap();
            assert_eq!(position.window_start, if receive_boundary { 2 } else { 0 });
            assert_eq!(
                position.next_child.as_deref(),
                if receive_boundary {
                    None
                } else {
                    Some(std::ffi::OsStr::new("second"))
                }
            );
            assert_eq!(unfinished.len(), if receive_boundary { 0 } else { 2 });
        }
    }

    #[test]
    fn failed_full_batch_cannot_be_acknowledged_by_a_later_empty_flush() {
        let temp = TempDir::new().unwrap();
        let mut page = DirectoryRead::open(
            temp.path(),
            fs::metadata(temp.path()).unwrap(),
            0,
            MAX_ENTRIES_PER_DIR,
            false,
        )
        .unwrap();
        page.children = Arc::new(vec!["first".into(), "second".into()]);
        let (tx, _rx) = channel::bounded(1);
        tx.send(vec![WalkResult::plain(bare_entry("/occupied"))])
            .unwrap();
        let cancel = AtomicBool::new(true);
        let gaps = parking_lot::Mutex::new(WalkGaps::default());
        let mut results = ResultBatch::new(&tx, 1, &gaps);
        let mut completion = TaskCompletion {
            receipt: Some(DispatchReceipt::new(&page, 0)),
            ..TaskCompletion::default()
        };
        assert!(!results.push_observed(
            bare_entry("/parent/first"),
            &mut completion,
            None,
            &cancel
        ));
        assert!(results.flush(&cancel), "an empty follow-up flush succeeds");
        assert!(
            completion.interrupted,
            "that success cannot erase the failed send"
        );
        assert_eq!(page.next_child.load(Ordering::Relaxed), 0);
        assert!(page.dispatch_interrupted.load(Ordering::Relaxed));
        assert_eq!(
            gaps.lock().iter().collect::<Vec<_>>(),
            [(Path::new("/parent/first"), Below::Unknown)]
        );
    }

    /// bd-vf9z: batching loses nothing and duplicates nothing, including the
    /// partial batches workers still hold when the walk runs out of work.
    #[test]
    fn a_batched_walk_delivers_every_directory_exactly_once() {
        let tmp = TempDir::new().unwrap();
        // 13 + 13 * 23 = 312 directories: not a multiple of the batch size.
        let mut expected = HashSet::new();
        for parent in 0..13 {
            let parent_dir = tmp.path().join(format!("p{parent}"));
            for child in 0..23 {
                let dir = parent_dir.join(format!("c{child}"));
                fs::create_dir_all(&dir).unwrap();
                expected.insert(dir);
            }
            expected.insert(parent_dir);
        }
        for parallelism in [1, 4, 16] {
            for _ in 0..5 {
                let mut config = test_config(tmp.path());
                config.parallelism = parallelism;
                let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
                let paths: Vec<PathBuf> = walker
                    .walk()
                    .unwrap()
                    .into_iter()
                    .map(|entry| entry.path)
                    .collect();
                let unique: HashSet<PathBuf> = paths.iter().cloned().collect();
                assert_eq!(
                    paths.len(),
                    unique.len(),
                    "an entry arrived twice with parallelism {parallelism}"
                );
                assert_eq!(unique, expected, "parallelism {parallelism}");
            }
        }
    }

    /// bd-gh0x: every cold lookup on btrfs takes one lock of the whole
    /// subvolume. On ts2 (2026-10-18) an `sbh` walk with dozens of threads used
    /// 78% of the host's CPU, nearly all of it spinning there. This is that
    /// walk, which stats every file.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "needs root and a disposable btrfs image (native-btrfs stage)"]
    fn native_cold_btrfs_walk_costs_no_more_cpu_with_more_threads() {
        const DIRS: usize = 2_000;
        const FILES: usize = 100;
        let given = |name| PathBuf::from(std::env::var_os(name).expect(name));
        let mount = given("SBH_BTRFS_TEST_ROOT");
        let image = given("SBH_BTRFS_TEST_IMAGE");
        let root = mount.join("cold-walk");
        let dirs: Vec<PathBuf> = (0..DIRS).map(|n| root.join(format!("d{n:04}"))).collect();
        for dir in &dirs {
            fs::create_dir_all(dir).unwrap();
            for file in 0..FILES {
                fs::write(dir.join(format!("f{file:03}")), b"x").unwrap();
            }
        }
        // A new mount starts with no cached inode.
        let cold_cpu_micros = |work: &dyn Fn()| {
            let run = |command: &mut std::process::Command| {
                assert!(command.status().unwrap().success(), "{command:?}");
            };
            run(std::process::Command::new("umount").arg(&mount));
            run(std::process::Command::new("mount")
                .args(["-o", "loop"])
                .args([&image, &mount]));
            let before = current_process_cpu_micros().unwrap();
            work();
            current_process_cpu_micros().unwrap() - before
        };
        let walk = |threads| {
            let mut config = test_config(&root);
            config.parallelism = threads;
            let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .walk()
                .unwrap();
            assert!(entries.len() >= DIRS, "{}", entries.len());
        };
        let unlimited = || {
            std::thread::scope(|scope| {
                for part in dirs.chunks(DIRS.div_ceil(32)) {
                    scope.spawn(move || {
                        for entry in part.iter().flat_map(|dir| fs::read_dir(dir).unwrap()) {
                            entry.unwrap().metadata().unwrap();
                        }
                    });
                }
            });
        };
        let least = |work: &dyn Fn()| cold_cpu_micros(work).min(cold_cpu_micros(work));
        let costs = [1, 8, 32].map(|threads| least(&|| walk(threads)));
        println!(
            "cold btrfs walk of {} files, CPU ms at 1/8/32 threads: {:?}; \
             32 threads without the limit, stat only: {}",
            DIRS * FILES,
            costs.map(|micros| micros / 1000),
            least(&unlimited) / 1000,
        );
        assert!(
            costs[1].max(costs[2]) <= costs[0] * 3 / 2,
            "CPU per file grows with walker threads: {costs:?}"
        );
    }

    #[test]
    fn btrfs_admission_preserves_entries_opaque_sizes_and_protection() {
        let tmp = TempDir::new().unwrap();
        let target = synthetic_large_cargo_tree(tmp.path(), 8);
        for index in 0..12 {
            let dir = tmp.path().join(format!("ordinary-{index}/leaf"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("payload"), vec![1u8; 8192]).unwrap();
        }
        let protected = tmp.path().join("protected");
        fs::create_dir_all(protected.join("child")).unwrap();
        fs::write(protected.join(".sbh-protect"), "keep").unwrap();
        let excluded = tmp.path().join("excluded");
        fs::create_dir_all(excluded.join("child")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.path(), tmp.path().join("loop")).unwrap();

        let dev = device_id(&fs::metadata(tmp.path()).unwrap());
        for opaque_pruning in [false, true] {
            let mut config = test_config(tmp.path());
            config.parallelism = 16;
            config.opaque_pruning = opaque_pruning;
            config.excluded_paths.insert(excluded.clone());
            let expected: HashMap<_, _> =
                DirectoryWalker::new(config.clone(), ProtectionRegistry::marker_only())
                    .walk()
                    .unwrap()
                    .into_iter()
                    .map(|entry| (entry.path.clone(), entry))
                    .collect();
            let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .with_btrfs_device(dev)
                .walk()
                .unwrap();
            let paths: HashSet<_> = entries.iter().map(|entry| entry.path.clone()).collect();
            assert_eq!(entries.len(), paths.len(), "no repeated directory results");
            assert_eq!(paths, expected.keys().cloned().collect());
            assert!(paths.iter().all(|path| !path.starts_with(&protected)));
            assert!(paths.iter().all(|path| !path.starts_with(&excluded)));
            for entry in &entries {
                let baseline = &expected[&entry.path];
                assert_eq!(entry.metadata, baseline.metadata);
                assert_eq!(entry.structural_signals, baseline.structural_signals);
                assert_eq!(entry.opaque_tree, baseline.opaque_tree);
                assert_eq!(entry.depth, baseline.depth);
            }
            if opaque_pruning {
                let entry = entries.iter().find(|entry| entry.path == target).unwrap();
                let meta = fs::metadata(&target).unwrap();
                let probe = opaque_tree_probe(
                    &target,
                    false,
                    dev,
                    OPAQUE_SIZE_PROBE_BUDGET,
                    &AtomicBool::new(false),
                );
                assert!(!probe.truncated);
                assert_eq!(
                    entry.metadata.content_size_bytes,
                    allocated_size(&meta).saturating_add(probe.allocated_bytes)
                );
                assert_eq!(entry.metadata.tree_last_modified, probe.newest_mtime);
                assert!(
                    paths
                        .iter()
                        .all(|path| path == &target || !path.starts_with(&target))
                );
            }
        }
    }

    fn process_queued_directory_for_test(
        mut item: WorkItem,
        work: &WorkQueue,
        config: &WalkerConfig,
    ) -> (Vec<WalkEntry>, Vec<PathBuf>) {
        let (tx, rx) = channel::unbounded();
        let gaps = Arc::new(parking_lot::Mutex::new(WalkGaps::default()));
        let mut results = ResultBatch::new(&tx, 1, &gaps);
        let windows = DirWindows {
            size: MAX_ENTRIES_PER_DIR,
            names: MAX_NAMES_READ_PER_DIR,
            only_child: None,
            starts: HashMap::new(),
            reads: Arc::default(),
            gaps: Arc::clone(&gaps),
            dispatch_cursor: None,
            exclusions: WalkExclusions::new(config).unwrap(),
            known_empty: Arc::default(),
            whole_folders: Arc::default(),
        };
        let protection = parking_lot::RwLock::new(ProtectionRegistry::marker_only());
        let cancel = AtomicBool::new(false);
        let filesystem = item.filesystem;
        let mut completion = std::mem::take(&mut item.completion);
        process_directory(
            item,
            work,
            &mut results,
            config,
            &windows,
            &protection,
            None,
            &cancel,
            &AtomicBool::new(false),
            true,
            &mut completion,
        );
        assert!(results.flush(&cancel));
        completion.handled(work, &cancel);
        work.complete(filesystem);
        drop(results);
        let pending = gaps.lock().unfinished_paths();
        (
            rx.try_iter().flatten().map(WalkResult::receive).collect(),
            pending,
        )
    }

    #[test]
    fn an_opaque_cache_replaced_while_deferred_is_not_emitted() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("scan");
        let cache = root.join("build-cache");
        fs::create_dir_all(cache.join("a1")).unwrap();
        fs::write(cache.join("trim.txt"), "cache").unwrap();
        fs::write(cache.join("a1/cached-output"), b"regenerable").unwrap();
        let seed_metadata = fs::metadata(&root).unwrap();
        let dev = device_id(&seed_metadata);
        let work = WorkQueue::new();
        work.mark_btrfs(dev);
        let filesystem = work.filesystem(&root, dev);
        work.enqueue(WorkItem {
            path: root.clone(),
            depth: 0,
            whole: false,
            root_device_id: dev,
            opaque_tree: None,
            filesystem,
            expected_metadata: Some(Box::new(seed_metadata)),
            dispatch: None,
            completion: TaskCompletion::default(),
        });
        let parent = work.recv_timeout(Duration::from_secs(1)).unwrap();
        // This task is ahead of the parent's children in the device queue.
        // Holding it gives the structurally classified cache a real wait.
        work.enqueue(WorkItem {
            path: root.join("occupies-device"),
            depth: 1,
            whole: false,
            root_device_id: dev,
            opaque_tree: None,
            filesystem,
            expected_metadata: None,
            dispatch: None,
            completion: TaskCompletion::default(),
        });
        let mut config = test_config(&root);
        config.opaque_pruning = true;
        let (entries, unfinished) = process_queued_directory_for_test(parent, &work, &config);
        assert!(entries.is_empty());
        assert!(unfinished.is_empty());
        let occupied = work.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(occupied.path, root.join("occupies-device"));
        assert!(work.ready_is_empty());

        fs::rename(&cache, tmp.path().join("original-cache")).unwrap();
        fs::create_dir_all(cache.join("private-data")).unwrap();
        fs::write(cache.join("private-data/keep"), b"user data").unwrap();
        work.complete(occupied.filesystem);
        let admitted = work.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(admitted.path, cache);
        assert_eq!(
            admitted
                .opaque_tree
                .as_ref()
                .map(|tree| tree.classification.category),
            Some(crate::scanner::patterns::ArtifactCategory::GoCache)
        );
        assert!(admitted.expected_metadata.is_some());
        let (entries, unfinished) = process_queued_directory_for_test(admitted, &work, &config);
        assert!(
            entries.is_empty(),
            "replacement cannot inherit the cache verdict"
        );
        assert_eq!(unfinished.as_slice(), std::slice::from_ref(&cache));
        assert!(work.is_finished());
        assert!(work.ready_is_empty());
        assert_eq!(
            fs::read(cache.join("private-data/keep")).unwrap(),
            b"user data"
        );
    }

    fn crossed_mount_after_handoff(replace: impl FnOnce(&Path), expect_emission: bool) {
        let tmp = TempDir::new().unwrap();
        let target = synthetic_large_cargo_tree(tmp.path(), 4);
        let actual_dev = device_id(&fs::metadata(&target).unwrap());
        let parent_dev = actual_dev.wrapping_add(1);
        let work = WorkQueue::new();
        work.mark_btrfs(actual_dev);
        let actual_filesystem = work.filesystem(&target, actual_dev);
        let parent_filesystem = work.filesystem(Path::new("/absent-sbh-device"), parent_dev);
        work.enqueue(WorkItem {
            path: tmp.path().join("occupies-device"),
            depth: 1,
            whole: false,
            root_device_id: actual_dev,
            opaque_tree: None,
            filesystem: actual_filesystem,
            expected_metadata: None,
            dispatch: None,
            completion: TaskCompletion::default(),
        });
        let running = work.recv_timeout(Duration::from_secs(1)).unwrap();
        let opaque = classify_opaque_tree(&target, opaque_context_for_path(&target));
        assert!(
            opaque
                .as_ref()
                .is_some_and(|tree| { tree.disposition == OpaqueTreeDisposition::CandidateOpaque })
        );
        work.enqueue(WorkItem {
            path: target.clone(),
            depth: 1,
            whole: true,
            root_device_id: parent_dev,
            opaque_tree: opaque.map(Box::new),
            filesystem: parent_filesystem,
            expected_metadata: None,
            dispatch: None,
            completion: TaskCompletion::default(),
        });
        let item = work.recv_timeout(Duration::from_secs(1)).unwrap();
        let mut config = test_config(tmp.path());
        config.cross_devices = true;
        let (entries, unfinished) = process_queued_directory_for_test(item, &work, &config);
        assert!(
            entries.is_empty(),
            "no opaque probe result before admission"
        );
        assert!(unfinished.is_empty());
        assert!(work.ready_is_empty(), "the actual device is still occupied");
        assert!(!work.is_finished());

        replace(&target);
        work.complete(running.filesystem);
        let admitted = work.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(admitted.filesystem, actual_filesystem);
        assert!(admitted.whole);
        assert!(
            admitted.expected_metadata.is_some(),
            "the handoff retains the identity that admission must revalidate"
        );
        let (entries, unfinished) = process_queued_directory_for_test(admitted, &work, &config);
        assert!(work.is_finished());
        assert!(work.ready_is_empty(), "no repeated mount handoff");
        if expect_emission {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].path, target);
            assert!(entries[0].metadata.content_size_bytes > 0);
            assert!(unfinished.is_empty());
        } else {
            assert!(
                entries.is_empty(),
                "a changed path is never probed or emitted"
            );
            assert_eq!(unfinished, [target]);
        }
    }

    #[test]
    fn a_crossed_mount_waits_for_its_own_device_before_opaque_sizing() {
        crossed_mount_after_handoff(|_| {}, true);
    }

    #[test]
    fn a_directory_replaced_during_device_handoff_is_not_walked() {
        crossed_mount_after_handoff(
            |path| {
                fs::rename(path, path.with_file_name("original-target")).unwrap();
                fs::create_dir_all(path.join("unrelated-data")).unwrap();
                fs::write(path.join("unrelated-data/keep"), b"keep").unwrap();
            },
            false,
        );
    }

    #[test]
    fn a_directory_removed_during_device_handoff_is_unfinished() {
        crossed_mount_after_handoff(
            |path| fs::rename(path, path.with_file_name("original-target")).unwrap(),
            false,
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_planted_during_device_handoff_is_not_followed() {
        crossed_mount_after_handoff(
            |path| {
                let original = path.with_file_name("original-target");
                fs::rename(path, &original).unwrap();
                std::os::unix::fs::symlink(original, path).unwrap();
            },
            false,
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_deferred_root_alias_is_revalidated_before_listing() {
        for retarget in [false, true] {
            let tmp = TempDir::new().unwrap();
            let original = tmp.path().join("original");
            let replacement = tmp.path().join("replacement");
            fs::create_dir_all(original.join("allowed-child")).unwrap();
            fs::create_dir_all(replacement.join("unexpected-child")).unwrap();
            let alias = tmp.path().join("root-alias");
            std::os::unix::fs::symlink(&original, &alias).unwrap();
            let seed_metadata = fs::metadata(&alias).unwrap();
            let dev = device_id(&seed_metadata);
            let work = WorkQueue::new();
            work.mark_btrfs(dev);
            let filesystem = work.filesystem(&alias, dev);
            work.enqueue(WorkItem {
                path: tmp.path().join("occupies-device"),
                depth: 1,
                whole: false,
                root_device_id: dev,
                opaque_tree: None,
                filesystem,
                expected_metadata: None,
                dispatch: None,
                completion: TaskCompletion::default(),
            });
            let running = work.recv_timeout(Duration::from_secs(1)).unwrap();
            work.enqueue(WorkItem {
                path: alias.clone(),
                depth: 0,
                whole: false,
                root_device_id: dev,
                opaque_tree: None,
                filesystem,
                expected_metadata: Some(Box::new(seed_metadata)),
                dispatch: None,
                completion: TaskCompletion::default(),
            });
            assert!(work.ready_is_empty());
            if retarget {
                fs::rename(&alias, tmp.path().join("old-alias")).unwrap();
                std::os::unix::fs::symlink(&replacement, &alias).unwrap();
            }
            work.complete(running.filesystem);
            let mut paths = Vec::new();
            let mut unfinished = Vec::new();
            let config = test_config(&alias);
            while !work.is_finished() {
                let item = work.recv_timeout(Duration::from_secs(1)).unwrap();
                let (entries, pending) = process_queued_directory_for_test(item, &work, &config);
                paths.extend(entries.into_iter().map(|entry| entry.path));
                unfinished.extend(pending);
            }
            if retarget {
                assert!(paths.is_empty());
                assert_eq!(unfinished, [alias]);
            } else {
                assert_eq!(paths, [alias.join("allowed-child")]);
                assert!(unfinished.is_empty());
            }
        }
    }

    /// bd-y70k: whenever a consumer stops early, every directory it took
    /// that has unseen directories below it lies at or above a path the
    /// stream reports unfinished, however the stop falls against the workers.
    /// A walk the consumer saw to the end reports nothing.
    #[test]
    fn a_cancelled_walk_reports_every_subtree_its_consumer_did_not_finish() {
        let tmp = TempDir::new().unwrap();
        // Fan-out 5, depth 4: 5 + 25 + 125 + 625 = 780 directories.
        let mut tree = HashSet::new();
        for a in 0..5 {
            for b in 0..5 {
                for c in 0..5 {
                    for d in 0..5 {
                        let leaf = tmp.path().join(format!("a{a}/b{b}/c{c}/d{d}"));
                        fs::create_dir_all(&leaf).unwrap();
                        tree.extend(
                            leaf.ancestors()
                                .take_while(|dir| *dir != tmp.path())
                                .map(Path::to_path_buf),
                        );
                    }
                }
            }
        }
        assert_eq!(tree.len(), 780);

        // The last two walk child by child, as the daemon does.
        for (parallelism, btrfs, durable) in [
            (1, false, false),
            (4, false, false),
            (8, true, false),
            (1, false, true),
            (4, false, true),
        ] {
            for take in [1, 7, 60, 400, 779, 780] {
                let mut config = test_config(tmp.path());
                config.parallelism = parallelism;
                let mut walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
                if durable {
                    walker = walker
                        .without_file_sizes()
                        .with_dispatch_cursor(Arc::default());
                }
                if btrfs {
                    walker =
                        walker.with_btrfs_device(device_id(&fs::metadata(tmp.path()).unwrap()));
                }
                let cancel = walker.cancel_token();
                let mut stream = walker.stream().unwrap();
                let seen: HashSet<PathBuf> =
                    stream.by_ref().take(take).map(|entry| entry.path).collect();
                if take == tree.len() {
                    // A directory's entry comes from its parent's listing, so
                    // every entry can be out while a worker still lists the
                    // last (empty) leaves; a cancel then rightly reports one
                    // unfinished. The walk is finished only once its stream ends.
                    assert_eq!(stream.by_ref().count(), 0, "no entries past the tree");
                }
                cancel.store(true, Ordering::Relaxed);
                let gaps = stream
                    .gaps_after_cancel(Duration::from_secs(10))
                    .expect("cancelled workers stop well inside the wait");
                let unfinished = gaps.unfinished_paths();

                // bd-brq6: the root was read before anything in it came out,
                // so it never hides what the walk did finish. A folder whose
                // own verdict is missing does hide everything in it.
                let unknown: HashSet<&Path> = gaps
                    .iter()
                    .filter(|(_, below)| *below == Below::Unknown)
                    .map(|(gap, _)| gap)
                    .collect();
                assert!(
                    !unknown.contains(tmp.path()),
                    "parallelism {parallelism}, durable {durable}, took {take}"
                );
                for dir in &seen {
                    if let Some(silent) = dir
                        .ancestors()
                        .skip(1)
                        .take_while(|above| *above != tmp.path())
                        .find(|above| !seen.contains(*above))
                    {
                        assert!(
                            dir.ancestors().any(|above| unknown.contains(above)),
                            "parallelism {parallelism}, durable {durable}, took {take}: {} \
                             stands although nothing was heard about {}",
                            dir.display(),
                            silent.display()
                        );
                    }
                }

                let marked: HashSet<&Path> = unfinished
                    .iter()
                    .flat_map(|path| path.ancestors())
                    .collect();
                let incomplete: HashSet<&Path> = tree
                    .iter()
                    .filter(|dir| !seen.contains(*dir))
                    .flat_map(|dir| dir.ancestors().skip(1))
                    .collect();
                for dir in seen.iter().filter(|dir| incomplete.contains(dir.as_path())) {
                    assert!(
                        marked.contains(dir.as_path()),
                        "parallelism {parallelism}, took {take}: {} has unseen directories \
                         below it but no unfinished path at or below it",
                        dir.display()
                    );
                }
                if take == tree.len() {
                    assert_eq!(seen, tree);
                    assert_eq!(unfinished, Vec::<PathBuf>::new(), "a finished walk");
                }
            }
        }
    }

    /// bd-10yj: a directory looked at outside a walk classifies as the walk
    /// would: by its structure when the walker would prune it as an opaque
    /// candidate (a Go build cache under any name), not at all when the
    /// walker only descends into it (an hfdt store's own `target/`), and by
    /// name otherwise.
    #[test]
    fn a_directory_outside_a_walk_classifies_as_the_walk_would() {
        use crate::scanner::patterns::ArtifactCategory;
        let tmp = TempDir::new().unwrap();
        let registry = ArtifactPatternRegistry::default();

        let cache = tmp.path().join("ci-gocache-1");
        fs::create_dir_all(cache.join("a1")).unwrap();
        fs::write(cache.join("trim.txt"), "x").unwrap();
        assert_eq!(
            registry
                .classify(&cache, StructuralSignals::default())
                .category,
            ArtifactCategory::Unknown,
            "the name alone says nothing"
        );
        let (class, _) = classify_dir_as_walked(&registry, &cache, StructuralSignals::default())
            .expect("an opaque candidate");
        assert_eq!(class.category, ArtifactCategory::GoCache);

        let store_target = tmp.path().join("store-a/target");
        fs::create_dir_all(store_target.join("doctor-undo")).unwrap();
        fs::write(tmp.path().join("store-a/hfdt.sqlite"), "x").unwrap();
        assert!(
            classify_dir_as_walked(&registry, &store_target, StructuralSignals::default())
                .is_none(),
            "the walk only descends into a target without cargo markers"
        );

        let plain = tmp.path().join("pkg/notes");
        fs::create_dir_all(&plain).unwrap();
        assert!(classify_opaque_tree(&plain, opaque_context_for_path(&plain)).is_none());
        assert_eq!(
            classify_dir_as_walked(&registry, &plain, StructuralSignals::default()),
            Some(registry.classify_with_freshness(&plain, StructuralSignals::default())),
            "no opaque verdict: the name registry decides"
        );

        // The same rule for an entry the walk emitted.
        let mut entry = bare_entry("/x/ci-gocache-1");
        entry.opaque_tree = classify_opaque_tree(&cache, OpaqueTreeContext::default());
        assert_eq!(
            entry
                .walk_classification(&registry)
                .map(|(c, _)| c.category),
            Some(ArtifactCategory::GoCache)
        );
        entry.opaque_tree =
            classify_opaque_tree(&store_target, opaque_context_for_path(&store_target));
        assert!(entry.walk_classification(&registry).is_none());
    }

    /// A consumer that goes away without cancelling stops the walk. Before,
    /// the workers listed the rest of the tree with nobody reading, each
    /// listing beating the heart.
    #[test]
    fn dropping_the_stream_stops_the_walk() {
        let tmp = TempDir::new().unwrap();
        // 40 + 40 * 40 = 1,640 directories.
        for a in 0..40 {
            for b in 0..40 {
                fs::create_dir_all(tmp.path().join(format!("a{a}/b{b}"))).unwrap();
            }
        }
        let beats = Arc::new(AtomicUsize::new(0));
        let walker =
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .with_heartbeat({
                    let beats = Arc::clone(&beats);
                    move || {
                        beats.fetch_add(1, Ordering::Relaxed);
                    }
                });
        let stream = walker.stream().unwrap();
        // Every worker holds this until it exits.
        let workers = Arc::clone(&stream.gaps);
        drop(stream);
        let at_drop = beats.load(Ordering::Relaxed);

        let deadline = Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&workers) > 1 {
            assert!(Instant::now() < deadline, "the workers did not stop");
            thread::sleep(Duration::from_millis(5));
        }
        let after_drop = beats.load(Ordering::Relaxed) - at_drop;
        assert!(
            after_drop < 64,
            "{after_drop} heartbeats after the stream was dropped"
        );
    }

    #[test]
    fn skipped_seed_roots_remain_unfinished_after_other_roots_complete() {
        let tmp = TempDir::new().unwrap();
        let present = tmp.path().join("present");
        let candidate = present.join("target");
        let missing = tmp.path().join("missing");
        let not_directory = tmp.path().join("not-a-directory");
        fs::create_dir_all(&candidate).unwrap();
        fs::write(&not_directory, b"not a directory").unwrap();
        let mut config = test_config(&present);
        config.root_paths = vec![missing.clone(), not_directory.clone(), present];
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let mut stream = walker.stream().unwrap();
        let seen: HashSet<_> = stream.by_ref().map(|entry| entry.path).collect();
        assert!(seen.contains(&candidate));
        let unfinished: HashSet<_> = stream
            .unfinished_after_cancel(Duration::ZERO)
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(unfinished, HashSet::from([missing, not_directory]));
    }

    #[cfg(unix)]
    #[test]
    fn failed_followed_children_mark_one_directory_without_changing_policy_exclusions() {
        let tmp = TempDir::new().unwrap();
        let uncertain = tmp.path().join("uncertain");
        let healthy = tmp.path().join("healthy");
        fs::create_dir(&uncertain).unwrap();
        fs::create_dir(&healthy).unwrap();
        for index in 0..64 {
            std::os::unix::fs::symlink(
                tmp.path().join("absent-target"),
                uncertain.join(format!("link-{index}")),
            )
            .unwrap();
        }

        for (follow_symlinks, excluded, incomplete) in [
            (false, false, false),
            (true, false, true),
            (true, true, false),
        ] {
            let mut config = test_config(tmp.path());
            config.follow_symlinks = follow_symlinks;
            if excluded {
                config.excluded_paths.insert(uncertain.clone());
            }
            let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .without_file_sizes();
            let mut stream = walker.stream().unwrap();
            let seen: HashSet<_> = stream.by_ref().map(|entry| entry.path).collect();
            assert!(seen.contains(&healthy));
            assert_eq!(seen.contains(&uncertain), !excluded);
            // 64 failed child probes retain one path, and the folder's names
            // were all read.
            let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
            let expected = if incomplete {
                vec![(uncertain.as_path(), Below::Separate)]
            } else if excluded {
                vec![(uncertain.as_path(), Below::Unknown)]
            } else {
                Vec::new()
            };
            assert_eq!(gaps.iter().collect::<Vec<_>>(), expected);
            assert_eq!(gaps.is_finished(), !incomplete);
        }
    }

    /// A directory longer than one processing window is unfinished even when
    /// the walk runs to the end: the rest of its listing waits for later passes.
    #[test]
    fn a_directory_longer_than_its_window_is_reported_unfinished() {
        let tmp = TempDir::new().unwrap();
        let wide = tmp.path().join("wide");
        let narrow = tmp.path().join("narrow");
        for index in 0..6 {
            fs::create_dir_all(wide.join(format!("c{index}"))).unwrap();
        }
        fs::create_dir_all(narrow.join("only")).unwrap();

        let walker =
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .with_dir_window(4);
        let mut stream = walker.stream().unwrap();
        let entries = stream.by_ref().count();
        assert!(entries > 0);
        let unfinished = stream
            .unfinished_after_cancel(Duration::from_secs(10))
            .unwrap();
        assert_eq!(unfinished, [wide]);
    }

    #[test]
    fn window_starts_run_to_the_end_of_the_listing_then_start_over() {
        assert_eq!(next_window_start(0, 4, 4), None, "fits one window");
        assert_eq!(next_window_start(0, 10, 4), Some(4));
        assert_eq!(next_window_start(4, 10, 4), Some(8));
        assert_eq!(next_window_start(8, 10, 4), Some(0));
        // A listing that shrank below its window start starts over.
        assert_eq!(next_window_start(8, 6, 4), Some(0));
        assert_eq!(next_window_start(8, 2, 4), Some(0));
        assert_eq!(next_window_start(8, 0, 4), Some(0));
        assert_eq!(
            next_window_start(2, 6, 10),
            Some(0),
            "a nonzero start left a prefix unseen"
        );
        // ts2's /data/tmp: 68,519 entries take two passes.
        assert_eq!(
            next_window_start(0, 68_519, MAX_ENTRIES_PER_DIR),
            Some(MAX_ENTRIES_PER_DIR)
        );
        assert_eq!(
            next_window_start(MAX_ENTRIES_PER_DIR, 68_519, MAX_ENTRIES_PER_DIR),
            Some(0)
        );
    }

    /// A directory listing more entries than one window is processed a
    /// window per pass, so every child is visited within a few passes. The
    /// cap used to stop at the same entries every pass: on btrfs, which lists
    /// in creation order, the newest ~3,000 of ts2's 68,519 /data/tmp entries
    /// (40 GiB) were never visited.
    #[test]
    fn an_oversized_directory_is_covered_by_successive_passes() {
        let tmp = TempDir::new().unwrap();
        let big = tmp.path().join("big");
        let mut expected = HashSet::new();
        for index in 0..10 {
            let child = big.join(format!("c{index:02}"));
            fs::create_dir_all(&child).unwrap();
            expected.insert(child);
        }

        let mut seen = HashSet::new();
        let mut per_pass = Vec::new();
        for _ in 0..4 {
            let walker =
                DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                    .with_dir_window(4);
            let children: Vec<PathBuf> = walker
                .walk()
                .unwrap()
                .into_iter()
                .map(|entry| entry.path)
                .filter(|path| path.parent() == Some(big.as_path()))
                .collect();
            per_pass.push(children.len());
            seen.extend(children);
        }
        // Windows of 4 over 10 entries: 4, 4, the last 2, then from the top.
        assert_eq!(per_pass, [4, 4, 2, 4]);
        assert_eq!(seen, expected);
    }

    /// bd-cv0w: `scan`, `clean` and `explain --why-not` walk once, so what one
    /// window leaves out nobody comes back for.
    #[test]
    fn a_walk_that_no_other_follows_takes_a_listing_of_any_length() {
        let tmp = TempDir::new().unwrap();
        let big = tmp.path().join("big");
        let expected: HashSet<_> = (0..10).map(|n| big.join(format!("c{n:02}"))).collect();
        for child in &expected {
            fs::create_dir_all(child).unwrap();
        }
        // Returns the children it came to, whether the walk was complete, and
        // the folder it cut short.
        let walk = |walker: DirectoryWalker| {
            let mut stream = walker.stream().unwrap();
            let seen: HashSet<_> = stream
                .by_ref()
                .map(|entry| entry.path)
                .filter(|path| path.parent() == Some(big.as_path()))
                .collect();
            let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
            let cut = gaps.long_listing().map(Path::to_path_buf);
            (seen, gaps.is_finished(), cut)
        };
        let walker = || {
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .with_dir_window(4)
        };

        // A daemon pass before it moved the window on; the whole listing
        // starts at the top all the same.
        let (seen, finished, cut) = walk(walker());
        assert_eq!((seen.len(), finished, cut), (4, false, Some(big.clone())));
        let (seen, finished, cut) = walk(walker().with_name_budget(6).with_whole_listings());
        assert_eq!((&seen, finished, cut), (&expected, true, None));

        // Past the name budget a walk that measures files gives the folder up.
        // Without one it still takes a window of it, and says what it cut.
        let (seen, finished, cut) = walk(walker().with_name_budget(6));
        assert_eq!((seen.len(), finished, cut), (0, false, None));
        let (seen, finished, cut) = walk(walker().with_name_budget(6).without_name_budget());
        assert_eq!((seen.len(), finished, cut), (4, false, Some(big.clone())));

        // `explain --why-not` wants one child, and that one as it is.
        let inner = big.join("c09/inner");
        fs::create_dir(&inner).unwrap();
        let only_child = || {
            DirectoryWalker::new(test_config(&big), ProtectionRegistry::marker_only())
                .with_whole_listings()
                .with_only_child(OsStr::new("c09"))
                .walk()
                .unwrap()
                .into_iter()
                .map(|entry| entry.path)
                .collect::<HashSet<_>>()
        };
        assert_eq!(only_child(), HashSet::from([big.join("c09"), inner]));

        // A marker protects the folder wherever the listing has it.
        fs::write(big.join(".sbh-protect"), "").unwrap();
        let (seen, _, _) = walk(walker().with_whole_listings());
        assert!(seen.is_empty(), "{seen:?}");
        assert_eq!(only_child(), HashSet::new());
    }

    #[cfg(unix)]
    #[test]
    fn durable_windows_ignore_global_offsets_and_do_not_remember_empty_leaves() {
        let tmp = TempDir::new().unwrap();
        for index in 0..5 {
            fs::create_dir(tmp.path().join(format!("child{index}"))).unwrap();
        }
        let first_window: HashSet<_> = fs::read_dir(tmp.path())
            .unwrap()
            .take(2)
            .map(|entry| entry.unwrap().path())
            .collect();
        oversized_window_starts()
            .lock()
            .insert(tmp.path().to_path_buf(), 4);
        let cursor = Arc::new(parking_lot::Mutex::new(WalkDispatchCursor::new()));
        let walker =
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .without_file_sizes()
                .with_dir_window(2)
                .with_dispatch_cursor(Arc::clone(&cursor));
        let mut stream = walker.stream().unwrap();
        let visited: HashSet<_> = stream.by_ref().map(|entry| entry.path).collect();
        assert_eq!(
            visited, first_window,
            "an abandoned global window is not admission"
        );
        assert_eq!(
            stream
                .unfinished_after_cancel(Duration::from_secs(10))
                .unwrap(),
            vec![tmp.path().to_path_buf()]
        );
        assert_eq!(
            cursor.lock().snapshot(),
            vec![WalkDispatchPosition {
                directory: tmp.path().to_path_buf(),
                window_start: 2,
                next_child: None,
            }],
            "ordinary empty leaves must not consume bounded cursor history"
        );
        assert_eq!(
            oversized_window_starts().lock().remove(tmp.path()),
            Some(4),
            "cursor-backed progress must not mutate volatile global windows"
        );
    }

    #[cfg(unix)]
    #[test]
    fn deep_durable_dispatch_yields_ancestor_frames_to_reach_a_wide_child() {
        let tmp = TempDir::new().unwrap();
        // The wide directory is the immediate child of the first narrow
        // directory that cannot obtain another continuation-frame permit.
        // Falling back to parallel dispatch there queues the wide child
        // ahead of the still-pending ancestor frames and starves every pass.
        let mut wide = tmp.path().to_path_buf();
        let wide_depth = read_ahead::MAX_DISPATCH_FRAMES + 1;
        for index in 0..wide_depth {
            wide.push(format!("level-{index}"));
            fs::create_dir(&wide).unwrap();
        }
        for index in 0..5 {
            fs::create_dir(wide.join(format!("child-{index}"))).unwrap();
        }
        let expected: HashSet<_> = fs::read_dir(&wide)
            .unwrap()
            .take(2)
            .map(|entry| entry.unwrap().path())
            .collect();
        let cursor = Arc::new(parking_lot::Mutex::new(
            WalkDispatchCursor::from_positions(vec![WalkDispatchPosition {
                directory: tmp.path().to_path_buf(),
                window_start: 0,
                next_child: Some("level-0".into()),
            }])
            .unwrap(),
        ));
        let mut config = test_config(tmp.path());
        config.parallelism = 1;
        config.max_depth = wide_depth + 2;
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
            .without_file_sizes()
            .with_dir_window(2)
            .with_dispatch_cursor(Arc::clone(&cursor));
        let mut stream = walker.stream().unwrap();
        let observed: Vec<_> = stream.by_ref().collect();
        let reached: HashSet<_> = observed
            .iter()
            .filter(|entry| entry.path.parent() == Some(wide.as_path()))
            .map(|entry| {
                assert_eq!(
                    entry.depth,
                    wide_depth + 1,
                    "releasing continuations must not re-root the current task"
                );
                entry.path.clone()
            })
            .collect();
        assert_eq!(
            reached, expected,
            "ancestor frames must not permanently consume admission"
        );
        let unfinished = stream
            .unfinished_after_cancel(Duration::from_secs(10))
            .unwrap();
        assert!(unfinished.contains(&wide));
        assert!(
            unfinished.contains(&tmp.path().to_path_buf()),
            "discarded ancestor continuations are unfinished, never coverage"
        );
        let positions = cursor.lock().snapshot();
        assert_eq!(
            positions
                .iter()
                .find(|position| position.directory == wide)
                .unwrap()
                .window_start,
            2
        );
        assert!(
            positions
                .iter()
                .any(|position| position.directory == tmp.path()),
            "received deep work must keep its detached ancestor receipt"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_shrunken_durable_window_resets_and_remains_unfinished_until_revisited() {
        for old_start in [1, 8] {
            let tmp = TempDir::new().unwrap();
            let expected: HashSet<_> = ["first", "second"]
                .into_iter()
                .map(|name| {
                    let path = tmp.path().join(name);
                    fs::create_dir(&path).unwrap();
                    path
                })
                .collect();
            let cursor = Arc::new(parking_lot::Mutex::new(
                WalkDispatchCursor::from_positions(vec![WalkDispatchPosition {
                    directory: tmp.path().to_path_buf(),
                    window_start: old_start,
                    next_child: None,
                }])
                .unwrap(),
            ));
            let walker =
                DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                    .without_file_sizes()
                    .with_dir_window(4)
                    .with_dispatch_cursor(Arc::clone(&cursor));
            let mut stream = walker.stream().unwrap();
            let seen: HashSet<_> = stream.by_ref().map(|entry| entry.path).collect();
            assert!(seen.is_subset(&expected));
            assert!(
                seen.len() < expected.len(),
                "the old offset skipped fresh names"
            );
            assert_eq!(
                stream
                    .unfinished_after_cancel(Duration::from_secs(10))
                    .unwrap(),
                vec![tmp.path().to_path_buf()]
            );
            assert_eq!(cursor.lock().snapshot()[0].window_start, 0);

            let restored = Arc::new(parking_lot::Mutex::new(
                WalkDispatchCursor::from_positions(cursor.lock().snapshot()).unwrap(),
            ));
            let next =
                DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                    .without_file_sizes()
                    .with_dir_window(4)
                    .with_dispatch_cursor(restored);
            let mut stream = next.stream().unwrap();
            let revisited: HashSet<_> = stream.by_ref().map(|entry| entry.path).collect();
            assert_eq!(revisited, expected);
            assert!(
                stream
                    .unfinished_after_cancel(Duration::from_secs(10))
                    .unwrap()
                    .is_empty()
            );
        }
    }

    /// Every name is read, so a `.sbh-protect` marker outside the processing
    /// window still keeps the walker out of the directory.
    #[test]
    fn a_protect_marker_outside_the_window_still_protects_the_directory() {
        let tmp = TempDir::new().unwrap();
        let guarded = tmp.path().join("guarded");
        for index in 0..10 {
            fs::create_dir_all(guarded.join(format!("c{index:02}"))).unwrap();
        }
        fs::write(guarded.join(".sbh-protect"), b"").unwrap();

        let walker =
            DirectoryWalker::new(test_config(tmp.path()), ProtectionRegistry::marker_only())
                .with_dir_window(1);
        let inside: Vec<PathBuf> = walker
            .walk()
            .unwrap()
            .into_iter()
            .map(|entry| entry.path)
            .filter(|path| path.starts_with(&guarded))
            .collect();
        assert_eq!(inside, Vec::<PathBuf>::new());
        assert!(walker.protection().read().is_protected(&guarded));
    }

    #[test]
    fn structural_signals_for_path_reads_a_single_directory() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("target");
        for child in ["deps", "incremental", ".git"] {
            fs::create_dir_all(dir.join(child)).unwrap();
        }
        fs::write(dir.join("Cargo.toml"), "[package]\n").unwrap();
        let signals = structural_signals_for_path(&dir);
        assert!(signals.has_deps && signals.has_incremental);
        assert!(signals.has_git && signals.has_cargo_toml);
        assert!(!signals.has_build && !signals.has_fingerprint);
        assert_eq!(
            structural_signals_for_path(&temp.path().join("absent")),
            StructuralSignals::default(),
            "an unreadable path yields no signals"
        );
    }

    #[test]
    fn priority_marker_read_requires_a_complete_listing() {
        let temp = TempDir::new().unwrap();
        for name in ["deps", "build", "one.o", "two.o", ".git"] {
            fs::write(temp.path().join(name), b"").unwrap();
        }
        let observed = read_structural_signals_while(temp.path(), || true).unwrap();
        assert!(observed.has_git && observed.has_deps && observed.has_build);
        assert_eq!(observed, structural_signals_for_path(temp.path()));

        let mut checked = 0;
        let result = read_structural_signals_while(temp.path(), || {
            checked += 1;
            checked < 3
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Interrupted);
        assert_eq!(checked, 3);
        // A readdir error after affirmative markers also invalidates the prefix.
        let names = [Ok("deps"), Ok("build"), Err(ErrorKind::PermissionDenied)];
        assert_eq!(
            try_signals_from_children(names, temp.path()),
            Err(ErrorKind::PermissionDenied)
        );
    }

    #[test]
    fn mixed_case_layout_cannot_add_build_evidence_on_replay() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("project");
        for marker in ["Deps", "BUILD", ".Fingerprint", "Incremental"] {
            fs::create_dir_all(dir.join(marker)).unwrap();
        }
        fs::write(dir.join("cachedir.tag"), CACHEDIR_TAG_SIGNATURE).unwrap();
        let mut config = test_config(temp.path());
        config.opaque_pruning = false;
        let replayed = structural_signals_for_path(&dir);
        assert!(!replayed.has_strong_signal());
        // The second pass reuses the first pass's listing. On a
        // case-insensitive filesystem an uppercase lookup would open the
        // lowercase tag, despite neither scan ever seeing the required name.
        for _ in 0..2 {
            let walked = DirectoryWalker::new(config.clone(), ProtectionRegistry::marker_only())
                .without_file_sizes()
                .walk()
                .unwrap()
                .into_iter()
                .find(|entry| entry.path == dir)
                .unwrap();
            assert_eq!(walked.structural_signals, replayed);
        }
        for marker in [".GiT", "CARGO.TOML", "PYVENV.CFG"] {
            fs::write(dir.join(marker), "").unwrap();
        }
        let guarded = structural_signals_for_path(&dir);
        assert!(guarded.has_git && guarded.has_cargo_toml && guarded.has_pyvenv_cfg);
    }

    #[test]
    fn signals_from_children_detects_rust_markers() {
        let names = vec![
            "incremental".to_string(),
            "deps".to_string(),
            ".fingerprint".to_string(),
            "build".to_string(),
            "debug".to_string(),
            "release".to_string(),
        ];
        let signals = signals_from_children(&names, Path::new("."));
        assert!(signals.has_incremental);
        assert!(signals.has_deps);
        assert!(signals.has_fingerprint);
        assert!(signals.has_build);
        assert!(!signals.has_git);
        assert!(!signals.has_cargo_toml);
    }

    #[test]
    fn signals_detects_mostly_object_files() {
        let names = vec![
            "foo.o".to_string(),
            "bar.rlib".to_string(),
            "baz.rmeta".to_string(),
            "deps.d".to_string(),
        ];
        let signals = signals_from_children(&names, Path::new("."));
        assert!(signals.mostly_object_files);
    }

    #[test]
    fn is_path_open_works() {
        use std::os::unix::fs::MetadataExt;

        let tmp = TempDir::new().unwrap();
        let sub = tmp.path().join("target").join("debug");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("libfoo.rlib");
        fs::write(&file, b"data").unwrap();

        let meta = fs::metadata(&file).unwrap();
        let mut open = HashSet::new();
        open.insert((meta.dev(), meta.ino()));

        assert!(is_path_open(tmp.path().join("target").as_path(), &open));
        // A different path with no matching inodes should return false.
        let other = tmp.path().join("other");
        fs::create_dir_all(&other).unwrap();
        assert!(!is_path_open(&other, &open));
    }

    #[test]
    fn is_path_open_handles_relative_candidate_paths() {
        use std::os::unix::fs::MetadataExt;

        let cwd = std::env::current_dir().unwrap();
        let tmp = tempfile::Builder::new()
            .prefix("walker-open-relative-")
            .tempdir_in(&cwd)
            .unwrap();

        let child = tmp.path().join("debug");
        fs::create_dir_all(&child).unwrap();
        let file = child.join("libfoo.rlib");
        fs::write(&file, b"data").unwrap();

        let meta = fs::metadata(&file).unwrap();
        let mut open = HashSet::new();
        open.insert((meta.dev(), meta.ino()));

        let rel = tmp.path().strip_prefix(&cwd).unwrap();
        assert!(is_path_open(rel, &open));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_ancestor_check_does_not_mark_sibling_subtree_open() {
        let tmp = TempDir::new().unwrap();
        let open_dir = tmp.path().join("open");
        let sibling_dir = tmp.path().join("sibling");
        fs::create_dir_all(&open_dir).unwrap();
        fs::create_dir_all(&sibling_dir).unwrap();

        let file = open_dir.join("in_use.bin");
        fs::write(&file, b"data").unwrap();
        let handle = fs::File::open(&file).unwrap();

        let (open_ancestors, _) = collect_open_path_ancestors(&[tmp.path().to_path_buf()]);

        // Guard: skip if /proc doesn't expose our own FDs (hidepid=2, containers).
        if !open_ancestors.contains(&file) {
            drop(handle);
            return;
        }

        assert!(is_path_open_by_ancestor(&open_dir, &open_ancestors));
        assert!(!is_path_open_by_ancestor(&sibling_dir, &open_ancestors));
        drop(handle);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_ancestor_check_handles_nested_roots_with_child_first() {
        let tmp = TempDir::new().unwrap();
        let parent = tmp.path().join("parent");
        let child = parent.join("child");
        fs::create_dir_all(&child).unwrap();

        let file = child.join("in_use.bin");
        fs::write(&file, b"data").unwrap();
        let handle = fs::File::open(&file).unwrap();

        // Child first exercises nested-root ordering.
        let (open_ancestors, _) = collect_open_path_ancestors(&[child.clone(), parent.clone()]);

        // Guard: skip if /proc doesn't expose our own FDs (hidepid=2, containers).
        if !open_ancestors.contains(&file) {
            drop(handle);
            return;
        }

        assert!(is_path_open_by_ancestor(&child, &open_ancestors));
        assert!(is_path_open_by_ancestor(&parent, &open_ancestors));
        drop(handle);
    }

    #[test]
    fn protection_registry_updated_during_walk() {
        let tmp = TempDir::new().unwrap();
        let protected = tmp.path().join("protected_project");
        fs::create_dir_all(protected.join("subdir")).unwrap();
        protection::create_marker(&protected, None).unwrap();

        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        walker.walk().unwrap();

        // Protection registry should have the discovered marker.
        let prot = walker.protection().read();
        assert!(prot.is_protected(&protected));
        assert!(prot.is_protected(&protected.join("subdir")));
        drop(prot);
    }

    #[test]
    fn config_pattern_protection_skips_matching_dirs() {
        let tmp = TempDir::new().unwrap();
        let prod = tmp.path().join("production-app");
        let staging = tmp.path().join("staging-app");
        fs::create_dir_all(prod.join("target")).unwrap();
        fs::create_dir_all(staging.join("target")).unwrap();

        let mut config = test_config(tmp.path());
        config.excluded_paths.clear();

        let pattern = format!("{}/**/production-*", tmp.path().display());
        let protection = ProtectionRegistry::new(Some(&[pattern])).unwrap();
        let walker = DirectoryWalker::new(config, protection);
        let entries = walker.walk().unwrap();

        let paths: Vec<_> = entries.iter().map(|e| e.path.clone()).collect();
        // Staging should be found.
        assert!(paths.contains(&staging));
        // Production should be skipped by config pattern.
        assert!(!paths.iter().any(|p| p.starts_with(&prod)));
    }

    #[cfg(unix)]
    #[test]
    fn signals_detects_symlinked_markers() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let project = tmp.path().join("symlinked_signal_project");
        fs::create_dir(&project).unwrap();

        // Create a real file elsewhere
        let real_git = tmp.path().join("real_git");
        fs::write(&real_git, "gitdir: ...").unwrap();

        // Symlink .git -> real_git
        symlink(&real_git, project.join(".git")).unwrap();

        // Config with follow_symlinks = false
        let config = test_config(tmp.path());
        let walker = DirectoryWalker::new(config, ProtectionRegistry::marker_only());
        let entries = walker.walk().unwrap();

        let proj_entry = entries.iter().find(|e| e.path == project).unwrap();
        assert!(
            proj_entry.structural_signals.has_git,
            "should detect symlinked .git"
        );
    }

    #[cfg(unix)]
    #[test]
    fn swift_package_source_markers_survive_all_observers_and_require_regular_files() {
        for opaque_pruning in [false, true] {
            let temporary = TempDir::new().unwrap();
            let package = temporary.path().join("package");
            fs::create_dir(&package).unwrap();
            let manifest = package.join("Package.swift");
            fs::write(&manifest, "// package\n").unwrap();
            let mut config = test_config(temporary.path());
            config.opaque_pruning = opaque_pruning;
            let entries = DirectoryWalker::new(config, ProtectionRegistry::marker_only())
                .walk()
                .unwrap();
            let entry = entries.iter().find(|entry| entry.path == package).unwrap();
            let classification = ArtifactClassification::unknown();
            assert!(entry.structural_signals.has_package_swift);
            assert!(entry.is_source_container(&classification));
            assert_eq!(entry.source_container_markers(&classification).len(), 1);
            assert!(structural_signals_for_path(&package).has_package_swift);
            assert!(
                read_structural_signals_while(&package, || true)
                    .unwrap()
                    .has_package_swift
            );
            let metadata = fs::metadata(&package).unwrap();
            assert!(
                replay_opaque_tree_probe(&package, &metadata, false)
                    .signals
                    .has_package_swift
            );
            let mut input = CandidateInput {
                path: package.clone(),
                size_bytes: 0,
                age: Duration::from_hours(48),
                classification,
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };
            measure_directory_nomination_while(&mut input, &entry.metadata, false, || true);
            assert!(input.signals.has_package_swift);
            let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0);
            assert!(engine.score_candidate(&input, 1.0).vetoed);

            let saved = temporary.path().join("saved-manifest");
            fs::rename(&manifest, &saved).unwrap();
            for kind in ["absent", "symlink", "directory"] {
                match kind {
                    "symlink" => std::os::unix::fs::symlink(&saved, &manifest).unwrap(),
                    "directory" => fs::create_dir(&manifest).unwrap(),
                    _ => {}
                }
                assert!(
                    entry
                        .source_container_markers(&input.classification)
                        .is_empty()
                );
                let observation = engine.score_walked_source_container(entry, &input, 1.0, &[]);
                assert!(observation.score().vetoed, "{kind}");
                assert_eq!(
                    observation.score().veto_reason.as_deref(),
                    Some("contains Package.swift")
                );
                match kind {
                    "symlink" => fs::remove_file(&manifest).unwrap(),
                    "directory" => fs::remove_dir(&manifest).unwrap(),
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn source_container_boundary_requires_unchanged_markers_and_independent_clearance() {
        use crate::scanner::coverage::{CleanupWalk, WalkRejection};
        use crate::scanner::scoring::WalkScore;

        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let project = root.join("project");
        let output = project.join("output");
        fs::create_dir_all(&output).unwrap();
        let manifest = project.join("Cargo.toml");
        fs::write(&manifest, "[workspace]").unwrap();
        let walk =
            CleanupWalk::collect(test_config(&root), ProtectionRegistry::marker_only()).unwrap();
        let entry = walk
            .entries
            .iter()
            .find(|entry| entry.path == project)
            .unwrap();
        let child = walk
            .entries
            .iter()
            .find(|entry| entry.path == output)
            .unwrap();
        let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0);
        let input = CandidateInput {
            path: project.clone(),
            size_bytes: 0,
            age: Duration::from_hours(48),
            classification: ArtifactClassification::unknown(),
            signals: entry.structural_signals,
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let score =
            |input: &CandidateInput| engine.score_walked_source_container(entry, input, 0.0, &[]);
        let observe = |parent: &WalkScore| {
            let child_score = WalkScore::new(per_item_artifact(&output), child);
            walk.walk_rejections([parent, &child_score])
        };
        let parent = score(&input);
        assert!(parent.score().vetoed);
        assert_eq!(
            observe(&parent),
            [WalkRejection::Veto, WalkRejection::Admitted]
        );

        // A project-wide exclusion, open handle, or incomplete process probe
        // retains its full scope even when a manifest would explain a veto.
        let mut held = input.clone();
        held.excluded = true;
        assert_eq!(observe(&score(&held))[1], WalkRejection::Veto);
        let mut held = input.clone();
        held.is_open = true;
        assert_eq!(observe(&score(&held))[1], WalkRejection::Veto);
        let mut held = input.clone();
        held.active_references
            .mark_incomplete("process probe incomplete");
        assert_eq!(observe(&score(&held))[1], WalkRejection::Veto);

        // The marker-only observation and a second recursive veto may come
        // from different observers at exactly the same path and identity.
        let independent = WalkScore::new(engine.hard_veto(&input, "second observer"), entry);
        let child_score = WalkScore::new(per_item_artifact(&output), child);
        assert_eq!(
            walk.walk_rejections([&parent, &independent, &child_score])[2],
            WalkRejection::Veto
        );

        // A replacement at the same name cannot inherit the marker's prior
        // identity, and disappearance before or after scoring fails closed.
        fs::rename(&manifest, project.join("old-manifest")).unwrap();
        fs::write(&manifest, "[workspace]").unwrap();
        assert_eq!(observe(&parent)[1], WalkRejection::Veto);
        fs::remove_file(&manifest).unwrap();
        assert_eq!(observe(&parent)[1], WalkRejection::Veto);
        assert_eq!(observe(&score(&input))[1], WalkRejection::Veto);
    }

    #[test]
    fn build_scope_references_cover_nested_candidates_and_narrow_roots() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let cache = root.join("shared-cache");
        let child = cache.join("objects/deep");
        let idle = root.join("shared-cache-other");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir_all(&idle).unwrap();
        let platform = TestActiveRefPlatform {
            processes: vec![process(42, "go", None)],
            build_directories: vec![(42, cache)],
            ..Default::default()
        };
        for scan_root in [&root, &child] {
            let index = collect_active_reference_index(&platform, std::slice::from_ref(scan_root));
            assert!(index.is_complete());
            for path in [&child, &child.join("object.o")] {
                // These paths were not individually declared or held open.
                assert!(!index.evidence.references.contains_key(path));
                let summary = index.summary_for(path);
                assert_eq!(summary.processes.len(), 1);
                assert_eq!(summary.processes[0].pid, 42);
                assert!(summary.processes[0].build_directory);
                assert_eq!(summary.processes[0].open_file_descriptors, 0);
                assert!(summary.safe_reclaim_reason().is_some());
            }
            let identity = identity_for_path(&child, false).unwrap();
            assert!(index.summary_for_identity(identity).is_empty());
            assert_eq!(
                index.summary_for_candidate(&child, identity),
                index.summary_for(&child)
            );
            assert!(index.summary_for(&idle).is_empty());
        }
        let roots = vec![child.clone(), idle.clone()];
        let (ancestors, complete) = collect_open_path_ancestors_with_platform(&platform, &roots);
        assert!(complete);
        assert!(is_path_open_by_ancestor(&child, &ancestors));
        assert!(!is_path_open_by_ancestor(&idle, &ancestors));
    }

    fn per_item_artifact(path: &Path) -> crate::scanner::scoring::CandidacyScore {
        use crate::scanner::patterns::ArtifactClassification;

        let input = CandidateInput {
            path: path.to_path_buf(),
            size_bytes: 18,
            age: Duration::from_hours(48),
            classification: ArtifactClassification::unknown(),
            signals: StructuralSignals::default(),
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let mut score =
            ScoringEngine::from_config(&ScoringConfig::default(), 0).score_candidate(&input, 0.9);
        score.identity = Some(identity_for_path(path, false).unwrap());
        score.total_score = 0.99;
        score.vetoed = false;
        score.veto_reason = None;
        score.decision.action = DecisionAction::Delete;
        score
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn per_item_native_collector_keeps_declared_build_without_target_descriptors() {
        use crate::scanner::deletion::{DeletionConfig, DeletionExecutor, SkipReason};
        use std::os::unix::fs::symlink;
        use std::process::{Command, Stdio};

        struct Holder(std::process::Child);
        impl Drop for Holder {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        // Re-execute this exact test through our cargo alias as an idle
        // process fixture, without adding a production environment variable.
        // The parent observes real /proc metadata; the child does no cleanup.
        if std::env::args_os().next().is_some_and(|arg| {
            Path::new(&arg)
                .file_name()
                .is_some_and(|name| name == "cargo")
        }) {
            std::thread::sleep(Duration::from_secs(30));
            return;
        }

        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let cache = root.join("cache");
        let target = cache.join("objects/target");
        let idle = root.join("idle/target");
        for path in [&target, &idle] {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("artifact.o"), b"active build bytes").unwrap();
        }
        // A real, idle Linux process supplies comm/argv/environment to the
        // production /proc observer. This is not a Cargo build or a PAL mock.
        let executable = root.join("cargo");
        symlink(std::env::current_exe().unwrap(), &executable).unwrap();
        let holder = Holder(
            Command::new(&executable)
                .arg("--exact")
                .arg("scanner::walker::tests::per_item_native_collector_keeps_declared_build_without_target_descriptors")
                .arg("--test-threads=1")
                .env_clear()
                .env("CARGO_TARGET_DIR", &cache)
                .current_dir(&root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let process = PathBuf::from(format!("/proc/{}", holder.0.id()));
        // glibc posix_spawn returns once exec has installed the new image, a
        // moment before the kernel renames the task: until then comm is still
        // this test thread's name ("scanner::walker"). Wait for the rename.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while fs::read_to_string(process.join("comm")).unwrap().trim() != "cargo" {
            assert!(
                std::time::Instant::now() < deadline,
                "the fixture never became cargo"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !fs::read_link(process.join("cwd"))
                .unwrap()
                .starts_with(&target)
        );
        // The child is still starting and closes descriptors as we list
        // them: a link that vanished is not one into the target.
        for fd in fs::read_dir(process.join("fd")).unwrap() {
            let Ok(link) = fs::read_link(fd.unwrap().path()) else {
                continue;
            };
            assert!(!link.starts_with(&target));
        }

        let (paths, _) = collect_open_path_ancestors(&[target.clone(), idle.clone()]);
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        assert_eq!(
            executor.explain_preflight(&per_item_artifact(&target), Some(&paths)),
            Err(SkipReason::FileOpen)
        );
        assert_eq!(
            executor.explain_preflight(&per_item_artifact(&idle), Some(&paths)),
            Ok(())
        );
        assert_eq!(
            fs::read(target.join("artifact.o")).unwrap(),
            b"active build bytes"
        );
        // Other host processes can make the global scan incomplete. The test
        // proves retained positive scope evidence, not exhaustive host coverage.
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn per_item_build_snapshot_never_upgrades_incomplete_coverage() {
        use crate::scanner::deletion::{
            CheckedDeletion, DeletionConfig, DeletionExecutor, SkipReason,
        };

        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let target = root.join("cache/objects/target");
        let idle = root.join("idle/target");
        for path in [&target, &idle] {
            fs::create_dir_all(path).unwrap();
            fs::write(path.join("artifact.o"), b"active build bytes").unwrap();
        }
        let executor = DeletionExecutor::new(DeletionConfig::default(), None);
        for descriptor_complete in [false, true] {
            for build_complete in [false, true] {
                let (paths, complete) = checked_open_path_ancestors_with_builds(
                    &[],
                    descriptor_complete,
                    &[target.clone(), idle.clone()],
                    || (vec![(42, root.join("cache"))], build_complete),
                );
                assert_eq!(complete, descriptor_complete && build_complete);
                assert_eq!(
                    executor.explain_preflight(&per_item_artifact(&target), Some(&paths)),
                    Err(SkipReason::FileOpen)
                );
                assert_eq!(
                    executor.explain_preflight(&per_item_artifact(&idle), Some(&paths)),
                    Ok(())
                );
                if !complete {
                    assert!(matches!(
                        executor
                            .delete_candidate_checked(&per_item_artifact(&idle), None)
                            .unwrap(),
                        CheckedDeletion::Skipped(SkipReason::OpenScanIncomplete)
                    ));
                }
            }
        }
        assert_eq!(
            fs::read(idle.join("artifact.o")).unwrap(),
            b"active build bytes"
        );
        let (paths, complete) =
            checked_open_path_ancestors_with_builds(&[], true, std::slice::from_ref(&idle), || {
                (vec![], true)
            });
        assert!(complete);
        assert_eq!(
            executor.explain_preflight(&per_item_artifact(&idle), Some(&paths)),
            Ok(())
        );
    }

    #[cfg(unix)]
    #[test]
    fn cached_build_scopes_follow_the_current_configured_alias_spelling() {
        let tmp = TempDir::new().unwrap();
        let real = fs::canonicalize(tmp.path()).unwrap().join("real");
        fs::create_dir_all(real.join("cache/objects")).unwrap();
        let first_alias = tmp.path().join("first");
        let second_alias = tmp.path().join("second");
        std::os::unix::fs::symlink(&real, &first_alias).unwrap();
        std::os::unix::fs::symlink(&real, &second_alias).unwrap();
        let object = real.join("cache/objects/live.o");
        fs::write(&object, b"active").unwrap();
        fs::create_dir(real.join("idle")).unwrap();
        let platform = TestActiveRefPlatform {
            processes: vec![process(42, "rustc", None), process(43, "cargo", None)],
            build_directories: vec![(42, real.join("cache")), (43, real.join("cache"))],
            open_files: vec![crate::platform::types::OpenFile {
                pid: 42,
                path: object,
                fd: Some(7),
                kind: crate::platform::types::OpenFileKind::Regular,
                mode: crate::platform::types::OpenFileMode::Read,
            }],
            ..Default::default()
        };
        for root in [&first_alias, &second_alias, &first_alias] {
            let index = collect_active_reference_index_cached(
                &platform,
                std::slice::from_ref(root),
                Duration::from_secs(30),
            );
            assert!(!index.summary_for(&root.join("cache/objects")).is_empty());
            assert!(index.summary_for(&root.join("idle")).is_empty());
            for spelling in [root, &real] {
                let candidate = spelling.join("cache/objects");
                let identity = identity_for_path(&candidate, false).unwrap();
                let summary = index.summary_for_candidate(&candidate, identity);
                assert_eq!(summary.processes.len(), 2);
                assert!(summary.processes.iter().all(|p| p.build_directory));
                assert_eq!(summary.processes[0].pid, 42);
                assert_eq!(summary.processes[0].open_file_descriptors, 1);
                assert_eq!(summary.processes[1].pid, 43);
                assert_eq!(summary.processes[1].open_file_descriptors, 0);
                let idle = spelling.join("idle");
                let identity = identity_for_path(&idle, false).unwrap();
                assert!(index.summary_for_candidate(&idle, identity).is_empty());
            }
        }
    }

    #[test]
    fn executor_refuses_nested_live_cache_files_and_directories_in_both_modes() {
        use crate::scanner::deletion::{DeletionConfig, DeletionExecutor, DeletionMode};
        use crate::scanner::patterns::ArtifactClassification;

        for mode in [DeletionMode::Unlink, DeletionMode::Quarantine] {
            for directory in [false, true] {
                let tmp = tempfile::tempdir_in("/tmp").unwrap();
                let root = fs::canonicalize(tmp.path()).unwrap();
                let cache = root.join("cache");
                let candidate = cache.join("objects/target");
                fs::create_dir_all(candidate.parent().unwrap()).unwrap();
                let payload = if directory {
                    fs::create_dir(&candidate).unwrap();
                    candidate.join("artifact.o")
                } else {
                    candidate.clone()
                };
                fs::write(&payload, b"active build bytes").unwrap();
                let input = CandidateInput {
                    path: candidate.clone(),
                    size_bytes: 18,
                    age: Duration::from_hours(48),
                    classification: ArtifactClassification::unknown(),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                };
                // A queued/public score is deliberately optimistic. The live
                // executor must refuse independently of score-time evidence.
                let mut score = ScoringEngine::from_config(&ScoringConfig::default(), 0)
                    .score_candidate(&input, 0.9);
                score.identity = Some(identity_for_path(&candidate, false).unwrap());
                score.total_score = 0.99;
                score.vetoed = false;
                score.veto_reason = None;
                score.decision.action = DecisionAction::Delete;
                let platform = TestActiveRefPlatform {
                    build_directories: vec![(42, cache)],
                    ..Default::default()
                };
                let executor = DeletionExecutor::new(
                    DeletionConfig {
                        mode,
                        require_identity: true,
                        quarantine_roots: vec![root.clone()],
                        ..DeletionConfig::default()
                    },
                    None,
                )
                .with_platform(Arc::new(platform));
                let plan = executor.plan(vec![score]);
                assert_eq!(plan.estimated_items, 1);
                let report = executor.execute(&plan, None);
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_failed, 0);
                assert_eq!(report.items_skipped, 1);
                assert_eq!(report.skipped_by_reason.get("file_open"), Some(&1));
                assert_eq!(report.bytes_freed, 0);
                assert_eq!(report.bytes_quarantined, 0);
                assert_eq!(fs::read(payload).unwrap(), b"active build bytes");
                assert!(
                    !crate::scanner::quarantine::QuarantineStore::under(&root)
                        .root()
                        .exists()
                );
            }
        }
    }
}
