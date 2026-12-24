//! Recoverable Linux event coverage with a bounded monitor-thread drain.
//!
//! inotify is not recursive. A created/moved directory can already contain
//! descendants by the time its event is read. Install its immediate watch,
//! revoke coverage, and let the source's timed replan discover the whole tree.
//! Lost or renamed watches are retired instead of consuming the budget forever.
//! Descriptor and path indexes keep registration logarithmic and restrict
//! subtree retirement to affected watches, not the entire recursive watch set.
//! Revocation is immediate; physical watch retirement shares the event drain's
//! work and time budget rather than issuing thousands of removals in one event.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use inotify::{EventMask, WatchDescriptor, WatchMask};

use super::watch_planner::RootBinding;
use super::watch_rebuild::{RootAudit, RootAuditOutcome};
use super::{
    DirtyRootTracker, EventInvalidation, EventRateTracker, EventSourceConfig, FsEvent, FsEventKind,
    OverflowBackoff, OverflowDecision,
};

const EVENT_BUFFER_BYTES: usize = 64 * 1024;
const MAX_EVENTS_PER_DRAIN: usize = 4096;
const MAX_DIRTY_PATHS_PER_DRAIN: usize = 512;
const DRAIN_TIME: Duration = Duration::from_millis(50);
/// Cooperative installation limit, not a timeout on one blocked kernel call.
/// The caller falls back to reconciliation instead of publishing a partial set.
pub(super) const INSTALL_TIME_BUDGET: Duration = Duration::from_secs(5);
const ROOT_AUDIT_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
struct DrainBudget {
    // Events and retirement steps consume the same bounded work allowance.
    events: usize,
    dirty_paths: usize,
    time: Duration,
}

impl Default for DrainBudget {
    fn default() -> Self {
        Self {
            events: MAX_EVENTS_PER_DRAIN,
            dirty_paths: MAX_DIRTY_PATHS_PER_DRAIN,
            time: DRAIN_TIME,
        }
    }
}

#[derive(Debug)]
pub(super) struct LinuxInotifyBackend {
    inotify: inotify::Inotify,
    watch_paths: BTreeMap<WatchDescriptor, PathBuf>,
    // Reverse index: startup must not search every prior watch for each path,
    // and a topology event must not scan unrelated projects' watches.
    path_watches: BTreeMap<PathBuf, WatchDescriptor>,
    // Coalesced revoked prefixes. Their physical watches still count against
    // max_watches until a bounded retirement step releases them. No pathname
    // under these prefixes is live event evidence in the meantime.
    retiring_roots: BTreeSet<PathBuf>,
    // Bounded ring of leaf watch descriptors retired immediately on
    // `DELETE | ISDIR` so a paired kernel `DELETE_SELF` queued in the same
    // batch does not look like an event for an unknown watch.
    retired_leaf_watches: VecDeque<WatchDescriptor>,
    // Preserve alternation across calls, including a deadline that permits
    // only one work unit. Restarting every drain with cleanup starves events.
    retirement_turn: bool,
    buffer: Vec<u8>,
    // At most one kernel-read batch. A budget stop preserves the unprocessed
    // suffix; it must not be thrown away when the monitor gets its turn back.
    pending_events: VecDeque<LinuxInotifyEvent>,
    max_watches: usize,
    repair_required: bool,
    root_bindings: Vec<RootBinding>,
    roots_checked_at: Instant,
    root_audit: Option<RootAudit>,
    roots_revoked: bool,
}

#[derive(Debug)]
struct LinuxInotifyEvent {
    watch: WatchDescriptor,
    mask: EventMask,
    name: Option<PathBuf>,
}

impl LinuxInotifyBackend {
    #[cfg(test)]
    pub(super) fn start(paths: &[PathBuf], max_watches: usize) -> io::Result<Self> {
        let started = Instant::now();
        Self::start_with_check(paths, max_watches, || {
            if started.elapsed() >= INSTALL_TIME_BUDGET {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "recursive inotify installation deadline exceeded",
                ))
            } else {
                Ok(())
            }
        })
    }

    /// Install a complete plan, checking cancellation/deadline before and
    /// after every registration. Checking after the last syscall matters:
    /// a stale or timed-out final watch must not certify successful coverage.
    /// An error drops this private instance and all its partial watches.
    pub(super) fn start_with_check(
        paths: &[PathBuf],
        max_watches: usize,
        mut check: impl FnMut() -> io::Result<()>,
    ) -> io::Result<Self> {
        check()?;
        // Inotify::init uses IN_NONBLOCK and IN_CLOEXEC. Never use the crate's
        // blocking read API from the daemon's monitoring thread.
        let mut backend = Self {
            inotify: inotify::Inotify::init()?,
            watch_paths: BTreeMap::new(),
            path_watches: BTreeMap::new(),
            retiring_roots: BTreeSet::new(),
            retired_leaf_watches: VecDeque::new(),
            retirement_turn: true,
            buffer: vec![0; EVENT_BUFFER_BYTES],
            pending_events: VecDeque::new(),
            max_watches,
            repair_required: false,
            root_bindings: Vec::new(),
            roots_checked_at: Instant::now(),
            root_audit: None,
            roots_revoked: false,
        };
        for path in paths {
            check()?;
            backend.add_watch(path)?;
            check()?;
        }
        Ok(backend)
    }

    /// Called only during synchronous startup or on the rebuild worker. The
    /// live drain renews these observations with a bounded background audit.
    pub(super) fn bind_roots(
        mut self,
        bindings: Vec<RootBinding>,
        now: Instant,
    ) -> io::Result<Self> {
        let started = Instant::now();
        for binding in &bindings {
            if started.elapsed() >= INSTALL_TIME_BUDGET {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "root binding deadline exceeded",
                ));
            }
            binding.unchanged()?;
        }
        if started.elapsed() >= INSTALL_TIME_BUDGET {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "root binding deadline exceeded",
            ));
        }
        self.root_bindings = bindings;
        self.roots_checked_at = now;
        Ok(self)
    }

    fn audit_roots(
        &mut self,
        config: &EventSourceConfig,
        now: Instant,
    ) -> Option<EventInvalidation> {
        if self.roots_revoked {
            // The old inode can continue generating events after its alias
            // moves. None of those events describe the new configured root.
            return Some(EventInvalidation::empty());
        }
        if let Some(audit) = &self.root_audit {
            if let Some(result) = audit.poll(now) {
                let admitted_at = audit.admitted_at;
                self.root_audit = None;
                match result {
                    Ok(RootAuditOutcome::Unchanged) => self.roots_checked_at = admitted_at,
                    Ok(RootAuditOutcome::AbsentRootChanged) => {
                        return Some(self.revoke_roots(config, "event root coverage changed"));
                    }
                    Err(error) => return Some(self.revoke_roots(config, &error.to_string())),
                }
            }
        } else if !self.root_bindings.is_empty()
            && now.saturating_duration_since(self.roots_checked_at) >= ROOT_AUDIT_INTERVAL
        {
            match RootAudit::start(&self.root_bindings, &BTreeSet::new(), now) {
                Ok(audit) => self.root_audit = Some(audit),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        && now.saturating_duration_since(self.roots_checked_at)
                            < ROOT_AUDIT_INTERVAL * 2 => {}
                Err(error) => return Some(self.revoke_roots(config, &error.to_string())),
            }
        }
        None
    }

    fn revoke_roots(&mut self, config: &EventSourceConfig, reason: &str) -> EventInvalidation {
        self.revoke_root_bindings();
        let mut invalidation = EventInvalidation::empty();
        invalidation.mark_all_roots(
            config.root_paths(),
            format!("recursive inotify root binding unavailable: {reason}"),
            true,
        );
        invalidation
    }

    pub(super) fn revoke_root_bindings(&mut self) {
        self.roots_revoked = true;
        self.require_repair();
    }

    pub(super) fn bindings_match(&self, bindings: &[RootBinding]) -> bool {
        self.root_bindings == bindings
    }

    pub(super) fn watched_dirs(&self) -> impl Iterator<Item = &Path> {
        self.watch_paths
            .values()
            .filter(move |path| !self.path_is_retiring(path))
            .map(PathBuf::as_path)
    }

    pub(super) fn needs_repair(&self) -> bool {
        self.repair_required
    }

    pub(super) fn require_repair(&mut self) {
        self.repair_required = true;
    }

    pub(super) fn drain(
        &mut self,
        tracker: &DirtyRootTracker,
        config: &EventSourceConfig,
        rates: &mut EventRateTracker,
        backoff: &mut OverflowBackoff,
        now: Instant,
    ) -> EventInvalidation {
        self.drain_with_budget(
            tracker,
            config,
            rates,
            backoff,
            now,
            DrainBudget::default(),
            Instant::now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_with_budget(
        &mut self,
        tracker: &DirtyRootTracker,
        config: &EventSourceConfig,
        rates: &mut EventRateTracker,
        backoff: &mut OverflowBackoff,
        now: Instant,
        budget: DrainBudget,
        mut clock: impl FnMut() -> Instant,
    ) -> EventInvalidation {
        if let Some(invalidation) = self.audit_roots(config, now) {
            return invalidation;
        }
        let started = clock();
        let mut handled = 0;
        let mut collapsed = false;
        let mut invalidation = EventInvalidation::empty();
        loop {
            if handled >= budget.events || clock().saturating_duration_since(started) >= budget.time
            {
                self.require_repair();
                invalidation.mark_all_roots(
                    config.root_paths(),
                    "recursive inotify drain budget exhausted",
                    true,
                );
                break;
            }
            // Alternate cleanup with incoming events. Neither a large removed
            // tree nor a continuous event stream may starve the other. The
            // deadline above covers every removal, not just the next event.
            if self.retirement_turn && !self.retiring_roots.is_empty() {
                self.retire_one(rates);
                handled += 1;
                self.retirement_turn = false;
                continue;
            }
            self.retirement_turn = true;
            if self.pending_events.is_empty() {
                match self.read_event_batch() {
                    Ok(()) if self.pending_events.is_empty() => {
                        if self.retiring_roots.is_empty() {
                            break;
                        }
                        continue;
                    }
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if self.retiring_roots.is_empty() {
                            break;
                        }
                        continue;
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        self.require_repair();
                        invalidation.mark_all_roots(
                            config.root_paths(),
                            format!("recursive inotify read failed: {error}"),
                            true,
                        );
                        break;
                    }
                }
                // The read itself belongs to the budget. Retain its batch if
                // descheduling or kernel work consumed the remaining time.
                if clock().saturating_duration_since(started) >= budget.time {
                    self.require_repair();
                    invalidation.mark_all_roots(
                        config.root_paths(),
                        "recursive inotify drain budget exhausted",
                        true,
                    );
                    break;
                }
            }
            let Some(event) = self.pending_events.pop_front() else {
                break;
            };
            handled += 1;
            let mut next = self.handle_event(tracker, config, rates, backoff, now, &event);
            if collapsed {
                next.dirty_paths.clear();
                next.dirty_roots.clear();
                next.discovery_roots.clear();
            }
            invalidation.merge(next);
            if !collapsed && invalidation.dirty_paths.len() > budget.dirty_paths {
                // Drop only precision, never coverage. Bounded invalidation
                // memory also bounds the subsequent project-root mapping work.
                invalidation.dirty_paths.clear();
                invalidation.dirty_roots.clear();
                invalidation.discovery_roots.clear();
                invalidation.mark_all_roots(
                    config.root_paths(),
                    "recursive inotify dirty-path budget exceeded",
                    true,
                );
                collapsed = true;
            }
        }
        invalidation
    }

    fn read_event_batch(&mut self) -> io::Result<()> {
        let events = self.inotify.read_events(&mut self.buffer)?;
        self.pending_events
            .extend(events.map(|event| LinuxInotifyEvent {
                watch: event.wd,
                mask: event.mask,
                name: event.name.map(PathBuf::from),
            }));
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn handle_event(
        &mut self,
        tracker: &DirtyRootTracker,
        config: &EventSourceConfig,
        rates: &mut EventRateTracker,
        backoff: &mut OverflowBackoff,
        now: Instant,
        event: &LinuxInotifyEvent,
    ) -> EventInvalidation {
        if event.mask.contains(EventMask::Q_OVERFLOW) {
            // Lost CREATE/RENAME/IGNORED events can invalidate the watch tree
            // itself, not merely the candidate index.
            self.require_repair();
            return match backoff.record(now) {
                OverflowDecision::Reconcile { .. } => tracker.apply_event(FsEvent {
                    kind: FsEventKind::Overflow,
                    path: None,
                }),
                OverflowDecision::Coalesced { .. } => EventInvalidation::deferred_overflow(),
            };
        }

        let Some(base) = self.watch_paths.get(&event.watch).cloned() else {
            // Explicit removals enqueue IGNORED after we retire their mapping.
            // Never attach such a stale event to a newly named directory.
            if event.mask.contains(EventMask::IGNORED) {
                self.retired_leaf_watches.retain(|w| w != &event.watch);
                return EventInvalidation::empty();
            }
            // Linux queues `(wd_child, DELETE_SELF)` alongside `(wd_parent,
            // DELETE | ISDIR)`. If the parent event already retired this leaf
            // watch and dirtied its path, absorb the paired `DELETE_SELF`
            // cleanly without triggering a full watch rebuild.
            if event.mask.contains(EventMask::DELETE_SELF)
                && !event
                    .mask
                    .intersects(EventMask::MOVE_SELF | EventMask::UNMOUNT)
                && self.retired_leaf_watches.iter().any(|w| w == &event.watch)
            {
                return EventInvalidation::empty();
            }
            self.require_repair();
            let mut invalidation = EventInvalidation::empty();
            invalidation.mark_all_roots(
                config.root_paths(),
                "recursive inotify event has no live watch",
                true,
            );
            return invalidation;
        };
        if self.path_is_retiring(&base) {
            if event.mask.contains(EventMask::IGNORED) {
                // The kernel already released this watch. Retire its metadata
                // as this event's bounded work unit, without another syscall.
                self.watch_paths.remove(&event.watch);
                self.path_watches.remove(&base);
                rates.rates.remove(&base);
                return EventInvalidation::empty();
            }
            // A queued event must not revive a moved subtree's old path, grow
            // its rate history, or install watches below that obsolete name.
            return self.apply_path_event(tracker, config, FsEventKind::PermissionLost, &base);
        }
        rates.record(&base, now);
        let path = event
            .name
            .as_ref()
            .map_or_else(|| base.clone(), |name| base.join(name));
        if event.mask.contains(EventMask::DELETE_SELF)
            && !event
                .mask
                .intersects(EventMask::MOVE_SELF | EventMask::UNMOUNT)
            && !self.is_watched_root(&base, config)
            && !has_watched_descendant(&self.path_watches, &base)
        {
            // On Linux, rmdir only removes an empty directory and the kernel
            // immediately detaches its watch (`DELETE_SELF` + `IGNORED`). Drop
            // our mapping now so the paired `IGNORED` is absorbed cleanly and
            // only `&base` is invalidated, avoiding a 30s rebuild storm.
            self.watch_paths.remove(&event.watch);
            self.path_watches.remove(&base);
            rates.rates.remove(&base);
            return self.apply_path_event(tracker, config, FsEventKind::Remove, &base);
        }
        if event.mask.intersects(
            EventMask::IGNORED | EventMask::UNMOUNT | EventMask::DELETE_SELF | EventMask::MOVE_SELF,
        ) {
            // Every descendant's stored pathname also became untrustworthy.
            self.forget_subtree(&base, rates);
            self.require_repair();
            return self.apply_path_event(tracker, config, FsEventKind::PermissionLost, &base);
        }

        let mut invalidation =
            self.apply_path_event(tracker, config, event_kind(event.mask), &path);
        if event.mask.contains(EventMask::ISDIR)
            && event.mask.intersects(
                EventMask::CREATE | EventMask::MOVED_TO | EventMask::DELETE | EventMask::MOVED_FROM,
            )
        {
            if event.mask.contains(EventMask::MOVED_FROM) {
                // Moving a watched subtree out can relocate or rename nested
                // entries before a paired MOVED_TO arrives.
                self.require_repair();
                invalidation.generation_bump = true;
                invalidation
                    .reasons
                    .insert("recursive inotify directory topology changed".to_string());
                self.forget_subtree(&path, rates);
            } else if event.mask.contains(EventMask::DELETE) {
                if self.is_watched_root(&path, config)
                    || has_watched_descendant(&self.path_watches, &path)
                {
                    // Unexpected watched root or non-leaf delete: fall back to
                    // conservative subtree retirement and full repair.
                    self.require_repair();
                    invalidation.generation_bump = true;
                    invalidation
                        .reasons
                        .insert("recursive inotify directory topology changed".to_string());
                    self.forget_subtree(&path, rates);
                } else {
                    // On Linux, rmdir only removes an empty directory. Retire
                    // any single leaf watch immediately (recording its wd so a
                    // queued kernel `DELETE_SELF` is absorbed) without forcing
                    // a 30s rebuild or blocking immediate `mkdir` reuse.
                    self.retire_leaf_watch(&path, rates);
                }
            }
            if event
                .mask
                .intersects(EventMask::CREATE | EventMask::MOVED_TO)
            {
                // The directory might already contain nested directories (e.g.
                // `mkdir -p` or `mv`). Check quickly without recursing: an empty
                // (or file-only) newly created directory gets full recursive
                // coverage from `add_watch` alone, avoiding global generation
                // wipes and 30-second watch-rebuild storms on routine `mkdir`.
                if self.watch_paths.len() >= self.max_watches {
                    // Already at the configured watch budget: mark `&path` as a
                    // dirty frontier subtree and revoke replay (`generation_bump`)
                    // because `&path`'s descendants are unwatched, while letting
                    // the periodic replan rebalance watches by event rate instead
                    // of thrashing all watches every 30 seconds.
                    invalidation.generation_bump = true;
                    invalidation.merge(self.apply_path_event(
                        tracker,
                        config,
                        FsEventKind::WatchBudgetExceeded,
                        &path,
                    ));
                } else {
                    match self.add_watch(&path) {
                        Ok(()) => {
                            if event.mask.contains(EventMask::MOVED_TO)
                                || dir_may_have_unwatched_subdirs(&path)
                            {
                                self.require_repair();
                                invalidation.generation_bump = true;
                                invalidation.reasons.insert(
                                    "recursive inotify directory topology changed".to_string(),
                                );
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            // Short-lived temp directory disappeared before we
                            // could attach a watch. `apply_path_event` already
                            // marked `&path` dirty; no coverage gap remains.
                        }
                        Err(error) => {
                            self.require_repair();
                            invalidation.generation_bump = true;
                            invalidation.merge(self.apply_path_event(
                                tracker,
                                config,
                                FsEventKind::PermissionLost,
                                &path,
                            ));
                            invalidation
                                .reasons
                                .insert(format!("recursive inotify add-watch failed: {error}"));
                        }
                    }
                }
            }
        }
        invalidation
    }

    fn apply_path_event(
        &self,
        tracker: &DirtyRootTracker,
        config: &EventSourceConfig,
        kind: FsEventKind,
        path: &Path,
    ) -> EventInvalidation {
        if self.root_bindings.is_empty() || kind == FsEventKind::PermissionLost {
            return tracker.apply_event(FsEvent {
                kind,
                path: Some(path.to_path_buf()),
            });
        }
        let mut invalidation = EventInvalidation::empty();
        let mut translated = 0;
        // Alias fanout belongs to the event budget too. Collapse to root
        // reconciliation before one event can allocate an unbounded path set.
        if self.root_bindings.len() <= MAX_EVENTS_PER_DRAIN {
            for binding in &self.root_bindings {
                if let Some(configured) = binding.translate(path) {
                    if translated == MAX_DIRTY_PATHS_PER_DRAIN {
                        break;
                    }
                    invalidation.merge(tracker.apply_event(FsEvent {
                        kind,
                        path: Some(configured),
                    }));
                    translated += 1;
                }
            }
            if translated > 0 && translated < MAX_DIRTY_PATHS_PER_DRAIN {
                return invalidation;
            }
        }
        invalidation.dirty_paths.clear();
        invalidation.mark_all_roots(
            config.root_paths(),
            "recursive inotify event alias mapping requires root reconciliation",
            true,
        );
        invalidation
    }

    fn is_watched_root(&self, path: &Path, config: &EventSourceConfig) -> bool {
        config.root_paths().iter().any(|root| root == path)
            || self
                .root_bindings
                .iter()
                .any(|binding| binding.canonical == path || binding.configured == path)
    }

    fn retire_leaf_watch(&mut self, path: &Path, rates: &mut EventRateTracker) {
        const MAX_RETIRED_LEAF_WATCHES: usize = 256;
        rates.rates.remove(path);
        if let Some(watch) = self.path_watches.remove(path) {
            self.watch_paths.remove(&watch);
            let _ = self.inotify.watches().remove(watch.clone());
            if !self.retired_leaf_watches.iter().any(|w| w == &watch) {
                if self.retired_leaf_watches.len() >= MAX_RETIRED_LEAF_WATCHES {
                    self.retired_leaf_watches.pop_front();
                }
                self.retired_leaf_watches.push_back(watch);
            }
        }
    }

    fn path_is_retiring(&self, path: &Path) -> bool {
        // Quiet steady state must not walk every path's ancestors merely to
        // discover there is no retirement work at all.
        !self.retiring_roots.is_empty()
            && path
                .ancestors()
                .any(|ancestor| self.retiring_roots.contains(ancestor))
    }

    fn retire_subtree(&mut self, path: &Path, rates: &EventRateTracker) -> bool {
        if self.path_is_retiring(path) {
            return false;
        }
        // Admit only prefixes with retained state. Unwatched directory churn
        // cannot grow a queue of empty retirement jobs without bound.
        if first_subtree_path(&self.path_watches, path).is_none()
            && first_subtree_path(&rates.rates, path).is_none()
        {
            return false;
        }
        // A parent revocation subsumes previously queued descendants. No
        // physical watch or rate-history walk takes place in this event.
        drop(remove_subtree_entries(&mut self.retiring_roots, path));
        self.retiring_roots.insert(path.to_path_buf());
        true
    }

    fn forget_subtree(&mut self, path: &Path, rates: &EventRateTracker) {
        if self.retire_subtree(path, rates) {
            self.require_repair();
        }
    }

    fn retire_one(&mut self, rates: &mut EventRateTracker) {
        let Some(root) = self.retiring_roots.first().cloned() else {
            return;
        };
        if let Some(path) = first_subtree_path(&self.path_watches, &root) {
            if let Some(watch) = self.path_watches.remove(&path) {
                self.watch_paths.remove(&watch);
                rates.rates.remove(&path);
                // IGNORED/UNMOUNT may have removed the watch already. Failure
                // cannot restore pathname authority; repair replaces the fd.
                let _ = self.inotify.watches().remove(watch);
            }
        } else if let Some(path) = first_subtree_path(&rates.rates, &root) {
            // Historical rate entries need not have a current watch. Their
            // cleanup is incremental too, under the same work/time budget.
            rates.rates.remove(&path);
        } else {
            self.retiring_roots.remove(&root);
        }
    }

    fn add_watch(&mut self, path: &Path) -> io::Result<()> {
        if self.path_is_retiring(path) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "recursive inotify subtree is awaiting bounded retirement",
            ));
        }
        if self.path_watches.contains_key(path) {
            return Ok(());
        }
        // Includes revoked watches not yet physically retired. Delayed cleanup
        // must not turn max_watches into an advisory rather than a hard limit.
        if self.watch_paths.len() >= self.max_watches {
            return Err(io::Error::other("recursive inotify watch budget exhausted"));
        }
        let watch = self.inotify.watches().add(path, watch_mask())?;
        if self
            .watch_paths
            .get(&watch)
            .is_some_and(|previous| previous != path)
        {
            // inotify watches inodes, so two aliases may yield the same watch.
            // A single-path map cannot promise coverage of both spellings.
            self.require_repair();
            return Err(io::Error::other(
                "recursive inotify watch aliases an existing directory",
            ));
        }
        self.retired_leaf_watches.retain(|w| w != &watch);
        self.path_watches.insert(path.to_path_buf(), watch.clone());
        self.watch_paths.insert(watch, path.to_path_buf());
        Ok(())
    }
}

fn has_watched_descendant<T>(entries: &BTreeMap<PathBuf, T>, root: &Path) -> bool {
    entries
        .range::<Path, _>((std::ops::Bound::Excluded(root), std::ops::Bound::Unbounded))
        .next()
        .is_some_and(|(path, _)| path.starts_with(root))
}

fn first_subtree_path<T>(entries: &BTreeMap<PathBuf, T>, root: &Path) -> Option<PathBuf> {
    entries
        .range(root.to_path_buf()..)
        .next()
        .filter(|(path, _)| path.starts_with(root))
        .map(|(path, _)| path.clone())
}

// Path ordering compares components, so a subtree occupies one contiguous
// ordered range. `starts_with` is component-aware: /cache/a-other is not a
// descendant of /cache/a. Only matching keys are cloned, even if the root
// itself has no entry. No canonicalization, filesystem I/O, or UTF-8 conversion.
fn remove_subtree_entries(entries: &mut BTreeSet<PathBuf>, root: &Path) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    while let Some(path) = entries
        .range(root.to_path_buf()..)
        .next()
        .filter(|path| path.starts_with(root))
        .cloned()
    {
        if let Some(entry) = entries.take(&path) {
            removed.push(entry);
        }
    }
    removed
}

fn watch_mask() -> WatchMask {
    WatchMask::ATTRIB
        | WatchMask::CLOSE_WRITE
        | WatchMask::CREATE
        | WatchMask::DELETE
        | WatchMask::DELETE_SELF
        | WatchMask::DONT_FOLLOW
        | WatchMask::EXCL_UNLINK
        | WatchMask::MODIFY
        | WatchMask::MOVE
        | WatchMask::MOVE_SELF
        | WatchMask::ONLYDIR
}

/// Bounded single-directory peek after `add_watch(&path)` on `CREATE | ISDIR`.
///
/// Returns `false` only when `read_dir` reaches EOF cleanly within the entry
/// cap and observes zero subdirectories (a normal `mkdir` or file-only dir,
/// which `add_watch(&path)` already covers completely) or when the directory
/// has already disappeared (`NotFound`). Any subdirectory, permission error, or
/// wide listing returns `true` so the caller conservatively triggers repair and
/// index revocation.
fn dir_may_have_unwatched_subdirs(path: &Path) -> bool {
    const MAX_PEEK_ENTRIES: usize = 64;
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    for (seen, entry) in entries.enumerate() {
        if seen >= MAX_PEEK_ENTRIES {
            return true;
        }
        let Ok(entry) = entry else {
            return true;
        };
        let Ok(file_type) = entry.file_type() else {
            return true;
        };
        if file_type.is_dir() {
            return true;
        }
    }
    false
}

fn event_kind(mask: EventMask) -> FsEventKind {
    if mask.intersects(EventMask::DELETE | EventMask::DELETE_SELF) {
        FsEventKind::Remove
    } else if mask.intersects(EventMask::MOVED_FROM | EventMask::MOVED_TO | EventMask::MOVE_SELF) {
        FsEventKind::Rename
    } else if mask.contains(EventMask::CREATE) {
        FsEventKind::Create
    } else {
        FsEventKind::Modify
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::ScannerConfig;
    use crate::scanner::events::{
        EventBackendKind, ScannerEventSource, WATCH_REPAIR_INTERVAL, WATCH_REPLAN_INTERVAL,
    };
    use crate::scanner::index::{
        CandidateIndexRecord, CandidateSafetyState, IndexedEntryKind, IndexedIdentity,
        IndexedPruneDecision, ScannerCandidateIndex, ScannerIndexContext,
    };
    use crate::scanner::patterns::StructuralSignals;
    use std::fs;

    fn fixture() -> (tempfile::TempDir, EventSourceConfig) {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap().join("root");
        fs::create_dir(&root).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            &[root],
            &ScannerConfig {
                event_watch_budget: 16,
                ..ScannerConfig::default()
            },
        );
        (temp, config)
    }

    #[test]
    fn configured_root_aliases_share_watches_and_receive_real_events() {
        let _serial = super::super::watch_rebuild::test_serial();
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let physical = base.join("physical");
        let first = base.join("first");
        let second = base.join("second");
        fs::create_dir_all(physical.join("project/build")).unwrap();
        std::os::unix::fs::symlink(&physical, &first).unwrap();
        std::os::unix::fs::symlink(&physical, &second).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            &[first.clone(), second.clone(), physical.clone()],
            &ScannerConfig {
                event_watch_budget: 3,
                ..ScannerConfig::default()
            },
        );
        let now = Instant::now();
        let mut source = ScannerEventSource::start_at(config, now);
        super::super::watch_rebuild::finish_rebuild(&mut source, now);
        assert!(source.capability().complete, "{:?}", source.capability());
        assert_eq!(source.capability().watched_dirs, 3);
        source.drain_at(now);

        fs::write(
            physical.join("project/build/object.o"),
            b"new compiler output",
        )
        .unwrap();
        let mut changes = EventInvalidation::empty();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !changes
            .dirty_paths()
            .contains(&first.join("project/build/object.o"))
        {
            assert!(
                Instant::now() < deadline,
                "no aliased inotify event: {changes:?}"
            );
            changes.merge(source.drain_at(now));
            std::thread::yield_now();
        }
        for root in [first, second, physical] {
            assert!(
                changes
                    .dirty_paths()
                    .contains(&root.join("project/build/object.o"))
            );
            assert!(changes.dirty_roots().contains(&root.join("project")));
        }
        assert!(!changes.requires_index_generation_bump());
    }

    #[test]
    fn root_alias_replacement_revokes_old_events_and_rebuilds_the_new_target() {
        let _serial = super::super::watch_rebuild::test_serial();
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let old = base.join("old");
        let new = base.join("new");
        let alias = base.join("alias");
        for root in [&old, &new] {
            fs::create_dir_all(root.join("project/build")).unwrap();
        }
        std::os::unix::fs::symlink(&old, &alias).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            std::slice::from_ref(&alias),
            &ScannerConfig::default(),
        );
        let now = Instant::now();
        let mut source = ScannerEventSource::start_at(config, now);
        super::super::watch_rebuild::finish_rebuild(&mut source, now);
        assert!(source.capability().complete);
        source.drain_at(now);
        fs::rename(&alias, base.join("previous-alias")).unwrap();
        std::os::unix::fs::symlink(&new, &alias).unwrap();
        let audit_at = now + ROOT_AUDIT_INTERVAL;
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut invalidated = EventInvalidation::empty();
        while !invalidated.requires_index_generation_bump() {
            assert!(Instant::now() < deadline, "alias binding was not revoked");
            invalidated.merge(source.drain_at(audit_at));
            std::thread::yield_now();
        }
        assert!(invalidated.dirty_roots().contains(&alias));
        assert!(!source.capability().complete);
        fs::write(old.join("project/build/obsolete.o"), b"old target").unwrap();
        let super::super::EventSourceBackend::RecursiveInotify(backend) = &mut source.backend
        else {
            panic!("revoked physical watches remain until replacement");
        };
        let old_event = backend.drain(
            &source.tracker,
            &source.config,
            &mut source.rates,
            &mut source.backoff,
            audit_at,
        );
        assert!(
            !old_event
                .dirty_paths()
                .contains(&alias.join("project/build/obsolete.o"))
        );
        let repaired = super::super::watch_rebuild::finish_rebuild(&mut source, audit_at);
        assert!(repaired.requires_index_generation_bump());
        assert!(source.capability().complete, "{:?}", source.capability());
        fs::write(new.join("project/build/current.o"), b"new target").unwrap();
        assert!(
            source
                .drain_at(audit_at)
                .dirty_paths()
                .contains(&alias.join("project/build/current.o"))
        );
    }

    #[test]
    fn event_alias_fanout_collapses_before_path_memory_can_explode() {
        let (_temp, original) = fixture();
        let plan = super::super::EventSourcePlan::for_config(&original);
        let bindings: Vec<_> = (0..1024)
            .map(|index| {
                let mut binding = plan.root_bindings[0].clone();
                binding.configured = PathBuf::from(format!("/configured/root-{index}"));
                binding
            })
            .collect();
        let roots: Vec<_> = bindings
            .iter()
            .map(|binding| binding.configured.clone())
            .collect();
        let config = EventSourceConfig::from_scanner_config(&roots, &ScannerConfig::default());
        let mut backend = LinuxInotifyBackend::start(&plan.watched_dirs, 1).unwrap();
        backend.root_bindings = bindings;
        let invalidation = backend.apply_path_event(
            &DirtyRootTracker::new(&roots),
            &config,
            FsEventKind::Modify,
            &original.root_paths()[0].join("object.o"),
        );
        assert!(invalidation.dirty_paths().is_empty());
        assert_eq!(invalidation.dirty_roots().len(), roots.len());
        assert!(invalidation.requires_index_generation_bump());
    }

    fn event(
        backend: &LinuxInotifyBackend,
        base: &Path,
        mask: EventMask,
        name: Option<&str>,
    ) -> LinuxInotifyEvent {
        LinuxInotifyEvent {
            watch: backend
                .watch_paths
                .iter()
                .find(|(_, path)| path.as_path() == base)
                .unwrap()
                .0
                .clone(),
            mask,
            name: name.map(PathBuf::from),
        }
    }

    fn handle(
        backend: &mut LinuxInotifyBackend,
        config: &EventSourceConfig,
        event: &LinuxInotifyEvent,
    ) -> EventInvalidation {
        backend.handle_event(
            &DirtyRootTracker::new(config.root_paths()),
            config,
            &mut EventRateTracker::default(),
            &mut OverflowBackoff::default(),
            Instant::now(),
            event,
        )
    }

    fn drain(
        backend: &mut LinuxInotifyBackend,
        config: &EventSourceConfig,
        budget: DrainBudget,
    ) -> EventInvalidation {
        let now = Instant::now();
        backend.drain_with_budget(
            &DirtyRootTracker::new(config.root_paths()),
            config,
            &mut EventRateTracker::default(),
            &mut OverflowBackoff::default(),
            now,
            budget,
            || now,
        )
    }

    fn finish_retirements(backend: &mut LinuxInotifyBackend, rates: &mut EventRateTracker) {
        while !backend.retiring_roots.is_empty() {
            let before =
                backend.watch_paths.len() + rates.rates.len() + backend.retiring_roots.len();
            backend.retire_one(rates);
            let after =
                backend.watch_paths.len() + rates.rates.len() + backend.retiring_roots.len();
            assert!(after < before, "each retirement step must make progress");
        }
    }

    #[test]
    fn start_enforces_the_watch_budget_instead_of_only_trusting_the_plan() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        fs::create_dir(root.join("child")).unwrap();
        assert!(LinuxInotifyBackend::start(&[root.clone(), root.join("child")], 1).is_err());
        assert!(LinuxInotifyBackend::start(std::slice::from_ref(root), 0).is_err());
        let backend = LinuxInotifyBackend::start(&[root.clone(), root.clone()], 1).unwrap();
        assert_eq!(backend.watched_dirs().count(), 1);
    }

    #[test]
    fn moved_subtree_retires_descendant_bindings_without_touching_siblings() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let child = root.join("child");
        let deep = child.join("deep");
        let sibling = root.join("child-other");
        fs::create_dir_all(&deep).unwrap();
        fs::create_dir(&sibling).unwrap();
        let mut backend =
            LinuxInotifyBackend::start(&[root.clone(), child.clone(), deep, sibling.clone()], 4)
                .unwrap();
        let changed = event(
            &backend,
            root,
            EventMask::MOVED_FROM | EventMask::ISDIR,
            Some("child"),
        );
        let invalidation = handle(&mut backend, &config, &changed);
        assert!(invalidation.requires_index_generation_bump());
        assert!(backend.needs_repair());
        assert_eq!(backend.watched_dirs().count(), 2);
        assert!(backend.watched_dirs().any(|path| path == sibling));
        assert!(!backend.watched_dirs().any(|path| path.starts_with(&child)));
        assert!(
            child.is_dir(),
            "handling an event must not delete filesystem data"
        );
    }

    #[test]
    fn ignored_watches_release_the_budget_and_repeated_ignored_events_are_harmless() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 1).unwrap();
        let ignored = event(&backend, root, EventMask::IGNORED, None);
        let invalidation = handle(&mut backend, &config, &ignored);
        assert!(invalidation.requires_index_generation_bump());
        assert_eq!(backend.watched_dirs().count(), 0);
        assert!(!handle(&mut backend, &config, &ignored).requires_reconciliation());
        assert!(backend.add_watch(root).is_err());
        finish_retirements(&mut backend, &mut EventRateTracker::default());
        backend.add_watch(root).unwrap();
        assert_eq!(backend.watched_dirs().count(), 1);
    }

    #[test]
    fn self_move_invalidates_the_entire_descendant_path_mapping() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let child = root.join("deep");
        fs::create_dir(&child).unwrap();
        let mut backend = LinuxInotifyBackend::start(&[root.clone(), child], 2).unwrap();
        let changed = event(&backend, root, EventMask::MOVE_SELF, None);
        let invalidation = handle(&mut backend, &config, &changed);
        assert_eq!(backend.watched_dirs().count(), 0);
        assert!(invalidation.dirty_roots().contains(root));
        assert!(invalidation.requires_index_generation_bump());
    }

    #[test]
    fn new_populated_directory_cannot_claim_recursive_coverage_from_one_watch() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();
        fs::create_dir_all(root.join("new/deep/deeper")).unwrap();
        let created = event(
            &backend,
            root,
            EventMask::CREATE | EventMask::ISDIR,
            Some("new"),
        );
        let invalidation = handle(&mut backend, &config, &created);
        assert!(backend.needs_repair());
        assert!(invalidation.requires_index_generation_bump());
        assert!(!invalidation.requires_discovery_reset());
        assert_eq!(backend.watched_dirs().count(), 2);
        assert!(invalidation.dirty_paths().contains(&root.join("new")));
    }

    #[test]
    fn failed_dynamic_watch_preserves_the_gap_and_never_follows_a_symlink() {
        let (temp, config) = fixture();
        let root = &config.root_paths()[0];
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("new")).unwrap();
        let created = event(
            &backend,
            root,
            EventMask::CREATE | EventMask::ISDIR,
            Some("new"),
        );
        let invalidation = handle(&mut backend, &config, &created);
        assert!(invalidation.reason_summary().contains("add-watch failed"));
        assert!(invalidation.requires_index_generation_bump());
        assert!(backend.needs_repair());
        assert_eq!(backend.watched_dirs().count(), 1);
        assert!(outside.is_dir());
    }

    #[test]
    fn coalesced_overflow_revokes_a_candidate_reconciled_after_the_first_loss() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();
        let overflow = event(&backend, root, EventMask::Q_OVERFLOW, None);
        let tracker = DirtyRootTracker::new(config.root_paths());
        let mut rates = EventRateTracker::default();
        let mut backoff = OverflowBackoff::default();
        let now = Instant::now();
        let mut index = ScannerCandidateIndex::new(ScannerIndexContext {
            root_fingerprint: "watch-root".into(),
            config_fingerprint: "watch-config".into(),
        });
        backend
            .handle_event(&tracker, &config, &mut rates, &mut backoff, now, &overflow)
            .apply_to_index(&mut index);
        index.upsert(CandidateIndexRecord {
            path: root.join("target"),
            identity: IndexedIdentity {
                device_id: 1,
                inode: 2,
                kind: IndexedEntryKind::Directory,
            },
            parent_identity: None,
            parent_mtime_nanos: None,
            candidate_mtime_nanos: 0,
            candidate_ctime_nanos: None,
            size_estimate_bytes: 1024,
            prune_decision: IndexedPruneDecision::CandidateOpaque,
            score: Some(0.9),
            safety_state: CandidateSafetyState::Safe,
            fail_count: 0,
            cooldown_until_nanos: None,
            event_generation: 0,
            structural_signals: StructuralSignals::default(),
        });
        assert_eq!(index.ranked_records(std::time::UNIX_EPOCH, 1).len(), 1);
        let coalesced = backend.handle_event(
            &tracker,
            &config,
            &mut rates,
            &mut backoff,
            now + Duration::from_secs(1),
            &overflow,
        );
        assert!(
            !coalesced.requires_reconciliation(),
            "expensive scans remain deferred"
        );
        coalesced.apply_to_index(&mut index);
        assert!(index.ranked_records(std::time::UNIX_EPOCH, 1).is_empty());
        assert_eq!(backoff.total(), 2);
        assert_eq!(backoff.coalesced(), 1);
    }

    #[test]
    fn count_budget_preserves_the_unhandled_suffix_for_later_drains() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();
        for n in 0..7 {
            let next = event(
                &backend,
                root,
                EventMask::MODIFY,
                Some(&format!("item-{n}")),
            );
            backend.pending_events.push_back(next);
        }
        let budget = DrainBudget {
            events: 3,
            ..DrainBudget::default()
        };
        let first = drain(&mut backend, &config, budget);
        assert_eq!(backend.pending_events.len(), 4);
        assert_eq!(first.dirty_paths().len(), 3);
        assert!(first.requires_index_generation_bump());
        let second = drain(&mut backend, &config, budget);
        assert_eq!(backend.pending_events.len(), 1);
        assert_eq!(second.dirty_paths().len(), 3);
        let third = drain(&mut backend, &config, budget);
        assert!(backend.pending_events.is_empty());
        assert_eq!(third.dirty_paths().len(), 1);
        let mut union = first.dirty_paths().clone();
        union.extend(second.dirty_paths().iter().cloned());
        union.extend(third.dirty_paths().iter().cloned());
        assert_eq!(
            union.len(),
            7,
            "no buffered event may vanish at a budget stop"
        );
    }

    #[test]
    fn one_deadline_covers_all_event_progress() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();
        for n in 0..5 {
            let next = event(
                &backend,
                root,
                EventMask::MODIFY,
                Some(&format!("item-{n}")),
            );
            backend.pending_events.push_back(next);
        }
        let now = Instant::now();
        let mut step = 0;
        let invalidation = backend.drain_with_budget(
            &DirtyRootTracker::new(config.root_paths()),
            &config,
            &mut EventRateTracker::default(),
            &mut OverflowBackoff::default(),
            now,
            DrainBudget {
                time: Duration::from_millis(2),
                ..DrainBudget::default()
            },
            || {
                let time = now + Duration::from_millis(step);
                step += 1;
                time
            },
        );
        assert_eq!(backend.pending_events.len(), 4);
        assert_eq!(invalidation.dirty_paths().len(), 1);
        assert!(invalidation.requires_index_generation_bump());
        assert!(backend.needs_repair());
    }

    #[test]
    fn high_cardinality_events_collapse_to_root_coverage_not_unbounded_paths() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();
        for n in 0..20 {
            let next = event(
                &backend,
                root,
                EventMask::MODIFY,
                Some(&format!("item-{n}")),
            );
            backend.pending_events.push_back(next);
        }
        let invalidation = drain(
            &mut backend,
            &config,
            DrainBudget {
                dirty_paths: 3,
                ..DrainBudget::default()
            },
        );
        assert!(backend.pending_events.is_empty());
        assert!(invalidation.dirty_paths().is_empty());
        assert!(invalidation.dirty_roots().contains(root));
        assert!(invalidation.requires_index_generation_bump());
    }

    #[test]
    fn a_quiet_nonblocking_drain_does_not_invent_coverage_loss() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();
        let invalidation = drain(&mut backend, &config, DrainBudget::default());
        assert!(!invalidation.requires_reconciliation());
        assert!(!invalidation.requires_index_generation_bump());
        assert!(!backend.needs_repair());
    }

    #[test]
    fn retired_watch_paths_do_not_accumulate_in_rate_history() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let child = root.join("child");
        fs::create_dir(&child).unwrap();
        let mut backend = LinuxInotifyBackend::start(&[root.clone(), child.clone()], 2).unwrap();
        let now = Instant::now();
        let mut rates = EventRateTracker::default();
        rates.record(root, now);
        rates.record(&child, now);
        let removed = event(
            &backend,
            root,
            EventMask::DELETE | EventMask::ISDIR,
            Some("child"),
        );
        backend.handle_event(
            &DirtyRootTracker::new(config.root_paths()),
            &config,
            &mut rates,
            &mut OverflowBackoff::default(),
            now,
            &removed,
        );
        finish_retirements(&mut backend, &mut rates);
        assert_eq!(rates.tracked_dirs(), 1);
        assert!(rates.rate(root, now) > 0.0);
        assert_eq!(rates.rate(&child, now), 0.0);
    }

    #[test]
    fn recovery_retries_without_traffic_and_audits_quiet_complete_plans() {
        let _rebuild_guard = super::super::watch_rebuild::test_serial();
        let (_temp, config) = fixture();
        let now = Instant::now();
        let mut source = ScannerEventSource::start_at(config, now);
        super::super::watch_rebuild::finish_rebuild(&mut source, now);
        // The next rebuild needs the slot this one's worker is about to free.
        super::super::watch_rebuild::wait_for_watch_handoff();
        assert_eq!(
            source.capability().selected_backend,
            EventBackendKind::RecursiveInotify
        );
        assert!(!source.should_replan(now + WATCH_REPAIR_INTERVAL));
        assert!(source.should_replan(now + WATCH_REPLAN_INTERVAL));
        if let super::super::EventSourceBackend::RecursiveInotify(backend) = &mut source.backend {
            backend.require_repair();
        }
        assert!(
            !source.should_replan(
                (now + WATCH_REPAIR_INTERVAL)
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap()
            )
        );
        assert!(source.should_replan(now + WATCH_REPAIR_INTERVAL));
        let mut repaired = source.drain_at(now + WATCH_REPAIR_INTERVAL);
        repaired.merge(super::super::watch_rebuild::finish_rebuild(
            &mut source,
            now + WATCH_REPAIR_INTERVAL,
        ));
        assert!(repaired.requires_index_generation_bump());
        assert_eq!(source.stats().replans, 1);
        assert!(source.capability().complete);
        assert!(!source.should_replan(now + WATCH_REPAIR_INTERVAL * 2));
    }

    #[test]
    fn explicit_reconciliation_and_zero_budgets_never_restart_a_kernel_backend() {
        let (_temp, config) = fixture();
        let now = Instant::now();
        for scanner in [
            ScannerConfig {
                event_source: crate::core::config::ScannerEventSourceMode::ReconciliationOnly,
                ..ScannerConfig::default()
            },
            ScannerConfig {
                event_watch_budget: 0,
                ..ScannerConfig::default()
            },
        ] {
            let source = ScannerEventSource::start_at(
                EventSourceConfig::from_scanner_config(config.root_paths(), &scanner),
                now,
            );
            assert!(!source.should_replan(now + Duration::from_hours(24)));
            assert_eq!(
                source.capability().selected_backend,
                EventBackendKind::ReconciliationOnly
            );
        }
    }

    #[test]
    fn subtree_range_preserves_prefix_siblings_and_unrelated_projects() {
        let mut entries = BTreeSet::new();
        for n in 0..16_384 {
            entries.insert(PathBuf::from(format!("/cache/project-{n:05}/target")));
        }
        entries.insert(PathBuf::from("/cache/project-00007/target/deep"));
        entries.insert(PathBuf::from("/cache/project-00007/target-other"));
        entries.insert(PathBuf::from("/cache/project-00007/target.other"));
        let removed =
            remove_subtree_entries(&mut entries, Path::new("/cache/project-00007/target"));
        assert_eq!(
            removed,
            vec![
                PathBuf::from("/cache/project-00007/target"),
                PathBuf::from("/cache/project-00007/target/deep"),
            ]
        );
        assert_eq!(entries.len(), 16_385);
        assert!(entries.contains(Path::new("/cache/project-00007/target-other")));
        assert!(entries.contains(Path::new("/cache/project-00007/target.other")));
        assert!(remove_subtree_entries(&mut entries, Path::new("/missing")).is_empty());
    }

    #[test]
    fn subtree_range_handles_unwatched_ancestors_and_non_utf8_paths() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let root = PathBuf::from("/cache").join(OsString::from_vec(vec![b'a', 0xff]));
        let sibling = PathBuf::from("/cache").join(OsString::from_vec(vec![b'a', 0xff, b'-']));
        let mut entries =
            BTreeSet::from([root.join("one"), root.join("two/deep"), sibling.clone()]);
        assert_eq!(
            remove_subtree_entries(&mut entries, &root),
            vec![root.join("one"), root.join("two/deep")]
        );
        assert_eq!(entries, BTreeSet::from([sibling]));
    }

    #[test]
    fn both_watch_indexes_remain_consistent_through_repeated_subtree_churn() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let group = root.join("group");
        let sibling = root.join("group-other");
        fs::create_dir(&sibling).unwrap();
        let mut backend = LinuxInotifyBackend::start(&[root.clone(), sibling.clone()], 8).unwrap();
        let mut rates = EventRateTracker::default();
        for _ in 0..32 {
            for n in 0..6 {
                let child = group.join(format!("child-{n}"));
                fs::create_dir_all(&child).unwrap();
                backend.add_watch(&child).unwrap();
                backend.add_watch(&child).unwrap();
                rates.record(&child, Instant::now());
            }
            assert_eq!(backend.watch_paths.len(), 8);
            assert_eq!(backend.path_watches.len(), 8);
            for (watch, path) in &backend.watch_paths {
                assert_eq!(backend.path_watches.get(path), Some(watch));
            }
            backend.forget_subtree(&group, &rates);
            assert_eq!(backend.watched_dirs().count(), 2, "revocation is immediate");
            assert_eq!(
                backend.watch_paths.len(),
                8,
                "physical retirement is deferred"
            );
            finish_retirements(&mut backend, &mut rates);
            assert_eq!(backend.watch_paths.len(), 2);
            assert_eq!(backend.path_watches.len(), 2);
            assert!(backend.path_watches.contains_key(root));
            assert!(backend.path_watches.contains_key(&sibling));
            assert_eq!(rates.tracked_dirs(), 0);
        }
        assert!(group.is_dir(), "watch retirement never removes user files");
    }

    #[test]
    fn large_retirement_obeys_work_budget_and_does_not_starve_events() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let group = root.join("group");
        let mut paths = vec![root.clone()];
        for n in 0..64 {
            let path = group.join(format!("child-{n:02}"));
            fs::create_dir_all(&path).unwrap();
            paths.push(path);
        }
        let mut backend = LinuxInotifyBackend::start(&paths, 65).unwrap();
        let mut rates = EventRateTracker::default();
        backend.forget_subtree(&group, &rates);
        for n in 0..10 {
            let incoming = event(
                &backend,
                root,
                EventMask::MODIFY,
                Some(&format!("live-{n}")),
            );
            backend.pending_events.push_back(incoming);
        }
        let invalidation = drain(
            &mut backend,
            &config,
            DrainBudget {
                events: 6,
                ..DrainBudget::default()
            },
        );
        assert_eq!(
            backend.watch_paths.len(),
            62,
            "only three physical retirements fit"
        );
        assert_eq!(
            backend.pending_events.len(),
            7,
            "three live events also make progress"
        );
        assert_eq!(invalidation.dirty_paths().len(), 3);
        assert!(invalidation.requires_index_generation_bump());
        assert_eq!(backend.watched_dirs().count(), 1);
        assert!(!backend.retiring_roots.is_empty());
        finish_retirements(&mut backend, &mut rates);
        assert_eq!(backend.watch_paths.len(), 1);
        assert!(group.is_dir());
    }

    #[test]
    fn retirement_uses_the_same_deadline_and_resumes_the_suffix() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut paths = vec![root.clone()];
        for name in ["a", "b", "c"] {
            let child = root.join("group").join(name);
            fs::create_dir_all(&child).unwrap();
            paths.push(child);
        }
        let mut backend = LinuxInotifyBackend::start(&paths, 4).unwrap();
        let mut rates = EventRateTracker::default();
        backend.forget_subtree(&root.join("group"), &rates);
        let now = Instant::now();
        let mut step = 0;
        let invalidation = backend.drain_with_budget(
            &DirtyRootTracker::new(config.root_paths()),
            &config,
            &mut rates,
            &mut OverflowBackoff::default(),
            now,
            DrainBudget {
                time: Duration::from_millis(2),
                ..DrainBudget::default()
            },
            || {
                let time = now + Duration::from_millis(step);
                step += 1;
                time
            },
        );
        assert_eq!(
            backend.watch_paths.len(),
            3,
            "deadline permits one removal, not the whole tree"
        );
        assert!(!backend.retiring_roots.is_empty());
        assert!(invalidation.requires_index_generation_bump());
        let resumed = drain(&mut backend, &config, DrainBudget::default());
        assert!(!resumed.requires_reconciliation());
        assert!(backend.retiring_roots.is_empty());
        assert_eq!(backend.watch_paths.len(), 1);
    }

    #[test]
    fn revoked_events_cannot_register_descendants_or_refresh_obsolete_rates() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let group = root.join("group");
        fs::create_dir_all(group.join("new")).unwrap();
        let mut backend = LinuxInotifyBackend::start(&[root.clone(), group.clone()], 16).unwrap();
        let stale = event(
            &backend,
            &group,
            EventMask::CREATE | EventMask::ISDIR,
            Some("new"),
        );
        let mut rates = EventRateTracker::default();
        backend.forget_subtree(&group, &rates);
        let invalidation = backend.handle_event(
            &DirtyRootTracker::new(config.root_paths()),
            &config,
            &mut rates,
            &mut OverflowBackoff::default(),
            Instant::now(),
            &stale,
        );
        assert!(invalidation.requires_index_generation_bump());
        assert_eq!(rates.tracked_dirs(), 0);
        assert!(!backend.path_watches.contains_key(&group.join("new")));
        assert!(backend.add_watch(&group).is_err());
        assert!(backend.add_watch(&group.join("new")).is_err());
        assert_eq!(backend.watched_dirs().count(), 1);
    }

    #[test]
    fn deferred_kernel_watches_still_consume_the_hard_watch_budget() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let old = root.join("old");
        let new = root.join("new");
        fs::create_dir(&old).unwrap();
        fs::create_dir(&new).unwrap();
        let mut backend = LinuxInotifyBackend::start(&[root.clone(), old.clone()], 2).unwrap();
        let mut rates = EventRateTracker::default();
        backend.forget_subtree(&old, &rates);
        assert_eq!(backend.watched_dirs().count(), 1);
        assert!(
            backend.add_watch(&new).is_err(),
            "revocation alone has not freed a kernel watch"
        );
        finish_retirements(&mut backend, &mut rates);
        backend.add_watch(&new).unwrap();
        assert_eq!(backend.watch_paths.len(), 2);
        assert_eq!(backend.path_watches.len(), 2);
    }

    #[test]
    fn retirement_prefixes_coalesce_and_empty_churn_cannot_grow_the_queue() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let group = root.join("group");
        let a = group.join("a");
        let b = group.join("b");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        let mut backend =
            LinuxInotifyBackend::start(&[root.clone(), a.clone(), b.clone()], 3).unwrap();
        let mut rates = EventRateTracker::default();
        for n in 0..1024 {
            backend.forget_subtree(&root.join(format!("unwatched-{n}")), &rates);
        }
        assert!(backend.retiring_roots.is_empty());
        backend.forget_subtree(&a, &rates);
        backend.forget_subtree(&b, &rates);
        assert_eq!(backend.retiring_roots.len(), 2);
        backend.forget_subtree(&group, &rates);
        assert_eq!(backend.retiring_roots.len(), 1);
        assert!(backend.retiring_roots.contains(&group));
        backend.forget_subtree(&a, &rates);
        assert_eq!(backend.retiring_roots.len(), 1);
        finish_retirements(&mut backend, &mut rates);
        assert_eq!(backend.watch_paths.len(), 1);
    }

    #[test]
    fn single_step_drains_preserve_fairness_across_calls() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let group = root.join("group");
        let mut paths = vec![root.clone()];
        for name in ["a", "b", "c"] {
            let path = group.join(name);
            fs::create_dir_all(&path).unwrap();
            paths.push(path);
        }
        let mut backend = LinuxInotifyBackend::start(&paths, 4).unwrap();
        backend.forget_subtree(&group, &EventRateTracker::default());
        let incoming = event(&backend, root, EventMask::MODIFY, Some("live-project"));
        backend.pending_events.push_back(incoming);
        let budget = DrainBudget {
            events: 1,
            ..DrainBudget::default()
        };
        drain(&mut backend, &config, budget);
        assert_eq!(backend.watch_paths.len(), 3);
        assert_eq!(backend.pending_events.len(), 1);
        // Even an intervening zero-work poll must not reset the turn.
        drain(
            &mut backend,
            &config,
            DrainBudget {
                events: 0,
                ..budget
            },
        );
        let next = drain(&mut backend, &config, budget);
        assert_eq!(
            backend.watch_paths.len(),
            3,
            "the next step belongs to the live event"
        );
        assert!(backend.pending_events.is_empty());
        assert!(next.dirty_paths().contains(&root.join("live-project")));
        assert!(!backend.retiring_roots.is_empty());
    }

    #[test]
    fn cancelled_installation_does_not_touch_the_first_path() {
        let (_temp, config) = fixture();
        let missing = config.root_paths()[0].join("not-present");
        let error = LinuxInotifyBackend::start_with_check(&[missing], 1, || {
            Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn cancellation_between_watches_does_not_register_the_suffix() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let mut checks = 0;
        let error = LinuxInotifyBackend::start_with_check(
            &[root.clone(), root.join("not-present")],
            2,
            || {
                checks += 1;
                if checks == 4 {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "cancelled after first watch",
                    ))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert_eq!(checks, 4);
        assert_eq!(
            error.kind(),
            io::ErrorKind::Interrupted,
            "must stop before the missing-path syscall"
        );
        assert!(root.is_dir());
        assert_eq!(
            LinuxInotifyBackend::start(std::slice::from_ref(root), 1)
                .unwrap()
                .watched_dirs()
                .count(),
            1
        );
    }

    #[test]
    fn deadline_after_the_final_registration_cannot_publish_partial_coverage() {
        let (_temp, config) = fixture();
        let mut checks = 0;
        let error = LinuxInotifyBackend::start_with_check(config.root_paths(), 1, || {
            checks += 1;
            if checks == 3 {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "last syscall exhausted the deadline",
                ))
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(checks, 3);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn successful_installation_checks_every_watch_and_preserves_both_indexes() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let child = root.join("child");
        fs::create_dir(&child).unwrap();
        let paths = [root.clone(), child, root.clone()];
        let mut checks = 0;
        let backend = LinuxInotifyBackend::start_with_check(&paths, 2, || {
            checks += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(checks, 1 + 2 * paths.len());
        assert_eq!(backend.watch_paths.len(), 2);
        assert_eq!(backend.path_watches.len(), 2);
        for (watch, path) in &backend.watch_paths {
            assert_eq!(backend.path_watches.get(path), Some(watch));
        }
        assert!(!backend.needs_repair());
    }

    #[test]
    fn empty_dir_create_and_dir_delete_do_not_trigger_repair_or_generation_wipe() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let child = root.join("fresh-empty");
        fs::create_dir(&child).unwrap();
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();

        let created = event(
            &backend,
            root,
            EventMask::CREATE | EventMask::ISDIR,
            Some("fresh-empty"),
        );
        let create_inv = handle(&mut backend, &config, &created);
        assert!(
            !backend.needs_repair(),
            "empty mkdir watched cleanly needs no 30s full rebuild"
        );
        assert!(
            !create_inv.requires_index_generation_bump(),
            "empty mkdir should only invalidate its own dirty path, not wipe global index generation"
        );
        assert!(create_inv.dirty_paths().contains(&child));
        assert_eq!(backend.watched_dirs().count(), 2);

        fs::remove_dir(&child).unwrap();
        let deleted = event(
            &backend,
            root,
            EventMask::DELETE | EventMask::ISDIR,
            Some("fresh-empty"),
        );
        let delete_inv = handle(&mut backend, &config, &deleted);
        assert!(
            !backend.needs_repair(),
            "rmdir of a watched directory retires cleanly without triggering full rebuild"
        );
        assert!(
            !delete_inv.requires_index_generation_bump(),
            "rmdir should not wipe unrelated index records across other roots"
        );
        assert!(delete_inv.dirty_paths().contains(&child));
        assert_eq!(backend.watched_dirs().count(), 1);
    }

    #[test]
    fn watch_budget_exceeded_marks_frontier_without_repair_storm() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let extra = root.join("over-budget-dir");
        fs::create_dir(&extra).unwrap();
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 1).unwrap();

        let created = event(
            &backend,
            root,
            EventMask::CREATE | EventMask::ISDIR,
            Some("over-budget-dir"),
        );
        let inv = handle(&mut backend, &config, &created);
        assert!(
            !backend.needs_repair(),
            "hitting max_watches should defer rebalancing to periodic replan, not 30s repair storms"
        );
        assert!(
            inv.requires_index_generation_bump(),
            "unwatched descendant subtree must still revoke cached index replay"
        );
        assert!(inv.dirty_roots().contains(&extra));
    }

    #[test]
    fn real_kernel_mkdir_rmdir_and_reuse_drain_cleanly_without_repair_or_generation_wipe() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let child = root.join("ephemeral-dir");
        let mut backend = LinuxInotifyBackend::start(std::slice::from_ref(root), 16).unwrap();

        // Create an empty directory and drain the real kernel CREATE|ISDIR event.
        fs::create_dir(&child).unwrap();
        let create_inv = drain(&mut backend, &config, DrainBudget::default());
        assert!(
            !backend.needs_repair(),
            "real kernel mkdir of empty dir must not request repair"
        );
        assert!(
            !create_inv.requires_index_generation_bump(),
            "real kernel mkdir of empty dir must not wipe global index generation"
        );
        assert!(create_inv.dirty_paths().contains(&child));
        assert_eq!(backend.watched_dirs().count(), 2);

        // Remove the watched directory and drain all real kernel events
        // (DELETE|ISDIR, DELETE_SELF, IGNORED in whichever order Linux emits them).
        fs::remove_dir(&child).unwrap();
        let delete_inv = drain(&mut backend, &config, DrainBudget::default());
        assert!(
            !backend.needs_repair(),
            "real kernel rmdir of watched leaf dir must not trigger 30s repair storm"
        );
        assert!(
            !delete_inv.requires_index_generation_bump(),
            "real kernel rmdir of watched leaf dir must not bump global index generation"
        );
        assert!(delete_inv.dirty_paths().contains(&child));
        assert_eq!(backend.watched_dirs().count(), 1);
        assert!(backend.retiring_roots.is_empty());

        // Immediately recreating the same directory name must re-watch cleanly.
        fs::create_dir(&child).unwrap();
        let recreate_inv = drain(&mut backend, &config, DrainBudget::default());
        assert!(
            !backend.needs_repair(),
            "immediate mkdir reuse after rmdir must not hit WouldBlock or repair"
        );
        assert!(!recreate_inv.requires_index_generation_bump());
        assert_eq!(backend.watched_dirs().count(), 2);
    }

    #[test]
    fn delete_self_before_parent_delete_retires_leaf_watch_without_repair() {
        let (_temp, config) = fixture();
        let root = &config.root_paths()[0];
        let child = root.join("leaf-child");
        fs::create_dir(&child).unwrap();
        let mut backend = LinuxInotifyBackend::start(&[root.clone(), child.clone()], 16).unwrap();

        let self_deleted = event(&backend, &child, EventMask::DELETE_SELF, None);
        let ignored = event(&backend, &child, EventMask::IGNORED, None);
        let parent_deleted = event(
            &backend,
            root,
            EventMask::DELETE | EventMask::ISDIR,
            Some("leaf-child"),
        );
        let inv1 = handle(&mut backend, &config, &self_deleted);
        let inv2 = handle(&mut backend, &config, &ignored);
        let inv3 = handle(&mut backend, &config, &parent_deleted);

        assert!(!backend.needs_repair());
        assert!(!inv1.requires_index_generation_bump());
        assert!(!inv2.requires_index_generation_bump());
        assert!(!inv3.requires_index_generation_bump());
        assert!(inv1.dirty_paths().contains(&child));
        assert!(inv3.dirty_paths().contains(&child));
        assert_eq!(backend.watched_dirs().count(), 1);
    }
}
