//! Empty-pass pacing belongs to the work that was actually inspected.
//!
//! An empty pass on one mount says nothing about another mount, a dirty
//! subtree, or an inode-removal objective. CPU and duty-cycle limits remain
//! global; this ledger only remembers evidence that a particular scope had
//! no reclaimable work.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::{
    PassStop, ScanRequest, SharedExecutorConfig, confirm_scanner_dispatch,
    effective_empty_pass_cooldown, empty_pass_cooldown_active, note_empty_pass_level,
    pressure_escalated, record_dispatching_pass, record_empty_pass, rise_already_scanned_empty,
};
use crate::core::config::{ScannerConfig, ScoringConfig};
use crate::daemon::filesystem_reclaim::FilesystemReclaimScope;
use crate::daemon::inode_reclaim::InodeReclaimRequest;
use crate::daemon::predictive_reclaim::PredictiveScanAdmission;
use crate::daemon::ram_reclaim::RamReclaimRequest;
use crate::monitor::pid::PressureLevel;
use crate::platform::cleanup_catalog::ExpandedCatalogRoot;

/// Event subtrees can change indefinitely; forgetting pacing is safe, whereas
/// retaining unbounded path histories would turn monitoring into a memory leak.
const MAX_SCOPES: usize = 256;

/// Longest that memory at Warn may keep the broad walk away from a scope at Orange or
/// worse. Without a walk sbh finds next to nothing: on css 753 such passes had one
/// candidate together, and up to 163 minutes passed between two walks (bd-pkyw).
pub const HELD_WALK_AFTER: Duration = Duration::from_mins(30);

/// After this many finished event passes in a row that found nothing, the pause
/// before the next one stops doubling: at eight times the base interval, 12
/// minutes by default.
const EVENT_PASS_DOUBLINGS_END: u32 = 4;

/// Actual executor outcomes for one scanner pass, never shared with a peer
/// filesystem or with a later pass over the same roots.
#[derive(Debug, Default)]
pub(super) struct ScanDispatchProgress {
    pending: AtomicUsize,
    reclaimed: AtomicBool,
}

impl ScanDispatchProgress {
    pub(super) fn receipt(self: &Arc<Self>) -> ScanDispatchReceipt {
        self.pending.fetch_add(1, Ordering::AcqRel);
        ScanDispatchReceipt {
            progress: Arc::clone(self),
        }
    }

    pub(super) fn is_complete(&self) -> bool {
        self.pending.load(Ordering::Acquire) == 0
    }

    /// Read after the acquire observation of zero pending receipts, so the
    /// final executor's successful removal cannot race with an empty verdict.
    pub(super) fn reclaimed(&self) -> bool {
        self.reclaimed.load(Ordering::Acquire)
    }
}

/// A queued or executing batch's ownership of its pass's completion.
/// Dropping a refused send, an early-returned batch or its last queued copy
/// always retires the corresponding pending work.
#[derive(Debug)]
pub struct ScanDispatchReceipt {
    progress: Arc<ScanDispatchProgress>,
}

impl ScanDispatchReceipt {
    pub(super) fn note_reclaim(&self) {
        self.progress.reclaimed.store(true, Ordering::Release);
    }
}

impl Clone for ScanDispatchReceipt {
    fn clone(&self) -> Self {
        self.progress.receipt()
    }
}

impl Drop for ScanDispatchReceipt {
    fn drop(&mut self) {
        self.progress.pending.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ScanScope {
    paths: Vec<PathBuf>,
    catalog_roots: Vec<ExpandedCatalogRoot>,
    filesystem: Option<Arc<FilesystemReclaimScope>>,
    ram: Option<RamReclaimRequest>,
    inodes: Option<InodeReclaimRequest>,
    predictive_floor: Option<u64>,
}

impl ScanScope {
    fn new(request: &ScanRequest) -> Self {
        let mut paths = request.paths.clone();
        paths.sort();
        paths.dedup();
        let mut catalog_roots = request.catalog_roots.clone();
        catalog_roots
            .sort_by(|left, right| left.path.cmp(&right.path).then(left.rule.cmp(right.rule)));
        catalog_roots.dedup();
        Self {
            paths,
            catalog_roots,
            filesystem: request
                .filesystem_reclaim
                .as_ref()
                .map(FilesystemReclaimScope::for_pacing),
            ram: request.ram_reclaim.clone(),
            inodes: request.inode_reclaim.clone(),
            predictive_floor: request
                .predictive_reclaim
                .as_ref()
                .map(|admission| admission.min_score().to_bits()),
        }
    }

    fn covers(&self, other: &Self) -> bool {
        self.paths == other.paths
            && self.catalog_roots == other.catalog_roots
            && match (&self.ram, &other.ram) {
                (Some(left), Some(right)) => left.covers_scan_scope(right),
                (None, None) => true,
                _ => false,
            }
            && match (&self.inodes, &other.inodes) {
                (Some(left), Some(right)) => left.same_scan_scope(right),
                (None, None) => true,
                _ => false,
            }
            && self.predictive_floor == other.predictive_floor
            && match (&self.filesystem, &other.filesystem) {
                (Some(left), Some(right)) => left.same_scan_scope(right),
                (None, None) => true,
                _ => false,
            }
    }
}

struct ScopedBackoff {
    state: ScanBackoff,
    last_used: Instant,
}

#[derive(Default)]
pub(super) struct ScanBackoffs {
    policy: Option<(ScannerConfig, ScoringConfig)>,
    scopes: Vec<ScopedBackoff>,
}

impl ScanBackoffs {
    pub(super) fn reconfigure(&mut self, scanner: &ScannerConfig, scoring: &ScoringConfig) {
        if self
            .policy
            .as_ref()
            .is_none_or(|(old_scanner, old_scoring)| {
                old_scanner != scanner || old_scoring != scoring
            })
        {
            // A changed classifier, threshold or traversal policy can expose
            // candidates that the old policy held. Old emptiness is no proof.
            self.scopes.clear();
            self.policy = Some((scanner.clone(), scoring.clone()));
        }
    }

    pub(super) fn confirm_dispatches(&mut self, config: &SharedExecutorConfig, now: Instant) {
        for scoped in &mut self.scopes {
            scoped.state.confirm_dispatch(config, now);
        }
    }

    pub(super) fn for_request(&mut self, request: &ScanRequest, now: Instant) -> &mut ScanBackoff {
        let scope = ScanScope::new(request);
        let can_wait = self
            .policy
            .as_ref()
            .is_some_and(|(_, scoring)| scoring.definite_floor_maintenance_idle_hours > 0);
        // A broader pending pass must not be hidden by an older completed
        // scope for a smaller goal. Otherwise use the newest actual result:
        // polling a deferred request does not renew its evidence.
        if let Some(index) = self
            .scopes
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                entry
                    .state
                    .scope
                    .as_ref()
                    .is_some_and(|previous| previous.covers(&scope))
            })
            .max_by_key(|(_, entry)| {
                (
                    entry.state.pending_dispatch.is_some(),
                    entry.state.last_result_at,
                )
            })
            .map(|(index, _)| index)
        {
            let entry = &mut self.scopes[index];
            entry.last_used = now;
            entry.state.requested_scope = Some(scope);
            entry.state.event_passes.can_wait = can_wait;
            return &mut entry.state;
        }
        if self.scopes.len() >= MAX_SCOPES {
            let oldest = self
                .scopes
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.last_used)
                .map_or(0, |(index, _)| index);
            self.scopes.remove(oldest);
        }
        self.scopes.push(ScopedBackoff {
            state: ScanBackoff {
                scope: Some(scope),
                walked_at: Some(now),
                event_passes: EventPasses {
                    can_wait,
                    ..EventPasses::default()
                },
                ..ScanBackoff::default()
            },
            last_used: now,
        });
        &mut self.scopes.last_mut().expect("just inserted scope").state
    }
}

#[derive(Default)]
pub(super) struct ScanBackoff {
    scope: Option<ScanScope>,
    requested_scope: Option<ScanScope>,
    last_result_at: Option<Instant>,
    last_empty_at: Option<Instant>,
    consecutive_empty: u32,
    inconclusive_empty: u32,
    pending_dispatch: Option<(Arc<ScanDispatchProgress>, Option<PredictiveScanAdmission>)>,
    /// Whether the pass behind `pending_dispatch` walked every requested root whole.
    pending_walked_every_root: bool,
    pub(super) last_pass_level: Option<PressureLevel>,
    empty_level_peak: Option<(PressureLevel, Instant)>,
    /// The streak of empty passes that walked every requested root whole. A Green/Yellow
    /// event pass walks only its dirty roots: its emptiness paces the next such pass
    /// (the streak above), but says nothing about the rest of the scope, so a pass that
    /// will walk every root waits only on this one (bd-3hw8).
    full_walk_last_empty_at: Option<Instant>,
    full_walk_consecutive_empty: u32,
    full_walk_inconclusive_empty: u32,
    /// The level of the request being considered, if it rose above the last pass's. The
    /// waits do not hold that request back, but they end for the others only when its
    /// pass starts: the duty cycle or the CPU budget may still put it off (bd-4q94).
    risen_to: Option<PressureLevel>,
    /// When a broad walk last looked at something here, or else when the scanner first
    /// heard of this scope.
    walked_at: Option<Instant>,
    /// Whether file changes started the current or last pass, and not pressure.
    from_events: bool,
    event_passes: EventPasses,
}

/// What the empty passes that file changes started left behind. They delay only the
/// next one of their kind. Such a pass cannot park a mount in Reclaim, so it must not
/// hold back the pressure-driven pass that can: with a change every 90 s that one
/// never ran, and a Yellow mount never went idle to rebuild its reserve (bd-0ggy).
#[derive(Default)]
struct EventPasses {
    last_empty_at: Option<Instant>,
    /// Finished ones in a row. One that was cut short does not count, and the next
    /// one goes on with its walk after the base interval.
    consecutive_empty: u32,
    cut_short: bool,
    /// Green and Yellow passes delete nothing that was in use in the last hours
    /// (`definite_floor_maintenance_idle_hours`), so what just changed can wait. A new
    /// folder directly in `/tmp` makes an event pass walk all of `/tmp`, and vmi1153651
    /// spent 88% of its scanning on 2,446 event passes in a day (bd-ira0).
    can_wait: bool,
}

impl ScanBackoff {
    /// A forced replacement may supersede outstanding work. Forget its
    /// receipt only after the new pass actually starts, never while a CPU or
    /// duty-cycle gate merely defers a dequeued request.
    pub(super) fn begin_pass(&mut self, from_events: bool) {
        if let Some(level) = self.risen_to.take() {
            eprintln!(
                "[SBH-SCANNER] pressure rose to {level:?} for this scope; empty-pass backoff reset (was consecutive={})",
                self.consecutive_empty
            );
            self.last_empty_at = None;
            self.consecutive_empty = 0;
            self.inconclusive_empty = 0;
            self.full_walk_last_empty_at = None;
            self.full_walk_consecutive_empty = 0;
            self.full_walk_inconclusive_empty = 0;
            self.event_passes.last_empty_at = None;
            self.event_passes.consecutive_empty = 0;
        }
        self.from_events = from_events;
        // A smaller request may reuse a broader pass's pacing, but its own
        // result cannot renew evidence for the former larger objective.
        // Deferred requests leave the original receipt and scope together.
        if let Some(scope) = self.requested_scope.take() {
            self.scope = Some(scope);
        }
        self.pending_dispatch = None;
    }

    pub(super) fn record_empty(
        &mut self,
        timed_out: bool,
        level: PressureLevel,
        walked_every_root: bool,
        now: Instant,
    ) {
        self.pending_dispatch = None;
        self.count_empty(timed_out, walked_every_root, now);
        self.last_result_at = Some(now);
        note_empty_pass_level(&mut self.empty_level_peak, level, now);
    }

    fn count_empty(&mut self, timed_out: bool, walked_every_root: bool, now: Instant) {
        if self.from_events {
            let passes = &mut self.event_passes;
            passes.last_empty_at = Some(now);
            passes.cut_short = timed_out;
            if !timed_out {
                passes.consecutive_empty = passes.consecutive_empty.saturating_add(1);
            }
        } else {
            record_empty_pass(
                &mut self.consecutive_empty,
                &mut self.inconclusive_empty,
                timed_out,
            );
            self.last_empty_at = Some(now);
        }
        if walked_every_root {
            record_empty_pass(
                &mut self.full_walk_consecutive_empty,
                &mut self.full_walk_inconclusive_empty,
                timed_out,
            );
            self.full_walk_last_empty_at = Some(now);
        }
    }

    pub(super) fn record_dispatch(
        &mut self,
        progress: Arc<ScanDispatchProgress>,
        prediction: Option<PredictiveScanAdmission>,
        walked_every_root: bool,
    ) {
        // Queue acceptance alone is not reclaim. Preserve the empty streak
        // until this pass's executor receipts actually confirm progress.
        self.pending_dispatch = Some((progress, prediction));
        self.pending_walked_every_root = walked_every_root;
    }

    fn confirm_dispatch(&mut self, config: &SharedExecutorConfig, now: Instant) {
        let Some((progress, _)) = self.pending_dispatch.as_ref() else {
            return;
        };
        if !progress.is_complete() {
            return;
        }
        let (progress, prediction) = self.pending_dispatch.take().expect("pending pass exists");
        let outcome = confirm_scanner_dispatch(&progress, prediction.as_ref(), config, now);
        if outcome.is_some() {
            self.last_result_at = Some(now);
        }
        if outcome == Some(true) {
            record_dispatching_pass(
                false,
                &mut self.consecutive_empty,
                &mut self.inconclusive_empty,
                &mut self.last_empty_at,
            );
            record_dispatching_pass(
                false,
                &mut self.full_walk_consecutive_empty,
                &mut self.full_walk_inconclusive_empty,
                &mut self.full_walk_last_empty_at,
            );
            self.event_passes.last_empty_at = None;
            self.event_passes.consecutive_empty = 0;
        } else if outcome == Some(false) {
            self.count_empty(false, self.pending_walked_every_root, now);
            if let Some(level) = self.last_pass_level {
                note_empty_pass_level(&mut self.empty_level_peak, level, now);
            }
            eprintln!(
                "[SBH-SCANNER] the last pass for this scope dispatched candidates but nothing was reclaimed (dry-run, observe, dampened or failed); pacing it as an empty pass (consecutive={})",
                self.consecutive_empty
            );
        }
        // A forecast withdrawn while queued establishes no empty result.
    }

    /// Ask this for every request, before [`Self::cooldown_active`].
    pub(super) fn note_escalation(&mut self, request: &ScanRequest, now: Instant) {
        // Either one can hold this request back; an event pass may set only the second.
        let waits = self
            .last_empty_at
            .or(self.full_walk_last_empty_at)
            .is_some();
        self.risen_to = (waits
            && pressure_escalated(self.last_pass_level, request)
            && !rise_already_scanned_empty(self.empty_level_peak, request.pressure_level, now))
        .then_some(request.pressure_level);
    }

    /// `walks_every_root`: the request will walk every root whole (Orange and above,
    /// forced, maintenance, or a scanner without event scoping).
    pub(super) fn cooldown_active(
        &self,
        request: &ScanRequest,
        from_events: bool,
        walks_every_root: bool,
        interval_secs: u64,
        now: Instant,
    ) -> bool {
        // A delayed executor is not an empty filesystem. Avoid redispatching
        // the same scope while its previous batches are still in flight.
        // Explicit pacing overrides can replace that pass's evidence.
        if self.pending_dispatch.is_some()
            && !request.bypass_scan_pacing()
            && request.config_update.is_none()
            && request.free_pct.is_some()
        {
            return true;
        }
        if self.risen_to.is_some() {
            return false;
        }
        if from_events {
            let base = Duration::from_secs(interval_secs.max(1));
            let last_empty = self.last_empty_at.max(self.event_passes.last_empty_at);
            if last_empty.is_some_and(|last| now.saturating_duration_since(last) < base) {
                return true;
            }
            // A dirty-root event pass has its own, shorter backoff. An event
            // pass that walks every root (Orange and above) is a full walk and
            // is paced like one: waiting only the base interval re-walked a
            // barren tree every ~90 s at Critical for days (hz3, 2026-12-14).
            if !walks_every_root {
                let pause = self.event_pass_cooldown(interval_secs);
                return self
                    .event_passes
                    .last_empty_at
                    .is_some_and(|last| now.saturating_duration_since(last) < pause);
            }
        }
        if walks_every_root {
            return empty_pass_cooldown_active(
                self.full_walk_last_empty_at,
                now,
                self.full_walk_cooldown(interval_secs),
                request,
                self.full_walk_consecutive_empty,
            );
        }
        empty_pass_cooldown_active(
            self.last_empty_at,
            now,
            self.cooldown(interval_secs),
            request,
            self.consecutive_empty,
        )
    }

    /// A pass ended after `entries` of its walk. A walk that tight memory cut short
    /// does not count: on css memory stays at Warn for 1.5 minutes in the median, and
    /// every other time it goes to Critical then.
    pub(super) fn note_walk(&mut self, entries: usize, stop: Option<PassStop>, now: Instant) {
        if entries > 0 && stop != Some(PassStop::ScanPosture) {
            self.walked_at = Some(now);
        }
    }

    /// Whether this pressured scope has gone `after` or longer without a broad walk.
    /// Passes that only relieve RAM or inodes have limits of their own.
    pub(super) fn walk_overdue(
        &self,
        request: &ScanRequest,
        after: Duration,
        now: Instant,
    ) -> bool {
        request.pressure_level >= PressureLevel::Orange
            && !request.has_resource_reclaim()
            && self
                .walked_at
                .is_some_and(|at| now.saturating_duration_since(at) >= after)
    }

    pub(super) fn cooldown(&self, interval_secs: u64) -> Duration {
        effective_empty_pass_cooldown(interval_secs, self.consecutive_empty)
    }

    /// How long the next pass started by file changes waits after one that found nothing.
    pub(super) fn event_pass_cooldown(&self, interval_secs: u64) -> Duration {
        let passes = &self.event_passes;
        let empty = if passes.can_wait && !passes.cut_short {
            passes.consecutive_empty.min(EVENT_PASS_DOUBLINGS_END)
        } else {
            1
        };
        effective_empty_pass_cooldown(interval_secs.max(1), empty)
    }

    pub(super) fn full_walk_cooldown(&self, interval_secs: u64) -> Duration {
        effective_empty_pass_cooldown(interval_secs, self.full_walk_consecutive_empty)
    }

    pub(super) fn consecutive_empty(&self) -> u32 {
        self.consecutive_empty
    }

    pub(super) fn full_walk_consecutive_empty(&self) -> u32 {
        self.full_walk_consecutive_empty
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::{InodePressureConfig, ScoringConfig};
    use crate::daemon::inode_reclaim::InodeReclaimRequest;

    fn test_executor_config() -> SharedExecutorConfig {
        SharedExecutorConfig::new(
            false,
            10,
            &ScoringConfig {
                min_score: 0.0,
                ..ScoringConfig::default()
            },
            60,
            3600,
            false,
            0,
        )
    }

    fn request(path: &str, level: PressureLevel) -> ScanRequest {
        let paths = vec![PathBuf::from(path)];
        ScanRequest {
            admitted_scanner: Arc::new(ScannerConfig {
                root_paths: paths.clone(),
                ..ScannerConfig::default()
            }),
            paths,
            filesystem_reclaim: None,
            predictive_reclaim: None,
            urgency: 0.9,
            pressure_level: level,
            free_pct: Some(9.0),
            max_delete_batch: 10,
            force_full_scan: false,
            scan_now: None,
            config_update: None,
            catalog_roots: Vec::new(),
            maintenance: false,
            target_bytes: None,
            ram_reclaim: None,
            inode_reclaim: None,
        }
    }

    fn exhaust(backoffs: &mut ScanBackoffs, request: &ScanRequest, now: Instant) {
        let state = backoffs.for_request(request, now);
        for _ in 0..super::super::TERMINAL_IDLE_EMPTY_PASSES {
            state.record_empty(false, request.pressure_level, true, now);
        }
        state.last_pass_level = Some(request.pressure_level);
    }

    fn ram_request(target_bytes: u64) -> ScanRequest {
        let mut scan = request("/tmpfs", PressureLevel::Red);
        scan.ram_reclaim = Some(RamReclaimRequest::from_observed_roots(
            PathBuf::from("/tmpfs"),
            42,
            target_bytes,
            &[],
        ));
        scan
    }

    #[test]
    fn barren_mount_cannot_delay_unvisited_peer_or_dirty_subtree() {
        for level in [PressureLevel::Orange, PressureLevel::Critical] {
            let now = Instant::now();
            let mut backoffs = ScanBackoffs::default();
            let empty = request("/empty", level);
            let peer = request("/peer", level);
            let subtree = request("/empty/changed", level);
            exhaust(&mut backoffs, &empty, now);
            assert!(
                backoffs
                    .for_request(&empty, now)
                    .cooldown_active(&empty, false, true, 90, now)
            );
            assert!(
                !backoffs
                    .for_request(&peer, now)
                    .cooldown_active(&peer, false, true, 90, now)
            );
            assert!(
                !backoffs
                    .for_request(&subtree, now)
                    .cooldown_active(&subtree, true, true, 90, now)
            );
            assert!(
                backoffs
                    .for_request(&empty, now)
                    .cooldown_active(&empty, false, true, 90, now)
            );
        }
    }

    #[test]
    fn root_reordering_preserves_backoff_but_new_roots_and_resources_do_not() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let mut original = request("/a", PressureLevel::Orange);
        original.paths.push(PathBuf::from("/b"));
        exhaust(&mut backoffs, &original, now);
        let mut reordered = original.clone();
        reordered.paths.reverse();
        reordered.paths.push(PathBuf::from("/a"));
        assert!(
            backoffs
                .for_request(&reordered, now)
                .cooldown_active(&reordered, false, true, 90, now)
        );

        let mut expanded = original.clone();
        expanded.paths.push(PathBuf::from("/c"));
        assert!(
            !backoffs
                .for_request(&expanded, now)
                .cooldown_active(&expanded, false, true, 90, now)
        );

        let mut inode = original.clone();
        inode.inode_reclaim = Some(InodeReclaimRequest::from_observed_roots(
            PathBuf::from("/a"),
            1,
            100,
            10,
            2,
            &InodePressureConfig::default(),
            &[],
        ));
        assert!(
            !backoffs
                .for_request(&inode, now)
                .cooldown_active(&inode, false, true, 90, now)
        );

        let mut catalog = original.clone();
        catalog.catalog_roots.push(ExpandedCatalogRoot {
            path: PathBuf::from("/a/cache"),
            rule: "fixture",
            confidence: crate::platform::cleanup_catalog::CleanupConfidence::Definite,
            min_age: Duration::ZERO,
        });
        assert!(
            !backoffs
                .for_request(&catalog, now)
                .cooldown_active(&catalog, false, true, 90, now)
        );
    }

    #[test]
    fn changed_ram_recovery_target_does_not_inherit_empty_backoff() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let mut first = request("/tmpfs", PressureLevel::Red);
        first.ram_reclaim = Some(RamReclaimRequest::from_observed_roots(
            PathBuf::from("/tmpfs"),
            42,
            4096,
            &[],
        ));
        exhaust(&mut backoffs, &first, now);
        assert!(
            backoffs
                .for_request(&first, now)
                .cooldown_active(&first, false, true, 90, now)
        );

        let mut next = first.clone();
        next.ram_reclaim = Some(RamReclaimRequest::from_observed_roots(
            PathBuf::from("/tmpfs"),
            42,
            8192,
            &[],
        ));
        assert!(
            !backoffs
                .for_request(&next, now)
                .cooldown_active(&next, false, true, 90, now),
            "a greater swap shortfall must not inherit another pass's cooldown"
        );
        assert!(
            backoffs
                .for_request(&first, now)
                .cooldown_active(&first, false, true, 90, now)
        );
    }

    #[test]
    fn shrinking_ram_goals_retain_empty_backoff_and_allow_pressure_escalation() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let original = ram_request(8192);
        exhaust(&mut backoffs, &original, now);
        let empty_passes = backoffs.for_request(&original, now).consecutive_empty();

        // Recovery and oscillation below the already-inspected goal do not
        // establish new candidates or retire the existing empty evidence.
        for target in [8191, 4096, 2048, 8192] {
            let next = ram_request(target);
            let state = backoffs.for_request(&next, now);
            assert!(state.cooldown_active(&next, false, true, 90, now));
            assert_eq!(state.consecutive_empty(), empty_passes);
        }
        assert_eq!(backoffs.scopes.len(), 1);

        let larger = ram_request(16_384);
        assert!(
            !backoffs
                .for_request(&larger, now)
                .cooldown_active(&larger, false, true, 90, now)
        );
        assert_eq!(backoffs.scopes.len(), 2);

        let mut critical = ram_request(4096);
        critical.pressure_level = PressureLevel::Critical;
        let state = backoffs.for_request(&critical, now);
        state.note_escalation(&critical, now);
        assert!(!state.cooldown_active(&critical, false, true, 90, now));
    }

    #[test]
    fn shrinking_ram_goals_wait_for_the_original_executor_result() {
        let now = Instant::now();
        let shared = test_executor_config();
        for reclaimed in [false, true] {
            let mut backoffs = ScanBackoffs::default();
            let original = ram_request(8192);
            exhaust(&mut backoffs, &original, now);
            let progress = Arc::new(ScanDispatchProgress::default());
            let receipt = progress.receipt();
            let state = backoffs.for_request(&original, now);
            let empty_passes = state.consecutive_empty();
            state.record_dispatch(progress, None, true);

            let smaller = ram_request(4096);
            assert!(
                backoffs
                    .for_request(&smaller, now)
                    .cooldown_active(&smaller, false, true, 0, now),
                "a reduced goal cannot duplicate its pending predecessor"
            );
            assert_eq!(backoffs.scopes.len(), 1);

            if reclaimed {
                receipt.note_reclaim();
            }
            drop(receipt);
            backoffs.confirm_dispatches(&shared, now);
            let state = backoffs.for_request(&smaller, now);
            assert!(state.pending_dispatch.is_none());
            assert_eq!(
                state.consecutive_empty(),
                if reclaimed { 0 } else { empty_passes + 1 }
            );
            assert_eq!(
                state.cooldown_active(&smaller, false, true, 90, now),
                !reclaimed
            );
        }
    }

    #[test]
    fn broader_pending_ram_pass_and_its_result_take_precedence_over_an_older_scope() {
        let now = Instant::now();
        let shared = test_executor_config();
        for reclaimed in [false, true] {
            let mut backoffs = ScanBackoffs::default();
            let original = ram_request(4096);
            exhaust(&mut backoffs, &original, now);
            let larger = ram_request(8192);
            let progress = Arc::new(ScanDispatchProgress::default());
            let receipt = progress.receipt();
            let state = backoffs.for_request(&larger, now);
            state.begin_pass(false);
            state.last_pass_level = Some(larger.pressure_level);
            state.record_dispatch(Arc::clone(&progress), None, true);

            let later = now + Duration::from_hours(24);
            let smaller = ram_request(2048);
            let state = backoffs.for_request(&smaller, later);
            assert!(state.cooldown_active(&smaller, false, true, 0, later));
            assert!(Arc::ptr_eq(
                &state.pending_dispatch.as_ref().unwrap().0,
                &progress,
            ));
            assert_eq!(backoffs.scopes.len(), 2);

            if reclaimed {
                receipt.note_reclaim();
            }
            drop(receipt);
            backoffs.confirm_dispatches(&shared, later);
            let state = backoffs.for_request(&smaller, later);
            assert!(state.pending_dispatch.is_none());
            assert_eq!(
                state.consecutive_empty(),
                u32::from(!reclaimed),
                "the actual later result wins over the older empty scope"
            );
        }
    }

    #[test]
    fn only_a_started_smaller_ram_pass_narrows_the_scope_of_its_next_result() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let original = ram_request(8192);
        let smaller = ram_request(4096);
        exhaust(&mut backoffs, &original, now);

        // Merely deferring a smaller request must retain the broader pass's
        // original evidence, including when its goal is requested again.
        assert!(
            backoffs
                .for_request(&smaller, now)
                .cooldown_active(&smaller, false, true, 90, now)
        );
        assert!(
            backoffs
                .for_request(&original, now)
                .cooldown_active(&original, false, true, 90, now)
        );
        assert_eq!(backoffs.scopes.len(), 1);

        let later = now + Duration::from_hours(24);
        let state = backoffs.for_request(&smaller, later);
        assert!(!state.cooldown_active(&smaller, false, true, 90, later));
        state.begin_pass(false);
        state.record_empty(false, smaller.pressure_level, true, later);
        assert!(
            backoffs
                .for_request(&smaller, later)
                .cooldown_active(&smaller, false, true, 90, later)
        );
        assert!(
            !backoffs
                .for_request(&original, later)
                .cooldown_active(&original, false, true, 90, later),
            "a smaller pass cannot renew empty evidence for a larger goal"
        );
        assert_eq!(backoffs.scopes.len(), 2);
    }

    #[test]
    fn smaller_ram_goals_do_not_hide_changed_mounts_or_replaced_roots() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let observed = crate::monitor::fs_stats::ObservedDirectory::collect(&root).unwrap();
        let make_request = |mount: PathBuf, target_bytes| {
            let mut scan = request(&root.to_string_lossy(), PressureLevel::Red);
            scan.ram_reclaim = Some(RamReclaimRequest::new(
                mount,
                observed.identity.device_id,
                target_bytes,
                std::slice::from_ref(&root),
            ));
            scan
        };
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let original = make_request(directory.path().to_owned(), 8192);
        exhaust(&mut backoffs, &original, now);

        let peer = make_request(directory.path().join("another-mount"), 4096);
        assert!(
            !backoffs
                .for_request(&peer, now)
                .cooldown_active(&peer, false, true, 90, now)
        );

        // Keep both directories alive so the inode cannot be reused. The
        // configured path is unchanged, but its admitted identity is new.
        std::fs::rename(&root, directory.path().join("retired-root")).unwrap();
        std::fs::create_dir(&root).unwrap();
        let replacement = make_request(directory.path().to_owned(), 4096);
        assert!(!backoffs.for_request(&replacement, now).cooldown_active(
            &replacement,
            false,
            true,
            90,
            now
        ));
    }

    #[test]
    fn changed_inode_recovery_goal_does_not_inherit_empty_backoff() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let mut first = request("/a", PressureLevel::Red);
        first.inode_reclaim = Some(InodeReclaimRequest::from_observed_roots(
            PathBuf::from("/a"),
            42,
            1_000,
            200,
            10,
            &InodePressureConfig::default(),
            &[],
        ));
        exhaust(&mut backoffs, &first, now);
        assert!(
            backoffs
                .for_request(&first, now)
                .cooldown_active(&first, false, true, 90, now)
        );

        let mut next = first.clone();
        next.inode_reclaim = Some(InodeReclaimRequest::from_observed_roots(
            PathBuf::from("/a"),
            42,
            1_000,
            400,
            10,
            &InodePressureConfig::default(),
            &[],
        ));
        assert!(
            !backoffs
                .for_request(&next, now)
                .cooldown_active(&next, false, true, 90, now),
            "a stricter inode recovery goal must be scanned independently"
        );
        assert!(
            backoffs
                .for_request(&first, now)
                .cooldown_active(&first, false, true, 90, now),
            "the original inode objective keeps its own empty evidence"
        );
    }

    #[test]
    fn failed_dispatch_is_charged_to_its_original_scope() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let shared = test_executor_config();
        let original = request("/a", PressureLevel::Orange);
        let peer = request("/b", PressureLevel::Orange);
        for expected_empty in 1..=2 {
            let progress = Arc::new(ScanDispatchProgress::default());
            let receipt = progress.receipt();
            let state = backoffs.for_request(&original, now);
            state.begin_pass(false);
            state.last_pass_level = Some(original.pressure_level);
            state.record_dispatch(progress, None, true);
            drop(receipt);
            backoffs.confirm_dispatches(&shared, now);
            assert_eq!(
                backoffs.for_request(&original, now).consecutive_empty(),
                expected_empty
            );
            assert!(
                !backoffs
                    .for_request(&peer, now)
                    .cooldown_active(&peer, false, true, 90, now)
            );
        }
        let progress = Arc::new(ScanDispatchProgress::default());
        let receipt = progress.receipt();
        backoffs
            .for_request(&original, now)
            .record_dispatch(progress, None, true);
        receipt.note_reclaim();
        drop(receipt);
        backoffs.confirm_dispatches(&shared, now);
        assert_eq!(backoffs.for_request(&original, now).consecutive_empty(), 0);
    }

    #[test]
    fn successful_peer_cannot_confirm_a_delayed_or_empty_scope() {
        let now = Instant::now();
        let shared = test_executor_config();
        let mut backoffs = ScanBackoffs::default();
        let empty = request("/empty", PressureLevel::Critical);
        let peer = request("/peer", PressureLevel::Critical);
        exhaust(&mut backoffs, &empty, now);
        let before = backoffs.for_request(&empty, now).consecutive_empty();
        let progress = Arc::new(ScanDispatchProgress::default());
        let waiting = progress.receipt();
        backoffs
            .for_request(&empty, now)
            .record_dispatch(progress, None, true);

        let peer_progress = Arc::new(ScanDispatchProgress::default());
        let completed = peer_progress.receipt();
        backoffs
            .for_request(&peer, now)
            .record_dispatch(peer_progress, None, true);
        completed.note_reclaim();
        drop(completed);
        backoffs.confirm_dispatches(&shared, now);
        assert_eq!(backoffs.for_request(&peer, now).consecutive_empty(), 0);
        assert_eq!(
            backoffs.for_request(&empty, now).consecutive_empty(),
            before
        );
        assert!(
            backoffs
                .for_request(&empty, now)
                .cooldown_active(&empty, false, true, 0, now),
            "pending executor work stays pending even with no empty-pass interval"
        );

        drop(waiting);
        backoffs.confirm_dispatches(&shared, now);
        assert_eq!(
            backoffs.for_request(&empty, now).consecutive_empty(),
            before + 1,
            "peer success cannot reset this scope's accumulated empty evidence"
        );
    }

    #[test]
    fn every_queued_batch_and_clone_must_finish_before_confirming_the_pass() {
        let now = Instant::now();
        let shared = test_executor_config();
        let mut state = ScanBackoff::default();
        state.record_empty(false, PressureLevel::Orange, true, now);
        let progress = Arc::new(ScanDispatchProgress::default());
        let first = progress.receipt();
        let queued_copy = first.clone();
        let second = progress.receipt();
        state.record_dispatch(Arc::clone(&progress), None, true);
        first.note_reclaim();
        drop(first);
        state.confirm_dispatch(&shared, now);
        assert_eq!(state.consecutive_empty(), 1);
        drop(second);
        state.confirm_dispatch(&shared, now);
        assert_eq!(state.consecutive_empty(), 1);
        assert!(!progress.is_complete());
        drop(queued_copy);
        state.confirm_dispatch(&shared, now);
        assert!(progress.is_complete());
        assert_eq!(state.consecutive_empty(), 0);
        assert!(state.pending_dispatch.is_none());
    }

    #[test]
    fn a_forced_replacement_cannot_inherit_its_predecessors_late_success() {
        let now = Instant::now();
        let shared = test_executor_config();
        let mut state = ScanBackoff::default();
        let original = request("/root", PressureLevel::Orange);
        let progress = Arc::new(ScanDispatchProgress::default());
        let delayed = progress.receipt();
        state.record_dispatch(progress, None, true);
        assert!(state.cooldown_active(&original, false, true, 90, now));

        let mut forced = original.clone();
        forced.force_full_scan = true;
        assert!(!state.cooldown_active(&forced, false, true, 90, now));
        state.begin_pass(false);
        state.record_empty(false, forced.pressure_level, true, now);
        delayed.note_reclaim();
        drop(delayed);
        state.confirm_dispatch(&shared, now);
        assert_eq!(state.consecutive_empty(), 1);
        assert!(state.cooldown_active(&original, false, true, 90, now));
    }

    #[test]
    fn escalation_and_threshold_flapping_remain_scoped() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let orange = request("/a", PressureLevel::Orange);
        let red = request("/a", PressureLevel::Red);
        let peer = request("/b", PressureLevel::Orange);
        exhaust(&mut backoffs, &orange, now);
        exhaust(&mut backoffs, &peer, now);
        backoffs.for_request(&red, now).note_escalation(&red, now);
        assert!(
            !backoffs
                .for_request(&red, now)
                .cooldown_active(&red, false, true, 90, now)
        );
        assert!(
            backoffs
                .for_request(&peer, now)
                .cooldown_active(&peer, false, true, 90, now)
        );

        exhaust(&mut backoffs, &red, now);
        let state = backoffs.for_request(&orange, now);
        state.record_empty(false, orange.pressure_level, true, now);
        state.last_pass_level = Some(orange.pressure_level);
        backoffs.for_request(&red, now).note_escalation(&red, now);
        assert!(
            backoffs
                .for_request(&red, now)
                .cooldown_active(&red, false, true, 90, now)
        );
    }

    #[test]
    fn policy_change_withdraws_empty_evidence_and_dynamic_scopes_stay_bounded() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let scanner = ScannerConfig::default();
        let mut scoring = ScoringConfig::default();
        let original = request("/a", PressureLevel::Orange);
        backoffs.reconfigure(&scanner, &scoring);
        exhaust(&mut backoffs, &original, now);
        backoffs.reconfigure(&scanner, &scoring);
        assert!(
            backoffs
                .for_request(&original, now)
                .cooldown_active(&original, false, true, 90, now)
        );
        scoring.min_score += 0.01;
        backoffs.reconfigure(&scanner, &scoring);
        assert!(
            !backoffs
                .for_request(&original, now)
                .cooldown_active(&original, false, true, 90, now)
        );
        for i in 0..MAX_SCOPES + 10 {
            let dynamic = request(&format!("/changed/{i}"), PressureLevel::Orange);
            backoffs.for_request(&dynamic, now + Duration::from_secs(i as u64));
        }
        assert_eq!(backoffs.scopes.len(), MAX_SCOPES);
        assert!(
            !backoffs
                .for_request(&original, now)
                .cooldown_active(&original, false, true, 90, now)
        );
    }

    /// bd-3hw8, the v0.9.4 gate failure: Green/Yellow event passes that walked
    /// only a dirty root grew the streak that paced the next Orange full walk,
    /// so a target that aged in after the first full walks waited 160 s.
    #[test]
    fn dirty_root_passes_do_not_push_out_the_next_full_walk() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut backoffs = ScanBackoffs::default();
        let orange = request("/fixture", PressureLevel::Orange);
        let yellow = request("/fixture", PressureLevel::Yellow);
        let state = backoffs.for_request(&orange, start);
        for secs in [0, 5, 15] {
            state.record_empty(false, PressureLevel::Orange, true, at(secs));
        }
        for secs in [28, 40, 85] {
            state.record_empty(false, PressureLevel::Yellow, false, at(secs));
        }
        assert_eq!(state.consecutive_empty(), 6);
        assert_eq!(state.full_walk_consecutive_empty(), 3);
        assert_eq!(state.full_walk_cooldown(5), Duration::from_secs(20));
        // Same scope: the Yellow request reuses the Orange entry.
        let state = backoffs.for_request(&yellow, at(90));
        assert!(
            state.cooldown_active(&yellow, false, false, 5, at(90)),
            "the next dirty-root pass still waits on every empty pass"
        );
        let state = backoffs.for_request(&orange, at(90));
        assert!(
            !state.cooldown_active(&orange, false, true, 5, at(90)),
            "the full walk waits only on the full walks (last one at 15 s, cooldown 20 s)"
        );
        // A full walk that finds nothing still backs off.
        state.record_empty(false, PressureLevel::Orange, true, at(90));
        assert_eq!(state.full_walk_consecutive_empty(), 4);
        assert!(state.cooldown_active(&orange, false, true, 5, at(120)));
        assert!(!state.cooldown_active(&orange, false, true, 5, at(131)));
    }

    /// bd-0ggy: each empty event pass restarted the pressure-driven pass's wait
    /// and made it longer. That pass alone may send a Yellow mount to idle.
    #[test]
    fn event_passes_do_not_hold_back_the_pass_that_can_park_the_mount() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let shared = test_executor_config();
        let mut backoffs = ScanBackoffs::default();
        let yellow = request("/fixture", PressureLevel::Yellow);
        let state = backoffs.for_request(&yellow, start);
        state.begin_pass(false);
        state.record_empty(false, PressureLevel::Yellow, false, start);

        // Files keep changing. The third pass dispatches, and nothing is freed.
        for secs in [90, 180, 270] {
            assert!(state.cooldown_active(&yellow, true, false, 90, at(secs - 1)));
            assert!(!state.cooldown_active(&yellow, true, false, 90, at(secs)));
            state.begin_pass(true);
            if secs == 270 {
                state.record_dispatch(Arc::new(ScanDispatchProgress::default()), None, false);
                state.confirm_dispatch(&shared, at(secs));
            } else {
                state.record_empty(false, PressureLevel::Yellow, false, at(secs));
            }
            assert_eq!(state.consecutive_empty(), 1, "{secs}");
            assert!(
                !state.cooldown_active(&yellow, false, false, 90, at(secs)),
                "{secs}: 90 s have passed since the last pressure-driven pass"
            );
        }

        // Its own empty passes still back off, and they pace event passes too.
        state.begin_pass(false);
        state.record_empty(false, PressureLevel::Yellow, false, at(280));
        assert!(state.cooldown_active(&yellow, true, false, 90, at(369)));
        assert!(!state.cooldown_active(&yellow, true, false, 90, at(370)));
        assert!(state.cooldown_active(&yellow, false, false, 90, at(459)));
        assert!(!state.cooldown_active(&yellow, false, false, 90, at(460)));

        // A pass that freed something leaves no wait behind.
        state.begin_pass(true);
        state.record_empty(false, PressureLevel::Yellow, false, at(460));
        assert!(state.cooldown_active(&yellow, true, false, 90, at(461)));
        let progress = Arc::new(ScanDispatchProgress::default());
        let receipt = progress.receipt();
        state.record_dispatch(progress, None, false);
        receipt.note_reclaim();
        drop(receipt);
        state.confirm_dispatch(&shared, at(461));
        assert!(!state.cooldown_active(&yellow, true, false, 90, at(461)));
    }

    /// bd-ira0: files that keep changing started a pass every 90 s for days, although
    /// nothing that just changed may go at Yellow for the next 12 hours.
    #[test]
    fn event_passes_that_find_nothing_come_less_often_but_an_unfinished_walk_goes_on() {
        const FINISHED: bool = false;
        const CUT_SHORT: bool = true;
        let shared = test_executor_config();
        let yellow = request("/fixture", PressureLevel::Yellow);
        // The pause that follows each pass. With no idle hours a file can go
        // right after it changed, so the passes keep their pace.
        for (idle_hours, passes) in [
            (
                12,
                &[
                    (FINISHED, 90),
                    (FINISHED, 180),
                    (CUT_SHORT, 90),
                    (CUT_SHORT, 90),
                    (FINISHED, 360),
                    (FINISHED, 720),
                    (FINISHED, 720),
                ][..],
            ),
            (0, &[(FINISHED, 90), (FINISHED, 90), (FINISHED, 90)]),
        ] {
            let mut backoffs = ScanBackoffs::default();
            backoffs.reconfigure(
                &yellow.admitted_scanner,
                &ScoringConfig {
                    definite_floor_maintenance_idle_hours: idle_hours,
                    ..ScoringConfig::default()
                },
            );
            let mut now = Instant::now();
            for (timed_out, pause) in passes {
                let state = backoffs.for_request(&yellow, now);
                assert!(!state.cooldown_active(&yellow, true, false, 90, now));
                state.begin_pass(true);
                state.record_empty(*timed_out, PressureLevel::Yellow, true, now);
                assert_eq!(state.event_pass_cooldown(90), Duration::from_secs(*pause));
                now += Duration::from_secs(pause - 1);
                assert!(state.cooldown_active(&yellow, true, false, 90, now));
                assert!(
                    !state.cooldown_active(&yellow, false, false, 90, now),
                    "the pressure-driven pass does not wait for it"
                );
                now += Duration::from_secs(1);
            }

            // One that frees something starts over.
            let state = backoffs.for_request(&yellow, now);
            state.begin_pass(true);
            let progress = Arc::new(ScanDispatchProgress::default());
            let receipt = progress.receipt();
            state.record_dispatch(progress, None, false);
            receipt.note_reclaim();
            drop(receipt);
            state.confirm_dispatch(&shared, now);
            assert!(!state.cooldown_active(&yellow, true, false, 90, now));
            state.begin_pass(true);
            state.record_empty(FINISHED, PressureLevel::Yellow, false, now);
            assert_eq!(state.event_pass_cooldown(90), Duration::from_secs(90));
        }
    }

    /// After a reload an event pass walks a root whole. Rising pressure still
    /// cancels the wait that leaves, without an empty pressure-driven pass before.
    #[test]
    fn rising_pressure_cancels_the_wait_after_an_event_pass_that_walked_everything() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let yellow = request("/fixture", PressureLevel::Yellow);
        let state = backoffs.for_request(&yellow, now);
        state.begin_pass(true);
        state.last_pass_level = Some(PressureLevel::Yellow);
        state.record_empty(false, PressureLevel::Yellow, true, now);
        let orange = request("/fixture", PressureLevel::Orange);
        let state = backoffs.for_request(&orange, now);
        assert!(state.cooldown_active(&orange, false, true, 90, now));
        state.note_escalation(&orange, now);
        assert!(!state.cooldown_active(&orange, false, true, 90, now));
        state.begin_pass(false);
        assert!(!state.cooldown_active(&yellow, true, false, 90, now));
    }

    /// bd-4q94: ovh-a's RAM disk was Yellow as a disk and Red as a special location. Each
    /// Red request ended every wait and was then put off by the duty cycle, so the next
    /// event pass took the turn: 481 of them in 12 hours, and not one Red pass.
    #[test]
    fn a_rise_that_is_put_off_ends_nobody_elses_wait() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut backoffs = ScanBackoffs::default();
        let yellow = request("/tmp", PressureLevel::Yellow);
        let red = request("/tmp", PressureLevel::Red);
        let state = backoffs.for_request(&yellow, start);
        state.begin_pass(true);
        state.record_empty(true, PressureLevel::Yellow, true, start);
        state.last_pass_level = Some(PressureLevel::Yellow);

        let waits = |backoffs: &mut ScanBackoffs, scan: &ScanRequest, from_events, now| {
            let state = backoffs.for_request(scan, now);
            state.note_escalation(scan, now);
            state.cooldown_active(scan, from_events, true, 90, now)
        };
        for secs in [1, 5, 15, 89] {
            assert!(!waits(&mut backoffs, &red, false, at(secs)), "{secs}");
            assert!(waits(&mut backoffs, &yellow, true, at(secs)), "{secs}");
        }

        // Once the Red pass runs, the old streak is over and its own begins.
        assert!(!waits(&mut backoffs, &red, false, at(90)));
        let state = backoffs.for_request(&red, at(90));
        state.begin_pass(false);
        assert!(!state.cooldown_active(&yellow, true, true, 90, at(90)));
        state.record_empty(false, PressureLevel::Red, true, at(95));
        state.last_pass_level = Some(PressureLevel::Red);
        assert_eq!(state.consecutive_empty(), 1);
        assert!(waits(&mut backoffs, &yellow, true, at(184)));
        assert!(!waits(&mut backoffs, &yellow, true, at(185)));
    }

    /// bd-pkyw: each pressured scope counts for itself, and only from its last walk.
    #[test]
    fn a_walk_is_overdue_only_where_pressure_had_none_for_long_enough() {
        let start = Instant::now();
        let late = start + HELD_WALK_AFTER;
        let mut backoffs = ScanBackoffs::default();
        let overdue = |backoffs: &mut ScanBackoffs, scan: &ScanRequest, now| {
            backoffs
                .for_request(scan, now)
                .walk_overdue(scan, HELD_WALK_AFTER, now)
        };
        for level in [
            PressureLevel::Critical,
            PressureLevel::Red,
            PressureLevel::Orange,
        ] {
            let scan = request("/a", level);
            assert!(!overdue(&mut backoffs, &scan, start), "{level:?}");
            assert!(
                !overdue(&mut backoffs, &scan, start + Duration::from_mins(29)),
                "{level:?}"
            );
            assert!(overdue(&mut backoffs, &scan, late), "{level:?}");
        }
        for calm in [PressureLevel::Yellow, PressureLevel::Green] {
            assert!(!overdue(&mut backoffs, &request("/a", calm), late));
        }
        let ram = ram_request(8192);
        assert!(!overdue(&mut backoffs, &ram, start));
        assert!(!overdue(&mut backoffs, &ram, late));

        // The walk of another scope does not count here, nor does a pass without a walk
        // or a walk that tight memory cut short.
        let (scan, peer) = (
            request("/a", PressureLevel::Red),
            request("/b", PressureLevel::Red),
        );
        backoffs.for_request(&peer, late).note_walk(9, None, late);
        exhaust(&mut backoffs, &scan, late);
        for (entries, stop) in [
            (0, None),
            (0, Some(PassStop::ScanPosture)),
            (9, Some(PassStop::ScanPosture)),
        ] {
            backoffs
                .for_request(&scan, late)
                .note_walk(entries, stop, late);
            assert!(overdue(&mut backoffs, &scan, late), "{entries} {stop:?}");
        }
        let mut walked = late;
        for stop in [None, Some(PassStop::Wall), Some(PassStop::Cpu)] {
            backoffs
                .for_request(&scan, walked)
                .note_walk(9, stop, walked);
            assert!(!overdue(&mut backoffs, &scan, walked), "{stop:?}");
            walked += HELD_WALK_AFTER;
            assert!(overdue(&mut backoffs, &scan, walked), "{stop:?}");
        }
    }

    /// An event pass at Orange and above walks every root, so the full-walk
    /// backoff paces it. Before, it waited only the base interval: hz3 at
    /// Critical re-walked its whole tree every ~96 s, 1,526 empty passes in a
    /// row, and every pressured host did 9 to 146 empty full walks an hour.
    #[test]
    fn event_passes_that_walk_every_root_keep_the_full_walk_backoff() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        for (level, release_secs) in [
            (PressureLevel::Orange, 32 * 90),
            (PressureLevel::Red, 300),
            (PressureLevel::Critical, 300),
        ] {
            let mut backoffs = ScanBackoffs::default();
            let scan = request("/fixture", level);
            let state = backoffs.for_request(&scan, start);
            for _ in 0..6 {
                state.record_empty(false, level, true, start);
            }
            state.last_pass_level = Some(level);
            assert!(
                state.cooldown_active(&scan, true, true, 90, at(91)),
                "{level:?}: an event full walk waits out the full-walk backoff"
            );
            assert!(
                state.cooldown_active(&scan, true, true, 90, at(release_secs - 1)),
                "{level:?}"
            );
            assert!(
                !state.cooldown_active(&scan, true, true, 90, at(release_secs + 1)),
                "{level:?}: released at the capped full-walk cooldown"
            );
            assert!(
                !state.cooldown_active(&scan, true, false, 90, at(91)),
                "{level:?}: a dirty-root event pass still waits only the base interval"
            );
        }
    }

    /// An event full walk waits at least the base interval even while Red or
    /// Critical would let a pressure-driven pass skip pacing.
    #[test]
    fn event_full_walks_still_wait_the_base_interval_under_rising_danger() {
        let start = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let critical = request("/fixture", PressureLevel::Critical);
        let state = backoffs.for_request(&critical, start);
        state.record_empty(false, PressureLevel::Critical, true, start);
        let soon = start + Duration::from_secs(30);
        assert!(!state.cooldown_active(&critical, false, true, 90, soon));
        assert!(state.cooldown_active(&critical, true, true, 90, soon));
        let later = start + Duration::from_secs(91);
        assert!(!state.cooldown_active(&critical, true, true, 90, later));
    }

    /// Terminal idle at Red is reached by empty full walks, not by dirty-root passes.
    #[test]
    fn dirty_root_passes_do_not_put_red_into_terminal_idle() {
        let now = Instant::now();
        let mut backoffs = ScanBackoffs::default();
        let red = request("/fixture", PressureLevel::Red);
        let state = backoffs.for_request(&red, now);
        for _ in 0..super::super::TERMINAL_IDLE_EMPTY_PASSES {
            state.record_empty(false, PressureLevel::Yellow, false, now);
        }
        assert!(!state.cooldown_active(&red, false, true, 90, now));
        for _ in 0..super::super::TERMINAL_IDLE_EMPTY_PASSES {
            state.record_empty(false, PressureLevel::Red, true, now);
        }
        assert!(state.cooldown_active(&red, false, true, 90, now));
    }

    /// A dispatching pass that reclaimed nothing counts toward the full-walk
    /// streak only when it walked every root; a confirmed reclaim resets both.
    #[test]
    fn unproductive_dispatches_count_for_full_walks_only_when_every_root_was_walked() {
        let now = Instant::now();
        let shared = test_executor_config();
        for (walked_every_root, reclaimed, full_after) in [
            (false, false, 0),
            (true, false, 1),
            (true, true, 0),
            (false, true, 0),
        ] {
            let mut backoffs = ScanBackoffs::default();
            let orange = request("/fixture", PressureLevel::Orange);
            let state = backoffs.for_request(&orange, now);
            if reclaimed {
                state.record_empty(false, PressureLevel::Orange, true, now);
            }
            let progress = Arc::new(ScanDispatchProgress::default());
            let receipt = progress.receipt();
            state.record_dispatch(progress, None, walked_every_root);
            if reclaimed {
                receipt.note_reclaim();
            }
            drop(receipt);
            backoffs.confirm_dispatches(&shared, now);
            let state = backoffs.for_request(&orange, now);
            assert_eq!(
                state.full_walk_consecutive_empty(),
                full_after,
                "walked_every_root={walked_every_root} reclaimed={reclaimed}"
            );
            assert_eq!(state.consecutive_empty(), u32::from(!reclaimed));
        }
    }
}
