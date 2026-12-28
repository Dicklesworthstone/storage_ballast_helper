//! Off-thread Linux watch installation with a nonblocking, fail-closed handoff.
//!
//! Startup leaves reconciliation active; rebuilds keep the live backend
//! draining while discovery and registration run. One process-wide admission
//! slot bounds abandoned workers even across repeated
//! event-source replacements. A kernel-blocked operation cannot be interrupted,
//! but it cannot block the scanner or cause replacement workers to accumulate.
//! The slot is released only when the worker actually exits, not on cancellation.

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Instant;

use super::inotify_backend::{INSTALL_TIME_BUDGET, LinuxInotifyBackend};
use super::watch_planner::RootBinding;
use super::{
    EventBackendKind, EventInvalidation, EventRateTracker, EventSourceBackend,
    EventSourceCapability, EventSourceConfig, EventSourcePlan, ScannerEventSource,
    ScannerEventSourceMode, WATCH_REPAIR_INTERVAL,
};

/// The three admission slots. An unavailable absent path must not occupy the
/// verification slot for healthy, already watched roots. All of them survive
/// source replacement.
#[derive(Clone, Default)]
struct Gates {
    rebuild: Arc<AtomicBool>,
    roots: Arc<AtomicBool>,
    absent_roots: Arc<AtomicBool>,
}

fn gates() -> Gates {
    static GATES: OnceLock<Gates> = OnceLock::new();
    #[cfg(test)]
    if let Some(own) = OWN_GATES.with_borrow(Clone::clone) {
        return own;
    }
    GATES.get_or_init(Gates::default).clone()
}

fn global_gate() -> Arc<AtomicBool> {
    gates().rebuild
}

fn root_audit_gate() -> Arc<AtomicBool> {
    gates().roots
}

fn absent_root_audit_gate() -> Arc<AtomicBool> {
    gates().absent_roots
}

struct Permit(Arc<AtomicBool>);

impl Permit {
    fn acquire(gate: Arc<AtomicBool>) -> io::Result<Self> {
        gate.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "a recursive inotify rebuild is still running",
                )
            })?;
        Ok(Self(gate))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Re-resolve configured roots away from the live event drain. A blocked
/// lookup retains the process-wide slot even after its consumer is dropped.
#[derive(Debug)]
pub(super) struct RootAudit {
    completed: Receiver<io::Result<RootAuditOutcome>>,
    cancelled: Arc<AtomicBool>,
    pub(super) admitted_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RootAuditOutcome {
    Unchanged,
    /// Present roots were verified, but absence cannot be published anymore.
    AbsentRootChanged,
}

impl RootAudit {
    pub(super) fn start(
        bindings: &[RootBinding],
        absent: &BTreeSet<PathBuf>,
        now: Instant,
    ) -> io::Result<Self> {
        // A busy or stalled audit must not repeatedly copy a large configured
        // root set on every drain merely to discover that it has no slot.
        let permit = Permit::acquire(root_audit_gate())?;
        Self::check_roots(
            permit,
            bindings.to_vec(),
            absent.iter().cloned().collect(),
            now,
        )
    }

    fn start_absent(absent: &[PathBuf], now: Instant) -> io::Result<Self> {
        let permit = Permit::acquire(absent_root_audit_gate())?;
        Self::check_roots(permit, Vec::new(), absent.to_vec(), now)
    }

    fn check_roots(
        permit: Permit,
        bindings: Vec<RootBinding>,
        absent: Vec<PathBuf>,
        now: Instant,
    ) -> io::Result<Self> {
        Self::spawn_with_permit(permit, now, move |cancelled| {
            let started = Instant::now();
            let check = || {
                if cancelled.load(Ordering::Acquire) {
                    Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "root audit cancelled",
                    ))
                } else if started.elapsed() >= INSTALL_TIME_BUDGET {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "root audit deadline exceeded",
                    ))
                } else {
                    Ok(())
                }
            };
            for binding in &bindings {
                check()?;
                binding.unchanged()?;
            }
            for root in &absent {
                check()?;
                if !matches!(std::fs::symlink_metadata(root), Err(error) if error.kind() == io::ErrorKind::NotFound)
                {
                    check()?;
                    return Ok(RootAuditOutcome::AbsentRootChanged);
                }
            }
            check()?;
            Ok(RootAuditOutcome::Unchanged)
        })
    }

    fn spawn_with_permit(
        permit: Permit,
        now: Instant,
        audit: impl FnOnce(&AtomicBool) -> io::Result<RootAuditOutcome> + Send + 'static,
    ) -> io::Result<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (sender, completed) = mpsc::sync_channel(1);
        let _worker = thread::Builder::new()
            .name("sbh-watch-roots".to_string())
            .spawn(move || {
                let _permit = permit;
                let result = audit(&worker_cancelled);
                let _ = sender.try_send(result);
            })?;
        Ok(Self {
            completed,
            cancelled,
            admitted_at: now,
        })
    }

    #[cfg(test)]
    fn spawn(
        gate: Arc<AtomicBool>,
        now: Instant,
        audit: impl FnOnce(&AtomicBool) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        Self::spawn_with_permit(Permit::acquire(gate)?, now, move |cancelled| {
            audit(cancelled).map(|()| RootAuditOutcome::Unchanged)
        })
    }

    pub(super) fn poll(&self, now: Instant) -> Option<io::Result<RootAuditOutcome>> {
        if now.saturating_duration_since(self.admitted_at) >= REBUILD_OVERDUE_AFTER {
            return Some(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "root audit result expired",
            )));
        }
        match self.completed.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Err(io::Error::other(
                "root audit worker exited without a result",
            ))),
        }
    }
}

impl Drop for RootAudit {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

/// Recheck missing configured roots without letting a stalled path lookup
/// block event delivery or verification of the healthy watches. Unknown or
/// expired absence cannot authorize a complete coverage claim.
pub(super) fn poll_absent_roots(source: &mut ScannerEventSource, now: Instant) -> bool {
    if source.config.mode == ScannerEventSourceMode::ReconciliationOnly
        || source.config.watch_budget == 0
        || source.capability.absent_roots.is_empty()
    {
        source.absent_audit = None;
        return false;
    }
    if let Some(audit) = source.absent_audit.take() {
        let Some(result) = audit.poll(now) else {
            source.absent_audit = Some(audit);
            return false;
        };
        return match result {
            Ok(RootAuditOutcome::Unchanged) => {
                // Queue residence does not renew the observation's lifetime.
                source.absent_checked_at = audit.admitted_at;
                false
            }
            Ok(RootAuditOutcome::AbsentRootChanged) => revoke_absence(
                source,
                now,
                "previously absent event root changed; reconcile coverage".to_string(),
            ),
            Err(error) => revoke_absence(
                source,
                now,
                format!("absent event root inspection unavailable: {error}"),
            ),
        };
    }
    let elapsed = now.saturating_duration_since(source.absent_checked_at);
    if elapsed < WATCH_REPAIR_INTERVAL {
        return false;
    }
    match RootAudit::start_absent(&source.capability.absent_roots, now) {
        Ok(audit) => {
            source.absent_audit = Some(audit);
            false
        }
        // A replaced source may have left a native lookup running. Retry
        // admission without copying its roots, but do not trust old absence
        // indefinitely just because the occupied worker cannot be cancelled.
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock && elapsed < WATCH_REPAIR_INTERVAL * 2 =>
        {
            false
        }
        Err(error) => revoke_absence(
            source,
            now,
            format!("absent event root inspection unavailable: {error}"),
        ),
    }
}

fn revoke_absence(source: &mut ScannerEventSource, now: Instant, reason: String) -> bool {
    source.absent_checked_at = now;
    source.capability.complete = false;
    source.capability.absent_roots.clear();
    source.capability.dirty_roots = source.config.root_paths().to_vec();
    source.capability.reason.clone_from(&reason);
    source
        .pending
        .mark_all_roots(source.config.root_paths(), reason, true);
    true
}

#[derive(Debug)]
struct Prepared {
    plan: EventSourcePlan,
    backend: EventSourceBackend,
}

#[derive(Debug)]
pub(super) struct Rebuild {
    completed: Receiver<io::Result<Prepared>>,
    prepared: Option<Prepared>,
    verification: Option<RootAudit>,
    absent_root_changed: bool,
    retired: SyncSender<EventSourceBackend>,
    cancelled: Arc<AtomicBool>,
    /// Drain-clock admission time, and the last time a still-running
    /// rebuild's coverage was revoked as overdue (#30).
    admitted_at: Option<Instant>,
    overdue_revoked_at: Option<Instant>,
}

/// A rebuild still running this long after admission may be blocked in a
/// kernel call that no cooperative check can interrupt (a hung network mount
/// under a root). Its worker keeps the admission slot, so no handoff, failure
/// or retry would ever arrive; see [`revoke_if_overdue`]. Discovery and watch
/// installation have their own, much shorter, budgets.
const REBUILD_OVERDUE_AFTER: std::time::Duration = std::time::Duration::from_secs(30);

impl Rebuild {
    fn start(config: EventSourceConfig, rates: EventRateTracker, now: Instant) -> io::Result<Self> {
        Self::spawn(global_gate(), move |cancelled| {
            build(&config, &rates, now, cancelled)
        })
    }

    fn spawn(
        gate: Arc<AtomicBool>,
        builder: impl FnOnce(&AtomicBool) -> io::Result<Prepared> + Send + 'static,
    ) -> io::Result<Self> {
        let permit = Permit::acquire(gate)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let (completed_tx, completed) = mpsc::sync_channel(1);
        let (retired, retired_rx) = mpsc::sync_channel::<EventSourceBackend>(1);
        // No join on the scanner's path, including error and shutdown paths.
        // The worker owns its admission permit; a panic releases it too.
        let _worker = thread::Builder::new()
            .name("sbh-watch-rebuild".to_string())
            .spawn(move || {
                let _permit = permit;
                let result = builder(&worker_cancelled);
                let successful = result.is_ok();
                if completed_tx.try_send(result).is_ok() && successful {
                    // After handoff, retire the old instance here, not in the
                    // scanner's event drain. Dropping the consumer wakes this
                    // receive without a shutdown join or an allocated backlog.
                    drop(retired_rx.recv());
                }
            })?;
        Ok(Self {
            completed,
            prepared: None,
            verification: None,
            absent_root_changed: false,
            retired,
            cancelled,
            admitted_at: None,
            overdue_revoked_at: None,
        })
    }

    fn poll(&mut self, now: Instant) -> Option<io::Result<Prepared>> {
        if self.prepared.is_none() {
            match self.completed.try_recv() {
                Ok(Ok(prepared)) => self.prepared = Some(prepared),
                Ok(Err(error)) => return Some(Err(error)),
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => {
                    return Some(Err(io::Error::other(
                        "recursive inotify rebuild worker exited without a result",
                    )));
                }
            }
        }
        // Queue residence can outlive the root binding. Renew it on a worker
        // after receipt, before publishing the replacement's coverage.
        if self.verification.is_none() {
            let plan = &self.prepared.as_ref()?.plan;
            if plan.root_bindings.is_empty() && plan.absent_roots.is_empty() {
                return self.prepared.take().map(Ok);
            }
            match RootAudit::start(&plan.root_bindings, &plan.absent_roots, now) {
                Ok(audit) => self.verification = Some(audit),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return None,
                Err(error) => return Some(Err(error)),
            }
        }
        match self.verification.as_ref()?.poll(now)? {
            Ok(RootAuditOutcome::Unchanged) => self.prepared.take().map(Ok),
            Ok(RootAuditOutcome::AbsentRootChanged) => {
                self.absent_root_changed = true;
                Some(Err(io::Error::other(
                    "absent root changed before watch handoff",
                )))
            }
            Err(error) => Some(Err(error)),
        }
    }

    fn retire(self, backend: EventSourceBackend) {
        // Exactly one handoff fits the one-element channel. If the worker
        // itself has died, dropping its disconnected payload still releases
        // the old instance instead of leaking descriptors.
        let _ = self.retired.try_send(backend);
    }
}

impl Drop for Rebuild {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(prepared) = self.prepared.take() {
            // A rejected or abandoned handoff still owns the new watches.
            // Their worker is waiting for retirement just as it does after
            // a successful handoff; do not close them in the event drain.
            // A dead worker retains the same disconnected-payload fallback
            // as ordinary retirement.
            let _ = self.retired.try_send(prepared.backend);
        }
    }
}

fn build(
    config: &EventSourceConfig,
    rates: &EventRateTracker,
    now: Instant,
    cancelled: &AtomicBool,
) -> io::Result<Prepared> {
    let started = Instant::now();
    let check = || {
        if cancelled.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "recursive inotify rebuild cancelled",
            ))
        } else if started.elapsed() >= INSTALL_TIME_BUDGET {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "recursive inotify rebuild deadline exceeded",
            ))
        } else {
            Ok(())
        }
    };
    check()?;
    // Discovery already has entry, path-memory and elapsed-time budgets.
    // It and any filesystem-blocked calls now run away from the live drain.
    let plan = EventSourcePlan::with_rates(config, rates, now);
    check()?;
    let backend = if plan.backend == EventBackendKind::RecursiveInotify {
        EventSourceBackend::RecursiveInotify(Box::new(
            LinuxInotifyBackend::start_with_check(&plan.watched_dirs, config.watch_budget, check)?
                .bind_roots(plan.root_bindings.clone(), now)?,
        ))
    } else {
        EventSourceBackend::ReconciliationOnly
    };
    check()?;
    Ok(Prepared { plan, backend })
}

/// Poll one completion or admit one rebuild. Never wait for discovery, watch
/// registration, worker exit, or the old backend's ordinary retirement.
pub(super) fn poll_or_start(source: &mut ScannerEventSource, now: Instant) -> EventInvalidation {
    if let Some(mut task) = source.rebuild.take() {
        let Some(result) = task.poll(now) else {
            let invalidation = revoke_if_overdue(source, &mut task, now);
            source.rebuild = Some(task);
            return invalidation;
        };
        // Retry/audit cadence begins at completion, not at a possibly distant
        // start time. A slow failed build cannot immediately restart itself.
        source.planned_at = now;
        return match result {
            Ok(Prepared { plan, backend }) => {
                let mut old = std::mem::replace(&mut source.backend, backend);
                let mut invalidation = EventInvalidation::empty();
                // The replacement is fully installed before this last bounded
                // drain. Preserve changes queued on the old watches during
                // installation; the new backend retains overlapping events.
                // A failed drain carries its own history-loss invalidation.
                if let (
                    EventSourceBackend::RecursiveInotify(previous),
                    EventSourceBackend::RecursiveInotify(_),
                ) = (&mut old, &source.backend)
                {
                    if previous.needs_repair() && !plan.complete {
                        source.consecutive_repairs =
                            source.consecutive_repairs.saturating_add(1).min(4);
                    } else {
                        source.consecutive_repairs = 0;
                    }
                    invalidation.merge(previous.drain(
                        &source.tracker,
                        &source.config,
                        &mut source.rates,
                        &mut source.backoff,
                        now,
                    ));
                    invalidation.mark_coverage_roots(
                        source.config.root_paths(),
                        "recursive inotify watch coverage rebuilt",
                    );
                } else {
                    source.consecutive_repairs = 0;
                    // A transition to or from polling cannot account for
                    // events during installation, so discard discovery hints.
                    invalidation.mark_all_roots(
                        source.config.root_paths(),
                        "recursive inotify watch coverage rebuilt",
                        true,
                    );
                }
                source.rates.retain_watched(&plan.watched_dirs);
                source.capability = EventSourceCapability::from_plan(&plan);
                // A completed plan has freshly verified its own absent set.
                // An earlier asynchronous probe belongs to the retired plan.
                source.absent_audit = None;
                source.absent_checked_at = now;
                task.retire(old);
                invalidation
            }
            Err(error) => {
                if let Some(prepared) = &task.prepared
                    && let EventSourceBackend::RecursiveInotify(previous) = &mut source.backend
                    && (!task.absent_root_changed
                        || !previous.bindings_match(&prepared.plan.root_bindings))
                {
                    // A failed post-receipt root audit also withdraws the old
                    // mapping now, not only the prepared plan's coverage.
                    previous.revoke_root_bindings();
                }
                failed(source, &error)
            }
        };
    }

    source.replans = source.replans.saturating_add(1);
    admit(source, now)
}

/// Initial subscriptions and repairs share one process-wide worker slot and
/// the same cancellation, publication, and retirement lifecycle. Initial
/// admission does not count as a replan.
pub(super) fn admit(source: &mut ScannerEventSource, now: Instant) -> EventInvalidation {
    source.planned_at = now;
    match Rebuild::start(source.config.clone(), source.rates.clone(), now) {
        Ok(mut task) => {
            task.admitted_at = Some(now);
            source.rebuild = Some(task);
            // Keep actual old coverage and counters. A running worker has
            // not yet installed usable replacement coverage for the caller.
            source.capability.reason = match &source.backend {
                EventSourceBackend::ReconciliationOnly => {
                    "recursive inotify subscription pending; reconciliation remains active"
                }
                EventSourceBackend::RecursiveInotify(_) => {
                    "recursive inotify rebuild running; previous backend retained"
                }
            }
            .to_string();
            EventInvalidation::empty()
        }
        Err(error) => failed(source, &error),
    }
}

/// While a rebuild is pending, evidence indexed under still-unwatched
/// subtrees would stay replayable for as long as its worker is stuck. Past
/// [`REBUILD_OVERDUE_AFTER`], treat it as failed (coverage incomplete, every
/// root dirty, a generation bump) and repeat on the repair cadence, without
/// waiting for the admission slot (#30). A worker that does finish later
/// still hands off, which revokes coverage again.
fn revoke_if_overdue(
    source: &mut ScannerEventSource,
    task: &mut Rebuild,
    now: Instant,
) -> EventInvalidation {
    let Some(admitted_at) = task.admitted_at else {
        return EventInvalidation::empty();
    };
    let running = now.saturating_duration_since(admitted_at);
    if running < REBUILD_OVERDUE_AFTER
        || task.overdue_revoked_at.is_some_and(|at| {
            now.saturating_duration_since(at) < crate::scanner::events::WATCH_REPAIR_INTERVAL
        })
    {
        return EventInvalidation::empty();
    }
    task.overdue_revoked_at = Some(now);
    failed(
        source,
        &io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "rebuild still running after {}s; its worker may be blocked in a kernel call",
                running.as_secs()
            ),
        ),
    )
}

fn failed(source: &mut ScannerEventSource, error: &io::Error) -> EventInvalidation {
    source.consecutive_repairs = 0;
    // Do not throw away the remaining live watches on permission, resource,
    // deadline, worker-panic, or admission failures. Reconciliation remains
    // conservative and the normal timed repair policy retries later.
    if let EventSourceBackend::RecursiveInotify(backend) = &mut source.backend {
        backend.require_repair();
        source.capability.watched_dirs = backend.watched_dirs().count();
    } else {
        source.capability.watched_dirs = 0;
    }
    source.capability.complete = false;
    source.capability.frontier_dirs = 0;
    source.capability.dirty_roots = source.config.root_paths().to_vec();
    source.capability.reason = format!("recursive inotify replan failed: {error}");
    let mut invalidation = EventInvalidation::empty();
    invalidation.mark_all_roots(
        source.config.root_paths(),
        source.capability.reason.clone(),
        true,
    );
    invalidation
}

#[cfg(test)]
const TEST_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(test)]
thread_local! {
    static OWN_GATES: std::cell::RefCell<Option<Gates>> = const { std::cell::RefCell::new(None) };
}

/// Free slots for the sources this test polls, until the guard drops. A source
/// takes its slots on the thread that polls it, so the scanner threads of
/// unrelated tests, which use the process-wide ones, cannot win these, and
/// `finish_rebuild` can wait until this test's own workers gave them back. A
/// busy slot puts a rebuild off for 30s, longer than any test waits (bd-hg3m).
#[cfg(test)]
pub(super) fn own_slots() -> impl Drop {
    struct Release;
    impl Drop for Release {
        fn drop(&mut self) {
            OWN_GATES.set(None);
        }
    }
    OWN_GATES.set(Some(Gates::default()));
    Release
}

#[cfg(test)]
fn wait_free(gate: &AtomicBool) {
    let deadline = Instant::now() + TEST_WAIT;
    while gate.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "worker leaked its admission permit"
        );
        thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// Keep the first real scan strictly before the native handoff. The worker
/// may build immediately, but publication still requires root verification.
#[cfg(test)]
pub fn hold_root_verification() -> impl Drop {
    Permit::acquire(root_audit_gate()).expect("exclusive root verification")
}

#[cfg(test)]
pub fn wait_for_watch_handoff() {
    wait_free(&global_gate());
}

#[cfg(test)]
pub(super) fn drain_after_absent_audit(
    source: &mut ScannerEventSource,
    now: Instant,
) -> EventInvalidation {
    let deadline = Instant::now() + TEST_WAIT;
    let mut invalidation = source.drain_at(now);
    while source.absent_audit.is_some() {
        assert!(Instant::now() < deadline, "absence audit did not complete");
        invalidation.merge(source.drain_at(now));
        thread::sleep(std::time::Duration::from_millis(1));
    }
    if let Some(own) = OWN_GATES.with_borrow(Clone::clone) {
        wait_free(&own.absent_roots);
    }
    invalidation
}

#[cfg(test)]
pub(super) fn finish_rebuild(source: &mut ScannerEventSource, now: Instant) -> EventInvalidation {
    let deadline = Instant::now() + TEST_WAIT;
    let mut invalidation = EventInvalidation::empty();
    assert!(
        source.rebuild.is_some(),
        "a real rebuild must have been admitted"
    );
    while source.rebuild.is_some() {
        assert!(Instant::now() < deadline, "rebuild did not complete");
        invalidation.merge(source.drain_at(now));
        thread::sleep(std::time::Duration::from_millis(1));
    }
    // The handoff is not the end of its worker, which still closes the retired
    // watches and only then gives its slot back. Production tries again later;
    // a test's next step may need the slot at once.
    if let Some(own) = OWN_GATES.with_borrow(Clone::clone) {
        wait_free(&own.rebuild);
        wait_free(&own.roots);
    }
    invalidation
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::ScannerConfig;
    use crate::scanner::events::WATCH_REPAIR_INTERVAL;
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    fn gate() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    fn ready(task: &mut Rebuild) -> io::Result<Prepared> {
        let deadline = Instant::now() + TEST_WAIT;
        loop {
            if let Some(result) = task.poll(Instant::now()) {
                return result;
            }
            assert!(Instant::now() < deadline, "worker produced no result");
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn empty_prepared() -> Prepared {
        Prepared {
            plan: EventSourcePlan::reconciliation_only(&[], "test"),
            backend: EventSourceBackend::ReconciliationOnly,
        }
    }

    #[test]
    fn startup_obeys_an_abandoned_workers_slot_and_retries_after_it_exits() {
        let _slots = own_slots();
        let temp = tempfile::tempdir().unwrap();
        let old_root = temp.path().join("old-root");
        let root = temp.path().join("current-root");
        fs::create_dir(&old_root).unwrap();
        fs::create_dir(&root).unwrap();
        let admission = global_gate();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (cancelled_tx, cancelled_rx) = mpsc::sync_channel(1);
        let abandoned = Rebuild::spawn(Arc::clone(&admission), move |cancelled| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(TEST_WAIT).unwrap();
            cancelled_tx
                .send(cancelled.load(Ordering::Acquire))
                .unwrap();
            Ok(empty_prepared())
        })
        .unwrap();
        entered_rx.recv_timeout(TEST_WAIT).unwrap();
        drop(abandoned);

        // Dropping a blocked old installation cannot free its slot. Both a
        // fresh source and a config replacement must return without native
        // lookup or a second worker, keeping reconciliation available.
        let now = Instant::now();
        for configured_root in [&old_root, &root] {
            let config = EventSourceConfig::from_scanner_config(
                std::slice::from_ref(configured_root),
                &ScannerConfig::default(),
            );
            let mut source = ScannerEventSource::start_at(config, now);
            assert!(source.rebuild.is_none());
            assert!(admission.load(Ordering::Acquire));
            assert_eq!(
                source.capability().selected_backend,
                EventBackendKind::ReconciliationOnly
            );
            assert!(!source.capability().complete);
            assert_eq!(source.capability().watched_dirs, 0);
            assert!(source.capability().reason.contains("still running"));
            let startup = source.drain_at(now);
            assert!(startup.requires_index_generation_bump());
            assert!(startup.requires_discovery_reset());
            assert!(startup.dirty_roots().contains(configured_root));
            assert_eq!(source.stats().replans, 0);
        }

        let config = EventSourceConfig::from_scanner_config(
            std::slice::from_ref(&root),
            &ScannerConfig::default(),
        );
        let mut current = ScannerEventSource::start_at(config, now);
        current.drain_at(now);
        release_tx.send(()).unwrap();
        assert!(cancelled_rx.recv_timeout(TEST_WAIT).unwrap());
        wait_free(&admission);

        let retry_at = now + WATCH_REPAIR_INTERVAL;
        let early = retry_at.checked_sub(Duration::from_nanos(1)).unwrap();
        assert!(!current.drain_at(early).requires_reconciliation());
        assert!(current.rebuild.is_none());
        current.drain_at(retry_at);
        assert!(current.rebuild.is_some());
        assert!(!current.capability().complete);
        let handoff = finish_rebuild(&mut current, retry_at);
        assert!(handoff.requires_index_generation_bump());
        assert!(handoff.dirty_roots().contains(&root));
        assert!(!handoff.dirty_roots().contains(&old_root));
        assert!(current.capability().complete);
        assert_eq!(current.capability().watched_dirs, 1);
        assert_eq!(current.stats().replans, 1);
        let current_event = root.join("canary");
        let old_event = old_root.join("canary");
        fs::write(&current_event, b"current config is covered").unwrap();
        fs::write(&old_event, b"retired config stays separate").unwrap();
        let observed = current.drain_at(retry_at);
        assert!(observed.dirty_paths().contains(&current_event));
        assert!(!observed.dirty_paths().contains(&old_event));
        wait_free(&admission);
    }

    #[test]
    fn startup_without_native_roots_does_not_attempt_worker_admission() {
        let _slots = own_slots();
        let _permit = Permit::acquire(global_gate()).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let config = EventSourceConfig::from_scanner_config(
            &[temp.path().join("absent")],
            &ScannerConfig::default(),
        );
        for (config, reason, complete) in [
            (
                EventSourceConfig {
                    mode: ScannerEventSourceMode::ReconciliationOnly,
                    ..config.clone()
                },
                "forces reconciliation-only",
                false,
            ),
            (
                EventSourceConfig {
                    watch_budget: 0,
                    ..config.clone()
                },
                "event_watch_budget is 0",
                false,
            ),
            (
                EventSourceConfig {
                    root_paths: Vec::new(),
                    ..config
                },
                "plan covers all current directories",
                true,
            ),
        ] {
            let now = Instant::now();
            let mut source = ScannerEventSource::start_at(config, now);
            assert!(source.rebuild.is_none());
            assert_eq!(source.capability().complete, complete);
            assert!(source.capability().reason.contains(reason));
            assert_eq!(source.capability().watched_dirs, 0);
            assert!(source.drain_at(now).requires_index_generation_bump());
            assert!(
                !source
                    .drain_at(now + WATCH_REPAIR_INTERVAL)
                    .requires_reconciliation()
            );
            assert_eq!(source.stats().replans, 0);
        }
    }

    #[test]
    fn abandoned_and_rejected_prepared_watches_return_to_the_worker() {
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap();
        fs::create_dir(root.join("child")).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            std::slice::from_ref(&root),
            &ScannerConfig::default(),
        );
        let now = Instant::now();
        for rejected in [false, true] {
            let prepared = build(
                &config,
                &EventRateTracker::default(),
                now,
                &AtomicBool::new(false),
            )
            .unwrap();
            let (_completed_tx, completed) = mpsc::sync_channel(1);
            let (retired, retired_rx) = mpsc::sync_channel(1);
            let cancelled = Arc::new(AtomicBool::new(false));
            let verification = rejected.then(|| {
                RootAudit::spawn(gate(), now, |_| Err(io::Error::other("binding changed"))).unwrap()
            });
            let mut task = Rebuild {
                completed,
                prepared: Some(prepared),
                verification,
                absent_root_changed: false,
                retired,
                cancelled: Arc::clone(&cancelled),
                admitted_at: Some(now),
                overdue_revoked_at: None,
            };
            if rejected {
                assert!(ready(&mut task).is_err());
            }
            drop(task);
            assert!(cancelled.load(Ordering::Acquire));
            let EventSourceBackend::RecursiveInotify(backend) = retired_rx
                .try_recv()
                .expect("prepared watches must be returned through the retirement channel")
            else {
                panic!("expected live native watches");
            };
            assert_eq!(backend.watched_dirs().count(), 2);
        }
    }

    #[test]
    fn prepared_absent_root_is_rechecked_before_publishing_coverage() {
        let _slots = own_slots();
        let retained = tempfile::tempdir().unwrap().keep();
        let healthy = retained.join("healthy");
        let later = retained.join("later");
        fs::create_dir(&healthy).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            &[healthy.clone(), later.clone()],
            &ScannerConfig {
                event_watch_budget: 16,
                ..ScannerConfig::default()
            },
        );
        let now = Instant::now();
        let mut source = ScannerEventSource::start_at(config.clone(), now);
        finish_rebuild(&mut source, now);
        let plan = EventSourcePlan::with_rates(&config, &EventRateTracker::default(), now);
        assert!(plan.complete);
        assert!(plan.absent_roots.contains(&later));
        let backend = EventSourceBackend::RecursiveInotify(Box::new(
            LinuxInotifyBackend::start(&plan.watched_dirs, config.watch_budget).unwrap(),
        ));
        let gate = gate();
        source.rebuild = Some(
            Rebuild::spawn(Arc::clone(&gate), move |_| Ok(Prepared { plan, backend })).unwrap(),
        );
        // Appearance is after the replacement's plan was prepared, but before
        // the live source's 30-second audit. Handoff must recheck the absence.
        fs::create_dir(&later).unwrap();
        let completed_at = now + Duration::from_secs(1);
        let rejected = finish_rebuild(&mut source, completed_at);
        assert!(rejected.requires_index_generation_bump());
        assert!(rejected.dirty_roots().contains(&later));
        assert!(!source.capability().complete);
        assert_eq!(source.capability().watched_dirs, 1);
        assert!(
            source
                .capability()
                .reason
                .contains("absent root changed before watch handoff")
        );
        assert!(
            !source.should_replan(
                (completed_at + WATCH_REPAIR_INTERVAL)
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap()
            )
        );
        wait_free(&gate);
        let old_canary = healthy.join("still-watched");
        fs::write(&old_canary, b"old backend is retained").unwrap();
        assert!(
            source
                .drain_at(completed_at)
                .dirty_paths()
                .contains(&old_canary)
        );

        // Discovery of the newly present root can trigger repair even just
        // before the ordinary failed-rebuild retry becomes due.
        let retry_at = (completed_at + WATCH_REPAIR_INTERVAL)
            .checked_sub(Duration::from_nanos(1))
            .unwrap();
        assert!(drain_after_absent_audit(&mut source, retry_at).requires_index_generation_bump());
        let installed = finish_rebuild(&mut source, retry_at);
        assert!(installed.requires_index_generation_bump());
        assert!(source.capability().complete);
        assert!(source.capability().absent_roots.is_empty());
        assert_eq!(source.capability().watched_dirs, 2);
        let new_canary = later.join("now-watched");
        fs::write(&new_canary, b"new backend covers later root").unwrap();
        assert!(
            source
                .drain_at(retry_at)
                .dirty_paths()
                .contains(&new_canary)
        );
        assert_eq!(fs::read(old_canary).unwrap(), b"old backend is retained");
        assert_eq!(
            fs::read(new_canary).unwrap(),
            b"new backend covers later root"
        );
    }

    #[test]
    fn prepared_alias_binding_is_rechecked_after_waiting_for_handoff() {
        let _slots = own_slots();
        let temp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(temp.path()).unwrap();
        let first = base.join("first");
        let second = base.join("second");
        let alias = base.join("alias");
        fs::create_dir_all(first.join("child")).unwrap();
        fs::create_dir_all(second.join("different-child")).unwrap();
        std::os::unix::fs::symlink(&first, &alias).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            std::slice::from_ref(&alias),
            &ScannerConfig::default(),
        );
        let now = Instant::now();
        let mut source = ScannerEventSource::start_at(config.clone(), now);
        finish_rebuild(&mut source, now);
        let prepared = build(
            &config,
            &EventRateTracker::default(),
            now,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(prepared.plan.complete);
        let gate = gate();
        source.rebuild = Some(Rebuild::spawn(Arc::clone(&gate), move |_| Ok(prepared)).unwrap());
        fs::rename(&alias, base.join("retained-alias")).unwrap();
        std::os::unix::fs::symlink(&second, &alias).unwrap();
        let rejected = finish_rebuild(&mut source, now + Duration::from_secs(1));
        assert!(rejected.requires_index_generation_bump());
        assert!(rejected.dirty_roots().contains(&alias));
        assert!(!source.capability().complete);
        assert!(
            source
                .capability()
                .reason
                .contains("changed its directory binding"),
            "{:?}",
            source.capability()
        );
        fs::write(first.join("child/obsolete.o"), b"old target").unwrap();
        let stale = source.drain_at(now + Duration::from_secs(1));
        assert!(
            stale.dirty_paths().is_empty(),
            "failed handoff revoked old alias events too"
        );
        wait_free(&gate);
    }

    #[test]
    fn root_audit_never_waits_or_releases_a_blocked_workers_slot() {
        let gate = gate();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (cancel_tx, cancel_rx) = mpsc::sync_channel(1);
        let now = Instant::now();
        let audit = RootAudit::spawn(Arc::clone(&gate), now, move |cancelled| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(TEST_WAIT).unwrap();
            cancel_tx.send(cancelled.load(Ordering::Acquire)).unwrap();
            Ok(())
        })
        .unwrap();
        entered_rx.recv_timeout(TEST_WAIT).unwrap();
        assert!(audit.poll(now).is_none());
        assert_eq!(
            audit
                .poll(now + REBUILD_OVERDUE_AFTER)
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        drop(audit);
        assert!(
            gate.load(Ordering::Acquire),
            "cancellation does not free a live native lookup"
        );
        assert_eq!(
            RootAudit::spawn(Arc::clone(&gate), now, |_| panic!("second audit ran"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
        );
        release_tx.send(()).unwrap();
        assert!(cancel_rx.recv_timeout(TEST_WAIT).unwrap());
        wait_free(&gate);
    }

    #[test]
    fn blocked_absence_audit_keeps_healthy_events_and_its_slot_across_source_replacement() {
        let _slots = own_slots();
        let temp = tempfile::tempdir().unwrap();
        let healthy = temp.path().join("healthy");
        let absent = temp.path().join("absent");
        fs::create_dir(&healthy).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            &[healthy.clone(), absent],
            &ScannerConfig::default(),
        );
        let now = Instant::now();
        let due = now + WATCH_REPAIR_INTERVAL;
        let mut source = ScannerEventSource::start_at(config.clone(), now);
        finish_rebuild(&mut source, now);
        wait_free(&global_gate());
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (cancelled_tx, cancelled_rx) = mpsc::sync_channel(1);
        let absent_gate = absent_root_audit_gate();
        source.absent_audit = Some(
            RootAudit::spawn_with_permit(
                Permit::acquire(Arc::clone(&absent_gate)).unwrap(),
                due,
                move |cancelled| {
                    entered_tx.send(()).unwrap();
                    release_rx.recv_timeout(TEST_WAIT).unwrap();
                    cancelled_tx
                        .send(cancelled.load(Ordering::Acquire))
                        .unwrap();
                    Ok(RootAuditOutcome::Unchanged)
                },
            )
            .unwrap(),
        );
        entered_rx.recv_timeout(TEST_WAIT).unwrap();

        let first = healthy.join("first");
        fs::write(&first, b"healthy event during absent lookup").unwrap();
        assert!(source.drain_at(due).dirty_paths().contains(&first));
        for _ in 0..20 {
            source.drain_at(due);
            assert!(source.capability().complete);
            assert_eq!(source.stats().replans, 0);
        }
        // The present-root verification must have its own admission slot.
        // Consume that result before crossing its original freshness bound.
        wait_free(&root_audit_gate());
        source.drain_at(due);
        let second = healthy.join("second");
        fs::write(&second, b"healthy events survive an absence timeout").unwrap();
        let expired = source.drain_at(due + REBUILD_OVERDUE_AFTER);
        assert!(expired.dirty_paths().contains(&second), "{expired:?}");
        assert!(expired.requires_index_generation_bump());
        assert!(!source.capability().complete);
        assert!(source.capability().absent_roots.is_empty());
        assert!(source.absent_audit.is_none());
        // Revoking absence admitted a repair. Dropping the source cancels
        // it, but only the worker can give back the installation permit.
        assert!(source.rebuild.is_some());
        drop(source);
        wait_free(&global_gate());

        assert!(absent_gate.load(Ordering::Acquire));
        let mut replacement = ScannerEventSource::start_at(config, due);
        finish_rebuild(&mut replacement, due);
        for _ in 0..20 {
            assert!(!poll_absent_roots(
                &mut replacement,
                due + WATCH_REPAIR_INTERVAL
            ));
            assert!(replacement.absent_audit.is_none());
        }
        assert_eq!(
            RootAudit::start_absent(&replacement.capability.absent_roots, due)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(poll_absent_roots(
            &mut replacement,
            due + WATCH_REPAIR_INTERVAL * 2
        ));
        assert!(!replacement.capability().complete);
        assert!(replacement.capability().absent_roots.is_empty());
        release_tx.send(()).unwrap();
        assert!(cancelled_rx.recv_timeout(TEST_WAIT).unwrap());
        wait_free(&absent_gate);
        assert!(!poll_absent_roots(
            &mut replacement,
            due + WATCH_REPAIR_INTERVAL * 2
        ));
        assert!(replacement.pending.requires_index_generation_bump());
        assert!(!replacement.capability().complete);
    }

    #[test]
    fn absent_audit_rejects_failures_and_expired_success_without_renewing_evidence() {
        let _slots = own_slots();
        for (result, age) in [
            (Ok(RootAuditOutcome::AbsentRootChanged), Duration::ZERO),
            (
                Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                Duration::ZERO,
            ),
            (Ok(RootAuditOutcome::Unchanged), REBUILD_OVERDUE_AFTER),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let absent = temp.path().join("absent");
            let config = EventSourceConfig::from_scanner_config(
                std::slice::from_ref(&absent),
                &ScannerConfig::default(),
            );
            let now = Instant::now();
            let mut source = ScannerEventSource::start_at(config, now);
            finish_rebuild(&mut source, now);
            wait_free(&global_gate());
            let (sender, completed) = mpsc::sync_channel(1);
            sender.send(result).unwrap();
            let cancelled = Arc::new(AtomicBool::new(false));
            source.absent_audit = Some(RootAudit {
                completed,
                cancelled: Arc::clone(&cancelled),
                admitted_at: now,
            });
            assert!(poll_absent_roots(&mut source, now + age));
            assert!(cancelled.load(Ordering::Acquire));
            assert!(source.capability().absent_roots.is_empty());
            assert!(!source.capability().complete);
            assert!(source.pending.requires_index_generation_bump());
            assert!(source.pending.dirty_roots().contains(&absent));
            assert!(!poll_absent_roots(&mut source, now + age));
            assert!(!source.capability().complete);
        }
    }

    #[test]
    fn rebuilt_watch_coverage_discards_an_older_absence_audit() {
        let _slots = own_slots();
        let temp = tempfile::tempdir().unwrap();
        let healthy = temp.path().join("healthy");
        let later = temp.path().join("later");
        fs::create_dir(&healthy).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            &[healthy, later.clone()],
            &ScannerConfig::default(),
        );
        let now = Instant::now();
        let mut source = ScannerEventSource::start_at(config.clone(), now);
        finish_rebuild(&mut source, now);
        let cancelled = Arc::new(AtomicBool::new(false));
        let (sender, completed) = mpsc::sync_channel(1);
        source.absent_audit = Some(RootAudit {
            completed,
            cancelled: Arc::clone(&cancelled),
            admitted_at: now,
        });
        fs::create_dir(&later).unwrap();
        let prepared = build(
            &config,
            &EventRateTracker::default(),
            now,
            &AtomicBool::new(false),
        )
        .unwrap();
        let rebuild_gate = gate();
        source.rebuild =
            Some(Rebuild::spawn(Arc::clone(&rebuild_gate), move |_| Ok(prepared)).unwrap());
        let delivered_at = now + Duration::from_secs(1);
        finish_rebuild(&mut source, delivered_at);
        assert!(source.absent_audit.is_none());
        assert!(cancelled.load(Ordering::Acquire));
        assert!(source.capability().complete);
        assert!(source.capability().absent_roots.is_empty());
        assert_eq!(source.capability().watched_dirs, 2);
        assert_eq!(source.absent_checked_at, delivered_at);
        assert!(
            sender
                .send(Ok(RootAuditOutcome::AbsentRootChanged))
                .is_err()
        );
        let canary = later.join("current-coverage");
        fs::write(&canary, b"new root is watched").unwrap();
        assert!(
            source
                .drain_at(delivered_at)
                .dirty_paths()
                .contains(&canary)
        );
        assert!(source.capability().complete);
        wait_free(&rebuild_gate);
    }

    fn fixture() -> (tempfile::TempDir, ScannerEventSource, PathBuf, Instant) {
        let _slots = own_slots();
        let temp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(temp.path()).unwrap().join("root");
        fs::create_dir_all(root.join("project")).unwrap();
        let config = EventSourceConfig::from_scanner_config(
            std::slice::from_ref(&root),
            &ScannerConfig {
                event_watch_budget: 16,
                ..ScannerConfig::default()
            },
        );
        let now = Instant::now();
        let mut source = ScannerEventSource::start_at(config, now);
        finish_rebuild(&mut source, now);
        wait_free(&global_gate());
        assert_eq!(
            source.capability().selected_backend,
            EventBackendKind::RecursiveInotify
        );
        assert!(source.capability().complete);
        (temp, source, root, now)
    }

    #[test]
    fn pending_poll_is_nonblocking_and_only_one_worker_is_admitted() {
        let gate = gate();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let mut task = Rebuild::spawn(Arc::clone(&gate), move |_| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(TEST_WAIT).unwrap();
            Ok(empty_prepared())
        })
        .unwrap();
        entered_rx.recv_timeout(TEST_WAIT).unwrap();
        assert!(task.poll(Instant::now()).is_none());
        assert!(task.poll(Instant::now()).is_none());
        let error =
            Rebuild::spawn(Arc::clone(&gate), |_| panic!("second builder ran")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        release_tx.send(()).unwrap();
        assert!(ready(&mut task).is_ok());
        assert!(gate.load(Ordering::Acquire), "ready is not yet retired");
        task.retire(EventSourceBackend::ReconciliationOnly);
        wait_free(&gate);
    }

    #[test]
    fn dropping_a_consumer_cancels_but_does_not_release_a_running_workers_slot() {
        let gate = gate();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (cancel_tx, cancel_rx) = mpsc::sync_channel(1);
        let task = Rebuild::spawn(Arc::clone(&gate), move |cancelled| {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(TEST_WAIT).unwrap();
            cancel_tx.send(cancelled.load(Ordering::Acquire)).unwrap();
            Ok(empty_prepared())
        })
        .unwrap();
        entered_rx.recv_timeout(TEST_WAIT).unwrap();
        drop(task);
        assert!(gate.load(Ordering::Acquire));
        assert_eq!(
            Rebuild::spawn(Arc::clone(&gate), |_| Ok(empty_prepared()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        release_tx.send(()).unwrap();
        assert!(cancel_rx.recv_timeout(TEST_WAIT).unwrap());
        wait_free(&gate);
        let mut replacement = Rebuild::spawn(Arc::clone(&gate), |_| Ok(empty_prepared())).unwrap();
        assert!(ready(&mut replacement).is_ok());
        replacement.retire(EventSourceBackend::ReconciliationOnly);
        wait_free(&gate);
    }

    #[test]
    fn a_panicked_worker_becomes_a_retryable_error_and_releases_admission() {
        let gate = gate();
        let mut task =
            Rebuild::spawn(Arc::clone(&gate), |_| panic!("injected builder panic")).unwrap();
        let error = ready(&mut task).unwrap_err();
        assert!(error.to_string().contains("without a result"));
        drop(task);
        wait_free(&gate);
    }

    #[test]
    fn cancellation_precedes_discovery_and_kernel_installation() {
        let config = EventSourceConfig::from_scanner_config(
            &[PathBuf::from("/absent-watch-root")],
            &ScannerConfig::default(),
        );
        let error = build(
            &config,
            &EventRateTracker::default(),
            Instant::now(),
            &AtomicBool::new(true),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn old_events_flow_during_rebuild_and_new_coverage_is_published_once() {
        let (_temp, mut source, root, now) = fixture();
        let gate = gate();
        let config = source.config.clone();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        source.rebuild = Some(
            Rebuild::spawn(Arc::clone(&gate), move |cancelled| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(TEST_WAIT).unwrap();
                build(&config, &EventRateTracker::default(), now, cancelled)
            })
            .unwrap(),
        );
        source.replans = 1;
        entered_rx.recv_timeout(TEST_WAIT).unwrap();
        let changed = root.join("project/object.o");
        fs::write(&changed, b"still watched").unwrap();
        let live = source.drain_at(now);
        assert!(live.dirty_paths().contains(&changed));
        assert!(!live.requires_index_generation_bump());
        assert!(source.rebuild.is_some());
        assert!(source.capability().complete);
        assert_eq!(source.capability().watched_dirs, 2);
        // This subtree is discovered by the replacement while the old root
        // watch still observes its creation. Handoff must cover both queues.
        fs::create_dir_all(root.join("project/new/deep")).unwrap();
        release_tx.send(()).unwrap();
        let handoff = finish_rebuild(&mut source, now);
        assert!(handoff.requires_index_generation_bump());
        assert!(handoff.dirty_roots().contains(&root));
        assert_eq!(source.stats().replans, 1);
        assert!(source.capability().complete);
        assert_eq!(source.capability().watched_dirs, 4);
        let new_file = root.join("project/new/deep/new.o");
        fs::write(&new_file, b"replacement watched").unwrap();
        let next = source.drain_at(now);
        assert!(next.dirty_paths().contains(&new_file));
        assert!(!next.requires_index_generation_bump());
        let quiet = source.drain_at(now);
        assert!(!quiet.requires_reconciliation());
        wait_free(&gate);
    }

    #[test]
    fn handoff_drains_changes_queued_before_replacement_watches_existed() {
        let (_temp, mut source, root, now) = fixture();
        let gate = gate();
        // Only the old subscription can see this event. Do not use
        // drain_at while waiting: the handoff itself must drain that queue.
        let changed = root.join("project/old-queue-only.o");
        fs::write(&changed, b"queued before replacement").unwrap();
        let config = source.config.clone();
        source.rebuild = Some(
            Rebuild::spawn(Arc::clone(&gate), move |cancelled| {
                build(&config, &EventRateTracker::default(), now, cancelled)
            })
            .unwrap(),
        );
        let deadline = Instant::now() + TEST_WAIT;
        let mut handoff = EventInvalidation::empty();
        while source.rebuild.is_some() {
            assert!(Instant::now() < deadline, "replacement did not finish");
            handoff.merge(poll_or_start(&mut source, now));
            thread::sleep(Duration::from_millis(1));
        }
        handoff.resolve_scan_roots(source.config.root_paths());

        assert!(handoff.requires_index_generation_bump());
        assert!(!handoff.requires_discovery_reset());
        assert!(handoff.dirty_paths().contains(&changed));
        assert_eq!(
            handoff.discovery_roots(),
            &std::collections::BTreeSet::from([root.join("project")])
        );
        assert!(handoff.dirty_roots().contains(&root));
        wait_free(&gate);
    }

    /// #30: a worker blocked in a kernel call never hands off or fails. Its
    /// coverage is revoked once it is overdue, and again on each repair
    /// cadence while it stays stuck; the worker keeps its slot and may still
    /// finish.
    #[test]
    fn an_overdue_rebuild_revokes_coverage_on_the_repair_cadence() {
        let (_temp, mut source, root, now) = fixture();
        let gate = gate();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let mut task = Rebuild::spawn(Arc::clone(&gate), move |_| {
            let _ = release_rx.recv();
            Err(io::Error::other("released after the test"))
        })
        .unwrap();
        task.admitted_at = Some(now);
        source.rebuild = Some(task);

        let early = (now + REBUILD_OVERDUE_AFTER)
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        assert!(!poll_or_start(&mut source, early).requires_index_generation_bump());
        assert!(source.capability().complete);

        let overdue_at = now + REBUILD_OVERDUE_AFTER;
        let overdue = poll_or_start(&mut source, overdue_at);
        assert!(overdue.requires_index_generation_bump());
        assert!(overdue.dirty_roots().contains(&root));
        assert!(!source.capability().complete);
        assert!(
            source
                .capability()
                .reason
                .contains("blocked in a kernel call")
        );
        assert!(source.rebuild.is_some(), "the stuck worker keeps its slot");
        assert!(gate.load(Ordering::Acquire));

        let soon = (overdue_at + WATCH_REPAIR_INTERVAL)
            .checked_sub(Duration::from_millis(1))
            .unwrap();
        assert!(!poll_or_start(&mut source, soon).requires_index_generation_bump());
        let again = poll_or_start(&mut source, overdue_at + WATCH_REPAIR_INTERVAL);
        assert!(again.requires_index_generation_bump());
        assert!(again.dirty_roots().contains(&root));

        release_tx.send(()).unwrap();
        let finished = finish_rebuild(&mut source, overdue_at + WATCH_REPAIR_INTERVAL);
        assert!(finished.requires_index_generation_bump());
        assert!(source.rebuild.is_none());
        wait_free(&gate);
    }

    #[test]
    fn failed_rebuild_preserves_live_watches_and_waits_before_retry() {
        let (_temp, mut source, root, now) = fixture();
        let gate = gate();
        source.rebuild = Some(
            Rebuild::spawn(Arc::clone(&gate), |_| {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected installation failure",
                ))
            })
            .unwrap(),
        );
        source.replans = 1;
        let completed_at = now + Duration::from_secs(7);
        let failure = finish_rebuild(&mut source, completed_at);
        assert!(failure.requires_index_generation_bump());
        assert!(failure.dirty_roots().contains(&root));
        assert_eq!(
            source.capability().selected_backend,
            EventBackendKind::RecursiveInotify
        );
        assert_eq!(source.capability().watched_dirs, 2);
        assert!(!source.capability().complete);
        assert!(
            source
                .capability()
                .reason
                .contains("injected installation failure")
        );
        assert!(
            !source.should_replan(
                (completed_at + WATCH_REPAIR_INTERVAL)
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap()
            )
        );
        assert!(source.should_replan(completed_at + WATCH_REPAIR_INTERVAL));
        let changed = root.join("project/after-failure.o");
        fs::write(&changed, b"old backend survives").unwrap();
        assert!(
            source
                .drain_at(completed_at)
                .dirty_paths()
                .contains(&changed)
        );
        assert_eq!(source.stats().replans, 1);
        wait_free(&gate);
    }

    #[test]
    fn discarded_source_cannot_apply_its_late_result_to_a_different_config() {
        let (_temp, mut source, _root, now) = fixture();
        let gate = gate();
        let config = source.config.clone();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        source.rebuild = Some(
            Rebuild::spawn(Arc::clone(&gate), move |cancelled| {
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(TEST_WAIT).unwrap();
                build(&config, &EventRateTracker::default(), now, cancelled)
            })
            .unwrap(),
        );
        entered_rx.recv_timeout(TEST_WAIT).unwrap();
        drop(source);
        let (_other_temp, mut replacement, other_root, other_now) = fixture();
        release_tx.send(()).unwrap();
        wait_free(&gate);
        assert_eq!(
            replacement.config.root_paths(),
            std::slice::from_ref(&other_root)
        );
        assert_eq!(replacement.stats().replans, 0);
        assert!(replacement.rebuild.is_none());
        let changed = other_root.join("project/reconfigured.o");
        fs::write(&changed, b"new scope").unwrap();
        assert!(
            replacement
                .drain_at(other_now)
                .dirty_paths()
                .contains(&changed)
        );
    }
}
