//! Dual-write coordinator: writes to both SQLite and JSONL with graceful degradation.
//!
//! Architecture: a dedicated logger thread owns the `SqliteLogger` and `JsonlWriter`.
//! All other threads send `ActivityEvent` via a bounded crossbeam channel. Non-blocking
//! `try_send()` ensures the monitoring loop is never blocked by logging back-pressure.
//! Mirror and shutdown requests use out-of-band control state, not queue capacity.

#![allow(missing_docs)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TrySendError, bounded};

use crate::core::errors::Result;
use crate::logger::jsonl::{
    EventType, JsonlConfig, JsonlWriter, LogEntry, ScoreFactorsRecord, Severity,
};
#[cfg(feature = "sqlite")]
use crate::logger::sqlite::{
    ActivityRow, DB_SIZE_CAP_BYTES, DB_TRIM_TARGET_BYTES, PressureRow, SqliteLogger,
};
use crate::scanner::decision_record::DecisionRecord;
use crate::scanner::patterns::ArtifactCategory;
use crate::scanner::quarantine::QuarantineCompletion;

mod diagnostics;
mod lifecycle;
use diagnostics::DiagnosticGate;
pub use lifecycle::LoggerShutdownStatus;

// ──────────────────── channel capacity ────────────────────

/// Default bounded channel capacity for log events.
pub const CHANNEL_CAPACITY: usize = 1024;

/// Consecutive SQLite write failures that trip the backend (JSONL-only
/// until the periodic reopen succeeds).
pub const SQLITE_FAILURE_TRIP: u32 = 3;

// ──────────────────── public event type ────────────────────

/// Structured scan-completion fields used for scanner rollout validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanCompletionTelemetry {
    pub engine: String,
    pub dispatch: String,
    pub scan_reason: String,
    pub opaque_pruning: bool,
    pub opaque_pruned_dirs: usize,
    pub event_dirty_roots: usize,
    /// inotify queue overflows seen by the event source (coalesced ones included).
    pub event_overflows: u64,
    /// Rate-driven re-allocations of the inotify watch budget.
    pub event_watch_replans: u64,
    pub index_event_generation: u64,
    pub index_records: usize,
    pub candidate_bytes_seen: u64,
    pub timed_out: bool,
    /// Persisted index records considered for dispatch this pass (each one
    /// re-stat'ed and re-scored with fresh vetoes first).
    pub replayed_records: usize,
    /// Replayed records dropped by the fresh evidence (missing, identity or
    /// generation changed, vetoed, or no longer a Delete verdict).
    pub revetoed_records: usize,
    /// Process CPU (user+system) consumed by the pass, when measured.
    pub process_cpu_micros: Option<u64>,
}

/// Events that can be logged through the dual-write coordinator.
#[derive(Debug, Clone)]
pub enum ActivityEvent {
    DaemonStarted {
        version: String,
        config_hash: String,
    },
    DaemonStopped {
        reason: String,
        uptime_secs: u64,
    },
    PressureChanged {
        from: String,
        to: String,
        free_pct: f64,
        rate_bps: Option<f64>,
        mount_point: String,
        total_bytes: i64,
        free_bytes: i64,
        ewma_rate: Option<f64>,
        pid_output: Option<f64>,
    },
    BallastReleased {
        path: String,
        size_bytes: u64,
        pressure: String,
        free_pct: f64,
    },
    BallastReplenished {
        path: String,
        size_bytes: u64,
    },
    BallastProvisioned {
        path: String,
        size_bytes: u64,
    },
    ArtifactDeleted {
        path: String,
        /// Structural classification at the successful mutation, retained
        /// independently of the larger decision record for restart backoff.
        category: ArtifactCategory,
        /// Mutation completion, before observer work or logger queue delay.
        completed_at: SystemTime,
        size_bytes: u64,
        score: f64,
        factors: ScoreFactorsRecord,
        pressure: String,
        free_pct: f64,
        duration_ms: u64,
        /// Stable decision id of the ledger record that approved this
        /// deletion (see `decision_record::stable_decision_id`).
        decision_id: Option<String>,
        /// The candidate went into quarantine (restorable) instead of being
        /// unlinked; `size_bytes` is held, not freed.
        quarantined: bool,
    },
    /// A quarantined payload was physically unlinked and its manifest
    /// finalized. The original rename and this permanent removal are distinct.
    QuarantinePurged(Box<QuarantineCompletion>),
    ArtifactDeletionFailed {
        path: String,
        error_code: String,
        error_message: String,
    },
    ScanCompleted {
        paths_scanned: usize,
        candidates_found: usize,
        duration_ms: u64,
        telemetry: ScanCompletionTelemetry,
    },
    ConfigReloaded {
        details: String,
    },
    Info {
        message: String,
    },
    /// Each crossing contributes to historical stats, even when its counts
    /// repeat. Keep these records out of the diagnostic coalescer.
    ForecastCrossing {
        message: String,
    },
    /// A condition worth acting on that is not a failure of sbh itself
    /// (a temp root filling fast, a mount sbh cannot act on). Logged with
    /// warning severity; `Error` stays reserved for failures.
    Warning {
        code: String,
        message: String,
    },
    Error {
        code: String,
        message: String,
    },
    Emergency {
        details: String,
        free_pct: f64,
    },
    /// The policy engine changed mode (`observe`, `canary`, `enforce`,
    /// `fallback_safe`): logged as a `policy_transition` line.
    PolicyTransition {
        transition: String,
        from: String,
        to: String,
        reason: Option<String>,
    },
    /// A cleanup decision (keep, delete, review, veto) for the evidence
    /// ledger: SQLite `decision_log` plus a JSONL `decision` line.
    DecisionRecorded(Box<DecisionRecord>),
    /// The Delete verdict the executor just carried out. Written like
    /// `DecisionRecorded`, but never skipped as a repeat (bd-jl92): only when
    /// this very record is already in the ledger.
    DecisionExecuted(Box<DecisionRecord>),
    /// A compression outcome is an audit event, not a throttled diagnostic.
    /// Its structured info envelope never contributes deletion/ballast bytes.
    CompressionRecorded(Box<crate::logger::compression::CompressionActivity>),
    /// What became of a deletion (regret label): SQLite `decision_outcome`
    /// plus a JSONL `decision_outcome` line.
    DecisionOutcome(Box<crate::scanner::regret::DecisionOutcome>),
    /// Control message: mirror every JSONL line to the RAM fallback (or
    /// stop). Consumed by the logger thread, never written.
    MirrorJsonl(bool),
    /// Sentinel to request graceful shutdown of the logger thread.
    Shutdown,
}

// ──────────────────── public handle ────────────────────

/// Thread-safe, cheaply-cloneable handle for sending log events.
///
/// Internally wraps a bounded crossbeam `Sender`. The `send()` method uses
/// `try_send()` so callers are never blocked by logging back-pressure.
#[derive(Clone)]
pub struct ActivityLoggerHandle {
    tx: Sender<lifecycle::Message>,
    dropped_events: Arc<AtomicU64>,
    diagnostics: Arc<DiagnosticGate>,
    control: Arc<lifecycle::Control>,
    /// Epoch milliseconds of the logger thread's last loop iteration.
    last_beat_ms: Arc<AtomicU64>,
}

impl ActivityLoggerHandle {
    /// Seconds since the logger thread last went round its loop (`None`
    /// before its first iteration).
    #[must_use]
    pub fn seconds_since_beat(&self) -> Option<u64> {
        let beat = self.last_beat_ms.load(Ordering::Relaxed);
        if beat == 0 {
            return None;
        }
        Some(epoch_ms().saturating_sub(beat) / 1000)
    }

    /// Send an event to the logger thread. Non-blocking.
    ///
    /// Repetitive Info/Warning/Error diagnostics are bounded before enqueueing;
    /// audit and control events are never filtered. If the channel is full the
    /// admitted event is dropped and the dropped-events counter is incremented.
    /// Shutdown closes admission; events submitted afterwards are ignored.
    pub fn send(&self, event: ActivityEvent) {
        match &event {
            ActivityEvent::Shutdown => {
                self.shutdown();
                return;
            }
            ActivityEvent::MirrorJsonl(on) => {
                self.mirror_jsonl(*on);
                return;
            }
            _ => {}
        }
        let Some(_admission) = self.control.admit() else {
            return;
        };
        if !self.diagnostics.admit(&event, Instant::now()) {
            return;
        }
        let message = lifecycle::Message {
            event,
            mirror: self.control.mirror(),
        };
        if let Err(TrySendError::Full(_)) = self.tx.try_send(message) {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
        // Disconnected is fine during shutdown.
    }

    /// Number of events dropped due to channel back-pressure.
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Operational diagnostics intentionally coalesced, including lock
    /// contention. Separate from transport loss; shared by all handle clones.
    pub fn suppressed_diagnostics(&self) -> u64 {
        self.diagnostics.suppressed()
    }

    /// Request shutdown without waiting for data-queue capacity or disk I/O.
    /// Already-admitted producers and their queued events precede the writer's
    /// final flush attempts. Repeated requests are idempotent.
    /// Join the handle returned by [`spawn_logger`] and inspect
    /// [`Self::shutdown_status`]; requesting shutdown is not proof of durability.
    pub fn shutdown(&self) {
        self.control.request_shutdown();
    }

    /// Mirror events admitted after this setting to the RAM fallback (or stop).
    /// The setting never waits for queue space. Each event carries its observed
    /// mode so an on/off interval survives even while the writer is stalled.
    pub fn mirror_jsonl(&self, on: bool) {
        self.control.set_mirror(on);
    }

    /// Lifecycle completion, distinct from successful backend writes or fsync.
    #[must_use]
    pub fn shutdown_status(&self) -> LoggerShutdownStatus {
        self.control.status()
    }
}

// ──────────────────── configuration ────────────────────

/// Options for building the dual-write logger.
pub struct DualLoggerConfig {
    /// Path to the SQLite database. `None` disables SQLite.
    pub sqlite_path: Option<PathBuf>,
    /// JSONL writer config (always active).
    pub jsonl_config: JsonlConfig,
    /// Bounded channel capacity.
    pub channel_capacity: usize,
    /// The daemon run id stamped on every JSONL line (C-EVENT `run_id`);
    /// `None` for one-shot CLI loggers.
    pub run_id: Option<String>,
}

impl Default for DualLoggerConfig {
    fn default() -> Self {
        Self {
            sqlite_path: Some(PathBuf::from(dirs_default_sqlite())),
            jsonl_config: JsonlConfig::default(),
            channel_capacity: CHANNEL_CAPACITY,
            run_id: None,
        }
    }
}

fn dirs_default_sqlite() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    format!("{home}/.local/share/sbh/activity.sqlite3")
}

// ──────────────────── spawn ────────────────────

/// Spawn the logger and return its producer handle and lifecycle join handle.
///
/// The producer handle is `Clone + Send` and can be shared across threads.
/// Shutdown closes admission; dropping all senders also ends the input stream.
/// Inspect `shutdown_status` separately from backend write/durability evidence.
pub fn spawn_logger(
    config: DualLoggerConfig,
) -> Result<(ActivityLoggerHandle, thread::JoinHandle<()>)> {
    spawn_logger_inner(config, None)
}

/// [`spawn_logger`] with a caller-chosen shutdown allowance.
///
/// The allowance is how long the writer may drain at shutdown before it is
/// detached and reported `TimedOut` (the daemon's is 5 s). Tests in other
/// crates that read the files after shutdown need a longer one on a loaded
/// build host.
pub fn spawn_logger_with_shutdown_wait(
    config: DualLoggerConfig,
    shutdown_wait: Duration,
) -> Result<(ActivityLoggerHandle, thread::JoinHandle<()>)> {
    spawn_logger_inner(config, Some(shutdown_wait))
}

fn spawn_logger_inner(
    config: DualLoggerConfig,
    shutdown_wait: Option<Duration>,
) -> Result<(ActivityLoggerHandle, thread::JoinHandle<()>)> {
    let (tx, rx) = bounded::<lifecycle::Message>(config.channel_capacity);
    let dropped = Arc::new(AtomicU64::new(0));
    let dropped_clone = Arc::clone(&dropped);
    let diagnostics = Arc::new(DiagnosticGate::new(Instant::now()));
    let diagnostics_clone = Arc::clone(&diagnostics);
    let control = Arc::new(lifecycle::Control::new());
    let worker_control = Arc::clone(&control);
    // The spawn is the first beat: a state file written before the thread's
    // first loop iteration (SQLite open, schema check) must not report the
    // logger as never having beaten.
    let last_beat = Arc::new(AtomicU64::new(epoch_ms()));
    let last_beat_clone = Arc::clone(&last_beat);

    let handle = ActivityLoggerHandle {
        tx,
        dropped_events: dropped,
        diagnostics,
        control: Arc::clone(&control),
        last_beat_ms: last_beat,
    };

    let worker = move || {
        logger_thread_main(
            rx,
            config.sqlite_path,
            config.jsonl_config,
            dropped_clone,
            last_beat_clone,
            config.run_id,
            diagnostics_clone,
            worker_control,
        );
    };
    let join = match shutdown_wait {
        Some(wait) => lifecycle::spawn_worker_with_wait(&control, wait, worker),
        None => lifecycle::spawn_worker(&control, worker),
    }
    .map_err(|e| crate::core::errors::SbhError::Runtime {
        details: format!("failed to spawn logger thread: {e}"),
    })?;

    Ok((handle, join))
}

// ──────────────────── logger thread ────────────────────

/// `kind: from -> to` plus the reason when there is one.
fn policy_transition_details(
    transition: &str,
    from: &str,
    to: &str,
    reason: Option<&str>,
) -> String {
    reason.map_or_else(
        || format!("{transition}: {from} -> {to}"),
        |reason| format!("{transition}: {from} -> {to} ({reason})"),
    )
}

/// Keep the SQLite `ballast_inventory` table in step with the ballast
/// events: provision and replenish upsert the file's row, release stamps
/// `released_at`. `None` when the event is not about ballast.
#[cfg(feature = "sqlite")]
fn ballast_inventory_write(db: &SqliteLogger, event: &ActivityEvent, ts: &str) -> Option<bool> {
    use crate::logger::sqlite::{BallastRow, ballast_index_from_path};
    let row = |path: &str, size_bytes: u64, replenished: bool| BallastRow {
        file_index: ballast_index_from_path(path),
        path: path.to_string(),
        size_bytes: i64::try_from(size_bytes).unwrap_or(i64::MAX),
        created_at: ts.to_string(),
        released_at: None,
        replenished_at: replenished.then(|| ts.to_string()),
        integrity_hash: None,
    };
    match event {
        ActivityEvent::BallastProvisioned { path, size_bytes } => {
            Some(db.upsert_ballast(&row(path, *size_bytes, false)).is_ok())
        }
        ActivityEvent::BallastReplenished { path, size_bytes } => {
            Some(db.upsert_ballast(&row(path, *size_bytes, true)).is_ok())
        }
        ActivityEvent::BallastReleased { path, .. } => {
            Some(db.mark_ballast_released(path, ts).is_ok())
        }
        _ => None,
    }
}

/// Milliseconds since the Unix epoch, for the logger heartbeat.
fn epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[allow(clippy::needless_pass_by_value)]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn logger_thread_main(
    rx: Receiver<lifecycle::Message>,
    sqlite_path: Option<PathBuf>,
    jsonl_config: JsonlConfig,
    dropped: Arc<AtomicU64>,
    last_beat: Arc<AtomicU64>,
    run_id: Option<String>,
    diagnostics: Arc<DiagnosticGate>,
    control: Arc<lifecycle::Control>,
) {
    #[cfg(feature = "sqlite")]
    const SQLITE_RECOVERY_INTERVAL: u32 = 50;
    // Retention: prune old rows every PRUNE_INTERVAL events (~1 hour at typical rates).
    #[cfg(feature = "sqlite")]
    const PRUNE_INTERVAL: u64 = 3600;
    #[cfg(feature = "sqlite")]
    const RETENTION_DAYS: u32 = 30;
    // Size cap: checked at startup and every minute (a cheap PRAGMA); a trim
    // runs in half-second slices at most once a second, so a database found
    // far over the cap shrinks without starving the event queue.
    #[cfg(feature = "sqlite")]
    const SIZE_CHECK_INTERVAL: Duration = Duration::from_mins(1);
    #[cfg(feature = "sqlite")]
    const TRIM_INTERVAL: Duration = Duration::from_secs(1);
    #[cfg(feature = "sqlite")]
    const TRIM_SLICE: Duration = Duration::from_millis(500);

    // Open backends.
    #[cfg(feature = "sqlite")]
    let sqlite_recovery_path = sqlite_path.clone();
    #[cfg(feature = "sqlite")]
    let mut sqlite = sqlite_path.and_then(|p| match SqliteLogger::open(&p) {
        Ok(db) => Some(db),
        Err(e) => {
            eprintln!("[SBH-DUAL] failed to open SQLite at {}: {e}", p.display());
            None
        }
    });
    #[cfg(not(feature = "sqlite"))]
    let _ = sqlite_path;

    let mut jsonl = JsonlWriter::open(jsonl_config);
    if let Some(run_id) = &run_id {
        jsonl.set_run_id(run_id.clone());
    }
    #[cfg(feature = "sqlite")]
    let mut sqlite_failures: u32 = 0;
    #[cfg(feature = "sqlite")]
    let mut sqlite_disabled_cycles: u32 = 0;

    #[cfg(feature = "sqlite")]
    let mut events_since_prune: u64 = 0;
    #[cfg(feature = "sqlite")]
    let mut last_size_check: Option<Instant> = None;
    #[cfg(feature = "sqlite")]
    let mut trimming = false;

    // Summaries are generated by the consumer, never sent into its own queue.
    // A quiet period or disconnected producer must still flush pending counts.
    let mut last_reported_drops: u64 = 0;
    let mut last_drop_report = Instant::now();
    let mut last_diagnostic_check = Instant::now();
    let mut stopping = false;
    // bd-jl92: verdicts acknowledged by SQLite, not merely admitted to the writer.
    #[cfg(feature = "sqlite")]
    let mut decisions = crate::logger::decision_dedupe::DecisionDedupe::default();
    loop {
        // Heartbeat for the daemon's thread health: once a second while
        // idle, and on every event while busy.
        last_beat.store(epoch_ms(), Ordering::Relaxed);
        let now = Instant::now();
        // A trim never delays shutdown; the next start resumes it.
        #[cfg(feature = "sqlite")]
        if !stopping && let Some(db) = &sqlite {
            let interval = if trimming {
                TRIM_INTERVAL
            } else {
                SIZE_CHECK_INTERVAL
            };
            if last_size_check.is_none_or(|at| now.saturating_duration_since(at) >= interval) {
                last_size_check = Some(now);
                trimming = db
                    .enforce_size_cap(
                        DB_SIZE_CAP_BYTES,
                        DB_TRIM_TARGET_BYTES,
                        trimming,
                        now + TRIM_SLICE,
                    )
                    .unwrap_or_else(|e| {
                        eprintln!("[SBH-DUAL] SQLite size cap failed: {e}");
                        false
                    });
            }
        }
        let total_dropped = dropped.load(Ordering::Relaxed);
        let d = total_dropped.saturating_sub(last_reported_drops);
        if d > 0
            && (stopping || now.saturating_duration_since(last_drop_report) >= diagnostics::WINDOW)
        {
            last_reported_drops = total_dropped;
            last_drop_report = now;
            let mut warn = LogEntry::new(EventType::Error, Severity::Warning);
            warn.error_code = Some("SBH-LOG-DROPPED".to_string());
            warn.details = Some(format!("{d} log events dropped due to back-pressure"));
            jsonl.write_entry(&warn);
        }
        let summary = if stopping
            || now.saturating_duration_since(last_diagnostic_check) >= diagnostics::WINDOW
        {
            last_diagnostic_check = now;
            diagnostics.take_report(now, stopping)
        } else {
            None
        };
        let event = if let Some(summary) = summary {
            summary
        } else if stopping {
            break;
        } else {
            match control.receive(&rx, Duration::from_secs(1)) {
                Ok(message) => {
                    jsonl.set_mirror(message.mirror);
                    message.event
                }
                Err(RecvTimeoutError::Timeout) => {
                    // Idle fsync timer: lines written before a quiet spell are
                    // made durable once the interval passes, with no new event.
                    jsonl.tick(SystemTime::now());
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    stopping = true;
                    continue;
                }
            }
        };

        if matches!(event, ActivityEvent::Shutdown) {
            stopping = true;
            continue;
        }
        if let ActivityEvent::MirrorJsonl(on) = event {
            jsonl.set_mirror(on);
            continue;
        }
        // Only an acknowledged SQLite record can suppress a later observation.
        // JSONL-only traffic must still reach the periodic SQLite recovery path.
        #[cfg(feature = "sqlite")]
        if let Some(db) = &sqlite
            && !should_record_decision(&mut decisions, db, &event, now)
        {
            // Duplicate traffic can prevent both ordinary writes and the
            // receive timeout from servicing the JSONL durability timer.
            jsonl.tick(SystemTime::now());
            if rx.is_empty() {
                jsonl.flush();
            }
            continue;
        }

        // Build log representations.
        let jsonl_entry = event_to_log_entry(&event);

        // Write JSONL (always).
        jsonl.write_entry(&jsonl_entry);

        // Write SQLite.
        #[cfg(feature = "sqlite")]
        {
            let activity_row = event_to_activity_row(&event);
            let pressure_row = event_to_pressure_row(&event);
            if let Some(db) = &sqlite {
                let activity_ok = activity_row
                    .as_ref()
                    .map(|row| db.log_activity_for_run(row, run_id.as_deref()).is_ok());
                let pressure_ok = pressure_row
                    .as_ref()
                    .map(|row| db.log_pressure(row).is_ok());
                let decision_ok = match &event {
                    ActivityEvent::DecisionRecorded(record)
                    | ActivityEvent::DecisionExecuted(record) => {
                        Some(persist_decision(db, &mut decisions, record))
                    }
                    ActivityEvent::DecisionOutcome(outcome) => {
                        Some(db.log_outcome_for_run(outcome, run_id.as_deref()).is_ok())
                    }
                    _ => None,
                };
                let ballast_ok = ballast_inventory_write(db, &event, &jsonl_entry.ts);
                // Only update the failure counter when at least one write was
                // attempted. Events that produce no SQLite rows (e.g.
                // ConfigReloaded) must not reset the consecutive-failure
                // counter, otherwise the circuit breaker can never trip.
                let any_attempted = activity_ok.is_some()
                    || pressure_ok.is_some()
                    || decision_ok.is_some()
                    || ballast_ok.is_some();
                let all_ok = activity_ok.unwrap_or(true)
                    && pressure_ok.unwrap_or(true)
                    && decision_ok.unwrap_or(true)
                    && ballast_ok.unwrap_or(true);
                if any_attempted {
                    if all_ok {
                        sqlite_failures = 0;
                    } else {
                        sqlite_failures += 1;
                        if sqlite_failures >= SQLITE_FAILURE_TRIP {
                            eprintln!(
                                "[SBH-DUAL] SQLite write failed {sqlite_failures} times, disabling"
                            );
                            sqlite = None;
                        }
                    }
                }
                // Periodic retention pruning.
                events_since_prune += 1;
                if events_since_prune >= PRUNE_INTERVAL {
                    events_since_prune = 0;
                    if let Some(db) = &sqlite {
                        let _ = db.prune_pressure_history(RETENTION_DAYS);
                        let _ = db.prune_activity_log(RETENTION_DAYS);
                        let _ = db.prune_decision_log(RETENTION_DAYS);
                    }
                }
            } else {
                // Recovery attempt: periodically try to re-open SQLite (I5).
                sqlite_disabled_cycles += 1;
                if sqlite_disabled_cycles >= SQLITE_RECOVERY_INTERVAL {
                    sqlite_disabled_cycles = 0;
                    if let Some(ref p) = sqlite_recovery_path
                        && let Ok(db) = SqliteLogger::open(p)
                    {
                        eprintln!("[SBH-DUAL] SQLite recovered at {}", p.display());
                        sqlite = Some(db);
                        sqlite_failures = 0;
                        // Reopening may create a replacement database. Its
                        // first observation must be persisted before dedupe.
                        decisions = crate::logger::decision_dedupe::DecisionDedupe::default();
                    }
                }
            }
        }
        // Make the line visible to readers (tails, `sbh explain`, the e2e
        // runner) as soon as the queue drains; fsync keeps its own cadence.
        if rx.is_empty() {
            jsonl.flush();
        }
    }

    // Final flush.
    jsonl.flush();
    jsonl.fsync();
}

/// Both cache hits and overflow reads describe acknowledged SQLite evidence.
#[cfg(feature = "sqlite")]
fn should_record_decision(
    decisions: &mut crate::logger::decision_dedupe::DecisionDedupe,
    db: &SqliteLogger,
    event: &ActivityEvent,
    now: Instant,
) -> bool {
    match event {
        ActivityEvent::DecisionRecorded(record) => {
            decisions.should_record_with_history(record, now, SystemTime::now(), || {
                db.latest_decision_for_path(&record.path).ok().flatten()
            })
        }
        ActivityEvent::DecisionExecuted(record) => decisions.should_record_executed(record),
        _ => true,
    }
}

/// Capture the inserted decision's identity before the next backend write.
#[cfg(feature = "sqlite")]
fn persist_decision(
    db: &SqliteLogger,
    decisions: &mut crate::logger::decision_dedupe::DecisionDedupe,
    record: &DecisionRecord,
) -> bool {
    if let Ok(row_id) = db.log_decision_with_id(record) {
        decisions.acknowledge_persisted(record, Instant::now(), row_id);
        true
    } else {
        decisions.persistence_failed();
        false
    }
}

// ──────────────────── event conversion ────────────────────

fn scan_completion_details(
    paths_scanned: usize,
    candidates_found: usize,
    telemetry: &ScanCompletionTelemetry,
) -> String {
    let cpu_suffix = telemetry
        .process_cpu_micros
        .map_or_else(String::new, |micros| {
            format!(" process_cpu_micros={micros}")
        });
    format!(
        "paths_scanned={} candidates={} engine={} dispatch={} reason={} \
         opaque_pruning={} opaque_pruned_dirs={} event_dirty_roots={} \
         event_overflows={} event_watch_replans={} \
         index_event_generation={} index_records={} candidate_bytes_seen={} timed_out={} \
         replayed_records={} revetoed_records={}{}",
        paths_scanned,
        candidates_found,
        telemetry.engine,
        telemetry.dispatch,
        telemetry.scan_reason,
        telemetry.opaque_pruning,
        telemetry.opaque_pruned_dirs,
        telemetry.event_dirty_roots,
        telemetry.event_overflows,
        telemetry.event_watch_replans,
        telemetry.index_event_generation,
        telemetry.index_records,
        telemetry.candidate_bytes_seen,
        telemetry.timed_out,
        telemetry.replayed_records,
        telemetry.revetoed_records,
        cpu_suffix
    )
}

fn quarantine_purge_details(completion: &QuarantineCompletion) -> String {
    let completed_at = chrono::DateTime::<chrono::Utc>::from(completion.completed_at)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    format!(
        "decision_id={};{}completed_at={completed_at}",
        completion.record.decision_id,
        completion
            .category()
            .map_or_else(String::new, |category| format!("category={category:?};"))
    )
}

fn quarantine_purge_score(completion: &QuarantineCompletion) -> Option<f64> {
    completion
        .record
        .decision
        .as_ref()?
        .get("score")?
        .as_f64()
        .filter(|score| score.is_finite())
}

#[allow(clippy::too_many_lines)]
fn event_to_log_entry(event: &ActivityEvent) -> LogEntry {
    match event {
        ActivityEvent::CompressionRecorded(record) => record.to_log_entry(),
        ActivityEvent::DaemonStarted {
            version,
            config_hash,
        } => {
            let mut e = LogEntry::new(EventType::DaemonStart, Severity::Info);
            e.details = Some(format!("version={version} config_hash={config_hash}"));
            e.ok = Some(true);
            e
        }
        ActivityEvent::DaemonStopped {
            reason,
            uptime_secs,
        } => {
            let mut e = LogEntry::new(EventType::DaemonStop, Severity::Info);
            e.details = Some(format!("reason={reason} uptime={uptime_secs}s"));
            e.ok = Some(true);
            e
        }
        ActivityEvent::PressureChanged {
            from,
            to,
            free_pct,
            rate_bps,
            mount_point,
            ..
        } => {
            let mut e = LogEntry::new(EventType::PressureChange, Severity::Info);
            e.pressure = Some(format!("{from}->{to}"));
            e.free_pct = Some(*free_pct);
            e.rate_bps = *rate_bps;
            e.mount_point = Some(mount_point.clone());
            e
        }
        ActivityEvent::BallastReleased {
            path,
            size_bytes,
            pressure,
            free_pct,
        } => {
            let mut e = LogEntry::new(EventType::BallastRelease, Severity::Info);
            e.path = Some(path.clone());
            e.size = Some(*size_bytes);
            e.pressure = Some(pressure.clone());
            e.free_pct = Some(*free_pct);
            e.ok = Some(true);
            e
        }
        ActivityEvent::BallastReplenished { path, size_bytes } => {
            let mut e = LogEntry::new(EventType::BallastReplenish, Severity::Info);
            e.path = Some(path.clone());
            e.size = Some(*size_bytes);
            e.ok = Some(true);
            e
        }
        ActivityEvent::BallastProvisioned { path, size_bytes } => {
            let mut e = LogEntry::new(EventType::BallastProvision, Severity::Info);
            e.path = Some(path.clone());
            e.size = Some(*size_bytes);
            e.ok = Some(true);
            e
        }
        ActivityEvent::ArtifactDeleted {
            path,
            category,
            completed_at,
            size_bytes,
            score,
            factors,
            pressure,
            free_pct,
            duration_ms,
            decision_id,
            quarantined,
        } => {
            let mut e = LogEntry::new(EventType::ArtifactDelete, Severity::Info);
            e.path = Some(path.clone());
            e.ts = chrono::DateTime::<chrono::Utc>::from(*completed_at)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            e.size = Some(*size_bytes);
            e.score = Some(*score);
            e.factors = Some(factors.clone());
            e.pressure = Some(pressure.clone());
            e.free_pct = Some(*free_pct);
            e.duration_ms = Some(*duration_ms);
            e.ok = Some(true);
            e.decision_id.clone_from(decision_id);
            e.quarantined = Some(*quarantined);
            e.details = Some(format!(
                "category={category:?}{}",
                if *quarantined { ";quarantined" } else { "" },
            ));
            e
        }
        ActivityEvent::QuarantinePurged(completion) => {
            let mut entry = LogEntry::new(EventType::QuarantinePurge, Severity::Info);
            entry.ts = chrono::DateTime::<chrono::Utc>::from(completion.completed_at)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            entry.path = Some(
                completion
                    .record
                    .original_path
                    .to_string_lossy()
                    .into_owned(),
            );
            entry.size = Some(completion.record.size_bytes);
            entry.score = quarantine_purge_score(completion);
            entry.ok = Some(true);
            entry.decision_id = Some(completion.record.decision_id.clone());
            entry.details = Some(quarantine_purge_details(completion));
            entry
        }
        ActivityEvent::PolicyTransition {
            transition,
            from,
            to,
            reason,
        } => {
            let mut e = LogEntry::new(EventType::PolicyTransition, Severity::Info);
            e.details = Some(policy_transition_details(
                transition,
                from,
                to,
                reason.as_deref(),
            ));
            e
        }
        ActivityEvent::DecisionOutcome(outcome) => {
            let mut e = LogEntry::new(EventType::DecisionOutcome, Severity::Info);
            e.path = Some(outcome.path.to_string_lossy().to_string());
            e.decision_id = Some(outcome.decision_id.clone());
            e.details = Some(format!(
                "outcome={} category={} certainty={} after_secs={} {}",
                outcome.outcome.as_str(),
                outcome.category,
                outcome.certainty,
                outcome.after_secs,
                outcome.detail
            ));
            e
        }
        ActivityEvent::DecisionRecorded(record) | ActivityEvent::DecisionExecuted(record) => {
            let mut e = LogEntry::new(EventType::Decision, Severity::Info);
            e.path = Some(record.path.to_string_lossy().to_string());
            e.size = Some(record.size_bytes);
            e.score = Some(record.total_score);
            e.decision_id = Some(record.id.clone());
            // The full record: `sbh explain` reads it back when SQLite is
            // unavailable, and it is the replayable evidence trail.
            e.details = Some(record.to_json_compact());
            e
        }
        ActivityEvent::ArtifactDeletionFailed {
            path,
            error_code,
            error_message,
        } => {
            let mut e = LogEntry::new(EventType::ArtifactDelete, Severity::Warning);
            e.path = Some(path.clone());
            e.ok = Some(false);
            e.error_code = Some(error_code.clone());
            e.error_message = Some(error_message.clone());
            e
        }
        ActivityEvent::ScanCompleted {
            paths_scanned,
            candidates_found,
            duration_ms,
            telemetry,
        } => {
            let mut e = LogEntry::new(EventType::ScanComplete, Severity::Info);
            e.duration_ms = Some(*duration_ms);
            e.details = Some(scan_completion_details(
                *paths_scanned,
                *candidates_found,
                telemetry,
            ));
            e.ok = Some(true);
            e
        }
        ActivityEvent::ConfigReloaded { details } => {
            let mut e = LogEntry::new(EventType::ConfigReload, Severity::Info);
            e.details = Some(details.clone());
            e.ok = Some(true);
            e
        }
        ActivityEvent::Info { message } | ActivityEvent::ForecastCrossing { message } => {
            let mut e = LogEntry::new(EventType::Info, Severity::Info);
            e.details = Some(message.clone());
            e.ok = Some(true);
            e
        }
        ActivityEvent::Warning { code, message } => {
            let mut e = LogEntry::new(EventType::Info, Severity::Warning);
            e.error_code = Some(code.clone());
            e.details = Some(message.clone());
            e.ok = Some(true);
            e
        }
        ActivityEvent::Error { code, message } => {
            let mut e = LogEntry::new(EventType::Error, Severity::Critical);
            e.error_code = Some(code.clone());
            e.error_message = Some(message.clone());
            e.ok = Some(false);
            e
        }
        ActivityEvent::Emergency { details, free_pct } => {
            let mut e = LogEntry::new(EventType::Emergency, Severity::Critical);
            e.details = Some(details.clone());
            e.free_pct = Some(*free_pct);
            e
        }
        ActivityEvent::Shutdown => {
            // Should not reach here; handled above.
            LogEntry::new(EventType::DaemonStop, Severity::Info)
        }
        ActivityEvent::MirrorJsonl(_) => {
            // Control message, consumed before logging; never written.
            LogEntry::new(EventType::Info, Severity::Info)
        }
    }
}

#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_lines, clippy::cast_possible_wrap)]
pub(crate) fn event_to_activity_row(event: &ActivityEvent) -> Option<ActivityRow> {
    let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    match event {
        ActivityEvent::CompressionRecorded(record) => Some(record.to_activity_row()),
        ActivityEvent::DaemonStarted {
            version,
            config_hash,
        } => Some(ActivityRow {
            timestamp: ts,
            event_type: "daemon_start".to_string(),
            severity: "info".to_string(),
            path: None,
            size_bytes: None,
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: Some(format!("version={version} config_hash={config_hash}")),
        }),
        ActivityEvent::ArtifactDeleted {
            path,
            category,
            completed_at,
            size_bytes,
            score,
            factors,
            pressure,
            free_pct,
            duration_ms,
            decision_id,
            quarantined,
        } => Some(ActivityRow {
            timestamp: ts,
            event_type: "artifact_delete".to_string(),
            severity: "info".to_string(),
            path: Some(path.clone()),
            size_bytes: Some(i64::try_from(*size_bytes).unwrap_or(i64::MAX)),
            score: Some(*score),
            score_factors: serde_json::to_string(factors).ok(),
            pressure_level: Some(pressure.clone()),
            free_pct: Some(*free_pct),
            duration_ms: Some(i64::try_from(*duration_ms).unwrap_or(i64::MAX)),
            success: 1,
            error_code: None,
            error_message: None,
            details: Some(format!(
                "{}category={category:?};completed_at={}{}",
                decision_id
                    .as_ref()
                    .map_or_else(String::new, |id| format!("decision_id={id};")),
                chrono::DateTime::<chrono::Utc>::from(*completed_at)
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                if *quarantined { ";quarantined" } else { "" },
            )),
        }),
        ActivityEvent::QuarantinePurged(completion) => Some(ActivityRow {
            timestamp: chrono::DateTime::<chrono::Utc>::from(completion.completed_at)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            event_type: "quarantine_purge".to_string(),
            severity: "info".to_string(),
            path: Some(
                completion
                    .record
                    .original_path
                    .to_string_lossy()
                    .into_owned(),
            ),
            size_bytes: Some(i64::try_from(completion.record.size_bytes).unwrap_or(i64::MAX)),
            score: quarantine_purge_score(completion),
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: Some(quarantine_purge_details(completion)),
        }),
        ActivityEvent::ArtifactDeletionFailed {
            path,
            error_code,
            error_message,
        } => Some(ActivityRow {
            timestamp: ts,
            event_type: "artifact_delete".to_string(),
            severity: "warning".to_string(),
            path: Some(path.clone()),
            size_bytes: None,
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 0,
            error_code: Some(error_code.clone()),
            error_message: Some(error_message.clone()),
            details: None,
        }),
        ActivityEvent::BallastReleased {
            path,
            size_bytes,
            pressure,
            free_pct,
        } => Some(ActivityRow {
            timestamp: ts,
            event_type: "ballast_release".to_string(),
            severity: "info".to_string(),
            path: Some(path.clone()),
            size_bytes: Some(i64::try_from(*size_bytes).unwrap_or(i64::MAX)),
            score: None,
            score_factors: None,
            pressure_level: Some(pressure.clone()),
            free_pct: Some(*free_pct),
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: None,
        }),
        ActivityEvent::ScanCompleted {
            paths_scanned,
            candidates_found,
            duration_ms,
            telemetry,
        } => Some(ActivityRow {
            timestamp: ts,
            event_type: "scan_complete".to_string(),
            severity: "info".to_string(),
            path: None,
            size_bytes: None,
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: Some(i64::try_from(*duration_ms).unwrap_or(i64::MAX)),
            success: 1,
            error_code: None,
            error_message: None,
            details: Some(scan_completion_details(
                *paths_scanned,
                *candidates_found,
                telemetry,
            )),
        }),
        ActivityEvent::Error { code, message } => Some(ActivityRow {
            timestamp: ts,
            event_type: "error".to_string(),
            severity: "critical".to_string(),
            path: None,
            size_bytes: None,
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 0,
            error_code: Some(code.clone()),
            error_message: Some(message.clone()),
            details: None,
        }),
        ActivityEvent::Info { message } | ActivityEvent::ForecastCrossing { message } => {
            Some(ActivityRow {
                timestamp: ts,
                event_type: "info".to_string(),
                severity: "info".to_string(),
                path: None,
                size_bytes: None,
                score: None,
                score_factors: None,
                pressure_level: None,
                free_pct: None,
                duration_ms: None,
                success: 1,
                error_code: None,
                error_message: None,
                details: Some(message.clone()),
            })
        }
        ActivityEvent::Warning { code, message } => Some(ActivityRow {
            timestamp: ts,
            event_type: "info".to_string(),
            severity: "warning".to_string(),
            path: None,
            size_bytes: None,
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 1,
            error_code: Some(code.clone()),
            error_message: None,
            details: Some(message.clone()),
        }),
        ActivityEvent::BallastReplenished { path, size_bytes } => Some(ActivityRow {
            timestamp: ts,
            event_type: "ballast_replenish".to_string(),
            severity: "info".to_string(),
            path: Some(path.clone()),
            size_bytes: Some(i64::try_from(*size_bytes).unwrap_or(i64::MAX)),
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: None,
        }),
        ActivityEvent::BallastProvisioned { path, size_bytes } => Some(ActivityRow {
            timestamp: ts,
            event_type: "ballast_provision".to_string(),
            severity: "info".to_string(),
            path: Some(path.clone()),
            size_bytes: Some(i64::try_from(*size_bytes).unwrap_or(i64::MAX)),
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: None,
        }),
        ActivityEvent::PolicyTransition {
            transition,
            from,
            to,
            reason,
        } => Some(ActivityRow {
            timestamp: ts,
            event_type: "policy_transition".to_string(),
            severity: "info".to_string(),
            path: None,
            size_bytes: None,
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: Some(policy_transition_details(
                transition,
                from,
                to,
                reason.as_deref(),
            )),
        }),
        ActivityEvent::Emergency { details, free_pct } => Some(ActivityRow {
            timestamp: ts,
            event_type: "emergency".to_string(),
            severity: "critical".to_string(),
            path: None,
            size_bytes: None,
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: Some(*free_pct),
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: Some(details.clone()),
        }),
        // Events that only need JSONL logging (pressure goes to pressure_history table).
        _ => None,
    }
}

#[cfg(feature = "sqlite")]
fn event_to_pressure_row(event: &ActivityEvent) -> Option<PressureRow> {
    match event {
        ActivityEvent::PressureChanged {
            to,
            free_pct,
            rate_bps,
            mount_point,
            total_bytes,
            free_bytes,
            ewma_rate,
            pid_output,
            ..
        } => {
            let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            Some(PressureRow {
                timestamp: ts,
                mount_point: mount_point.clone(),
                total_bytes: *total_bytes,
                free_bytes: *free_bytes,
                free_pct: *free_pct,
                rate_bytes_per_sec: *rate_bps,
                pressure_level: to.clone(),
                ewma_rate: *ewma_rate,
                pid_output: *pid_output,
            })
        }
        _ => None,
    }
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// bd-rc-master-ajg1.7.2: three consecutive SQLite write failures trip
    /// the backend, the fiftieth event while tripped reopens it, and rows
    /// resume from the next event. The failures are real: a second
    /// connection holds the write lock, so each write fails after the
    /// busy timeout.
    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_trips_after_three_failures_and_reopens_after_fifty_events() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path());
        config.run_id = Some("recovered-run".to_string());
        let db_path = dir.path().join("test.db");
        drop(SqliteLogger::open(&db_path).unwrap());
        let (handle, join) = spawn_logger(config).unwrap();

        let blocker = rusqlite::Connection::open(&db_path).unwrap();
        // Wait for the asynchronous logger's schema transaction and first
        // write before deliberately blocking subsequent writes.
        handle.send(ActivityEvent::Error {
            code: "SBH-READY".to_string(),
            message: "sqlite startup handshake".to_string(),
        });
        let ready_deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let ready: i64 = blocker
                .query_row(
                    "SELECT COUNT(*) FROM activity_log WHERE error_code = 'SBH-READY'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            if ready == 1 {
                break;
            }
            assert!(
                std::time::Instant::now() < ready_deadline,
                "logger did not finish SQLite startup"
            );
            thread::sleep(Duration::from_millis(10));
        }
        blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();
        for i in 0..3 {
            handle.send(ActivityEvent::Error {
                code: format!("SBH-LOCKED-{i}"),
                message: "write lock held by another connection".to_string(),
            });
        }
        // Each attempt waits out the 5 s busy timeout before failing. The
        // margin has to cover three full attempts on slow runners: if the
        // blocker is released while the third attempt is still inside its
        // busy window, the write lands and the trip never happens (seen on
        // shared macOS runners).
        thread::sleep(Duration::from_secs(40));
        blocker.execute_batch("COMMIT;").unwrap();
        drop(blocker);

        // Tripped: these go to JSONL only, and the fiftieth reopens SQLite.
        for i in 0..50 {
            handle.send(ActivityEvent::Error {
                code: format!("SBH-TRIPPED-{i}"),
                message: "sqlite disabled".to_string(),
            });
        }
        for i in 0..5 {
            handle.send(ActivityEvent::Error {
                code: format!("SBH-AFTER-{i}"),
                message: "sqlite recovered".to_string(),
            });
        }
        handle.shutdown();
        join.join().unwrap();

        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let count = |prefix: &str| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM activity_log WHERE error_code LIKE ?1",
                [format!("{prefix}%")],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(count("SBH-LOCKED-"), 0, "locked writes must not land");
        assert_eq!(count("SBH-TRIPPED-"), 0, "tripped events are JSONL-only");
        assert_eq!(count("SBH-AFTER-"), 5, "rows resume after the reopen");
        let recovered: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM activity_log
                 WHERE error_code LIKE 'SBH-AFTER-%' AND run_id = 'recovered-run'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            recovered, 5,
            "backend recovery must retain writer provenance"
        );
        let jsonl = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(jsonl.matches("SBH-LOCKED-").count(), 3);
        assert_eq!(jsonl.matches("SBH-TRIPPED-").count(), 50);
        assert_eq!(jsonl.matches("SBH-AFTER-").count(), 5);
    }

    /// bd-rc-master-ajg1.7.4: the mirror control reaches the writer through
    /// the logger thread and is never itself logged.
    #[test]
    fn mirror_control_switches_the_fallback_copy_on_and_off() {
        let dir = tempfile::tempdir().unwrap();
        let fallback = dir.path().join("fallback.jsonl");
        let mut config = test_config(dir.path());
        config.sqlite_path = None;
        config.jsonl_config.fallback_path = Some(fallback.clone());
        let (handle, join) = spawn_logger(config).unwrap();
        handle.send(ActivityEvent::Error {
            code: "SBH-BEFORE".to_string(),
            message: "not mirrored".to_string(),
        });
        handle.mirror_jsonl(true);
        handle.send(ActivityEvent::Error {
            code: "SBH-DURING".to_string(),
            message: "mirrored".to_string(),
        });
        handle.mirror_jsonl(false);
        handle.send(ActivityEvent::Error {
            code: "SBH-AFTER".to_string(),
            message: "not mirrored".to_string(),
        });
        handle.shutdown();
        join.join().unwrap();

        let primary = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        let mirrored = std::fs::read_to_string(&fallback).unwrap();
        assert!(primary.contains("SBH-BEFORE") && primary.contains("SBH-DURING"));
        assert!(primary.contains("SBH-AFTER"));
        assert!(
            !primary.contains("MirrorJsonl"),
            "control messages are never logged"
        );
        assert!(mirrored.contains("SBH-DURING"), "{mirrored}");
        assert!(!mirrored.contains("SBH-BEFORE"));
        assert!(!mirrored.contains("SBH-AFTER"));
    }

    fn test_config(dir: &std::path::Path) -> DualLoggerConfig {
        DualLoggerConfig {
            sqlite_path: Some(dir.join("test.db")),
            jsonl_config: JsonlConfig {
                path: dir.join("test.jsonl"),
                fallback_path: None,
                max_size_bytes: 10 * 1024 * 1024,
                max_rotated_files: 3,
                fsync_interval_secs: 60,
            },
            channel_capacity: 64,
            run_id: None,
        }
    }

    /// C-EVENT: ballast events keep `ballast_inventory` current, policy
    /// transitions become `policy_transition` lines, and every JSONL line
    /// carries the run id and schema version.
    #[test]
    fn ballast_events_update_the_inventory_and_lines_carry_the_run_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path());
        config.run_id = Some("run-7".to_string());
        let (handle, join) = spawn_logger(config).unwrap();
        let first = "/pool/SBH_BALLAST_FILE_00001.dat".to_string();
        let second = "/pool/SBH_BALLAST_FILE_00002.dat".to_string();
        handle.send(ActivityEvent::BallastProvisioned {
            path: first.clone(),
            size_bytes: 4096,
        });
        handle.send(ActivityEvent::BallastProvisioned {
            path: second,
            size_bytes: 4096,
        });
        handle.send(ActivityEvent::BallastReleased {
            path: first.clone(),
            size_bytes: 4096,
            pressure: "red".to_string(),
            free_pct: 4.0,
        });
        handle.send(ActivityEvent::BallastReplenished {
            path: first.clone(),
            size_bytes: 4096,
        });
        handle.send(ActivityEvent::PolicyTransition {
            transition: "promote".to_string(),
            from: "observe".to_string(),
            to: "canary".to_string(),
            reason: Some("calibrated".to_string()),
        });
        handle.shutdown();
        join.join().unwrap();

        let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
        let mut rows = db.ballast_inventory().unwrap();
        rows.sort_by_key(|row| row.file_index);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].file_index, 1);
        assert_eq!(rows[0].path, first);
        // Replenished after the release: the row is live again.
        assert!(rows[0].released_at.is_none(), "{:?}", rows[0]);
        assert!(rows[0].replenished_at.is_some(), "{:?}", rows[0]);
        assert_eq!(rows[1].file_index, 2);
        assert!(rows[1].released_at.is_none());

        let text = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(lines.len() >= 5, "{text}");
        for line in &lines {
            assert_eq!(line["run_id"], "run-7", "{line}");
            assert_eq!(
                line["schema_version"],
                crate::logger::schema::SCHEMA_VERSION,
                "{line}"
            );
            crate::logger::schema::validate_value(line).unwrap();
        }
        let policy = lines
            .iter()
            .find(|l| l["event"] == "policy_transition")
            .unwrap();
        assert_eq!(policy["details"], "promote: observe -> canary (calibrated)");
        let released = lines
            .iter()
            .find(|l| l["event"] == "ballast_release")
            .unwrap();
        assert_eq!(released["path"], first);
        assert_eq!(released["pressure"], "red");
    }

    /// A release the inventory never saw still leaves a truthful row.
    #[test]
    fn a_release_of_an_unknown_ballast_file_records_the_release() {
        let dir = tempfile::tempdir().unwrap();
        let db = SqliteLogger::open(&dir.path().join("x.db")).unwrap();
        db.mark_ballast_released("/pool/SBH_BALLAST_FILE_00009.dat", "2026-09-02T12:00:00Z")
            .unwrap();
        let rows = db.ballast_inventory().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].file_index, 9);
        assert_eq!(rows[0].released_at.as_deref(), Some("2026-09-02T12:00:00Z"));
        assert_eq!(
            crate::logger::sqlite::ballast_index_from_path("/x/SBH_BALLAST_FILE_00042.dat"),
            42
        );
        assert_eq!(
            crate::logger::sqlite::ballast_index_from_path("/x/odd.dat"),
            0
        );
    }

    fn test_scan_telemetry(engine: &str) -> ScanCompletionTelemetry {
        ScanCompletionTelemetry {
            engine: engine.to_string(),
            dispatch: "test-dispatch".to_string(),
            scan_reason: "test".to_string(),
            opaque_pruning: false,
            opaque_pruned_dirs: 0,
            event_dirty_roots: 0,
            event_overflows: 0,
            event_watch_replans: 0,
            index_event_generation: 0,
            index_records: 0,
            candidate_bytes_seen: 0,
            timed_out: false,
            replayed_records: 0,
            revetoed_records: 0,
            process_cpu_micros: None,
        }
    }

    #[test]
    fn scan_details_carry_process_cpu_micros_when_measured() {
        let mut telemetry = test_scan_telemetry("v2");
        telemetry.process_cpu_micros = Some(1_234_567);
        let with_cpu = scan_completion_details(10, 2, &telemetry);
        assert!(
            with_cpu.contains("process_cpu_micros=1234567"),
            "{with_cpu}"
        );
        telemetry.process_cpu_micros = None;
        let without_cpu = scan_completion_details(10, 2, &telemetry);
        assert!(!without_cpu.contains("process_cpu_micros"), "{without_cpu}");
    }

    /// A path no process can create — root included — because its parent is a
    /// regular file inside the tempdir (`create_dir_all` fails with
    /// `ENOTDIR`). Hermetic and privilege-independent, unlike an absolute
    /// `/nonexistent_…` path, which root CAN create and then leaves behind at
    /// the filesystem root.
    fn uncreatable_path(dir: &std::path::Path, leaf: &str) -> std::path::PathBuf {
        let blocker = dir.join("not-a-directory");
        if !blocker.exists() {
            std::fs::write(&blocker, b"regular file standing in for an unwritable dir").unwrap();
        }
        blocker.join(leaf)
    }

    /// bd-jl92 through the real logger: an artifact re-evaluated on every pass
    /// with an unchanged verdict (keep or delete) is one `decision_log` row and
    /// one JSONL `decision` line, a changed verdict adds one, and `sbh explain
    /// --id` (the latest row for the stable id) still answers with the latest
    /// verdict.
    #[cfg(feature = "sqlite")]
    #[test]
    fn repeated_kept_verdicts_are_one_ledger_row() {
        use crate::scanner::decision_record::{ActionRecord, PolicyMode, sample_record_for_tests};
        use crate::scanner::scoring::DecisionAction;

        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();
        let decided = |effective| {
            let mut record = sample_record_for_tests(PolicyMode::Live, Some(effective));
            record.id = "a1b2c3d4e5f6".to_string();
            ActivityEvent::DecisionRecorded(Box::new(record))
        };
        for _ in 0..20 {
            handle.send(decided(DecisionAction::Keep));
        }
        handle.send(decided(DecisionAction::Review));
        handle.send(decided(DecisionAction::Keep));
        handle.send(decided(DecisionAction::Delete));
        handle.send(decided(DecisionAction::Delete));
        handle.send(decided(DecisionAction::Keep));
        handle.shutdown();
        join.join().unwrap();

        let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
        let (latest, rows) = db.decision_by_id("a1b2c3d4e5f6").unwrap().unwrap();
        assert_eq!(
            rows, 5,
            "3 keeps + 1 review + 1 delete, including the return to KEEP"
        );
        assert_eq!(latest.effective_action, Some(ActionRecord::Keep));
        let jsonl = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        let lines = jsonl
            .lines()
            .filter(|line| line.contains("a1b2c3d4e5f6"))
            .count();
        assert_eq!(lines, 5);
    }

    /// bd-jl92: a Delete held back for passes is one row until it executes,
    /// then the executed record is written; executed on the pass that first
    /// recorded it, it stays one row.
    #[cfg(feature = "sqlite")]
    #[test]
    fn an_executed_verdict_is_written_at_execution_once() {
        use crate::scanner::decision_record::{PolicyMode, sample_record_for_tests};
        use crate::scanner::scoring::DecisionAction;

        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();
        let delete = |id: &str, pass: u64| {
            let mut record =
                sample_record_for_tests(PolicyMode::Live, Some(DecisionAction::Delete));
            record.id = id.to_string();
            record.decision_id = pass;
            record.timestamp = format!("2026-11-13T07:{pass:02}:00.000Z");
            Box::new(record)
        };
        for pass in 1..=5 {
            handle.send(ActivityEvent::DecisionRecorded(delete(
                "0123456789ab",
                pass,
            )));
        }
        handle.send(ActivityEvent::DecisionExecuted(delete("0123456789ab", 5)));
        handle.send(ActivityEvent::DecisionRecorded(delete("ba9876543210", 6)));
        handle.send(ActivityEvent::DecisionExecuted(delete("ba9876543210", 6)));
        handle.shutdown();
        join.join().unwrap();

        let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
        let (latest, rows) = db.decision_by_id("0123456789ab").unwrap().unwrap();
        assert_eq!(rows, 2, "pass 1 and the executed pass 5");
        assert_eq!(latest.timestamp, "2026-11-13T07:05:00.000Z");
        let (_, rows) = db.decision_by_id("ba9876543210").unwrap().unwrap();
        assert_eq!(rows, 1, "recorded and executed on the same pass");
        let jsonl = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(
            jsonl
                .lines()
                .filter(|line| line.contains("\"event\":\"decision\""))
                .count(),
            3
        );
    }

    #[cfg(feature = "sqlite")]
    fn cache_test_record(index: u64) -> DecisionRecord {
        use crate::scanner::decision_record::{PolicyMode, sample_record_for_tests};
        use crate::scanner::scoring::DecisionAction;

        let mut record = sample_record_for_tests(PolicyMode::Live, Some(DecisionAction::Keep));
        record.id = format!("{index:012x}");
        record.path = PathBuf::from(format!("/cache/candidate-{index}"));
        record.timestamp = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        record
    }

    #[cfg(feature = "sqlite")]
    fn record_if_needed(
        db: &SqliteLogger,
        decisions: &mut crate::logger::decision_dedupe::DecisionDedupe,
        record: &DecisionRecord,
    ) -> bool {
        let event = ActivityEvent::DecisionRecorded(Box::new(record.clone()));
        if !should_record_decision(decisions, db, &event, Instant::now()) {
            return false;
        }
        assert!(persist_decision(db, decisions, record));
        true
    }

    /// A larger stable working set must not reset the cache or thrash the ledger.
    /// These are the same admission and persistence functions used by logger_loop.
    #[cfg(feature = "sqlite")]
    #[test]
    fn decision_cache_overflow_uses_persisted_verdicts() {
        use crate::logger::decision_dedupe::DecisionDedupe;
        use crate::scanner::decision_record::ActionRecord;

        let dir = tempfile::tempdir().unwrap();
        let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
        let mut decisions = DecisionDedupe::with_capacity_for_test(4);
        let mut writes = Vec::new();
        for pass in 0..4_u64 {
            let mut written = 0;
            for artifact in 0..9_u64 {
                let mut record = cache_test_record(artifact);
                record.decision_id = 100 + pass * 9 + artifact;
                written += usize::from(record_if_needed(&db, &mut decisions, &record));
            }
            writes.push(written);
            assert_eq!(decisions.len(), 4);
        }
        assert_eq!(writes, vec![9, 0, 0, 0]);
        assert_eq!(db.recent_decisions(100).unwrap().len(), 9);

        let original = cache_test_record(8);
        let mut replaced = original.clone();
        replaced.id = "ffffffffffff".to_string();
        assert!(record_if_needed(&db, &mut decisions, &replaced));
        let mut changed = replaced.clone();
        changed.effective_action = Some(ActionRecord::Review);
        assert!(record_if_needed(&db, &mut decisions, &changed));
        // The latest row is for a different version; the older matching ID
        // must not be found by searching historical rows for that artifact.
        assert!(record_if_needed(&db, &mut decisions, &original));
        assert_eq!(db.recent_decisions(100).unwrap().len(), 12);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn overflow_retry_is_not_hidden_by_an_older_sqlite_verdict() {
        use crate::logger::decision_dedupe::DecisionDedupe;
        use crate::scanner::decision_record::ActionRecord;

        let dir = tempfile::tempdir().unwrap();
        let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
        let mut decisions = DecisionDedupe::with_capacity_for_test(1);
        let resident = cache_test_record(0);
        let overflow = cache_test_record(1);
        assert!(record_if_needed(&db, &mut decisions, &resident));
        assert!(record_if_needed(&db, &mut decisions, &overflow));
        db.connection()
            .execute_batch(
                "CREATE TRIGGER reject_changed_verdict BEFORE INSERT ON decision_log
                 WHEN NEW.decision_id = '000000000001' AND NEW.effective_action = 'REVIEW'
                 BEGIN SELECT RAISE(FAIL, 'injected changed-verdict failure'); END;",
            )
            .unwrap();
        let mut changed = overflow.clone();
        changed.effective_action = Some(ActionRecord::Review);
        let event = ActivityEvent::DecisionRecorded(Box::new(changed.clone()));
        assert!(should_record_decision(
            &mut decisions,
            &db,
            &event,
            Instant::now(),
        ));
        assert!(!persist_decision(&db, &mut decisions, &changed));
        assert!(!record_if_needed(&db, &mut decisions, &resident));

        // A successful unrelated decision re-enables overflow reads, but rows
        // from before that insert cannot acknowledge the failed artifact.
        assert!(record_if_needed(&db, &mut decisions, &cache_test_record(2)));
        assert!(record_if_needed(&db, &mut decisions, &overflow));
        assert!(!record_if_needed(&db, &mut decisions, &overflow));
        assert_eq!(
            db.decisions_for_path(overflow.path.to_str().unwrap(), 10)
                .unwrap()
                .len(),
            2
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn overflow_execution_preserves_the_executed_record() {
        use crate::logger::decision_dedupe::DecisionDedupe;
        use crate::scanner::decision_record::ActionRecord;

        let dir = tempfile::tempdir().unwrap();
        let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
        let mut decisions = DecisionDedupe::with_capacity_for_test(1);
        assert!(record_if_needed(&db, &mut decisions, &cache_test_record(0)));
        let mut record = cache_test_record(1);
        record.effective_action = Some(ActionRecord::Delete);
        assert!(record_if_needed(&db, &mut decisions, &record));
        assert!(!record_if_needed(&db, &mut decisions, &record));

        // Numeric IDs can repeat across daemon runs. Even with the same ID,
        // uncached execution evidence must not be suppressed by a database read.
        record.trace_id = "execution-from-another-run".to_string();
        let event = ActivityEvent::DecisionExecuted(Box::new(record.clone()));
        assert!(should_record_decision(
            &mut decisions,
            &db,
            &event,
            Instant::now(),
        ));
        assert!(persist_decision(&db, &mut decisions, &record));
        let stored = db
            .decisions_for_path(record.path.to_str().unwrap(), 10)
            .unwrap();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].trace_id, record.trace_id);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn failed_decision_write_is_retried_before_deduplication() {
        use crate::scanner::decision_record::{PolicyMode, sample_record_for_tests};
        use crate::scanner::scoring::DecisionAction;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        drop(SqliteLogger::open(&db_path).unwrap());
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_first_decision BEFORE INSERT ON decision_log
             WHEN NEW.timestamp = '2026-10-01T00:00:00.000Z'
             BEGIN SELECT RAISE(FAIL, 'injected decision write failure'); END;",
        )
        .unwrap();
        drop(db);
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();
        let mut record = sample_record_for_tests(PolicyMode::Live, Some(DecisionAction::Keep));
        record.id = "112233445566".to_string();
        record.timestamp = "2026-10-01T00:00:00.000Z".to_string();
        handle.send(ActivityEvent::DecisionRecorded(Box::new(record.clone())));
        record.timestamp = "2026-10-01T00:01:00.000Z".to_string();
        handle.send(ActivityEvent::DecisionRecorded(Box::new(record.clone())));
        handle.send(ActivityEvent::DecisionRecorded(Box::new(record.clone())));
        handle.shutdown();
        join.join().unwrap();

        let db = SqliteLogger::open(&db_path).unwrap();
        let (latest, count) = db.decision_by_id(&record.id).unwrap().unwrap();
        assert_eq!(count, 1);
        assert_eq!(latest.timestamp, record.timestamp);
        let jsonl = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(
            jsonl
                .lines()
                .filter(|line| line.contains(&record.id))
                .count(),
            2
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn jsonl_only_decisions_are_not_deduplicated_without_acknowledgement() {
        use crate::scanner::decision_record::{PolicyMode, sample_record_for_tests};
        use crate::scanner::scoring::DecisionAction;

        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path());
        config.sqlite_path = None;
        let (handle, join) = spawn_logger(config).unwrap();
        let mut record = sample_record_for_tests(PolicyMode::Live, Some(DecisionAction::Keep));
        record.id = "665544332211".to_string();
        for _ in 0..3 {
            handle.send(ActivityEvent::DecisionRecorded(Box::new(record.clone())));
        }
        handle.shutdown();
        join.join().unwrap();

        let jsonl = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(
            jsonl
                .lines()
                .filter(|line| line.contains(&record.id))
                .count(),
            3
        );
    }

    #[test]
    fn spawn_and_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();
        handle.send(ActivityEvent::DaemonStarted {
            version: "0.1.0".to_string(),
            config_hash: "abc".to_string(),
        });
        handle.shutdown();
        join.join().unwrap();

        // JSONL should have at least one line.
        let contents = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert!(
            !contents.is_empty(),
            "expected at least one JSONL line in test.jsonl after DaemonStarted"
        );
        assert!(contents.contains("daemon_start"));
    }

    #[test]
    fn multiple_events_logged() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();

        handle.send(ActivityEvent::DaemonStarted {
            version: "0.1.0".to_string(),
            config_hash: "abc".to_string(),
        });
        handle.send(ActivityEvent::ScanCompleted {
            paths_scanned: 100,
            candidates_found: 5,
            duration_ms: 250,
            telemetry: test_scan_telemetry("v1"),
        });
        handle.send(ActivityEvent::ArtifactDeleted {
            path: "/data/projects/foo/.target_opus".to_string(),
            category: ArtifactCategory::RustTarget,
            completed_at: SystemTime::now(),
            size_bytes: 3_000_000_000,
            score: 0.87,
            factors: ScoreFactorsRecord {
                location: 0.85,
                name: 0.90,
                age: 0.95,
                size: 0.80,
                structure: 0.85,
            },
            pressure: "orange".to_string(),
            free_pct: 8.3,
            duration_ms: 145,
            decision_id: None,
            quarantined: false,
        });
        handle.shutdown();
        join.join().unwrap();

        let contents = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(contents.lines().count(), 3);
        assert!(contents.contains("dispatch=test-dispatch"));
        assert!(contents.contains("event_dirty_roots=0"));
        assert!(contents.contains("timed_out=false"));

        // Check SQLite too.
        #[cfg(feature = "sqlite")]
        {
            let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
            let count = db
                .count_events_since("artifact_delete", "2020-01-01T00:00:00Z")
                .unwrap();
            assert_eq!(count, 1);
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn deletion_receipts_keep_completion_and_category_without_a_later_outcome() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path());
        config.run_id = Some("receipt-run".to_string());
        let (handle, join) = spawn_logger(config).unwrap();
        let completed_at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
        let event = |path: &str, quarantined| ActivityEvent::ArtifactDeleted {
            path: path.to_string(),
            category: ArtifactCategory::GoCache,
            completed_at,
            size_bytes: 4096,
            score: 0.99,
            factors: ScoreFactorsRecord {
                location: 1.0,
                name: 1.0,
                age: 1.0,
                size: 1.0,
                structure: 1.0,
            },
            pressure: "red".to_string(),
            free_pct: 1.0,
            duration_ms: 3,
            decision_id: Some("0123456789ab".to_string()),
            quarantined,
        };
        handle.send(event("/tmp/structural-go-cache", false));
        handle.send(event("/tmp/quarantined-cache", true));
        handle.send(ActivityEvent::ArtifactDeletionFailed {
            path: "/tmp/failed-cache".to_string(),
            error_code: "SBH-2003".to_string(),
            error_message: "held by a live process".to_string(),
        });
        handle.shutdown();
        join.join().unwrap();

        let db = SqliteLogger::open_read_only(&dir.path().join("test.db")).unwrap();
        let receipts = db
            .successful_deletions_since("2020-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(
            receipts.len(),
            1,
            "only an actual irreversible success counts"
        );
        assert_eq!(receipts[0].path, "/tmp/structural-go-cache");
        assert_eq!(receipts[0].category.as_deref(), Some("GoCache"));
        assert_eq!(receipts[0].completed_at, Some(completed_at));
        let snapshot = db
            .history_snapshot("2020-01-01T00:00:00Z", "2020-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(snapshot.receipts.len(), 1);
        assert_eq!(snapshot.receipts[0].run_id.as_deref(), Some("receipt-run"));
        assert!(snapshot.outcomes.is_empty());
        assert!(
            db.outcomes_since("2020-01-01T00:00:00Z")
                .unwrap()
                .is_empty()
        );
        assert!(db.recent_decisions(10).unwrap().is_empty());

        let contents = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        let entry: LogEntry = serde_json::from_str(contents.lines().next().unwrap()).unwrap();
        assert_eq!(
            entry.ts,
            chrono::DateTime::<chrono::Utc>::from(completed_at)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        assert_eq!(entry.details.as_deref(), Some("category=GoCache"));
        assert_eq!(entry.quarantined, Some(false));
    }

    fn purge_completion(
        path: &str,
        size_bytes: u64,
        completed_at: SystemTime,
        decision: Option<serde_json::Value>,
    ) -> QuarantineCompletion {
        QuarantineCompletion {
            record: crate::scanner::quarantine::QuarantineRecord {
                decision_id: "0123456789ab".to_string(),
                original_path: PathBuf::from(path),
                quarantine_path: PathBuf::from("/quarantine/0123456789ab/held"),
                device_id: 7,
                identity_anchor: None,
                inode: 11,
                size_bytes,
                quarantined_at: 1_789_000_000,
                expires_at: 1_789_003_600,
                recovery_state: crate::scanner::quarantine::RecoveryState::PurgeStarted,
                decision,
            },
            completed_at,
        }
    }

    #[test]
    fn quarantine_purge_jsonl_retains_completion_and_only_known_classification() {
        let completed_at =
            UNIX_EPOCH + Duration::from_secs(1_790_000_000) + Duration::from_millis(123);
        for decision in [
            None,
            Some(serde_json::json!({"category": "not-a-category"})),
            Some(serde_json::json!({"category": "GoCache", "score": 0.97})),
        ] {
            let completion = purge_completion("/data/tmp/go-build", 0, completed_at, decision);
            let category = completion.category();
            let entry = event_to_log_entry(&ActivityEvent::QuarantinePurged(Box::new(completion)));
            assert_eq!(entry.event, EventType::QuarantinePurge);
            assert_eq!(entry.path.as_deref(), Some("/data/tmp/go-build"));
            assert_eq!(entry.size, Some(0));
            assert_eq!(entry.ok, Some(true));
            assert_eq!(entry.decision_id.as_deref(), Some("0123456789ab"));
            assert_eq!(entry.ts, "2026-09-21T14:13:20.123Z");
            assert!(entry.quarantined.is_none());
            assert!(entry.pressure.is_none());
            assert!(entry.free_pct.is_none());
            assert_eq!(entry.score.is_some(), category.is_some());
            assert_eq!(
                entry.details.as_ref().unwrap().contains("category=GoCache"),
                category.is_some(),
                "a familiar path cannot supply a missing structural classification"
            );
            assert!(entry.details.as_ref().unwrap().contains(&entry.ts));
            let json = serde_json::to_value(&entry).unwrap();
            assert_eq!(json["event"], "quarantine_purge");
            assert!(json.get("quarantined").is_none());
            let decoded: LogEntry = serde_json::from_value(json).unwrap();
            assert_eq!(decoded.event, EventType::QuarantinePurge);
            assert_eq!(decoded.ts, entry.ts);
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn quarantine_purge_writes_receipts_to_both_backends_without_outcomes() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path());
        config.run_id = Some("purge-run".to_string());
        let (handle, join) = spawn_logger(config).unwrap();
        let completed_at =
            UNIX_EPOCH + Duration::from_secs(1_790_000_000) + Duration::from_millis(123);
        handle.send(ActivityEvent::QuarantinePurged(Box::new(purge_completion(
            "/data/shared/arbitrary-cache-name",
            4096,
            completed_at,
            Some(serde_json::json!({"category": "GoCache", "score": 0.97})),
        ))));
        handle.send(ActivityEvent::QuarantinePurged(Box::new(purge_completion(
            "/data/tmp/go-build",
            0,
            completed_at,
            None,
        ))));
        handle.shutdown();
        join.join().unwrap();

        let db = SqliteLogger::open_read_only(&dir.path().join("test.db")).unwrap();
        let snapshot = db
            .history_snapshot("2020-01-01T00:00:00Z", "2020-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(snapshot.receipts.len(), 2);
        assert_eq!(
            snapshot.receipts[0].value.path,
            "/data/shared/arbitrary-cache-name"
        );
        assert_eq!(
            snapshot.receipts[0].value.category.as_deref(),
            Some("GoCache")
        );
        assert!(snapshot.receipts[1].value.category.is_none());
        for receipt in &snapshot.receipts {
            assert_eq!(receipt.run_id.as_deref(), Some("purge-run"));
            assert_eq!(receipt.value.recorded_at, completed_at);
            assert_eq!(receipt.value.completed_at, Some(completed_at));
        }
        assert!(snapshot.outcomes.is_empty());
        assert!(db.recent_decisions(10).unwrap().is_empty());
        assert_eq!(
            db.successful_deletions_since("2020-01-01T00:00:00Z")
                .unwrap()
                .len(),
            2
        );

        let contents = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        let entries: Vec<LogEntry> = contents
            .lines()
            .map(|line| {
                assert_eq!(
                    crate::logger::schema::validate_line(line),
                    Ok(crate::logger::schema::SCHEMA_VERSION)
                );
                serde_json::from_str(line).unwrap()
            })
            .collect();
        assert_eq!(entries.len(), 2);
        for entry in entries {
            assert_eq!(entry.event, EventType::QuarantinePurge);
            assert_eq!(entry.run_id.as_deref(), Some("purge-run"));
            assert_eq!(entry.ts, "2026-09-21T14:13:20.123Z");
            assert!(entry.quarantined.is_none());
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn decision_outcomes_keep_the_same_writer_identity_as_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = test_config(dir.path());
        config.run_id = Some("outcome-run".to_string());
        let (handle, join) = spawn_logger(config).unwrap();
        handle.send(ActivityEvent::DecisionOutcome(Box::new(
            crate::scanner::regret::DecisionOutcome {
                decision_id: "0123456789ab".to_string(),
                path: std::path::PathBuf::from("/data/shared/go-cache"),
                category: "GoCache".to_string(),
                certainty: "definite".to_string(),
                outcome: crate::scanner::regret::Outcome::Regret,
                observed_at: 1_790_000_000,
                after_secs: 10,
                detail: "recreated during use".to_string(),
            },
        )));
        handle.shutdown();
        join.join().unwrap();

        let db = SqliteLogger::open_history_reader(&dir.path().join("test.db")).unwrap();
        let snapshot = db
            .history_snapshot("2020-01-01T00:00:00Z", "2020-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(snapshot.outcomes.len(), 1);
        assert_eq!(snapshot.outcomes[0].run_id.as_deref(), Some("outcome-run"));
        assert_eq!(snapshot.outcomes[0].value.outcome, "regret");

        let contents = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        let entries: Vec<serde_json::Value> = contents
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(!entries.is_empty());
        for entry in entries {
            assert_eq!(entry["run_id"], "outcome-run");
        }
    }

    #[test]
    fn handles_cloneable_and_send() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();
        let h2 = handle.clone();

        // Send from two handles.
        handle.send(ActivityEvent::DaemonStarted {
            version: "0.1.0".to_string(),
            config_hash: "abc".to_string(),
        });
        h2.send(ActivityEvent::ScanCompleted {
            paths_scanned: 10,
            candidates_found: 1,
            duration_ms: 50,
            telemetry: test_scan_telemetry("v1"),
        });
        handle.shutdown();
        join.join().unwrap();

        let contents = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(contents.lines().count(), 2);
    }

    #[test]
    fn forecast_crossings_are_not_coalesced_as_repeated_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();
        for _ in 0..5 {
            handle.send(ActivityEvent::ForecastCrossing {
                message: r#"forecast crossing {"mount":"/data","resolved":3,"missed":2}"#.into(),
            });
        }
        handle.shutdown();
        join.join().unwrap();

        let log = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(log.matches("forecast crossing ").count(), 5);
        #[cfg(feature = "sqlite")]
        {
            let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();
            let days = crate::logger::stats::StatsEngine::new(&db)
                .forecast_crossings_by_day(std::time::Duration::from_hours(1))
                .unwrap();
            assert_eq!(days.iter().map(|row| row.early_crossings).sum::<u64>(), 5);
            assert_eq!(
                days.iter().map(|row| row.missed_at_crossing).sum::<u64>(),
                10
            );
        }
    }

    #[test]
    fn info_event_is_logged_at_info_severity() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();

        handle.send(ActivityEvent::Info {
            message: "active-reference visibility incomplete".to_string(),
        });
        handle.shutdown();
        join.join().unwrap();

        let contents = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert!(contents.contains("\"event\":\"info\""));
        assert!(contents.contains("\"severity\":\"info\""));
        assert!(contents.contains("active-reference visibility incomplete"));
    }

    #[test]
    fn sqlite_disabled_when_path_none() {
        let dir = tempfile::tempdir().unwrap();
        let config = DualLoggerConfig {
            sqlite_path: None,
            jsonl_config: JsonlConfig {
                path: dir.path().join("no_sqlite.jsonl"),
                fallback_path: None,
                max_size_bytes: 10 * 1024 * 1024,
                max_rotated_files: 3,
                fsync_interval_secs: 60,
            },
            channel_capacity: 64,
            run_id: None,
        };
        let (handle, join) = spawn_logger(config).unwrap();
        handle.send(ActivityEvent::Error {
            code: "SBH-9999".to_string(),
            message: "test error".to_string(),
        });
        handle.shutdown();
        join.join().unwrap();

        let contents = std::fs::read_to_string(dir.path().join("no_sqlite.jsonl")).unwrap();
        assert!(contents.contains("SBH-9999"));
        // No crash even without SQLite.
    }

    #[test]
    fn dropped_events_counted() {
        let dir = tempfile::tempdir().unwrap();
        let config = DualLoggerConfig {
            sqlite_path: None,
            jsonl_config: JsonlConfig {
                path: dir.path().join("drop.jsonl"),
                fallback_path: None,
                max_size_bytes: 10 * 1024 * 1024,
                max_rotated_files: 3,
                fsync_interval_secs: 60,
            },
            channel_capacity: 2, // tiny channel
            run_id: None,
        };
        let (handle, _join) = spawn_logger(config).unwrap();
        assert_eq!(handle.dropped_events(), 0);
        // We can't deterministically trigger drops without a sleeping receiver,
        // but the counter initializes correctly.
        handle.shutdown();
    }

    // ──────── failure-injection tests ────────

    #[test]
    fn sqlite_bad_path_still_logs_to_jsonl() {
        // Inject: SQLite path in a non-creatable directory → SQLite disabled at init.
        // Expect: all events still reach the JSONL backend.
        let dir = tempfile::tempdir().unwrap();
        let config = DualLoggerConfig {
            sqlite_path: Some(uncreatable_path(dir.path(), "impossible.db")),
            jsonl_config: JsonlConfig {
                path: dir.path().join("fallback_only.jsonl"),
                fallback_path: None,
                max_size_bytes: 10 * 1024 * 1024,
                max_rotated_files: 3,
                fsync_interval_secs: 60,
            },
            channel_capacity: 64,
            run_id: None,
        };
        let (handle, join) = spawn_logger(config).unwrap();

        handle.send(ActivityEvent::DaemonStarted {
            version: "0.1.0-test".to_string(),
            config_hash: "failure_test".to_string(),
        });
        handle.send(ActivityEvent::Error {
            code: "SBH-9999".to_string(),
            message: "injected failure".to_string(),
        });
        handle.send(ActivityEvent::ScanCompleted {
            paths_scanned: 42,
            candidates_found: 7,
            duration_ms: 100,
            telemetry: test_scan_telemetry("v1"),
        });
        handle.shutdown();
        join.join().unwrap();

        // JSONL must contain all 3 events despite SQLite being unavailable.
        let contents = std::fs::read_to_string(dir.path().join("fallback_only.jsonl")).unwrap();
        assert_eq!(
            contents.lines().count(),
            3,
            "all events must be logged to JSONL when SQLite is unavailable"
        );
        assert!(contents.contains("daemon_start"));
        assert!(contents.contains("SBH-9999"));
        assert!(contents.contains("scan_complete"));
    }

    #[test]
    fn both_backends_unavailable_no_panic() {
        // Inject: SQLite path bad, JSONL primary bad, no fallback.
        // Expect: logger thread does not panic; shutdown completes cleanly.
        let dir = tempfile::tempdir().unwrap();
        let config = DualLoggerConfig {
            sqlite_path: Some(uncreatable_path(dir.path(), "bad.db")),
            jsonl_config: JsonlConfig {
                path: uncreatable_path(dir.path(), "bad.jsonl"),
                fallback_path: None,
                max_size_bytes: 10 * 1024 * 1024,
                max_rotated_files: 3,
                fsync_interval_secs: 60,
            },
            channel_capacity: 64,
            run_id: None,
        };
        let (handle, join) = spawn_logger(config).unwrap();

        // Fire events into the void — must not panic.
        for _ in 0..10 {
            handle.send(ActivityEvent::Error {
                code: "SBH-0000".to_string(),
                message: "total backend failure".to_string(),
            });
        }
        handle.shutdown();
        join.join()
            .expect("logger thread must not panic even with all backends failed");
    }

    #[test]
    fn jsonl_fallback_used_when_primary_fails() {
        // Inject: JSONL primary path bad, fallback path good.
        // Expect: events land in fallback file.
        let dir = tempfile::tempdir().unwrap();
        let fallback_path = dir.path().join("fallback.jsonl");
        let config = DualLoggerConfig {
            sqlite_path: None,
            jsonl_config: JsonlConfig {
                path: uncreatable_path(dir.path(), "bad.jsonl"),
                fallback_path: Some(fallback_path.clone()),
                max_size_bytes: 10 * 1024 * 1024,
                max_rotated_files: 3,
                fsync_interval_secs: 60,
            },
            channel_capacity: 64,
            run_id: None,
        };
        let (handle, join) = spawn_logger(config).unwrap();

        handle.send(ActivityEvent::BallastReleased {
            path: "/data/ballast/01.dat".to_string(),
            size_bytes: 1_073_741_824,
            pressure: "orange".to_string(),
            free_pct: 8.5,
        });
        handle.shutdown();
        join.join().unwrap();

        let contents = std::fs::read_to_string(&fallback_path).unwrap();
        assert!(
            contents.contains("ballast_release"),
            "event must appear in JSONL fallback"
        );
    }

    #[test]
    fn high_event_volume_under_degraded_backend() {
        // Inject: SQLite disabled, high event volume.
        // Expect: JSONL captures all events, no data loss.
        let dir = tempfile::tempdir().unwrap();
        let config = DualLoggerConfig {
            sqlite_path: None,
            jsonl_config: JsonlConfig {
                path: dir.path().join("volume.jsonl"),
                fallback_path: None,
                max_size_bytes: 50 * 1024 * 1024,
                max_rotated_files: 3,
                fsync_interval_secs: 60,
            },
            channel_capacity: 256,
            run_id: None,
        };
        let (handle, join) = spawn_logger(config).unwrap();

        let event_count = 200;
        for i in 0..event_count {
            handle.send(ActivityEvent::ScanCompleted {
                paths_scanned: i,
                candidates_found: i / 2,
                duration_ms: 50,
                telemetry: test_scan_telemetry("v1"),
            });
        }
        handle.shutdown();
        join.join().unwrap();

        let contents = std::fs::read_to_string(dir.path().join("volume.jsonl")).unwrap();
        let line_count = contents.lines().count();
        // Allow for potential back-pressure drops, but most must arrive.
        assert!(
            line_count >= event_count - 10,
            "expected ~{event_count} lines, got {line_count}"
        );
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_and_jsonl_consistency_under_mixed_events() {
        // Verify: both backends receive the same events that have SQLite mappings.
        let dir = tempfile::tempdir().unwrap();
        let (handle, join) = spawn_logger(test_config(dir.path())).unwrap();

        handle.send(ActivityEvent::DaemonStarted {
            version: "1.0.0".to_string(),
            config_hash: "hash123".to_string(),
        });
        handle.send(ActivityEvent::ArtifactDeleted {
            path: "/data/target/debug".to_string(),
            category: ArtifactCategory::RustTarget,
            completed_at: SystemTime::now(),
            size_bytes: 500_000_000,
            score: 0.92,
            factors: ScoreFactorsRecord {
                location: 0.80,
                name: 0.90,
                age: 1.0,
                size: 0.70,
                structure: 0.95,
            },
            pressure: "red".to_string(),
            free_pct: 3.2,
            duration_ms: 200,
            decision_id: None,
            quarantined: false,
        });
        handle.send(ActivityEvent::ArtifactDeletionFailed {
            path: "/data/protected/.target".to_string(),
            error_code: "SBH-2003".to_string(),
            error_message: "safety veto: .git present".to_string(),
        });
        handle.send(ActivityEvent::PressureChanged {
            from: "orange".to_string(),
            to: "red".to_string(),
            free_pct: 3.2,
            rate_bps: Some(-80_000_000.0),
            mount_point: "/data".to_string(),
            total_bytes: 2_000_000_000_000,
            free_bytes: 64_000_000_000,
            ewma_rate: Some(-75_000_000.0),
            pid_output: Some(0.91),
        });
        handle.shutdown();
        join.join().unwrap();

        // JSONL: 4 events (all logged).
        let jsonl = std::fs::read_to_string(dir.path().join("test.jsonl")).unwrap();
        assert_eq!(jsonl.lines().count(), 4);

        // SQLite: daemon_start + artifact_delete (success) + artifact_delete (fail) = 3 activity rows.
        // PressureChanged goes to pressure_history, not activity_log.
        let db = SqliteLogger::open(&dir.path().join("test.db")).unwrap();

        let start_count = db
            .count_events_since("daemon_start", "2020-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(start_count, 1, "daemon_start should appear in activity_log");

        let delete_count = db
            .count_events_since("artifact_delete", "2020-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(
            delete_count, 2,
            "both successful and failed deletions should be in activity_log"
        );

        // Verify pressure went to pressure_history.
        let pressure = db
            .pressure_since("/data", "2020-01-01T00:00:00Z", 10)
            .unwrap();
        assert_eq!(pressure.len(), 1);
        assert_eq!(pressure[0].pressure_level, "red");
    }
}
