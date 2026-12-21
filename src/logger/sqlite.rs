//! SQLite logger: WAL-mode database for structured event storage and querying.
//!
//! Uses Write-Ahead Logging for concurrent read/write, prepared statements for
//! insert throughput, and graceful degradation when the disk is too full to write.

#![allow(missing_docs)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use rusqlite::functions::FunctionFlags;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};

use crate::core::errors::{Result, SbhError};
use crate::scanner::decision_record::DecisionRecord;

/// SQLite activity logger with WAL mode and prepared-statement patterns.
pub struct SqliteLogger {
    conn: Connection,
    path: PathBuf,
}

/// A row of `decision_outcome`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StoredOutcome {
    pub decision_id: String,
    pub path: String,
    pub category: String,
    pub certainty: String,
    pub outcome: String,
    /// RFC 3339.
    pub observed_at: String,
    pub after_secs: u64,
    pub detail: String,
}

/// Append positions in the two independent persisted evidence streams.
/// These are AUTOINCREMENT sequence values, so retention does not rewind them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoryWatermark {
    pub activity_id: i64,
    pub outcome_id: i64,
}

/// Persisted provenance is separate from the public evidence payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRecord<T> {
    pub row_id: i64,
    pub run_id: Option<String>,
    pub value: T,
}

/// A consistent startup view and the append boundary that follows it.
#[derive(Debug)]
pub struct HistorySnapshot {
    pub watermark: HistoryWatermark,
    pub receipts: Vec<HistoryRecord<StoredDeletion>>,
    pub outcomes: Vec<HistoryRecord<StoredOutcome>>,
}

/// One bounded read of both streams. Rejected records still advance the cursor.
#[derive(Debug)]
pub struct HistoryPage {
    pub watermark: HistoryWatermark,
    /// Both append frontiers captured in the page's read transaction.
    pub frontier: HistoryWatermark,
    pub receipts: Vec<HistoryRecord<StoredDeletion>>,
    pub outcomes: Vec<HistoryRecord<StoredOutcome>>,
    pub more: bool,
    /// The ledger's append sequence was reset; do not apply this empty page.
    pub reset: bool,
}

/// Bound raw rows examined per table, including unrelated and malformed rows.
const MAX_HISTORY_PAGE_ROWS: u32 = 256;

/// A successful irreversible mutation, independent of its later regret label.
/// Older receipts lack a completion time and may need their decision record
/// to recover the structural category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDeletion {
    pub decision_id: String,
    pub path: String,
    pub category: Option<String>,
    pub recorded_at: SystemTime,
    pub completed_at: Option<SystemTime>,
}

impl StoredDeletion {
    fn from_activity(timestamp: &str, path: String, details: &str) -> Option<Self> {
        let recorded_at = chrono::DateTime::parse_from_rfc3339(timestamp)
            .ok()
            .map(SystemTime::from)?;
        let mut decision_id = None;
        let mut category = None;
        let mut completed_at = None;
        for field in details.split(';') {
            if field == "quarantined" {
                return None;
            }
            if let Some(value) = field.strip_prefix("decision_id=") {
                if decision_id.replace(value.to_string()).is_some()
                    || !crate::scanner::decision_record::is_decision_id(value)
                {
                    return None;
                }
            } else if let Some(value) = field.strip_prefix("category=") {
                if category.replace(value.to_string()).is_some()
                    || value
                        .parse::<crate::scanner::patterns::ArtifactCategory>()
                        .is_err()
                {
                    return None;
                }
            } else if let Some(value) = field.strip_prefix("completed_at=") {
                let parsed = chrono::DateTime::parse_from_rfc3339(value)
                    .ok()
                    .map(SystemTime::from)?;
                if completed_at.replace(parsed).is_some() {
                    return None;
                }
            }
        }
        Some(Self {
            decision_id: decision_id?,
            path,
            category,
            recorded_at,
            completed_at,
        })
    }
}

fn stored_outcome_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredOutcome> {
    Ok(StoredOutcome {
        decision_id: row.get(0)?,
        path: row.get(1)?,
        category: row.get(2)?,
        certainty: row.get(3)?,
        outcome: row.get(4)?,
        observed_at: row.get(5)?,
        after_secs: u64::try_from(row.get::<_, i64>(6)?).unwrap_or(0),
        detail: row.get(7)?,
    })
}

fn history_receipt_from_row(
    row: &rusqlite::Row<'_>,
    since: &str,
) -> rusqlite::Result<Option<HistoryRecord<StoredDeletion>>> {
    let (Some(timestamp), Some(path), Some(details)) = (
        row.get::<_, Option<String>>(2)?,
        row.get::<_, Option<String>>(3)?,
        row.get::<_, Option<String>>(4)?,
    ) else {
        return Ok(None);
    };
    if timestamp.as_str() < since {
        return Ok(None);
    }
    let Some(value) = StoredDeletion::from_activity(&timestamp, path, &details) else {
        return Ok(None);
    };
    Ok(Some(HistoryRecord {
        row_id: row.get(0)?,
        run_id: row.get(1)?,
        value,
    }))
}

fn history_outcome_from_row(
    row: &rusqlite::Row<'_>,
    since: &str,
) -> rusqlite::Result<Option<HistoryRecord<StoredOutcome>>> {
    // Negative durations are corrupt evidence, not a deletion at observation time.
    if row.get::<_, i64>(6)? < 0 {
        return Ok(None);
    }
    let value = stored_outcome_from_row(row)?;
    if value.observed_at.as_str() < since
        || chrono::DateTime::parse_from_rfc3339(&value.observed_at).is_err()
        || crate::scanner::regret::Outcome::from_name(&value.outcome).is_none()
    {
        return Ok(None);
    }
    Ok(Some(HistoryRecord {
        row_id: row.get(8)?,
        run_id: row.get(9)?,
        value,
    }))
}

impl SqliteLogger {
    /// Open (or create) the database at `path`, applying schema and PRAGMAs.
    pub fn open(path: &Path) -> Result<Self> {
        // Ensure parent directory exists.
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| SbhError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;

        // Register custom functions.
        conn.create_scalar_function(
            "extract_pattern",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            move |ctx| {
                let path: String = ctx.get(0)?;
                Ok(crate::scanner::patterns::extract_pattern_label(&path))
            },
        )?;

        // Opening does not change an existing file's size; a new database is
        // still empty here, so it gets `auto_vacuum = FULL` before its schema.
        let db_bytes = std::fs::metadata(path).map_or(0, |m| m.len());
        apply_pragmas(&conn, db_bytes)?;
        apply_schema(&conn)?;

        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    /// Open an existing database read-only for CLI queries (`stats`, `status`,
    /// `tune`, `explain`).
    ///
    /// Read-side commands must never open the daemon's database with
    /// `READ_WRITE | CREATE`: an unprivileged `sbh stats` against a root-owned
    /// database then fails with "attempt to write a readonly database", and a
    /// typo'd path silently creates an empty database. This opener creates
    /// nothing, applies no schema, and sets `query_only` so a query that tries
    /// to write fails loudly.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;

        conn.create_scalar_function(
            "extract_pattern",
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            move |ctx| {
                let path: String = ctx.get(0)?;
                Ok(crate::scanner::patterns::extract_pattern_label(&path))
            },
        )?;
        conn.pragma_update(None, "query_only", 1)?;

        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    /// A short-lived read-only connection for background evidence ingestion.
    /// A contended ledger must not stall a scanner pass behind the writer.
    pub fn open_history_reader(path: &Path) -> Result<Self> {
        let db = Self::open_read_only(path)?;
        db.conn.busy_timeout(Duration::from_millis(50))?;
        Ok(db)
    }

    /// Path to the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    // ──────────────────── activity_log ────────────────────

    /// Insert an activity row without claiming a daemon run.
    pub fn log_activity(&self, row: &ActivityRow) -> Result<()> {
        self.log_activity_for_run(row, None)
    }

    /// Preserve writer provenance so a daemon can recognize its own live evidence.
    pub fn log_activity_for_run(&self, row: &ActivityRow, run_id: Option<&str>) -> Result<()> {
        self.conn
            .prepare_cached(
                "INSERT INTO activity_log (
                timestamp, event_type, severity, path, size_bytes, score,
                score_factors, pressure_level, free_pct, duration_ms,
                success, error_code, error_message, details, run_id
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            )?
            .execute(params![
                row.timestamp,
                row.event_type,
                row.severity,
                row.path,
                row.size_bytes,
                row.score,
                row.score_factors,
                row.pressure_level,
                row.free_pct,
                row.duration_ms,
                row.success,
                row.error_code,
                row.error_message,
                row.details,
                run_id,
            ])?;
        Ok(())
    }

    /// Persist an event's activity row with the same encoding as the daemon.
    /// This synchronous path does not rotate JSONL files or write the separate
    /// decision, outcome, pressure, or ballast inventory tables.
    pub fn log_activity_event(&self, event: &crate::logger::dual::ActivityEvent) -> Result<()> {
        if let Some(row) = crate::logger::dual::event_to_activity_row(event) {
            self.log_activity(&row)?;
        }
        Ok(())
    }

    /// Query recent activity entries, newest first.
    pub fn recent_activity(&self, limit: u32) -> Result<Vec<ActivityRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT timestamp, event_type, severity, path, size_bytes, score,
                    score_factors, pressure_level, free_pct, duration_ms,
                    success, error_code, error_message, details
             FROM activity_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(ActivityRow {
                    timestamp: row.get(0)?,
                    event_type: row.get(1)?,
                    severity: row.get(2)?,
                    path: row.get(3)?,
                    size_bytes: row.get(4)?,
                    score: row.get(5)?,
                    score_factors: row.get(6)?,
                    pressure_level: row.get(7)?,
                    free_pct: row.get(8)?,
                    duration_ms: row.get(9)?,
                    success: row.get(10)?,
                    error_code: row.get(11)?,
                    error_message: row.get(12)?,
                    details: row.get(13)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Successful unlink and completed quarantine-purge receipts since `since`
    /// (RFC 3339). Planned DELETEs, failed attempts and quarantine moves are
    /// not evidence of an irreversible deletion. Use the type/time index;
    /// only legacy receipts need a lookup of their indexed decision id.
    pub fn successful_deletions_since(&self, since: &str) -> Result<Vec<StoredDeletion>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT timestamp, path, details FROM activity_log
             WHERE event_type IN ('artifact_delete', 'quarantine_purge') AND timestamp >= ?1
               AND success = 1 AND path IS NOT NULL AND details IS NOT NULL
               AND details NOT LIKE '%quarantined%'
             ORDER BY timestamp ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![since], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut receipts = Vec::new();
        let mut legacy_categories = std::collections::HashMap::new();
        for row in rows {
            let (timestamp, path, details) = row?;
            let Some(mut receipt) = StoredDeletion::from_activity(&timestamp, path, &details)
            else {
                continue;
            };
            if receipt.category.is_none() {
                // A stable id can recur after inode reuse. A lookup made for
                // an older receipt must not hide a later decision record or
                // lend that older artifact's classification to the new one.
                let key = (
                    receipt.decision_id.clone(),
                    receipt.path.clone(),
                    timestamp.clone(),
                );
                let category = match legacy_categories.entry(key) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let record: Option<String> = self
                            .conn
                            .prepare_cached(
                                "SELECT record FROM decision_log
                             WHERE decision_id = ?1 AND path = ?2 AND timestamp <= ?3
                             ORDER BY id DESC LIMIT 1",
                            )?
                            .query_row(
                                params![receipt.decision_id, receipt.path, timestamp],
                                |row| row.get(0),
                            )
                            .optional()?;
                        entry.insert(record.and_then(|record| {
                            serde_json::from_str::<serde_json::Value>(&record)
                                .ok()?
                                .get("classification")?
                                .get("category")?
                                .as_str()
                                .filter(|category| {
                                    category
                                        .parse::<crate::scanner::patterns::ArtifactCategory>()
                                        .is_ok()
                                })
                                .map(str::to_string)
                        }))
                    }
                };
                receipt.category.clone_from(category);
            }
            receipts.push(receipt);
        }
        Ok(receipts)
    }

    // ──────────────────── incremental scoring history ────────────────────

    /// Read startup evidence and both append frontiers from one SQLite snapshot.
    /// The caller owns time-window policy; this never creates or migrates a ledger.
    pub fn history_snapshot(
        &self,
        outcome_since: &str,
        receipt_since: &str,
    ) -> Result<HistorySnapshot> {
        let transaction = self.conn.unchecked_transaction()?;
        let watermark = self.history_frontier()?;
        let receipt_source = self.history_run_id("PRAGMA table_info(activity_log)")?;
        let outcome_source = self.history_run_id("PRAGMA table_info(decision_outcome)")?;
        let mut receipts = Vec::new();
        {
            let mut statement = self.conn.prepare_cached(&format!(
                "SELECT id, {receipt_source}, timestamp, path, details FROM activity_log
                 WHERE event_type IN ('artifact_delete', 'quarantine_purge') AND success = 1
                   AND timestamp >= ?1 AND id <= ?2
                 ORDER BY id ASC"
            ))?;
            let mut rows = statement.query(params![receipt_since, watermark.activity_id])?;
            while let Some(row) = rows.next()? {
                if let Some(mut record) =
                    history_receipt_from_row(row, receipt_since).ok().flatten()
                {
                    self.hydrate_history_receipt(&mut record.value)?;
                    receipts.push(record);
                }
            }
        }
        let mut outcomes = Vec::new();
        {
            let mut statement = self.conn.prepare_cached(&format!(
                "SELECT decision_id, path, category, certainty, outcome, observed_at,
                        after_secs, detail, id, {outcome_source}
                 FROM decision_outcome
                 WHERE observed_at >= ?1 AND id <= ?2 ORDER BY id ASC"
            ))?;
            let mut rows = statement.query(params![outcome_since, watermark.outcome_id])?;
            while let Some(row) = rows.next()? {
                if let Some(record) = history_outcome_from_row(row, outcome_since).ok().flatten() {
                    outcomes.push(record);
                }
            }
        }
        transaction.commit()?;
        Ok(HistorySnapshot {
            watermark,
            receipts,
            outcomes,
        })
    }

    /// Consume at most `limit` raw rows per table, capped at 256.
    ///
    /// Time/type validity is checked after the bounded ID selection, so a long
    /// run of irrelevant or malformed rows cannot turn one page into a table
    /// scan. Both streams share a short read transaction. New writes above
    /// `frontier` are left for a later page; errors publish no reader progress.
    #[allow(clippy::too_many_lines)]
    pub fn history_page(
        &self,
        after: HistoryWatermark,
        outcome_since: &str,
        receipt_since: &str,
        limit: u32,
    ) -> Result<HistoryPage> {
        let transaction = self.conn.unchecked_transaction()?;
        let frontier = self.history_frontier()?;
        if after.activity_id > frontier.activity_id || after.outcome_id > frontier.outcome_id {
            transaction.commit()?;
            return Ok(HistoryPage {
                watermark: after,
                frontier,
                receipts: Vec::new(),
                outcomes: Vec::new(),
                more: false,
                reset: true,
            });
        }
        let limit = i64::from(limit.clamp(1, MAX_HISTORY_PAGE_ROWS));
        let receipt_source = self.history_run_id("PRAGMA table_info(activity_log)")?;
        let outcome_source = self.history_run_id("PRAGMA table_info(decision_outcome)")?;
        let mut watermark = after;
        let mut receipts = Vec::new();
        {
            // Project payloads only for successful deletions, while consuming
            // all IDs. Large unrelated planner/diagnostic strings stay in SQLite.
            let mut statement = self.conn.prepare_cached(&format!(
                "SELECT id, {receipt_source},
                        CASE WHEN event_type IN ('artifact_delete', 'quarantine_purge')
                                  AND success = 1 THEN timestamp END,
                        CASE WHEN event_type IN ('artifact_delete', 'quarantine_purge')
                                  AND success = 1 THEN path END,
                        CASE WHEN event_type IN ('artifact_delete', 'quarantine_purge')
                                  AND success = 1 THEN details END
                 FROM activity_log WHERE id > ?1 AND id <= ?2
                 ORDER BY id ASC LIMIT ?3"
            ))?;
            let mut rows = statement.query(params![
                after.activity_id.max(0),
                frontier.activity_id,
                limit,
            ])?;
            let mut consumed = 0;
            while let Some(row) = rows.next()? {
                watermark.activity_id = row.get(0)?;
                consumed += 1;
                if let Some(mut record) =
                    history_receipt_from_row(row, receipt_since).ok().flatten()
                {
                    self.hydrate_history_receipt(&mut record.value)?;
                    receipts.push(record);
                }
            }
            if consumed < limit {
                // Retention may have removed the tail, but never reuses its IDs.
                watermark.activity_id = frontier.activity_id;
            }
        }
        let mut outcomes = Vec::new();
        {
            let mut statement = self.conn.prepare_cached(&format!(
                "SELECT decision_id, path, category, certainty, outcome, observed_at,
                        after_secs, detail, id, {outcome_source}
                 FROM decision_outcome WHERE id > ?1 AND id <= ?2
                 ORDER BY id ASC LIMIT ?3"
            ))?;
            let mut rows =
                statement.query(params![after.outcome_id.max(0), frontier.outcome_id, limit,])?;
            let mut consumed = 0;
            while let Some(row) = rows.next()? {
                watermark.outcome_id = row.get(8)?;
                consumed += 1;
                if let Some(record) = history_outcome_from_row(row, outcome_since).ok().flatten() {
                    outcomes.push(record);
                }
            }
            if consumed < limit {
                watermark.outcome_id = frontier.outcome_id;
            }
        }
        transaction.commit()?;
        Ok(HistoryPage {
            watermark,
            frontier,
            receipts,
            outcomes,
            more: watermark.activity_id < frontier.activity_id
                || watermark.outcome_id < frontier.outcome_id,
            reset: false,
        })
    }

    fn history_frontier(&self) -> Result<HistoryWatermark> {
        // MAX(id) can move backwards when retention removes the newest row.
        // sqlite_sequence is the committed append frontier of AUTOINCREMENT.
        Ok(self.conn.query_row(
            "SELECT
                COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'activity_log'), 0),
                COALESCE((SELECT seq FROM sqlite_sequence WHERE name = 'decision_outcome'), 0)",
            [],
            |row| {
                Ok(HistoryWatermark {
                    activity_id: row.get(0)?,
                    outcome_id: row.get(1)?,
                })
            },
        )?)
    }

    fn history_run_id(&self, schema_query: &str) -> Result<&'static str> {
        Ok(if has_column(&self.conn, schema_query, "run_id")? {
            "run_id"
        } else {
            // Read-side clients must not migrate a ledger written by an older sbh.
            "NULL"
        })
    }

    fn hydrate_history_receipt(&self, receipt: &mut StoredDeletion) -> Result<()> {
        if receipt.category.is_some() {
            return Ok(());
        }
        let timestamp = chrono::DateTime::<chrono::Utc>::from(receipt.recorded_at)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let record: Option<String> = self
            .conn
            .prepare_cached(
                "SELECT record FROM decision_log
                 WHERE decision_id = ?1 AND path = ?2 AND timestamp <= ?3
                 ORDER BY id DESC LIMIT 1",
            )?
            .query_row(
                params![receipt.decision_id, receipt.path, timestamp],
                |row| {
                    // A malformed legacy JSON payload cannot hold the append cursor
                    // forever. Statement, locking and I/O errors still propagate.
                    Ok(row.get::<_, String>(0).ok())
                },
            )
            .optional()?
            .flatten();
        receipt.category = record.and_then(|record| {
            serde_json::from_str::<serde_json::Value>(&record)
                .ok()?
                .get("classification")?
                .get("category")?
                .as_str()
                .filter(|category| {
                    category
                        .parse::<crate::scanner::patterns::ArtifactCategory>()
                        .is_ok()
                })
                .map(str::to_string)
        });
        Ok(())
    }

    // ──────────────────── pressure_history ────────────────────

    /// Insert a pressure sample.
    pub fn log_pressure(&self, row: &PressureRow) -> Result<()> {
        self.conn
            .prepare_cached(
                "INSERT INTO pressure_history (
                timestamp, mount_point, total_bytes, free_bytes, free_pct,
                rate_bytes_per_sec, pressure_level, ewma_rate, pid_output
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            )?
            .execute(params![
                row.timestamp,
                row.mount_point,
                row.total_bytes,
                row.free_bytes,
                row.free_pct,
                row.rate_bytes_per_sec,
                row.pressure_level,
                row.ewma_rate,
                row.pid_output,
            ])?;
        Ok(())
    }

    /// Query pressure history for a mount point, newest first.
    pub fn pressure_since(
        &self,
        mount_point: &str,
        since: &str,
        limit: u32,
    ) -> Result<Vec<PressureRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT timestamp, mount_point, total_bytes, free_bytes, free_pct,
                    rate_bytes_per_sec, pressure_level, ewma_rate, pid_output
             FROM pressure_history
             WHERE mount_point = ?1 AND timestamp >= ?2
             ORDER BY id DESC LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![mount_point, since, limit], |row| {
                Ok(PressureRow {
                    timestamp: row.get(0)?,
                    mount_point: row.get(1)?,
                    total_bytes: row.get(2)?,
                    free_bytes: row.get(3)?,
                    free_pct: row.get(4)?,
                    rate_bytes_per_sec: row.get(5)?,
                    pressure_level: row.get(6)?,
                    ewma_rate: row.get(7)?,
                    pid_output: row.get(8)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Delete pressure_history rows older than `retention_days`.
    ///
    /// Returns the number of rows deleted. Should be called periodically
    /// (e.g., once per hour) to prevent unbounded table growth.
    pub fn prune_pressure_history(&self, retention_days: u32) -> Result<usize> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(i64::from(retention_days));
        let cutoff_str = cutoff.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let deleted = self.conn.execute(
            "DELETE FROM pressure_history WHERE timestamp < ?1",
            params![cutoff_str],
        )?;
        Ok(deleted)
    }

    /// Delete activity_log rows older than `retention_days`.
    pub fn prune_activity_log(&self, retention_days: u32) -> Result<usize> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(i64::from(retention_days));
        let cutoff_str = cutoff.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let deleted = self.conn.execute(
            "DELETE FROM activity_log WHERE timestamp < ?1",
            params![cutoff_str],
        )?;
        Ok(deleted)
    }

    // ──────────────────── decision_log (evidence ledger) ────────────────────

    /// Append a decision record to the evidence ledger.
    ///
    /// Indexed columns are denormalized for querying; `record` holds the
    /// full JSON so `sbh explain` can render every level from one row.
    pub fn log_decision(&self, record: &DecisionRecord) -> Result<()> {
        self.log_decision_with_id(record).map(|_| ())
    }

    /// Append a decision and return that insert's decision_log row ID. Capture it
    /// here, before unrelated activity or pressure inserts can change SQLite's
    /// connection-local last_insert_rowid.
    pub(crate) fn log_decision_with_id(&self, record: &DecisionRecord) -> Result<i64> {
        let payload = serde_json::to_string(record).map_err(|e| SbhError::Serialization {
            context: "decision record",
            details: e.to_string(),
        })?;
        self.conn
            .prepare_cached(
                "INSERT INTO decision_log (
                    decision_id, timestamp, path, action, effective_action, policy_mode,
                    total_score, posterior_abandoned, expected_loss_keep,
                    expected_loss_delete, vetoed, veto_reason, record
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            )?
            .execute(params![
                record.id,
                record.timestamp,
                record.path.to_string_lossy().to_string(),
                record.action.to_string(),
                record.effective_action.as_ref().map(ToString::to_string),
                record.policy_mode.to_string(),
                record.total_score,
                record.posterior_abandoned,
                record.expected_loss_keep,
                record.expected_loss_delete,
                i32::from(record.vetoed),
                record.veto_reason,
                payload,
            ])?;
        Ok(self.conn.last_insert_rowid())
    }

    /// The newest decision for an exact path, with its persistence identity.
    /// Uses one indexed seek, without a COUNT or a historical artifact-ID search:
    /// a newer artifact or verdict must invalidate an older observation.
    pub(crate) fn latest_decision_for_path(
        &self,
        path: &Path,
    ) -> Result<Option<(i64, DecisionRecord)>> {
        let row: Option<(i64, String)> = self
            .conn
            .prepare_cached(
                "SELECT id, record FROM decision_log WHERE path = ?1 ORDER BY id DESC LIMIT 1",
            )?
            .query_row(params![path.to_string_lossy().as_ref()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        Ok(row.and_then(|(row_id, payload)| {
            serde_json::from_str(&payload)
                .ok()
                .map(|record| (row_id, record))
        }))
    }

    /// Record a regret label without claiming a daemon run.
    pub fn log_outcome(&self, outcome: &crate::scanner::regret::DecisionOutcome) -> Result<()> {
        self.log_outcome_for_run(outcome, None)
    }

    /// Record a regret label with the same writer identity as its activity rows.
    pub fn log_outcome_for_run(
        &self,
        outcome: &crate::scanner::regret::DecisionOutcome,
        run_id: Option<&str>,
    ) -> Result<()> {
        let observed_at =
            chrono::DateTime::from_timestamp(i64::try_from(outcome.observed_at).unwrap_or(0), 0)
                .unwrap_or_default()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        self.conn
            .prepare_cached(
                "INSERT INTO decision_outcome (
                    decision_id, path, category, certainty, outcome, observed_at, after_secs, detail, run_id
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            )?
            .execute(params![
                outcome.decision_id,
                outcome.path.to_string_lossy().to_string(),
                outcome.category,
                outcome.certainty,
                outcome.outcome.as_str(),
                observed_at,
                i64::try_from(outcome.after_secs).unwrap_or(i64::MAX),
                outcome.detail,
                run_id,
            ])?;
        Ok(())
    }

    /// The batch-planner events (`planner ... json=...`) that name a decision
    /// id, oldest first: the plans a decision was part of.
    pub fn planner_events_for_decision(&self, decision_id: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT details FROM activity_log
             WHERE event_type = 'info' AND details LIKE 'planner %' AND details LIKE ?1
             ORDER BY id ASC",
        )?;
        let pattern = format!("%\"decision_id\":\"{decision_id}\"%");
        let rows = stmt.query_map(params![pattern], |row| row.get::<_, String>(0))?;
        Ok(rows.filter_map(std::result::Result::ok).collect())
    }

    /// The outcomes recorded for a decision id, oldest first.
    pub fn outcomes_for_decision(&self, decision_id: &str) -> Result<Vec<StoredOutcome>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT decision_id, path, category, certainty, outcome, observed_at, after_secs, detail
             FROM decision_outcome WHERE decision_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![decision_id], stored_outcome_from_row)?;
        Ok(rows.filter_map(std::result::Result::ok).collect())
    }

    /// Every outcome observed at or after `since` (RFC 3339), oldest first.
    pub fn outcomes_since(&self, since: &str) -> Result<Vec<StoredOutcome>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT decision_id, path, category, certainty, outcome, observed_at, after_secs, detail
             FROM decision_outcome WHERE observed_at >= ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![since], stored_outcome_from_row)?;
        Ok(rows.filter_map(std::result::Result::ok).collect())
    }

    /// The most recent decision with this stable id, plus how many records
    /// share it (an unchanged artifact re-decided over time).
    ///
    /// A ledger whose schema the daemon has not written yet holds no
    /// decisions: the control socket can answer `explain` before the logger
    /// thread creates `decision_log`, and that is "not found", not a SQL error.
    pub fn decision_by_id(&self, decision_id: &str) -> Result<Option<(DecisionRecord, usize)>> {
        let has_ledger: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'decision_log'",
            [],
            |row| row.get(0),
        )?;
        if has_ledger == 0 {
            return Ok(None);
        }
        let count: usize = self.conn.query_row(
            "SELECT COUNT(*) FROM decision_log WHERE decision_id = ?1",
            params![decision_id],
            |row| {
                row.get::<_, i64>(0)
                    .map(|n| usize::try_from(n).unwrap_or(0))
            },
        )?;
        if count == 0 {
            return Ok(None);
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT record FROM decision_log WHERE decision_id = ?1 ORDER BY id DESC LIMIT 1",
        )?;
        let record = stmt
            .query_row(params![decision_id], |row| row.get::<_, String>(0))
            .ok()
            .and_then(|json| serde_json::from_str::<DecisionRecord>(&json).ok());
        Ok(record.map(|record| (record, count)))
    }

    /// The `limit` most recent decisions, newest first.
    pub fn recent_decisions(&self, limit: u32) -> Result<Vec<DecisionRecord>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT record FROM decision_log ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit], |row| row.get::<_, String>(0))?;
        Ok(rows
            .filter_map(std::result::Result::ok)
            .filter_map(|json| serde_json::from_str(&json).ok())
            .collect())
    }

    /// Decisions recorded for exactly this path, newest first.
    pub fn decisions_for_path(&self, path: &str, limit: u32) -> Result<Vec<DecisionRecord>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT record FROM decision_log WHERE path = ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![path, limit], |row| row.get::<_, String>(0))?;
        Ok(rows
            .filter_map(std::result::Result::ok)
            .filter_map(|json| serde_json::from_str(&json).ok())
            .collect())
    }

    /// Decisions with a timestamp at or after `since` (RFC 3339), newest first.
    pub fn decisions_since(&self, since: &str, limit: u32) -> Result<Vec<DecisionRecord>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT record FROM decision_log WHERE timestamp >= ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since, limit], |row| row.get::<_, String>(0))?;
        Ok(rows
            .filter_map(std::result::Result::ok)
            .filter_map(|json| serde_json::from_str(&json).ok())
            .collect())
    }

    /// Decision history ordered by the recorded instant, newest first.
    ///
    /// This is separate from append-order queries used by live consumers.
    /// Delayed writes and RFC 3339 offsets must not displace newer evidence
    /// before CLI history is merged with emergency receipts. Equal instants
    /// use descending row ID, and `since` includes the boundary instant.
    ///
    /// Stream the matching rows and retain at most `limit` decoded records.
    /// Parsing in Rust preserves submillisecond precision and avoids a SQLite
    /// scratch sort on a full filesystem. Malformed evidence is skipped without
    /// consuming a result slot; exact-path selection still uses its index.
    pub fn decision_history(
        &self,
        path: Option<&str>,
        since: Option<chrono::DateTime<chrono::Utc>>,
        limit: u32,
    ) -> Result<Vec<DecisionRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut stmt = self.conn.prepare_cached(if path.is_some() {
            "SELECT id, record FROM decision_log WHERE path = ?1 ORDER BY id ASC"
        } else {
            "SELECT id, record FROM decision_log ORDER BY id ASC"
        })?;
        let mut rows = if let Some(path) = path {
            stmt.query([path])?
        } else {
            stmt.query([])?
        };
        let mut recent = std::collections::BTreeMap::new();
        while let Some(row) = rows.next()? {
            let (Ok(row_id), Ok(json)) = (row.get::<_, i64>(0), row.get::<_, String>(1)) else {
                continue;
            };
            let Ok(record) = serde_json::from_str::<DecisionRecord>(&json) else {
                continue;
            };
            let Ok(time) = record.timestamp.parse::<chrono::DateTime<chrono::Utc>>() else {
                continue;
            };
            if since.is_some_and(|start| time < start) {
                continue;
            }
            let key = (time, row_id);
            if recent.len() == limit {
                if recent
                    .first_key_value()
                    .is_some_and(|(oldest, _)| key <= *oldest)
                {
                    continue;
                }
                recent.pop_first();
            }
            recent.insert(key, record);
        }
        Ok(recent.into_values().rev().collect())
    }

    /// Delete decision_log rows older than `retention_days`.
    pub fn prune_decision_log(&self, retention_days: u32) -> Result<usize> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(i64::from(retention_days));
        self.prune_decision_log_before(&cutoff.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
    }

    /// Delete decision_log rows whose timestamp sorts before `cutoff`
    /// (RFC 3339 UTC, as the records are written), returning the count.
    pub fn prune_decision_log_before(&self, cutoff: &str) -> Result<usize> {
        let deleted = self.conn.execute(
            "DELETE FROM decision_log WHERE timestamp < ?1",
            params![cutoff],
        )?;
        Ok(deleted)
    }

    // ──────────────────── size cap ────────────────────

    /// Bytes in the database file, and bytes in the pages that hold data.
    fn page_bytes(&self) -> Result<(u64, u64)> {
        let pragma = |name: &str| -> Result<u64> {
            let value: i64 = self
                .conn
                .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))?;
            Ok(u64::try_from(value).unwrap_or(0))
        };
        let (size, pages, free) = (
            pragma("page_size")?,
            pragma("page_count")?,
            pragma("freelist_count")?,
        );
        Ok((pages * size, pages.saturating_sub(free) * size))
    }

    /// Keep the database under its size cap by deleting its oldest rows.
    ///
    /// Starts once the file passes `cap`, or when `resume` says an earlier
    /// call stopped short, and deletes the oldest rows across the trimmed
    /// tables in batches, so every table keeps the same recent window,
    /// until the data fits in `target`. Stops at `deadline` so the caller
    /// can keep logging. Returns whether the data is still over `target`,
    /// i.e. whether to call again with `resume`.
    ///
    /// With FULL `auto_vacuum` (every database the logger creates, and any
    /// it opens above [`VACUUM_MIN_BYTES`]) each batch shrinks the file. A
    /// small legacy database without it keeps its size, but later rows reuse
    /// the freed pages, so it stops growing; the next open converts it.
    pub fn enforce_size_cap(
        &self,
        cap: u64,
        target: u64,
        resume: bool,
        deadline: Instant,
    ) -> Result<bool> {
        let (file, mut live) = self.page_bytes()?;
        if !resume && file <= cap {
            return Ok(false);
        }
        while live > target {
            if Instant::now() >= deadline {
                return Ok(true);
            }
            if !self.delete_oldest_batch()? {
                break;
            }
            live = self.page_bytes()?.1;
        }
        Ok(false)
    }

    /// Delete, in one transaction, every trimmed row at or before a cutoff
    /// time: the earliest of the tables' step times. A table's step time is
    /// that of its [`TRIM_BATCH_ROWS`]-th oldest row, or, when it holds no
    /// more rows than that, of the last row in its oldest half (rounded up).
    /// So rows leave in time order whatever order they were written in, all
    /// tables keep the same recent window, each loses at most one step
    /// (plus rows sharing the cutoff time), a table keeps its newest row
    /// unless that row shares the cutoff time, and the table that sets the
    /// cutoff loses at least one row. Returns false when every trimmed table
    /// is empty.
    ///
    /// The lookups and the delete walk each table's time index; only a table
    /// within one step of empty is counted.
    fn delete_oldest_batch(&self) -> Result<bool> {
        let mut present: Vec<(&str, &str)> = Vec::new();
        let mut cutoff: Option<String> = None;
        for (table, column) in TRIMMED_TABLES {
            let sql = format!("SELECT {column} FROM {table} ORDER BY {column} LIMIT 2 OFFSET ?1");
            // The time at `offset` in time order, and the next one if any.
            let nth_oldest = |offset: i64| -> rusqlite::Result<Vec<String>> {
                self.conn
                    .prepare(&sql)?
                    .query_map([offset], |row| row.get(0))?
                    .collect()
            };
            let mut stamps = nth_oldest(TRIM_BATCH_ROWS - 1)?;
            if stamps.len() < 2 {
                // A full step would empty the table: take its oldest half.
                let rows: i64 =
                    self.conn
                        .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                            row.get(0)
                        })?;
                if rows == 0 {
                    continue;
                }
                stamps = nth_oldest((rows - 1) / 2)?;
            }
            let Some(stamp) = stamps.into_iter().next() else {
                continue;
            };
            if cutoff.as_ref().is_none_or(|earliest| stamp < *earliest) {
                cutoff = Some(stamp);
            }
            present.push((table, column));
        }
        let Some(cutoff) = cutoff else {
            return Ok(false);
        };
        let tx = self.conn.unchecked_transaction()?;
        for (table, column) in &present {
            tx.execute(
                &format!("DELETE FROM {table} WHERE {column} <= ?1"),
                params![cutoff],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    // ──────────────────── ballast_inventory ────────────────────

    /// Upsert a ballast file record.
    pub fn upsert_ballast(&self, row: &BallastRow) -> Result<()> {
        self.conn
            .prepare_cached(
                "INSERT OR REPLACE INTO ballast_inventory (
                file_index, path, size_bytes, created_at, released_at,
                replenished_at, integrity_hash
            ) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            )?
            .execute(params![
                row.file_index,
                row.path,
                row.size_bytes,
                row.created_at,
                row.released_at,
                row.replenished_at,
                row.integrity_hash,
            ])?;
        Ok(())
    }

    /// Mark a ballast file as released. A file the inventory never saw
    /// (a pool provisioned before the daemon logged inventory rows) gets a
    /// row with only its release recorded, so counts stay truthful.
    pub fn mark_ballast_released(&self, path: &str, released_at: &str) -> Result<()> {
        let updated = self
            .conn
            .prepare_cached("UPDATE ballast_inventory SET released_at = ?1 WHERE path = ?2")?
            .execute(params![released_at, path])?;
        if updated == 0 {
            self.upsert_ballast(&BallastRow {
                file_index: ballast_index_from_path(path),
                path: path.to_string(),
                size_bytes: 0,
                created_at: released_at.to_string(),
                released_at: Some(released_at.to_string()),
                replenished_at: None,
                integrity_hash: None,
            })?;
        }
        Ok(())
    }

    /// Get all ballast file records.
    pub fn ballast_inventory(&self) -> Result<Vec<BallastRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT file_index, path, size_bytes, created_at, released_at,
                    replenished_at, integrity_hash
             FROM ballast_inventory ORDER BY file_index ASC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(BallastRow {
                    file_index: row.get(0)?,
                    path: row.get(1)?,
                    size_bytes: row.get(2)?,
                    created_at: row.get(3)?,
                    released_at: row.get(4)?,
                    replenished_at: row.get(5)?,
                    integrity_hash: row.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ──────────────────── aggregate helpers ────────────────────

    /// Count activity entries of a given event_type since a timestamp.
    pub fn count_events_since(&self, event_type: &str, since: &str) -> Result<i64> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM activity_log WHERE event_type = ?1 AND timestamp >= ?2",
            params![event_type, since],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    /// Sum of bytes freed (size_bytes where success=1) for a given event_type since a timestamp.
    pub fn bytes_freed_since(&self, event_type: &str, since: &str) -> Result<i64> {
        let total: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM activity_log
             WHERE event_type = ?1 AND timestamp >= ?2 AND success = 1",
            params![event_type, since],
            |row| row.get(0),
        )?;
        Ok(total)
    }

    /// Record that a payload left quarantine without presenting an uncertain
    /// restore as recovery of the complete artifact. The immutable decision
    /// evidence is retained; these labels describe the later recovery.
    pub fn mark_decision_restored(
        &self,
        decision_id: &str,
        completeness: crate::scanner::quarantine::RecoveryState,
    ) -> Result<usize> {
        use crate::scanner::quarantine::RecoveryState;

        let action = match completeness {
            RecoveryState::Intact => "restored_intact",
            RecoveryState::PurgeStarted => "restored_partial",
            RecoveryState::Unknown => "restored_unknown",
        };
        Ok(self.connection().execute(
            "UPDATE decision_log SET effective_action = ?2
             WHERE id = (
                 SELECT id FROM decision_log WHERE decision_id = ?1 ORDER BY id DESC LIMIT 1
             )",
            params![decision_id, action],
        )?)
    }

    /// Recovery evidence for the newest row with this stable decision ID.
    /// Historical `restored` labels predate completeness tracking and must
    /// never be promoted to proof that the complete artifact was returned.
    pub fn decision_restore_state(
        &self,
        decision_id: &str,
    ) -> Result<Option<crate::scanner::quarantine::RecoveryState>> {
        use crate::scanner::quarantine::RecoveryState;

        let action = self
            .conn
            .query_row(
                "SELECT effective_action FROM decision_log
                 WHERE decision_id = ?1 ORDER BY id DESC LIMIT 1",
                params![decision_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        Ok(match action.as_deref() {
            Some("restored_intact") => Some(RecoveryState::Intact),
            Some("restored_partial") => Some(RecoveryState::PurgeStarted),
            Some("restored_unknown" | "restored") => Some(RecoveryState::Unknown),
            _ => None,
        })
    }

    /// Borrow the underlying connection (for stats/query engines).
    pub(crate) fn connection(&self) -> &rusqlite::Connection {
        &self.conn
    }

    /// Check that WAL mode is active (for diagnostics).
    pub fn is_wal_mode(&self) -> bool {
        self.conn
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .is_ok_and(|mode| mode.eq_ignore_ascii_case("wal"))
    }
}

// ──────────────────── row types ────────────────────

/// Row for the `activity_log` table.
#[derive(Debug, Clone)]
pub struct ActivityRow {
    pub timestamp: String,
    pub event_type: String,
    pub severity: String,
    pub path: Option<String>,
    pub size_bytes: Option<i64>,
    pub score: Option<f64>,
    pub score_factors: Option<String>,
    pub pressure_level: Option<String>,
    pub free_pct: Option<f64>,
    pub duration_ms: Option<i64>,
    pub success: i32,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub details: Option<String>,
}

/// Row for the `pressure_history` table.
#[derive(Debug, Clone)]
pub struct PressureRow {
    pub timestamp: String,
    pub mount_point: String,
    pub total_bytes: i64,
    pub free_bytes: i64,
    pub free_pct: f64,
    pub rate_bytes_per_sec: Option<f64>,
    pub pressure_level: String,
    pub ewma_rate: Option<f64>,
    pub pid_output: Option<f64>,
}

/// The index a ballast file name carries (`SBH_BALLAST_FILE_00007.dat` is
/// 7); 0 when the name has none.
#[must_use]
pub fn ballast_index_from_path(path: &str) -> i32 {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = name.strip_suffix(".dat").unwrap_or(name);
    let digits: String = stem
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    digits.parse().unwrap_or(0)
}

/// Row for the `ballast_inventory` table.
#[derive(Debug, Clone)]
pub struct BallastRow {
    pub file_index: i32,
    pub path: String,
    pub size_bytes: i64,
    pub created_at: String,
    pub released_at: Option<String>,
    pub replenished_at: Option<String>,
    pub integrity_hash: Option<String>,
}

// ──────────────────── schema & pragmas ────────────────────

/// Databases at or below this size keep whatever `auto_vacuum` they have.
///
/// Converting them costs a full rewrite for nothing worth reclaiming, and a
/// new database gets `auto_vacuum = FULL` before its first table anyway.
pub const VACUUM_MIN_BYTES: u64 = 64 * 1024 * 1024;

/// Size the WAL file is cut back to once a checkpoint resets it.
///
/// SQLite reuses a WAL file in place and never shrinks it on its own, so one
/// large transaction (the `auto_vacuum` VACUUM, a big retention prune) or a
/// reader pinning old frames leaves the file at its high-water mark for good.
/// On fmd (2026-10-22) that was a 4.3 GB WAL holding 5 live frames on a root
/// filesystem with 3.3 GB free.
pub const WAL_SIZE_LIMIT_BYTES: u64 = 64 * 1024 * 1024;

/// Size past which the logger trims the database: it must never grow past
/// 1 GB (operator rule, 2026-11-02). With the WAL held to
/// [`WAL_SIZE_LIMIT_BYTES`], file plus WAL stays under 900 MB.
///
/// The 30-day retention alone did not bound it: on one Mac the daemon wrote
/// 1.2M DELETE decisions a day (~2.5 KB each, always recorded) and the file
/// reached 28 GB, 25 GB of it `decision_log`.
pub const DB_SIZE_CAP_BYTES: u64 = 768 * 1024 * 1024;

/// Size a trim brings the data back down to, so the cap is not re-crossed
/// on the next few writes.
pub const DB_TRIM_TARGET_BYTES: u64 = 512 * 1024 * 1024;

/// Tables a trim deletes from, oldest rows first, with their time column.
/// Each time column must lead an index: a batch finds its cutoff and
/// deletes through it. `ballast_inventory` is one row per ballast file and
/// is never trimmed.
const TRIMMED_TABLES: [(&str, &str); 4] = [
    ("decision_log", "timestamp"),
    ("decision_outcome", "observed_at"),
    ("activity_log", "timestamp"),
    ("pressure_history", "timestamp"),
];

/// The most rows a trim batch deletes from one table, besides rows that
/// share the cutoff's millisecond: about 12 MB of decision records, so one
/// transaction never builds a large WAL or holds the write lock past
/// `busy_timeout`.
const TRIM_BATCH_ROWS: i64 = 5_000;

fn apply_pragmas(conn: &Connection, db_bytes: u64) -> Result<()> {
    // auto_vacuum can only be changed before the first table is created.
    // For an existing database the PRAGMA alone is silently ignored, so a
    // mismatch needs a VACUUM to convert; that rewrite is only worth it
    // once the file is large enough for page frees to matter
    // (bd-rc-master-ajg1.7.2). This must happen before setting WAL mode
    // because VACUUM resets journal_mode.
    let current_av: i32 = conn.query_row("PRAGMA auto_vacuum", [], |row| row.get(0))?;
    if current_av != 1 && (db_bytes == 0 || db_bytes > VACUUM_MIN_BYTES) {
        // 1 = FULL.  Setting it and running VACUUM converts the database
        // in-place so future page frees actually reclaim space.
        if conn
            .execute_batch("PRAGMA auto_vacuum = FULL; VACUUM;")
            .is_err()
        {
            eprintln!("[SBH-SQLITE] WARNING: failed to enable auto_vacuum (current={current_av})");
        }
    }

    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA journal_size_limit = {WAL_SIZE_LIMIT_BYTES};
         PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -8000;
         PRAGMA mmap_size = 67108864;
         PRAGMA temp_store = MEMORY;
         PRAGMA busy_timeout = 5000;"
    ))?;

    // Verify WAL mode is active (I12).
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        eprintln!("[SBH-SQLITE] WARNING: requested WAL mode but got '{mode}'");
    }
    Ok(())
}

fn apply_schema(conn: &Connection) -> Result<()> {
    // Serialize schema inspection and additive migrations across daemon/CLI opens.
    let transaction = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    transaction.execute_batch(
        "CREATE TABLE IF NOT EXISTS activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            path TEXT,
            size_bytes INTEGER,
            score REAL,
            score_factors TEXT,
            pressure_level TEXT,
            free_pct REAL,
            duration_ms INTEGER,
            success INTEGER NOT NULL DEFAULT 1,
            error_code TEXT,
            error_message TEXT,
            details TEXT,
            run_id TEXT
        );

        CREATE TABLE IF NOT EXISTS pressure_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            mount_point TEXT NOT NULL,
            total_bytes INTEGER NOT NULL,
            free_bytes INTEGER NOT NULL,
            free_pct REAL NOT NULL,
            rate_bytes_per_sec REAL,
            pressure_level TEXT NOT NULL,
            ewma_rate REAL,
            pid_output REAL
        );

        CREATE TABLE IF NOT EXISTS ballast_inventory (
            file_index INTEGER PRIMARY KEY,
            path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            released_at TEXT,
            replenished_at TEXT,
            integrity_hash TEXT
        );

        CREATE TABLE IF NOT EXISTS decision_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            decision_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            path TEXT NOT NULL,
            action TEXT NOT NULL,
            effective_action TEXT,
            policy_mode TEXT NOT NULL,
            total_score REAL NOT NULL,
            posterior_abandoned REAL NOT NULL,
            expected_loss_keep REAL NOT NULL,
            expected_loss_delete REAL NOT NULL,
            vetoed INTEGER NOT NULL DEFAULT 0,
            veto_reason TEXT,
            record TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS decision_outcome (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            decision_id TEXT NOT NULL,
            path TEXT NOT NULL,
            category TEXT NOT NULL,
            certainty TEXT NOT NULL,
            outcome TEXT NOT NULL,
            observed_at TEXT NOT NULL,
            after_secs INTEGER NOT NULL,
            detail TEXT NOT NULL,
            run_id TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_outcome_decision_id ON decision_outcome(decision_id);
        CREATE INDEX IF NOT EXISTS idx_outcome_observed_at ON decision_outcome(observed_at);
        CREATE INDEX IF NOT EXISTS idx_decision_id ON decision_log(decision_id);
        CREATE INDEX IF NOT EXISTS idx_decision_path ON decision_log(path);
        CREATE INDEX IF NOT EXISTS idx_decision_timestamp ON decision_log(timestamp);
        CREATE INDEX IF NOT EXISTS idx_activity_timestamp ON activity_log(timestamp);
        CREATE INDEX IF NOT EXISTS idx_activity_event_type ON activity_log(event_type);
        CREATE INDEX IF NOT EXISTS idx_activity_type_time ON activity_log(event_type, timestamp);
        CREATE INDEX IF NOT EXISTS idx_pressure_timestamp ON pressure_history(timestamp);
        CREATE INDEX IF NOT EXISTS idx_pressure_mount ON pressure_history(mount_point);
        CREATE INDEX IF NOT EXISTS idx_pressure_mount_timestamp
            ON pressure_history(mount_point, timestamp);",
    )?;
    for (schema_query, migration) in [
        (
            "PRAGMA table_info(activity_log)",
            "ALTER TABLE activity_log ADD COLUMN run_id TEXT",
        ),
        (
            "PRAGMA table_info(decision_outcome)",
            "ALTER TABLE decision_outcome ADD COLUMN run_id TEXT",
        ),
    ] {
        if !has_column(&transaction, schema_query, "run_id")? {
            transaction.execute_batch(migration)?;
        }
    }
    transaction.commit()?;
    Ok(())
}

/// Schema inspection is also used by read-only history readers of older ledgers.
fn has_column(conn: &Connection, schema_query: &str, column: &str) -> Result<bool> {
    let mut statement = conn.prepare_cached(schema_query)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(1)? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A database created outside the logger with `auto_vacuum = NONE` and
    /// roughly `payload_bytes` of rows, closed cleanly.
    fn legacy_db(path: &Path, payload_bytes: usize) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA auto_vacuum = NONE;
             CREATE TABLE filler (blob BLOB);",
        )
        .unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        let chunks = payload_bytes.div_ceil(chunk.len());
        for _ in 0..chunks {
            conn.execute("INSERT INTO filler (blob) VALUES (?1)", [&chunk])
                .unwrap();
        }
        let av: i32 = conn
            .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
            .unwrap();
        assert_eq!(av, 0, "fixture must start without auto_vacuum");
    }

    fn auto_vacuum(logger: &SqliteLogger) -> i32 {
        logger
            .conn
            .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
            .unwrap()
    }

    /// bd-rc-master-ajg1.7.2: a mismatched `auto_vacuum` is converted with
    /// one VACUUM only above the 64 MiB floor; a small database keeps its
    /// setting, and a new one starts out FULL.
    #[test]
    fn vacuum_converts_only_databases_above_the_size_floor() {
        let dir = tempfile::tempdir().unwrap();

        let small = dir.path().join("small.db");
        legacy_db(&small, 1024 * 1024);
        let before = std::fs::metadata(&small).unwrap().len();
        assert!(before <= VACUUM_MIN_BYTES, "{before}");
        let logger = SqliteLogger::open(&small).unwrap();
        assert_eq!(auto_vacuum(&logger), 0, "small database left alone");
        drop(logger);

        let large = dir.path().join("large.db");
        legacy_db(&large, 65 * 1024 * 1024);
        let before = std::fs::metadata(&large).unwrap().len();
        assert!(before > VACUUM_MIN_BYTES, "{before}");
        let logger = SqliteLogger::open(&large).unwrap();
        assert_eq!(auto_vacuum(&logger), 1, "large database converted to FULL");
        // Converting is idempotent: reopening finds FULL and leaves it.
        drop(logger);
        let logger = SqliteLogger::open(&large).unwrap();
        assert_eq!(auto_vacuum(&logger), 1);

        let fresh = dir.path().join("fresh.db");
        let logger = SqliteLogger::open(&fresh).unwrap();
        assert_eq!(auto_vacuum(&logger), 1, "new database starts FULL");
    }

    fn temp_db() -> (tempfile::TempDir, SqliteLogger) {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let logger = SqliteLogger::open(&db_path).unwrap();
        (dir, logger)
    }

    #[test]
    fn schema_created_and_wal_active() {
        let (_dir, logger) = temp_db();
        assert!(logger.is_wal_mode());
    }

    /// A transaction larger than `WAL_SIZE_LIMIT_BYTES` grows the WAL past
    /// the limit; once its frames are checkpointed, the next write resets
    /// the WAL and cuts the file back instead of keeping the high-water mark.
    #[test]
    fn wal_file_shrinks_back_after_a_large_transaction() {
        let (dir, logger) = temp_db();
        let wal = dir.path().join("test.db-wal");
        let wal_len = || std::fs::metadata(&wal).unwrap().len();

        logger
            .conn
            .execute_batch("CREATE TABLE filler (blob BLOB);")
            .unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        let chunks = usize::try_from(WAL_SIZE_LIMIT_BYTES).unwrap() / chunk.len() + 8;
        logger.conn.execute_batch("BEGIN").unwrap();
        for _ in 0..chunks {
            logger
                .conn
                .execute("INSERT INTO filler (blob) VALUES (?1)", [&chunk])
                .unwrap();
        }
        logger.conn.execute_batch("COMMIT").unwrap();
        let grown = wal_len();
        assert!(
            grown > WAL_SIZE_LIMIT_BYTES,
            "fixture must outgrow the limit: {grown}"
        );

        // The commit's auto-checkpoint copied every frame into the database;
        // this write restarts the WAL from its first frame.
        logger
            .conn
            .execute("DELETE FROM filler WHERE rowid = 1", [])
            .unwrap();
        let after = wal_len();
        assert!(
            after <= WAL_SIZE_LIMIT_BYTES,
            "WAL kept {after} bytes after a reset (grew to {grown})"
        );
    }

    fn stamp(seconds: u32) -> String {
        chrono::DateTime::from_timestamp(1_790_000_000 + i64::from(seconds), 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    }

    /// `count` decision rows with ~`record_bytes` of JSON each, one second
    /// apart starting `start` seconds into the fixture's clock.
    fn fill_decisions(logger: &SqliteLogger, start: u32, count: u32, record_bytes: usize) {
        let record = "x".repeat(record_bytes);
        logger.conn.execute_batch("BEGIN").unwrap();
        for i in start..start + count {
            logger
                .conn
                .execute(
                    "INSERT INTO decision_log (
                        decision_id, timestamp, path, action, policy_mode, total_score,
                        posterior_abandoned, expected_loss_keep, expected_loss_delete, record
                    ) VALUES (?1, ?2, ?3, 'delete', 'live', 0.9, 0.9, 1.0, 0.1, ?4)",
                    params![format!("d{i}"), stamp(i), format!("/data/t{i}"), record],
                )
                .unwrap();
        }
        logger.conn.execute_batch("COMMIT").unwrap();
    }

    fn history_decision(sequence: u64, path: &str, timestamp: &str) -> DecisionRecord {
        use crate::scanner::decision_record::{PolicyMode, sample_record_for_tests};

        let mut record = sample_record_for_tests(PolicyMode::Live, None);
        record.decision_id = sequence;
        record.id = format!("{sequence:012x}");
        record.path = PathBuf::from(path);
        record.timestamp = timestamp.to_owned();
        record
    }

    #[test]
    fn decision_history_limits_after_chronological_order_and_skips_malformed_evidence() {
        let (dir, logger) = temp_db();
        let path = "/data/project/target";
        for (sequence, record_path, timestamp) in [
            (1, path, "2026-11-30T00:30:00Z"),
            (2, path, "2026-11-29T19:20:00-05:00"),
            (3, path, "2026-11-30T00:10:00Z"),
            (4, path, "2026-11-29T19:10:00-05:00"),
            // A late arrival describes an older decision.
            (5, path, "2026-11-30T00:00:00Z"),
            (6, "/data/other/target", "2026-11-30T00:40:00Z"),
            (7, path, "not-a-timestamp"),
            (8, path, "2999-01-01T00:00:00Z"),
        ] {
            logger
                .log_decision(&history_decision(sequence, record_path, timestamp))
                .unwrap();
        }
        logger
            .conn
            .execute(
                "UPDATE decision_log SET record = '{' WHERE decision_id = ?1",
                [format!("{:012x}", 8)],
            )
            .unwrap();
        drop(logger);

        let reader = SqliteLogger::open_read_only(&dir.path().join("test.db")).unwrap();
        let ids = |records: Vec<DecisionRecord>| {
            records
                .into_iter()
                .map(|record| record.decision_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(reader.decision_history(None, None, 3).unwrap()),
            [6, 1, 2]
        );
        assert_eq!(
            ids(reader.decision_history(Some(path), None, 3).unwrap()),
            [1, 2, 4],
        );
        assert_eq!(
            ids(reader.decision_history(None, None, 10).unwrap()),
            [6, 1, 2, 4, 3, 5],
            "equal instants retain descending persistence order",
        );
        assert!(
            reader
                .decision_history(Some("/missing"), None, 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn decision_history_since_is_inclusive_at_nanosecond_precision() {
        let (_dir, logger) = temp_db();
        let path = "/data/project/target";
        for (sequence, timestamp) in [
            (3, "2026-11-30T05:00:00.000000002+05:00"),
            (2, "2026-11-29T19:00:00.000000001-05:00"),
            (1, "2026-11-30T00:00:00Z"),
        ] {
            logger
                .log_decision(&history_decision(sequence, path, timestamp))
                .unwrap();
        }
        let cutoff = "2026-11-30T00:00:00.000000001Z".parse().unwrap();
        let rows = logger.decision_history(None, Some(cutoff), 10).unwrap();
        assert_eq!(
            rows.iter()
                .map(|record| record.decision_id)
                .collect::<Vec<_>>(),
            [3, 2]
        );
        assert_eq!(
            logger
                .decision_history(Some(path), Some(cutoff), 1)
                .unwrap()[0]
                .decision_id,
            3,
        );
        assert!(
            logger
                .decision_history(None, Some(cutoff), 0)
                .unwrap()
                .is_empty()
        );
        assert!(
            logger
                .decision_history(None, Some(cutoff + chrono::Duration::nanoseconds(2)), 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn restore_ledger_distinguishes_completeness_without_rewriting_decision_evidence() {
        use crate::scanner::quarantine::RecoveryState;

        let (dir, logger) = temp_db();
        fill_decisions(&logger, 0, 5, 8);
        for (id, state, expected_action) in [
            ("d0", RecoveryState::Intact, "restored_intact"),
            ("d1", RecoveryState::PurgeStarted, "restored_partial"),
            ("d2", RecoveryState::Unknown, "restored_unknown"),
        ] {
            assert_eq!(logger.mark_decision_restored(id, state).unwrap(), 1);
            assert_eq!(logger.decision_restore_state(id).unwrap(), Some(state));
            let (record, action): (String, String) = logger
                .conn
                .query_row(
                    "SELECT record, effective_action FROM decision_log WHERE decision_id = ?1",
                    [id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(
                record,
                "x".repeat(8),
                "original decision evidence is immutable"
            );
            assert_eq!(action, expected_action);
        }
        logger
            .conn
            .execute(
                "UPDATE decision_log SET effective_action = 'restored' WHERE decision_id = 'd3'",
                [],
            )
            .unwrap();
        assert_eq!(
            logger.decision_restore_state("d3").unwrap(),
            Some(RecoveryState::Unknown),
            "legacy success labels do not prove complete recovery"
        );
        assert_eq!(logger.decision_restore_state("d4").unwrap(), None);
        assert_eq!(logger.decision_restore_state("missing").unwrap(), None);
        assert_eq!(
            logger
                .mark_decision_restored("missing", RecoveryState::Intact)
                .unwrap(),
            0
        );

        // A new decision about the same stable identity must not inherit an
        // earlier row's recovery annotation.
        logger
            .conn
            .execute(
                "INSERT INTO decision_log (
                    decision_id, timestamp, path, action, policy_mode, total_score,
                    posterior_abandoned, expected_loss_keep, expected_loss_delete, record
                 ) SELECT decision_id, timestamp, path, action, policy_mode, total_score,
                    posterior_abandoned, expected_loss_keep, expected_loss_delete, record
                   FROM decision_log WHERE decision_id = 'd1' LIMIT 1",
                [],
            )
            .unwrap();
        assert_eq!(logger.decision_restore_state("d1").unwrap(), None);
        assert_eq!(
            logger
                .mark_decision_restored("d1", RecoveryState::Intact)
                .unwrap(),
            1
        );
        let prior_actions: Vec<String> = logger
            .conn
            .prepare(
                "SELECT effective_action FROM decision_log
                 WHERE decision_id = 'd1' ORDER BY id",
            )
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            prior_actions,
            vec![
                "restored_partial".to_string(),
                "restored_intact".to_string()
            ],
            "a later intact restore must not upgrade an older partial recovery"
        );
        drop(logger);
        let reader = SqliteLogger::open_read_only(&dir.path().join("test.db")).unwrap();
        assert_eq!(
            reader.decision_restore_state("d1").unwrap(),
            Some(RecoveryState::Intact)
        );
        assert_eq!(
            reader.decision_restore_state("d3").unwrap(),
            Some(RecoveryState::Unknown)
        );
    }

    fn fill_activity(logger: &SqliteLogger, start: u32, count: u32) {
        for i in start..start + count {
            logger
                .conn
                .execute(
                    "INSERT INTO activity_log (timestamp, event_type, severity)
                     VALUES (?1, 'scan_complete', 'info')",
                    params![stamp(i)],
                )
                .unwrap();
        }
    }

    fn ids(logger: &SqliteLogger, table: &str) -> (i64, i64, i64) {
        logger
            .conn
            .query_row(
                &format!(
                    "SELECT count(*), coalesce(min(id), 0), coalesce(max(id), 0) FROM {table}"
                ),
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
    }

    fn far_deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(600)
    }

    /// Past the cap, the oldest rows go first across tables: activity rows
    /// older than every decision are deleted before any decision, activity
    /// rows newer than the trimmed window survive, the newest decisions stay
    /// contiguous, and the file shrinks to the target.
    #[test]
    fn size_cap_trims_oldest_rows_first_across_tables() {
        let (_dir, logger) = temp_db();
        fill_activity(&logger, 0, 100);
        fill_decisions(&logger, 1_000, 20_000, 1_024);
        fill_activity(&logger, 1_000_000, 100);
        logger
            .upsert_ballast(&BallastRow {
                file_index: 1,
                path: "/data/.sbh/ballast/SBH_BALLAST_FILE_00001.dat".to_string(),
                size_bytes: 1_073_741_824,
                created_at: stamp(0),
                released_at: None,
                replenished_at: None,
                integrity_hash: None,
            })
            .unwrap();
        let (file, live) = logger.page_bytes().unwrap();
        let (decisions, _, newest) = ids(&logger, "decision_log");

        assert!(
            !logger
                .enforce_size_cap(file, live / 2, false, far_deadline())
                .unwrap(),
            "at the cap nothing is trimmed"
        );
        assert_eq!(ids(&logger, "decision_log").0, decisions);

        let (cap, target) = (file / 2, live / 2);
        assert!(
            !logger
                .enforce_size_cap(cap, target, false, far_deadline())
                .unwrap()
        );
        let (file_after, live_after) = logger.page_bytes().unwrap();
        assert!(live_after <= target, "{live_after} > {target}");
        assert!(
            file_after <= cap,
            "FULL auto_vacuum shrinks the file: {file_after}"
        );

        let (kept, first, last) = ids(&logger, "decision_log");
        assert!(kept > 0 && kept < decisions, "kept {kept} of {decisions}");
        assert_eq!(last, newest, "the newest decision survives");
        assert_eq!(
            kept,
            last - first + 1,
            "survivors are the newest, contiguous"
        );
        let (activity, first_activity, _) = ids(&logger, "activity_log");
        assert_eq!(
            activity, 100,
            "only the activity rows newer than every decision remain"
        );
        assert_eq!(first_activity, 101);
        assert_eq!(logger.ballast_inventory().unwrap().len(), 1);
    }

    /// A trim stops at its deadline and reports the data still over the
    /// target; the resumed call finishes it even though the file no longer
    /// passes the cap that started it.
    #[test]
    fn size_cap_stops_at_the_deadline_and_resumes() {
        let (_dir, logger) = temp_db();
        fill_decisions(&logger, 0, 20_000, 1_024);
        let (_, live) = logger.page_bytes().unwrap();
        let (decisions, _, _) = ids(&logger, "decision_log");

        assert!(
            logger
                .enforce_size_cap(0, live / 2, false, Instant::now())
                .unwrap(),
            "a spent deadline leaves the trim unfinished"
        );
        assert_eq!(ids(&logger, "decision_log").0, decisions);

        assert!(
            !logger
                .enforce_size_cap(u64::MAX, live / 2, true, far_deadline())
                .unwrap()
        );
        assert!(logger.page_bytes().unwrap().1 <= live / 2);
    }

    /// A small legacy database keeps `auto_vacuum = NONE`: the trim brings
    /// its data under the target without rewriting it, and later rows reuse
    /// the freed pages, so the file stops growing at its high-water mark.
    #[test]
    fn size_cap_bounds_a_database_without_auto_vacuum() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        legacy_db(&path, 1024 * 1024);
        let logger = SqliteLogger::open(&path).unwrap();
        assert_eq!(auto_vacuum(&logger), 0);
        fill_decisions(&logger, 0, 20_000, 1_024);
        let (file, live) = logger.page_bytes().unwrap();

        let target = live / 4;
        assert!(
            !logger
                .enforce_size_cap(file / 2, target, false, far_deadline())
                .unwrap()
        );
        let (file_after, live_after) = logger.page_bytes().unwrap();
        assert!(live_after <= target, "{live_after} > {target}");
        assert_eq!(file_after, file, "no VACUUM: the file keeps its size");
        assert_eq!(auto_vacuum(&logger), 0);

        // The trim freed at least three quarters of the rows; refilling half
        // of them fits in the freed pages.
        fill_decisions(&logger, 20_000, 10_000, 1_024);
        assert_eq!(logger.page_bytes().unwrap().0, file, "freed pages reused");
    }

    /// Rows leave in time order, not id order: with timestamps running
    /// backwards the highest ids go first, half the table per batch, and a
    /// trim to an unreachable target ends with the table empty instead of
    /// spinning.
    #[test]
    fn size_cap_trims_by_time_when_timestamps_run_backwards() {
        let (_dir, logger) = temp_db();
        logger.conn.execute_batch("BEGIN").unwrap();
        for i in 0..300u32 {
            logger
                .conn
                .execute(
                    "INSERT INTO decision_log (
                        decision_id, timestamp, path, action, policy_mode, total_score,
                        posterior_abandoned, expected_loss_keep, expected_loss_delete, record
                    ) VALUES (?1, ?2, '/data/t', 'delete', 'live', 0.9, 0.9, 1.0, 0.1, '{}')",
                    params![format!("d{i}"), stamp(20_000 - i)],
                )
                .unwrap();
        }
        logger.conn.execute_batch("COMMIT").unwrap();

        // The 150 oldest times belong to ids 151..=300.
        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log"), (150, 1, 150));
        let mut left = 150;
        while logger.delete_oldest_batch().unwrap() {
            let now = ids(&logger, "decision_log").0;
            assert!(now < left, "a batch deleted nothing at {left} rows");
            left = now;
        }
        assert_eq!(left, 0);

        assert!(
            !logger
                .enforce_size_cap(0, 0, false, far_deadline())
                .unwrap(),
            "nothing left to trim ends the trim"
        );
    }

    /// A table that one full step would empty loses its oldest half
    /// (rounded up) instead: 2,500 of 5,000 rows, the older of two, and the
    /// only row of one. So a trim can stop at its target instead of emptying
    /// small tables in one step.
    #[test]
    fn size_cap_batch_halves_a_table_one_step_would_empty() {
        let (_dir, logger) = temp_db();
        fill_decisions(&logger, 0, 5_000, 64);
        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log"), (2_500, 2_501, 5_000));

        // Down to two rows: the older one goes.
        logger
            .conn
            .execute(
                "DELETE FROM decision_log WHERE id BETWEEN 2502 AND 4999",
                [],
            )
            .unwrap();
        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log"), (1, 5_000, 5_000));

        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log").0, 0);
        assert!(!logger.delete_oldest_batch().unwrap());
    }

    /// Rows stamped while the clock ran ahead (the lowest ids here) do not
    /// hold back the rows written after it was corrected: the corrected rows
    /// go first, oldest first, and activity rows newer than them survive.
    #[test]
    fn size_cap_rows_from_a_clock_that_ran_ahead_do_not_stall_the_trim() {
        let (_dir, logger) = temp_db();
        fill_decisions(&logger, 1_000_000, 1_000, 64);
        fill_decisions(&logger, 0, 11_000, 64);
        fill_activity(&logger, 20_000, 100);

        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log"), (7_000, 1, 12_000));
        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log"), (2_000, 1, 12_000));
        // The corrected rows left now go as the table's oldest half.
        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log"), (1_000, 1, 1_000));
        assert_eq!(ids(&logger, "activity_log").0, 100);
    }

    /// One batch shares a cutoff across tables: rows interleaved in time
    /// leave together, so a dense table is not cut into one-row batches by
    /// a sparse table between its rows.
    #[test]
    fn size_cap_batch_removes_interleaved_rows_together() {
        let (_dir, logger) = temp_db();
        fill_decisions(&logger, 0, 12_000, 64);
        for i in 0..120u32 {
            fill_activity(&logger, i * 100 + 50, 1);
        }

        assert!(logger.delete_oldest_batch().unwrap());
        let (decisions, first_decision, _) = ids(&logger, "decision_log");
        assert_eq!(
            decisions, 7_000,
            "one batch takes TRIM_BATCH_ROWS decisions"
        );
        assert_eq!(first_decision, 5_001);
        // Activity rows at 50, 150, ..., 4950 precede decision 5000's time.
        assert_eq!(ids(&logger, "activity_log").0, 70);
    }

    /// With two dense tables the cutoff is the earlier step time: decisions
    /// reach t=4999 in 5000 rows, activity (one row every 2 s) only reaches
    /// t=9998, so activity keeps everything after t=4999 instead of losing
    /// rows newer than the decisions that remain.
    #[test]
    fn size_cap_cutoff_is_the_earliest_step_time() {
        let (_dir, logger) = temp_db();
        fill_decisions(&logger, 0, 12_000, 64);
        logger.conn.execute_batch("BEGIN").unwrap();
        for i in 0..12_000u32 {
            fill_activity(&logger, i * 2, 1);
        }
        logger.conn.execute_batch("COMMIT").unwrap();

        assert!(logger.delete_oldest_batch().unwrap());
        assert_eq!(ids(&logger, "decision_log").0, 7_000);
        // Rows at t = 0, 2, ..., 4998 go; 9500 remain, from t = 5000.
        assert_eq!(ids(&logger, "activity_log"), (9_500, 2_501, 12_000));
    }

    /// Every trimmed time column leads an index, so a batch never sorts or
    /// scans a whole table.
    #[test]
    fn size_cap_time_columns_lead_an_index() {
        let (_dir, logger) = temp_db();
        let leads_an_index = |table: &str, column: &str| -> bool {
            logger
                .conn
                .query_row(
                    "SELECT EXISTS (
                        SELECT 1 FROM pragma_index_list(?1) AS l
                        JOIN pragma_index_info(l.name) AS i
                        WHERE i.seqno = 0 AND i.name = ?2
                    )",
                    params![table, column],
                    |row| row.get(0),
                )
                .unwrap()
        };
        for (table, column) in TRIMMED_TABLES {
            assert!(leads_an_index(table, column), "{table}.{column}");
        }
        assert!(!leads_an_index("decision_log", "record"));
    }

    fn history_activity(seconds: u32) -> ActivityRow {
        ActivityRow {
            timestamp: stamp(seconds),
            event_type: "artifact_delete".to_string(),
            severity: "info".to_string(),
            path: Some("/data/shared/go-cache".to_string()),
            size_bytes: Some(4096),
            score: None,
            score_factors: None,
            pressure_level: None,
            free_pct: None,
            duration_ms: None,
            success: 1,
            error_code: None,
            error_message: None,
            details: Some(format!(
                "decision_id=0123456789ab;category=GoCache;completed_at={}",
                stamp(seconds)
            )),
        }
    }

    fn history_outcome(seconds: u32) -> crate::scanner::regret::DecisionOutcome {
        crate::scanner::regret::DecisionOutcome {
            decision_id: "0123456789ab".to_string(),
            path: PathBuf::from("/data/shared/go-cache"),
            category: "GoCache".to_string(),
            certainty: "definite".to_string(),
            outcome: crate::scanner::regret::Outcome::Regret,
            observed_at: 1_790_000_000 + u64::from(seconds),
            after_secs: 1,
            detail: "recreated during use".to_string(),
        }
    }

    #[test]
    fn quarantine_purge_history_requires_success_and_never_counts_a_rename() {
        let (_dir, writer) = temp_db();
        let mut held = history_activity(10);
        held.details.as_mut().unwrap().push_str(";quarantined");
        writer.log_activity(&held).unwrap();
        let mut purged = history_activity(20);
        purged.event_type = "quarantine_purge".to_string();
        writer
            .log_activity_for_run(&purged, Some("purge-run"))
            .unwrap();
        let mut failed = history_activity(30);
        failed.event_type = "quarantine_purge".to_string();
        failed.success = 0;
        writer.log_activity(&failed).unwrap();
        let mut diagnostic = history_activity(40);
        diagnostic.event_type = "info".to_string();
        writer.log_activity(&diagnostic).unwrap();

        let reader = SqliteLogger::open_history_reader(writer.path()).unwrap();
        let snapshot = reader.history_snapshot(&stamp(0), &stamp(0)).unwrap();
        assert_eq!(snapshot.receipts.len(), 1);
        assert_eq!(snapshot.receipts[0].run_id.as_deref(), Some("purge-run"));
        assert_eq!(snapshot.receipts[0].row_id, 2);
        let completed_at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_020);
        assert_eq!(snapshot.receipts[0].value.recorded_at, completed_at);
        assert_eq!(snapshot.receipts[0].value.completed_at, Some(completed_at));
        assert!(snapshot.outcomes.is_empty());
        assert_eq!(
            reader.successful_deletions_since(&stamp(0)).unwrap().len(),
            1
        );

        // The bounded reader consumes unsuccessful/held rows without turning
        // them into permanent-deletion evidence or stalling its append cursor.
        writer.log_activity(&held).unwrap();
        writer.log_activity(&failed).unwrap();
        let mut zero = history_activity(70);
        zero.event_type = "quarantine_purge".to_string();
        zero.path = Some("/data/shared/zero-byte-cache".to_string());
        zero.size_bytes = Some(0);
        writer.log_activity(&zero).unwrap();
        let skipped = reader
            .history_page(snapshot.watermark, &stamp(0), &stamp(0), 2)
            .unwrap();
        assert_eq!(skipped.watermark.activity_id, 6);
        assert!(skipped.receipts.is_empty());
        assert!(skipped.outcomes.is_empty());
        assert!(skipped.more);
        let last = reader
            .history_page(skipped.watermark, &stamp(0), &stamp(0), 2)
            .unwrap();
        assert_eq!(last.receipts.len(), 1);
        assert_eq!(last.receipts[0].value.path, "/data/shared/zero-byte-cache");
        assert_eq!(last.receipts[0].row_id, 7);
        assert!(last.outcomes.is_empty());
        assert_eq!(last.watermark, last.frontier);
        assert!(!last.more);
        assert_eq!(
            reader.successful_deletions_since(&stamp(0)).unwrap().len(),
            2
        );
    }

    #[test]
    fn history_snapshot_followed_by_pages_keeps_equal_and_regressing_timestamps() {
        let (_dir, writer) = temp_db();
        writer
            .log_activity_for_run(&history_activity(10), Some("source-a"))
            .unwrap();
        writer
            .log_outcome_for_run(&history_outcome(10), Some("source-a"))
            .unwrap();
        let reader = SqliteLogger::open_history_reader(writer.path()).unwrap();
        let snapshot = reader.history_snapshot(&stamp(0), &stamp(0)).unwrap();
        assert_eq!(
            snapshot.watermark,
            HistoryWatermark {
                activity_id: 1,
                outcome_id: 1,
            }
        );
        assert_eq!(snapshot.receipts.len(), 1);
        assert_eq!(snapshot.outcomes.len(), 1);
        assert_eq!(snapshot.receipts[0].run_id.as_deref(), Some("source-a"));
        assert_eq!(snapshot.outcomes[0].run_id.as_deref(), Some("source-a"));
        assert_eq!(
            reader
                .conn
                .query_row("PRAGMA busy_timeout", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            50
        );

        // IDs, not timestamps, identify the unread suffix. Both writes follow
        // the snapshot even when their wall-clock labels do not move forward.
        for seconds in [10, 5] {
            writer.log_activity(&history_activity(seconds)).unwrap();
            writer.log_outcome(&history_outcome(seconds)).unwrap();
        }
        let first = reader
            .history_page(snapshot.watermark, &stamp(0), &stamp(0), 1)
            .unwrap();
        assert_eq!(first.receipts[0].row_id, 2);
        assert_eq!(first.outcomes[0].row_id, 2);
        assert!(first.receipts[0].run_id.is_none());
        assert!(first.more);
        let second = reader
            .history_page(first.watermark, &stamp(0), &stamp(0), 1)
            .unwrap();
        assert_eq!(second.receipts[0].row_id, 3);
        assert_eq!(second.outcomes[0].value.observed_at, stamp(5));
        assert_eq!(second.watermark, second.frontier);
        assert!(!second.more);
        assert!(!second.reset);
    }

    #[test]
    fn history_pages_bound_raw_work_and_advance_past_malformed_rows() {
        let (_dir, writer) = temp_db();
        fill_activity(&writer, 0, 258);
        let mut malformed = history_activity(3);
        malformed.details = Some("missing the decision identity".to_string());
        writer.log_activity(&malformed).unwrap();
        writer.log_activity(&history_activity(4)).unwrap();
        writer
            .conn
            .execute(
                "INSERT INTO decision_outcome (
                    decision_id, path, category, certainty, outcome, observed_at,
                    after_secs, detail
                 ) VALUES ('bad', '/bad', 'GoCache', 'definite', 'regret', ?1, 1, '')",
                ["not-a-timestamp"],
            )
            .unwrap();
        writer.log_outcome(&history_outcome(4)).unwrap();
        writer
            .conn
            .execute(
                "INSERT INTO decision_outcome (
                    decision_id, path, category, certainty, outcome, observed_at,
                    after_secs, detail
                 ) VALUES ('bad', '/bad', 'GoCache', 'definite', 'regret', ?1, -1, '')",
                [stamp(4)],
            )
            .unwrap();
        let reader = SqliteLogger::open_history_reader(writer.path()).unwrap();
        let first = reader
            .history_page(HistoryWatermark::default(), &stamp(0), &stamp(0), u32::MAX)
            .unwrap();
        assert_eq!(first.watermark.activity_id, 256);
        assert_eq!(first.watermark.outcome_id, 3);
        assert!(first.receipts.is_empty());
        assert_eq!(first.outcomes.len(), 1);
        assert_eq!(first.outcomes[0].row_id, 2);
        assert!(first.more);

        let second = reader
            .history_page(first.watermark, &stamp(0), &stamp(0), 2)
            .unwrap();
        assert_eq!(second.watermark.activity_id, 258);
        assert!(second.receipts.is_empty());
        let third = reader
            .history_page(second.watermark, &stamp(0), &stamp(0), 1)
            .unwrap();
        assert_eq!(third.watermark.activity_id, 259);
        assert!(third.receipts.is_empty());
        assert!(third.more);
        let fourth = reader
            .history_page(third.watermark, &stamp(0), &stamp(0), 1)
            .unwrap();
        assert_eq!(fourth.watermark.activity_id, 260);
        assert_eq!(fourth.receipts.len(), 1);
        assert!(!fourth.more);
    }

    #[test]
    fn history_retention_does_not_rewind_the_frontier_but_sequence_reset_is_reported() {
        let (_dir, writer) = temp_db();
        for seconds in [1, 2] {
            writer.log_activity(&history_activity(seconds)).unwrap();
            writer.log_outcome(&history_outcome(seconds)).unwrap();
        }
        let reader = SqliteLogger::open_history_reader(writer.path()).unwrap();
        let before = reader.history_snapshot(&stamp(0), &stamp(0)).unwrap();
        writer
            .conn
            .execute_batch("DELETE FROM activity_log; DELETE FROM decision_outcome;")
            .unwrap();
        let empty = reader
            .history_page(before.watermark, &stamp(0), &stamp(0), 1)
            .unwrap();
        assert_eq!(empty.frontier, before.watermark);
        assert_eq!(empty.watermark, before.watermark);
        assert!(!empty.reset);
        assert!(!empty.more);
        let catchup = reader
            .history_page(HistoryWatermark::default(), &stamp(0), &stamp(0), 1)
            .unwrap();
        assert_eq!(catchup.watermark, before.watermark);
        assert!(!catchup.more);

        writer
            .conn
            .execute(
                "DELETE FROM sqlite_sequence WHERE name IN ('activity_log', 'decision_outcome')",
                [],
            )
            .unwrap();
        let reset = reader
            .history_page(before.watermark, &stamp(0), &stamp(0), 1)
            .unwrap();
        assert!(reset.reset);
        assert_eq!(reset.watermark, before.watermark);
        assert_eq!(reset.frontier, HistoryWatermark::default());
        assert!(reset.receipts.is_empty());
        assert!(reset.outcomes.is_empty());
    }

    #[test]
    fn legacy_history_is_read_without_migration_and_writers_add_provenance() {
        let (_dir, writer) = temp_db();
        writer.log_activity(&history_activity(1)).unwrap();
        writer.log_outcome(&history_outcome(2)).unwrap();
        writer
            .conn
            .execute_batch(
                "ALTER TABLE activity_log DROP COLUMN run_id;
                 ALTER TABLE decision_outcome DROP COLUMN run_id;",
            )
            .unwrap();
        let path = writer.path().to_path_buf();
        drop(writer);

        let reader = SqliteLogger::open_history_reader(&path).unwrap();
        let old = reader.history_snapshot(&stamp(0), &stamp(0)).unwrap();
        assert_eq!(old.receipts.len(), 1);
        assert_eq!(old.outcomes.len(), 1);
        assert!(old.receipts[0].run_id.is_none());
        assert!(old.outcomes[0].run_id.is_none());
        for schema in [
            "PRAGMA table_info(activity_log)",
            "PRAGMA table_info(decision_outcome)",
        ] {
            assert!(!has_column(&reader.conn, schema, "run_id").unwrap());
        }
        assert!(reader.log_activity(&history_activity(3)).is_err());
        drop(reader);

        let migrated = SqliteLogger::open(&path).unwrap();
        migrated
            .log_activity_for_run(&history_activity(3), Some("new-daemon"))
            .unwrap();
        migrated
            .log_outcome_for_run(&history_outcome(4), Some("new-daemon"))
            .unwrap();
        drop(migrated);
        let reopened = SqliteLogger::open(&path).unwrap();
        let after = reopened.history_snapshot(&stamp(0), &stamp(0)).unwrap();
        assert_eq!(after.receipts.len(), 2);
        assert_eq!(after.outcomes.len(), 2);
        assert!(after.receipts[0].run_id.is_none());
        assert!(after.outcomes[0].run_id.is_none());
        assert_eq!(after.receipts[1].run_id.as_deref(), Some("new-daemon"));
        assert_eq!(after.outcomes[1].run_id.as_deref(), Some("new-daemon"));
    }

    #[test]
    fn history_query_failure_retries_the_whole_unpublished_page() {
        let (_dir, writer) = temp_db();
        let reader = SqliteLogger::open_history_reader(writer.path()).unwrap();
        let before = reader.history_snapshot(&stamp(0), &stamp(0)).unwrap();
        writer.log_activity(&history_activity(1)).unwrap();
        writer
            .conn
            .execute_batch("ALTER TABLE decision_outcome RENAME TO temporarily_unavailable;")
            .unwrap();
        assert!(
            reader
                .history_page(before.watermark, &stamp(0), &stamp(0), 8)
                .is_err()
        );
        writer
            .conn
            .execute_batch("ALTER TABLE temporarily_unavailable RENAME TO decision_outcome;")
            .unwrap();
        let retried = reader
            .history_page(before.watermark, &stamp(0), &stamp(0), 8)
            .unwrap();
        assert_eq!(retried.receipts.len(), 1);
        assert_eq!(retried.receipts[0].row_id, 1);
        assert_eq!(retried.watermark.activity_id, 1);
    }

    #[test]
    fn malformed_legacy_category_payload_does_not_stall_history() {
        let (_dir, writer) = temp_db();
        let mut receipt = history_activity(2);
        receipt.details = Some("decision_id=0123456789ab".to_string());
        writer.log_activity(&receipt).unwrap();
        writer
            .conn
            .execute(
                "INSERT INTO decision_log (
                    decision_id, timestamp, path, action, policy_mode, total_score,
                    posterior_abandoned, expected_loss_keep, expected_loss_delete, record
                 ) VALUES (
                    '0123456789ab', ?1, '/data/shared/go-cache', 'delete', 'live',
                    0.9, 0.9, 1.0, 0.1, X'ff'
                 )",
                [stamp(1)],
            )
            .unwrap();
        let reader = SqliteLogger::open_history_reader(writer.path()).unwrap();
        let page = reader
            .history_page(HistoryWatermark::default(), &stamp(0), &stamp(0), 8)
            .unwrap();
        assert_eq!(page.watermark.activity_id, 1);
        assert_eq!(page.receipts.len(), 1);
        assert!(page.receipts[0].value.category.is_none());
        assert!(!page.more);
    }

    #[test]
    fn insert_and_query_activity() {
        let (_dir, logger) = temp_db();
        let row = ActivityRow {
            timestamp: "2026-02-14T16:30:00Z".to_string(),
            event_type: "artifact_delete".to_string(),
            severity: "info".to_string(),
            path: Some("/data/projects/foo/.target_opus".to_string()),
            size_bytes: Some(3_456_789_012),
            score: Some(0.87),
            score_factors: Some(
                r#"{"location":0.85,"name":0.9,"age":0.95,"size":0.8,"structure":0.85}"#
                    .to_string(),
            ),
            pressure_level: Some("orange".to_string()),
            free_pct: Some(8.3),
            duration_ms: Some(145),
            success: 1,
            error_code: None,
            error_message: None,
            details: None,
        };
        logger.log_activity(&row).unwrap();

        let results = logger.recent_activity(10).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].event_type, "artifact_delete");
        assert_eq!(results[0].size_bytes, Some(3_456_789_012));
    }

    #[test]
    fn insert_and_query_pressure() {
        let (_dir, logger) = temp_db();
        let row = PressureRow {
            timestamp: "2026-02-14T16:30:00Z".to_string(),
            mount_point: "/data".to_string(),
            total_bytes: 500_000_000_000,
            free_bytes: 25_000_000_000,
            free_pct: 5.0,
            rate_bytes_per_sec: Some(-50_000_000.0),
            pressure_level: "red".to_string(),
            ewma_rate: Some(-45_000_000.0),
            pid_output: Some(0.85),
        };
        logger.log_pressure(&row).unwrap();

        let results = logger
            .pressure_since("/data", "2026-02-14T00:00:00Z", 10)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].pressure_level, "red");
    }

    #[test]
    fn upsert_and_query_ballast() {
        let (_dir, logger) = temp_db();
        let row = BallastRow {
            file_index: 1,
            path: "/var/lib/sbh/ballast/SBH_BALLAST_FILE_00001.dat".to_string(),
            size_bytes: 1_073_741_824,
            created_at: "2026-02-14T10:00:00Z".to_string(),
            released_at: None,
            replenished_at: None,
            integrity_hash: Some("abc123".to_string()),
        };
        logger.upsert_ballast(&row).unwrap();

        let inv = logger.ballast_inventory().unwrap();
        assert_eq!(inv.len(), 1);
        assert_eq!(inv[0].file_index, 1);
        assert!(inv[0].released_at.is_none());

        // Upsert with updated released_at.
        let updated = BallastRow {
            released_at: Some("2026-02-14T16:00:00Z".to_string()),
            ..row
        };
        logger.upsert_ballast(&updated).unwrap();

        let inv = logger.ballast_inventory().unwrap();
        assert_eq!(inv.len(), 1);
        assert!(inv[0].released_at.is_some());
    }

    #[test]
    fn aggregate_counts() {
        let (_dir, logger) = temp_db();
        for i in 0..5 {
            logger
                .log_activity(&ActivityRow {
                    timestamp: format!("2026-02-14T16:3{i}:00Z"),
                    event_type: "artifact_delete".to_string(),
                    severity: "info".to_string(),
                    path: Some(format!("/data/t{i}")),
                    size_bytes: Some(1_000_000 * i64::from(i + 1)),
                    score: None,
                    score_factors: None,
                    pressure_level: None,
                    free_pct: None,
                    duration_ms: None,
                    success: 1,
                    error_code: None,
                    error_message: None,
                    details: None,
                })
                .unwrap();
        }

        let count = logger
            .count_events_since("artifact_delete", "2026-02-14T00:00:00Z")
            .unwrap();
        assert_eq!(count, 5);

        let freed = logger
            .bytes_freed_since("artifact_delete", "2026-02-14T00:00:00Z")
            .unwrap();
        assert_eq!(freed, 15_000_000); // 1+2+3+4+5 million
    }

    #[test]
    fn rapid_inserts_no_data_loss() {
        let (_dir, logger) = temp_db();
        for i in 0..1000 {
            logger
                .log_activity(&ActivityRow {
                    timestamp: format!("2026-02-14T16:00:{:03}Z", i % 60),
                    event_type: "scan_complete".to_string(),
                    severity: "info".to_string(),
                    path: None,
                    size_bytes: None,
                    score: None,
                    score_factors: None,
                    pressure_level: None,
                    free_pct: None,
                    duration_ms: Some(i),
                    success: 1,
                    error_code: None,
                    error_message: None,
                    details: None,
                })
                .unwrap();
        }
        let count = logger
            .count_events_since("scan_complete", "2026-01-01T00:00:00Z")
            .unwrap();
        assert_eq!(count, 1000);
    }

    #[test]
    fn open_read_only_queries_but_never_writes_or_creates() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("ro.db");
        {
            let logger = SqliteLogger::open(&db_path).unwrap();
            logger
                .conn
                .execute(
                    "INSERT INTO activity_log (timestamp, event_type, severity, details) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params!["2026-09-02T00:00:00Z", "pressure_change", "info", "{}"],
                )
                .unwrap();
        }

        let ro = SqliteLogger::open_read_only(&db_path).unwrap();
        let rows: i64 = ro
            .conn
            .query_row("SELECT COUNT(*) FROM activity_log", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1, "read-only handle must see existing rows");

        let write = ro.conn.execute(
            "INSERT INTO activity_log (timestamp, event_type, severity) VALUES ('t', 'x', 'info')",
            [],
        );
        assert!(
            write.is_err(),
            "read-only handle must refuse writes, got {write:?}"
        );

        // A read-side open must never manufacture a database.
        let missing = dir.path().join("does-not-exist").join("activity.sqlite3");
        assert!(SqliteLogger::open_read_only(&missing).is_err());
        assert!(
            !missing.exists(),
            "read-only open created {}",
            missing.display()
        );
    }

    #[test]
    fn explain_on_a_ledger_without_its_schema_yet_is_not_found() {
        // The daemon's control socket can answer before the logger thread
        // creates the schema: the file exists, decision_log does not.
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("fresh.db");
        rusqlite::Connection::open(&db_path)
            .unwrap()
            .execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE unrelated (x INTEGER);")
            .unwrap();

        let ro = SqliteLogger::open_read_only(&db_path).unwrap();
        assert!(
            ro.decision_by_id("000000000000").unwrap().is_none(),
            "a ledger with no decision_log holds no decisions"
        );

        // Once the schema exists, an unknown id is still not found.
        drop(SqliteLogger::open(&db_path).unwrap());
        let ro = SqliteLogger::open_read_only(&db_path).unwrap();
        assert!(ro.decision_by_id("000000000000").unwrap().is_none());
    }

    #[test]
    fn idempotent_schema_creation() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("idempotent.db");
        // Open twice — should not fail.
        let _ = SqliteLogger::open(&db_path).unwrap();
        let logger = SqliteLogger::open(&db_path).unwrap();
        assert!(logger.is_wal_mode());
    }
}
