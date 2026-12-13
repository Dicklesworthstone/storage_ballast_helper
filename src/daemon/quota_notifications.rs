//! Independent, bounded tmpfs user quota reporting.
//!
//! A slow native quota read must not stall the monitor or acquire recovery
//! authority. One retained worker reports observations to its own notification
//! tracker; it never contributes samples to the pressure controller.

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::notifications::{NotificationDispatchOutcome, NotificationEvent, UserQuotaResource};
use super::pressure_notifications::{PressureNotifications, PressureObservation};
use crate::logger::dual::ActivityEvent;
use crate::platform::quota::{
    TMPFS_QUOTA_FRESHNESS_SECS, TmpfsQuotaReport, TmpfsQuotaState, TmpfsQuotaStatus,
};

const MAX_OBSERVATION_AGE: Duration = Duration::from_secs(TMPFS_QUOTA_FRESHNESS_SECS);
// Reserve half the evidence lifetime for collection and monitor polling. A
// completed report otherwise expires before a completion-based refresh can
// even start, interrupting every sustained quota alarm in state and metrics.
const REFRESH_INTERVAL: Duration = Duration::from_secs(TMPFS_QUOTA_FRESHNESS_SECS / 2);
const STALE_QUOTA: &str = "quota observation exceeded its 30-second freshness window";
type QuotaResult = Result<TmpfsQuotaReport, String>;

#[derive(Default)]
pub(super) struct QuotaNotifications {
    worker: Option<(
        Instant,
        chrono::DateTime<chrono::Utc>,
        JoinHandle<QuotaResult>,
    )>,
    reported_stall: bool,
    next_probe: Option<Instant>,
    completed_sample: Option<(Instant, chrono::DateTime<chrono::Utc>)>,
    pressure: PressureNotifications,
    last_issue: Option<String>,
}

impl QuotaNotifications {
    pub(super) fn rearm_notifications(&mut self) {
        self.pressure.rearm_notifications();
    }

    /// Poll an existing observation, then start at most one bounded-frequency
    /// read. A blocked read retains its slot indefinitely: polling never starts
    /// replacement readers while native work is still in flight.
    /// A state value is returned only on a lifecycle change, never cloned on
    /// every monitor tick. Native collection starts both freshness clocks.
    pub(super) fn poll(
        &mut self,
        now: Instant,
        wall_now: chrono::DateTime<chrono::Utc>,
        read: impl FnOnce() -> Result<TmpfsQuotaReport, String> + Send + 'static,
        mut log: impl FnMut(ActivityEvent),
        mut notify: impl FnMut(&NotificationEvent, Option<u64>) -> NotificationDispatchOutcome,
    ) -> Option<TmpfsQuotaState> {
        if let Some((started_at, sampled_at, worker)) = &self.worker
            && !worker.is_finished()
        {
            if now.saturating_duration_since(*started_at) >= MAX_OBSERVATION_AGE
                && !self.reported_stall
            {
                let sampled_at = *sampled_at;
                self.reported_stall = true;
                return Some(self.failed_state(
                    TmpfsQuotaStatus::Unavailable,
                    sampled_at,
                    STALE_QUOTA.to_owned(),
                    &mut log,
                ));
            }
            if self.completed_sample.is_some() && !self.completed_report_is_fresh(now, wall_now) {
                let sampled_at = *sampled_at;
                self.completed_sample = None;
                return Some(Self::pending_state(sampled_at));
            }
            return None;
        }
        if let Some((started_at, sampled_at, worker)) = self.worker.take() {
            let result = worker.join();
            // Quota enumeration samples different users at different times.
            // Joining a slow read cannot renew its earliest counters.
            let observed_now = Instant::now().max(now);
            // Start-to-start pacing leaves time to refresh a still-current
            // report. A slow result does not add another full interval of
            // blindness; the next poll may retry, with only one reader live.
            self.next_probe = Some((started_at + REFRESH_INTERVAL).max(observed_now));
            self.completed_sample = None;
            return Some(match result {
                Ok(Ok(report))
                    if observed_now.saturating_duration_since(started_at)
                        >= MAX_OBSERVATION_AGE =>
                {
                    self.record_issue(Some(STALE_QUOTA.to_owned()), &mut log);
                    TmpfsQuotaState {
                        status: TmpfsQuotaStatus::Stale,
                        sampled_at: Some(sampled_at),
                        report,
                        observation_issue: Some(STALE_QUOTA.to_owned()),
                    }
                }
                Ok(Ok(report)) => self.completed_report(
                    report,
                    started_at,
                    sampled_at,
                    observed_now,
                    &mut log,
                    &mut notify,
                ),
                Ok(Err(error)) => {
                    self.failed_state(TmpfsQuotaStatus::Unavailable, sampled_at, error, &mut log)
                }
                Err(_) => self.failed_state(
                    TmpfsQuotaStatus::Unavailable,
                    sampled_at,
                    "quota observation worker panicked".to_owned(),
                    &mut log,
                ),
            });
        }

        if self.next_probe.is_some_and(|next| now < next) {
            return None;
        }
        self.start_probe(now, wall_now, read, &mut log)
    }

    fn start_probe(
        &mut self,
        now: Instant,
        wall_now: chrono::DateTime<chrono::Utc>,
        read: impl FnOnce() -> Result<TmpfsQuotaReport, String> + Send + 'static,
        log: &mut impl FnMut(ActivityEvent),
    ) -> Option<TmpfsQuotaState> {
        match thread::Builder::new()
            .name("sbh-quota-report".to_owned())
            .spawn(read)
        {
            Ok(worker) => {
                self.worker = Some((now, wall_now, worker));
                self.reported_stall = false;
                // Leave the existing state document intact during a refresh.
                // Its original timestamp continues to bound its authority;
                // polling publishes Pending if it expires before completion.
                if self.completed_report_is_fresh(now, wall_now) {
                    None
                } else {
                    self.completed_sample = None;
                    Some(Self::pending_state(wall_now))
                }
            }
            Err(error) => {
                self.next_probe = Some(now + REFRESH_INTERVAL);
                Some(self.failed_state(
                    TmpfsQuotaStatus::Unavailable,
                    wall_now,
                    format!("could not start quota observation worker: {error}"),
                    log,
                ))
            }
        }
    }

    fn completed_report_is_fresh(
        &self,
        now: Instant,
        wall_now: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        self.completed_sample
            .is_some_and(|(started_at, sampled_at)| {
                now.checked_duration_since(started_at)
                    .is_some_and(|age| age < MAX_OBSERVATION_AGE)
                    && wall_now
                        .signed_duration_since(sampled_at)
                        .to_std()
                        .is_ok_and(|age| age < MAX_OBSERVATION_AGE)
            })
    }

    fn pending_state(sampled_at: chrono::DateTime<chrono::Utc>) -> TmpfsQuotaState {
        TmpfsQuotaState {
            status: TmpfsQuotaStatus::Pending,
            sampled_at: Some(sampled_at),
            ..TmpfsQuotaState::default()
        }
    }

    fn completed_report(
        &mut self,
        report: TmpfsQuotaReport,
        started_at: Instant,
        sampled_at: chrono::DateTime<chrono::Utc>,
        observed_now: Instant,
        log: &mut impl FnMut(ActivityEvent),
        notify: &mut impl FnMut(&NotificationEvent, Option<u64>) -> NotificationDispatchOutcome,
    ) -> TmpfsQuotaState {
        let observations: Vec<_> = report
            .mounts
            .iter()
            .flat_map(|mount| {
                mount.users.iter().flat_map(move |user| {
                    [UserQuotaResource::Bytes, UserQuotaResource::Inodes]
                        .into_iter()
                        .filter_map(move |resource| {
                            PressureObservation::user_quota(
                                &mount.mount_point,
                                user,
                                resource,
                                started_at,
                                mount.device_id,
                            )
                        })
                })
            })
            .collect();
        let mut issues = report.issues.clone();
        for mount in &report.mounts {
            issues.extend(
                mount
                    .issues
                    .iter()
                    .map(|issue| format!("{}: {issue}", mount.mount_point.display())),
            );
        }
        issues.sort_unstable();
        issues.dedup();
        let status = if issues.is_empty() {
            TmpfsQuotaStatus::Known
        } else {
            TmpfsQuotaStatus::Partial
        };
        self.record_issue((!issues.is_empty()).then(|| issues.join("; ")), log);
        self.pressure
            .observe(&observations, observed_now, log, notify);
        self.completed_sample = Some((started_at, sampled_at));
        TmpfsQuotaState {
            status,
            sampled_at: Some(sampled_at),
            report,
            observation_issue: None,
        }
    }

    fn failed_state(
        &mut self,
        status: TmpfsQuotaStatus,
        sampled_at: chrono::DateTime<chrono::Utc>,
        issue: String,
        log: &mut impl FnMut(ActivityEvent),
    ) -> TmpfsQuotaState {
        self.completed_sample = None;
        self.record_issue(Some(issue.clone()), log);
        TmpfsQuotaState {
            status,
            sampled_at: Some(sampled_at),
            observation_issue: Some(issue),
            ..TmpfsQuotaState::default()
        }
    }

    fn record_issue(&mut self, issue: Option<String>, log: &mut impl FnMut(ActivityEvent)) {
        if issue == self.last_issue {
            return;
        }
        if let Some(issue) = &issue {
            log(ActivityEvent::Warning {
                code: "SBH-2001".to_owned(),
                message: format!("tmpfs user quota observations incomplete: {issue}"),
            });
        }
        self.last_issue = issue;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::quota::{TmpfsQuotaMount, UserQuotaUsage};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };

    fn report(used_bytes: u64) -> TmpfsQuotaReport {
        TmpfsQuotaReport {
            restricted_to_uid: None,
            mounts: vec![TmpfsQuotaMount {
                mount_point: "/dev/shm".into(),
                device_id: Some(7),
                users: vec![UserQuotaUsage {
                    uid: 1000,
                    user: "dev".to_owned(),
                    used_bytes,
                    block_soft_limit_bytes: 0,
                    block_hard_limit_bytes: 1000,
                    used_inodes: 2,
                    inode_soft_limit: 0,
                    inode_hard_limit: 0,
                }],
                issues: Vec::new(),
            }],
            issues: Vec::new(),
        }
    }

    fn poll(
        quota: &mut QuotaNotifications,
        now: Instant,
        read: impl FnOnce() -> Result<TmpfsQuotaReport, String> + Send + 'static,
        log: &mut Vec<ActivityEvent>,
        notices: &mut Vec<(NotificationEvent, Option<u64>)>,
    ) {
        let _ = poll_snapshot(quota, now, chrono::Utc::now(), read, log, notices);
    }

    fn poll_snapshot(
        quota: &mut QuotaNotifications,
        now: Instant,
        wall_now: chrono::DateTime<chrono::Utc>,
        read: impl FnOnce() -> Result<TmpfsQuotaReport, String> + Send + 'static,
        log: &mut Vec<ActivityEvent>,
        notices: &mut Vec<(NotificationEvent, Option<u64>)>,
    ) -> Option<TmpfsQuotaState> {
        quota.poll(
            now,
            wall_now,
            read,
            |event| log.push(event),
            |event, device| {
                notices.push((event.clone(), device));
                NotificationDispatchOutcome::Accepted
            },
        )
    }

    fn finish(
        quota: &mut QuotaNotifications,
        now: Instant,
        log: &mut Vec<ActivityEvent>,
        notices: &mut Vec<(NotificationEvent, Option<u64>)>,
    ) -> TmpfsQuotaState {
        let deadline = Instant::now() + Duration::from_secs(5);
        while quota
            .worker
            .as_ref()
            .is_some_and(|(_, _, worker)| !worker.is_finished())
        {
            assert!(
                Instant::now() < deadline,
                "quota test worker did not finish"
            );
            thread::yield_now();
        }
        let state = quota
            .poll(
                now,
                chrono::Utc::now(),
                || panic!("completion must not start a replacement reader"),
                |event| log.push(event),
                |event, device| {
                    notices.push((event.clone(), device));
                    NotificationDispatchOutcome::Accepted
                },
            )
            .expect("a completed quota probe must publish one lifecycle change");
        assert!(
            quota.worker.is_none(),
            "completion must wait for the next probe interval"
        );
        state
    }

    fn synthetic_clock() -> (Instant, chrono::DateTime<chrono::Utc>) {
        // poll also reads the real monotonic clock after joining. Keep that
        // clock behind the simulated timeline so scheduler delays cannot move
        // the exact refresh boundary asserted by these lifecycle regressions.
        (Instant::now() + Duration::from_mins(1), chrono::Utc::now())
    }

    #[test]
    fn completed_quota_report_stays_visible_while_next_probe_refreshes() {
        let (now, sampled) = synthetic_clock();
        let mut quota = QuotaNotifications::default();
        let mut log = Vec::new();
        let mut notices = Vec::new();
        let initial = poll_snapshot(
            &mut quota,
            now,
            sampled,
            || Ok(report(970)),
            &mut log,
            &mut notices,
        )
        .unwrap();
        assert_eq!(initial.status, TmpfsQuotaStatus::Pending);
        let mut published = finish(
            &mut quota,
            now + Duration::from_secs(1),
            &mut log,
            &mut notices,
        );

        for cycle in 1..=4 {
            let offset = REFRESH_INTERVAL * cycle;
            let refresh_at = now + offset;
            let refresh_wall = sampled + chrono::Duration::from_std(offset).unwrap();
            assert_eq!(quota.next_probe, Some(refresh_at));
            assert!(
                poll_snapshot(
                    &mut quota,
                    refresh_at.checked_sub(Duration::from_nanos(1)).unwrap(),
                    refresh_wall - chrono::Duration::nanoseconds(1),
                    || panic!("refreshes must respect start-to-start pacing"),
                    &mut log,
                    &mut notices,
                )
                .is_none()
            );
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let previous_timestamp = published.sampled_at;
            assert!(
                poll_snapshot(
                    &mut quota,
                    refresh_at,
                    refresh_wall,
                    move || {
                        entered_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                        Ok(report(980))
                    },
                    &mut log,
                    &mut notices,
                )
                .is_none(),
                "starting a refresh must not replace a fresh alarm with empty Pending state"
            );
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                poll_snapshot(
                    &mut quota,
                    refresh_at + Duration::from_millis(500),
                    refresh_wall + chrono::Duration::milliseconds(500),
                    || panic!("the refresh reader already owns its slot"),
                    &mut log,
                    &mut notices,
                )
                .is_none()
            );
            assert!(
                published
                    .fresh_report_at(refresh_wall + chrono::Duration::milliseconds(500))
                    .unwrap()
                    .mounts[0]
                    .pressured()
            );
            assert_eq!(published.sampled_at, previous_timestamp);
            release_tx.send(()).unwrap();
            published = finish(
                &mut quota,
                refresh_at + Duration::from_secs(1),
                &mut log,
                &mut notices,
            );
            assert_eq!(published.status, TmpfsQuotaStatus::Known);
            assert_eq!(published.sampled_at, Some(refresh_wall));
            assert_eq!(published.report.mounts[0].users[0].used_bytes, 980);
        }
        assert_eq!(
            notices.len(),
            1,
            "refreshes must not replay a sustained alarm"
        );
        assert_eq!(log.len(), 1, "refreshes are not pressure transitions");
    }

    #[test]
    fn quota_refresh_expiry_withholds_counters_and_retains_one_blocked_reader() {
        let (now, sampled) = synthetic_clock();
        let mut quota = QuotaNotifications::default();
        let mut log = Vec::new();
        let mut notices = Vec::new();
        let _ = poll_snapshot(
            &mut quota,
            now,
            sampled,
            || Ok(report(970)),
            &mut log,
            &mut notices,
        );
        let published = finish(&mut quota, now, &mut log, &mut notices);
        let refresh_at = now + REFRESH_INTERVAL;
        let refresh_wall = sampled + chrono::Duration::from_std(REFRESH_INTERVAL).unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        assert!(
            poll_snapshot(
                &mut quota,
                refresh_at,
                refresh_wall,
                move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(report(0))
                },
                &mut log,
                &mut notices,
            )
            .is_none()
        );
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let retained_worker = quota.worker.as_ref().unwrap().2.thread().id();
        let before_expiry = MAX_OBSERVATION_AGE
            .checked_sub(Duration::from_nanos(1))
            .unwrap();
        let before_wall = sampled + chrono::Duration::from_std(before_expiry).unwrap();
        assert!(
            poll_snapshot(
                &mut quota,
                now + before_expiry,
                before_wall,
                || panic!("blocked readers retain their slot"),
                &mut log,
                &mut notices,
            )
            .is_none()
        );
        assert!(published.fresh_report_at(before_wall).is_some());

        let expired_wall = sampled + chrono::Duration::from_std(MAX_OBSERVATION_AGE).unwrap();
        let pending = poll_snapshot(
            &mut quota,
            now + MAX_OBSERVATION_AGE,
            expired_wall,
            || panic!("expiry must not start a second reader"),
            &mut log,
            &mut notices,
        )
        .expect("expiry must withdraw the retained current counters");
        assert_eq!(pending.status, TmpfsQuotaStatus::Pending);
        assert_eq!(pending.sampled_at, Some(refresh_wall));
        assert!(pending.report.mounts.is_empty());
        assert!(pending.fresh_report_at(expired_wall).is_none());
        assert!(published.fresh_report_at(expired_wall).is_none());

        let stalled_at = refresh_at + MAX_OBSERVATION_AGE;
        let stalled = poll_snapshot(
            &mut quota,
            stalled_at,
            refresh_wall + chrono::Duration::from_std(MAX_OBSERVATION_AGE).unwrap(),
            || panic!("a stalled native reader cannot be replaced"),
            &mut log,
            &mut notices,
        )
        .unwrap();
        assert_eq!(stalled.status, TmpfsQuotaStatus::Unavailable);
        assert_eq!(stalled.sampled_at, Some(refresh_wall));
        assert_eq!(
            quota.worker.as_ref().unwrap().2.thread().id(),
            retained_worker
        );
        release_tx.send(()).unwrap();
        let late = finish(&mut quota, stalled_at, &mut log, &mut notices);
        assert_eq!(late.status, TmpfsQuotaStatus::Stale);
        assert_eq!(late.sampled_at, Some(refresh_wall));
        assert_eq!(late.report.mounts[0].users[0].used_bytes, 0);
        assert_eq!(
            notices.len(),
            1,
            "an expired healthy result cannot clear an alarm"
        );
        assert_eq!(
            log.len(),
            2,
            "record one alarm and one stalled-read warning"
        );
    }

    #[test]
    fn quota_refresh_failure_retries_from_probe_start_without_replaying_pressure() {
        let (now, sampled) = synthetic_clock();
        let mut quota = QuotaNotifications::default();
        let mut log = Vec::new();
        let mut notices = Vec::new();
        let _ = poll_snapshot(
            &mut quota,
            now,
            sampled,
            || Ok(report(970)),
            &mut log,
            &mut notices,
        );
        finish(
            &mut quota,
            now + Duration::from_secs(1),
            &mut log,
            &mut notices,
        );
        let refresh_at = now + REFRESH_INTERVAL;
        let refresh_wall = sampled + chrono::Duration::from_std(REFRESH_INTERVAL).unwrap();
        assert!(
            poll_snapshot(
                &mut quota,
                refresh_at,
                refresh_wall,
                || Err("quota reader lost access".to_owned()),
                &mut log,
                &mut notices,
            )
            .is_none()
        );
        let failed = finish(
            &mut quota,
            refresh_at + Duration::from_secs(5),
            &mut log,
            &mut notices,
        );
        assert_eq!(failed.status, TmpfsQuotaStatus::Unavailable);
        assert_eq!(failed.sampled_at, Some(refresh_wall));
        assert!(failed.fresh_report_at(refresh_wall).is_none());
        assert_eq!(quota.next_probe, Some(refresh_at + REFRESH_INTERVAL));
        assert!(
            poll_snapshot(
                &mut quota,
                refresh_at + Duration::from_secs(6),
                refresh_wall + chrono::Duration::seconds(6),
                || panic!("failed reads must still respect refresh pacing"),
                &mut log,
                &mut notices,
            )
            .is_none()
        );
        let retry_at = refresh_at + REFRESH_INTERVAL;
        let retry_wall = refresh_wall + chrono::Duration::from_std(REFRESH_INTERVAL).unwrap();
        let pending = poll_snapshot(
            &mut quota,
            retry_at,
            retry_wall,
            || Ok(report(970)),
            &mut log,
            &mut notices,
        )
        .expect("failed evidence cannot be retained while retrying");
        assert_eq!(pending.status, TmpfsQuotaStatus::Pending);
        let recovered = finish(
            &mut quota,
            retry_at + Duration::from_secs(1),
            &mut log,
            &mut notices,
        );
        assert_eq!(recovered.status, TmpfsQuotaStatus::Known);
        assert_eq!(recovered.sampled_at, Some(retry_wall));
        assert!(quota.last_issue.is_none());
        assert_eq!(
            notices.len(),
            1,
            "read recovery is not quota-pressure recovery"
        );
    }

    #[test]
    fn completed_quota_state_preserves_probe_start_partial_coverage_and_error_history() {
        let now = Instant::now();
        let sampled = chrono::DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut quota = QuotaNotifications::default();
        let mut log = Vec::new();
        let mut notices = Vec::new();
        let pending = quota
            .poll(
                now,
                sampled,
                || {
                    let mut value = report(970);
                    value.mounts[0].issues.push("uid 1001 is unreadable".into());
                    Ok(value)
                },
                |event| log.push(event),
                |_, _| panic!("starting a quota read cannot notify"),
            )
            .unwrap();
        assert_eq!(pending.status, TmpfsQuotaStatus::Pending);
        assert_eq!(pending.sampled_at, Some(sampled));
        assert!(pending.fresh_report_at(sampled).is_none());

        let completed = finish(
            &mut quota,
            now + Duration::from_secs(5),
            &mut log,
            &mut notices,
        );
        assert_eq!(completed.status, TmpfsQuotaStatus::Partial);
        assert_eq!(completed.sampled_at, Some(sampled));
        assert_eq!(completed.report.mounts[0].users[0].level(), "red");
        assert_eq!(
            completed.report.mounts[0].issues,
            ["uid 1001 is unreadable"]
        );
        assert!(
            completed
                .fresh_report_at(sampled + chrono::Duration::seconds(5))
                .is_some()
        );
        assert_eq!(
            completed.effective_status_at(sampled + chrono::Duration::seconds(30)),
            TmpfsQuotaStatus::Stale
        );
        assert_eq!(notices.len(), 1);
        assert!(
            quota
                .poll(
                    now + Duration::from_secs(6),
                    sampled + chrono::Duration::seconds(6),
                    || panic!("a completed probe must respect its interval"),
                    |_| panic!("unchanged state must not log"),
                    |_, _| panic!("unchanged state must not notify"),
                )
                .is_none(),
            "monitor ticks must not clone or republish the report"
        );

        quota.next_probe = None;
        let retry_at = sampled + chrono::Duration::seconds(10);
        let _ = quota.poll(
            now + Duration::from_secs(10),
            retry_at,
            || Err("quota read permission denied".into()),
            |event| log.push(event),
            |_, _| panic!("starting a quota read cannot notify"),
        );
        let failed = finish(
            &mut quota,
            now + Duration::from_secs(11),
            &mut log,
            &mut notices,
        );
        assert_eq!(failed.status, TmpfsQuotaStatus::Unavailable);
        assert_eq!(failed.sampled_at, Some(retry_at));
        assert_eq!(
            failed.observation_issue.as_deref(),
            Some("quota read permission denied")
        );
        assert!(failed.fresh_report_at(retry_at).is_none());
        assert_eq!(notices.len(), 1, "a failed read cannot announce recovery");
    }

    #[test]
    fn blocked_and_late_quota_state_never_renews_the_probe_timestamp() {
        let now = Instant::now();
        let sampled = chrono::DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut quota = QuotaNotifications::default();
        let mut log = Vec::new();
        let mut notices = Vec::new();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let pending = quota
            .poll(
                now,
                sampled,
                move || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(report(970))
                },
                |event| log.push(event),
                |_, _| panic!("starting a quota read cannot notify"),
            )
            .unwrap();
        assert_eq!(pending.status, TmpfsQuotaStatus::Pending);
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let blocked = quota
            .poll(
                now + MAX_OBSERVATION_AGE,
                sampled + chrono::Duration::seconds(30),
                || panic!("blocked readers retain their slot"),
                |event| log.push(event),
                |_, _| panic!("blocked readers have no current evidence"),
            )
            .unwrap();
        assert_eq!(blocked.status, TmpfsQuotaStatus::Unavailable);
        assert_eq!(blocked.sampled_at, Some(sampled));
        assert_eq!(blocked.observation_issue.as_deref(), Some(STALE_QUOTA));
        assert!(blocked.report.mounts.is_empty());
        assert!(
            quota
                .poll(
                    now + Duration::from_secs(31),
                    sampled + chrono::Duration::seconds(31),
                    || panic!("blocked readers retain their slot"),
                    |_| panic!("an unchanged stall is reported only once"),
                    |_, _| panic!("blocked readers have no current evidence"),
                )
                .is_none()
        );
        release_tx.send(()).unwrap();
        let late = finish(
            &mut quota,
            now + Duration::from_secs(32),
            &mut log,
            &mut notices,
        );
        assert_eq!(late.status, TmpfsQuotaStatus::Stale);
        assert_eq!(late.sampled_at, Some(sampled));
        assert_eq!(late.report.mounts[0].users[0].used_bytes, 970);
        assert!(
            late.fresh_report_at(sampled + chrono::Duration::seconds(32))
                .is_none()
        );
        assert!(
            notices.is_empty(),
            "expired quota evidence cannot create an alarm"
        );
    }

    #[test]
    fn blocked_quota_reader_retains_one_slot_and_monitor_polling_stays_live() {
        let mut quota = QuotaNotifications::default();
        let mut log = Vec::new();
        let mut notices = Vec::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let read_calls = Arc::clone(&calls);
        let monitor_thread = thread::current().id();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let now = Instant::now();
        poll(
            &mut quota,
            now,
            move || {
                assert_ne!(thread::current().id(), monitor_thread);
                read_calls.fetch_add(1, Ordering::SeqCst);
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(report(970))
            },
            &mut log,
            &mut notices,
        );
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let retained = quota.worker.as_ref().unwrap().2.thread().id();
        for _ in 0..50 {
            poll(
                &mut quota,
                now + Duration::from_secs(300),
                || panic!("blocked reads must retain their worker slot"),
                &mut log,
                &mut notices,
            );
            assert_eq!(quota.worker.as_ref().unwrap().2.thread().id(), retained);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(notices.is_empty());

        let poll_entry = now + Duration::from_secs(300);
        release_tx.send(()).unwrap();
        finish(&mut quota, poll_entry, &mut log, &mut notices);
        assert!(
            notices.is_empty(),
            "an expired read must not raise a new alarm"
        );
        assert_eq!(
            log.iter()
                .filter(|event| matches!(event,
                    ActivityEvent::Warning { message, .. } if message.contains(STALE_QUOTA)
                ))
                .count(),
            1,
            "report a blocked observation once, including when it finally completes"
        );

        let retry = quota.next_probe.unwrap();
        poll(
            &mut quota,
            retry,
            || Ok(report(970)),
            &mut log,
            &mut notices,
        );
        finish(&mut quota, retry, &mut log, &mut notices);
        assert!(quota.last_issue.is_none());
        assert_eq!(notices.len(), 1);
        assert!(matches!(
            &notices[0],
            (NotificationEvent::UserQuotaPressureChanged {
                to, uid: 1000, resource: UserQuotaResource::Bytes,
                used: 970, limit: 1000, ..
            }, Some(7)) if to == "Red"
        ));
        let before_next = quota
            .next_probe
            .unwrap()
            .checked_sub(Duration::from_nanos(1))
            .unwrap();
        poll(
            &mut quota,
            before_next,
            || panic!("finished reads must respect the probe interval"),
            &mut log,
            &mut notices,
        );
        assert!(quota.worker.is_none());
    }

    #[test]
    fn quota_probe_errors_and_unlimited_rows_never_announce_recovery() {
        let mut quota = QuotaNotifications::default();
        let mut log = Vec::new();
        let mut notices = Vec::new();
        poll(
            &mut quota,
            Instant::now(),
            || Ok(report(970)),
            &mut log,
            &mut notices,
        );
        finish(&mut quota, Instant::now(), &mut log, &mut notices);
        assert_eq!(notices.len(), 1);

        // An old healthy report must not clear the existing Red episode,
        // even when the final user in the enumeration was queried recently.
        let started = Instant::now();
        quota.next_probe = None;
        poll(
            &mut quota,
            started,
            || Ok(report(10)),
            &mut log,
            &mut notices,
        );
        finish(
            &mut quota,
            started + MAX_OBSERVATION_AGE,
            &mut log,
            &mut notices,
        );
        assert_eq!(
            log.iter()
                .filter(|event| matches!(event, ActivityEvent::Info { .. }))
                .count(),
            1,
            "the only measured transition is the initial quota alarm"
        );

        for _ in 0..2 {
            quota.next_probe = None;
            poll(
                &mut quota,
                Instant::now(),
                || Err("quota read permission denied".to_owned()),
                &mut log,
                &mut notices,
            );
            finish(&mut quota, Instant::now(), &mut log, &mut notices);
        }
        assert_eq!(
            notices.len(),
            1,
            "unknown reads cannot recover a quota alarm"
        );
        assert_eq!(
            log.iter()
                .filter(|event| matches!(event,
                    ActivityEvent::Warning { message, .. } if message.contains("permission denied")
                ))
                .count(),
            1,
            "unchanged read failures must not flood the log"
        );

        quota.next_probe = None;
        poll(
            &mut quota,
            Instant::now(),
            || {
                let mut unlimited = report(970);
                unlimited.mounts[0].users[0].block_hard_limit_bytes = 0;
                Ok(unlimited)
            },
            &mut log,
            &mut notices,
        );
        finish(&mut quota, Instant::now(), &mut log, &mut notices);
        assert_eq!(
            notices.len(),
            1,
            "a missing finite limit cannot prove recovery"
        );
        assert!(quota.last_issue.is_none());
    }
}
