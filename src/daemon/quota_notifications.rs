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

const PROBE_INTERVAL: Duration = Duration::from_secs(TMPFS_QUOTA_FRESHNESS_SECS);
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
            if now.saturating_duration_since(*started_at) >= PROBE_INTERVAL && !self.reported_stall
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
            return None;
        }
        if let Some((started_at, sampled_at, worker)) = self.worker.take() {
            let result = worker.join();
            // Quota enumeration samples different users at different times.
            // Joining a slow read cannot renew its earliest counters.
            let observed_now = Instant::now().max(now);
            self.next_probe = Some(observed_now + PROBE_INTERVAL);
            return Some(match result {
                Ok(Ok(report))
                    if observed_now.saturating_duration_since(started_at) >= PROBE_INTERVAL =>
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
        match thread::Builder::new()
            .name("sbh-quota-report".to_owned())
            .spawn(read)
        {
            Ok(worker) => {
                self.worker = Some((now, wall_now, worker));
                self.reported_stall = false;
                Some(TmpfsQuotaState {
                    status: TmpfsQuotaStatus::Pending,
                    sampled_at: Some(wall_now),
                    ..TmpfsQuotaState::default()
                })
            }
            Err(error) => {
                self.next_probe = Some(now + PROBE_INTERVAL);
                Some(self.failed_state(
                    TmpfsQuotaStatus::Unavailable,
                    wall_now,
                    format!("could not start quota observation worker: {error}"),
                    &mut log,
                ))
            }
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
        let _ = quota.poll(
            now,
            chrono::Utc::now(),
            read,
            |event| log.push(event),
            |event, device| {
                notices.push((event.clone(), device));
                NotificationDispatchOutcome::Accepted
            },
        );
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
                now + PROBE_INTERVAL,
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
        let before_next = quota.next_probe.unwrap() - Duration::from_nanos(1);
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
        finish(&mut quota, started + PROBE_INTERVAL, &mut log, &mut notices);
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
