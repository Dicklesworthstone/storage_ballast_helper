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
use crate::platform::quota::TmpfsQuotaReport;

const PROBE_INTERVAL: Duration = Duration::from_secs(30);
const STALE_QUOTA: &str = "quota observation exceeded its 30-second freshness window";
type QuotaResult = Result<TmpfsQuotaReport, String>;

#[derive(Default)]
pub(super) struct QuotaNotifications {
    worker: Option<(Instant, JoinHandle<QuotaResult>)>,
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
    pub(super) fn poll(
        &mut self,
        now: Instant,
        read: impl FnOnce() -> Result<TmpfsQuotaReport, String> + Send + 'static,
        mut log: impl FnMut(ActivityEvent),
        mut notify: impl FnMut(&NotificationEvent, Option<u64>) -> NotificationDispatchOutcome,
    ) {
        if let Some((started_at, worker)) = &self.worker
            && !worker.is_finished()
        {
            if now.saturating_duration_since(*started_at) >= PROBE_INTERVAL
                && self.last_issue.as_deref() != Some(STALE_QUOTA)
            {
                self.record_issue(Some(STALE_QUOTA.to_owned()), &mut log);
            }
            return;
        }
        if let Some((started_at, worker)) = self.worker.take() {
            let result = worker.join();
            // Quota enumeration samples different users at different times.
            // Joining a slow read cannot renew its earliest counters.
            let observed_now = Instant::now().max(now);
            self.next_probe = Some(observed_now + PROBE_INTERVAL);
            match result {
                Ok(Ok(_))
                    if observed_now.saturating_duration_since(started_at) >= PROBE_INTERVAL =>
                {
                    self.record_issue(Some(STALE_QUOTA.to_owned()), &mut log);
                }
                Ok(Ok(report)) => {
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
                    let mut issues = report.issues;
                    for mount in report.mounts {
                        issues.extend(
                            mount
                                .issues
                                .into_iter()
                                .map(|issue| format!("{}: {issue}", mount.mount_point.display())),
                        );
                    }
                    issues.sort_unstable();
                    issues.dedup();
                    self.record_issue((!issues.is_empty()).then(|| issues.join("; ")), &mut log);
                    self.pressure
                        .observe(&observations, observed_now, &mut log, &mut notify);
                }
                Ok(Err(error)) => self.record_issue(Some(error), &mut log),
                Err(_) => self.record_issue(
                    Some("quota observation worker panicked".to_owned()),
                    &mut log,
                ),
            }
        }

        if self.next_probe.is_some_and(|next| now < next) {
            return;
        }
        match thread::Builder::new()
            .name("sbh-quota-report".to_owned())
            .spawn(read)
        {
            Ok(worker) => self.worker = Some((now, worker)),
            Err(error) => {
                self.next_probe = Some(now + PROBE_INTERVAL);
                self.record_issue(
                    Some(format!("could not start quota observation worker: {error}")),
                    &mut log,
                );
            }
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
        quota.poll(
            now,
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
    ) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while quota
            .worker
            .as_ref()
            .is_some_and(|(_, worker)| !worker.is_finished())
        {
            assert!(
                Instant::now() < deadline,
                "quota test worker did not finish"
            );
            thread::yield_now();
        }
        poll(
            quota,
            now,
            || panic!("completion must not start a replacement reader"),
            log,
            notices,
        );
        assert!(
            quota.worker.is_none(),
            "completion must wait for the next probe interval"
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
        let retained = quota.worker.as_ref().unwrap().1.thread().id();
        for _ in 0..50 {
            poll(
                &mut quota,
                now + Duration::from_secs(300),
                || panic!("blocked reads must retain their worker slot"),
                &mut log,
                &mut notices,
            );
            assert_eq!(quota.worker.as_ref().unwrap().1.thread().id(), retained);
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
