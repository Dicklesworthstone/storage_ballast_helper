//! Deletion-regret observations must never block pressure monitoring.
//!
//! One retained worker performs native lookups without the detector lock.
//! Results are streamed individually so an earlier valid observation survives
//! a later stalled lookup. A timed-out worker keeps its slot until it exits.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{Receiver, bounded};
use parking_lot::Mutex;

use crate::platform::pal::Platform;
use crate::scanner::regret::{DecisionOutcome, RegretDetector, WatchProbe, WatchResult};

const BATCH_LIMIT: usize = 64;
const OBSERVATION_BUDGET: Duration = Duration::from_secs(30);
const RETRY_INTERVAL: Duration = Duration::from_secs(1);

type Observer = Arc<dyn Fn(WatchProbe) -> WatchResult + Send + Sync>;

#[derive(Debug, Default)]
pub(super) struct RegretWorker {
    pending: Option<Pending>,
    last_attempt: Option<Instant>,
}

#[derive(Debug)]
struct Pending {
    receiver: Receiver<WatchResult>,
    worker: JoinHandle<()>,
    stop: Arc<AtomicBool>,
    started_at: Instant,
    issued: usize,
    received: usize,
}

impl Drop for Pending {
    fn drop(&mut self) {
        // An in-progress native call cannot be interrupted. Stop between
        // watches and detach on shutdown; never join a potentially stuck call.
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl RegretWorker {
    pub(super) fn poll(
        &mut self,
        detector: &Mutex<RegretDetector>,
        platform: Arc<dyn Platform>,
    ) -> Vec<DecisionOutcome> {
        self.poll_with(
            detector,
            Instant::now(),
            Arc::new(move |probe| {
                probe.observe_with_clock(Instant::now, |watch| {
                    watch.observe(|parent| super::parent_in_use(platform.as_ref(), parent))
                })
            }),
        )
    }

    fn poll_with(
        &mut self,
        detector: &Mutex<RegretDetector>,
        now: Instant,
        observe: Observer,
    ) -> Vec<DecisionOutcome> {
        let mut outcomes = Vec::new();
        let mut unavailable = false;
        let mut reap = false;

        if let Some(pending) = self.pending.as_mut() {
            // Check before draining: otherwise a thread that finishes just
            // after the drain could publish a last receipt that we discard.
            let finished = pending.worker.is_finished();
            let results: Vec<_> = pending.receiver.try_iter().take(BATCH_LIMIT).collect();
            pending.received += results.len();
            outcomes.extend(detector.lock().apply_results(results));

            if finished {
                unavailable = pending.received < pending.issued;
                reap = true;
            } else if now.saturating_duration_since(pending.started_at) >= OBSERVATION_BUDGET {
                pending.stop.store(true, Ordering::Relaxed);
                unavailable = pending.received < pending.issued;
            }
        }

        if reap {
            self.pending = None;
            // Pace retries from completion too, including failed workers.
            self.last_attempt = Some(now);
        }

        if self.pending.is_none()
            && self
                .last_attempt
                .is_none_or(|last| now.saturating_duration_since(last) >= RETRY_INTERVAL)
        {
            let probes = detector.lock().probe_batch(BATCH_LIMIT);
            if !probes.is_empty() {
                self.last_attempt = Some(now);
                let issued = probes.len();
                // At most one receipt per probe, so the whole batch fits even
                // when the monitor is delayed. The worker never waits for it.
                let (sender, receiver) = bounded(BATCH_LIMIT);
                let stop = Arc::new(AtomicBool::new(false));
                let worker_stop = Arc::clone(&stop);
                let deadline = now + OBSERVATION_BUDGET;
                match thread::Builder::new()
                    .name("sbh-regret".to_string())
                    .spawn(move || {
                        for probe in probes {
                            if worker_stop.load(Ordering::Relaxed) || Instant::now() >= deadline {
                                break;
                            }
                            let result = observe(probe);
                            if sender.send(result).is_err() {
                                break;
                            }
                        }
                    }) {
                    Ok(worker) => {
                        self.pending = Some(Pending {
                            receiver,
                            worker,
                            stop,
                            started_at: now,
                            issued,
                            received: 0,
                        });
                    }
                    Err(_) => unavailable = true,
                }
            }
        }

        if unavailable {
            // Apply every ready receipt first. Missing observations can expire
            // only as Unknown, never as evidence of a clean deletion.
            let wall = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs());
            outcomes.extend(detector.lock().expire_unobserved(now, wall));
        }
        outcomes
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::scanner::regret::{EntryIdentity, Outcome, Sighting, Watch};
    use crate::scanner::scoring::ArtifactCertainty;

    fn watch(id: &str, at: Instant) -> Watch {
        Watch {
            decision_id: id.to_string(),
            path: PathBuf::from("/watched").join(id),
            identity: EntryIdentity {
                parent_device: 1,
                parent_inode: 2,
                name: id.to_string(),
            },
            category: "rust_target".to_string(),
            certainty: ArtifactCertainty::Definite,
            deleted_at: at,
        }
    }

    fn reap(
        worker: &mut RegretWorker,
        detector: &Mutex<RegretDetector>,
        now: Instant,
        observe: &Observer,
    ) -> Vec<DecisionOutcome> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut outcomes = Vec::new();
        while worker.pending.is_some() {
            outcomes.extend(worker.poll_with(detector, now, Arc::clone(observe)));
            assert!(Instant::now() < deadline, "released observer did not exit");
            thread::yield_now();
        }
        outcomes
    }

    #[test]
    fn stuck_observer_releases_detector_and_keeps_its_only_worker_slot() {
        let at = Instant::now();
        let detector = Mutex::new(RegretDetector::new(Duration::from_secs(60)));
        detector.lock().watch(watch("old", at));
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let (started_tx, started_rx) = bounded(1);
        let (release_tx, release_rx) = bounded(1);
        let observe: Observer = Arc::new(move |probe| {
            worker_calls.fetch_add(1, Ordering::Relaxed);
            let mut clock = [at + Duration::from_secs(1), at + Duration::from_secs(2)].into_iter();
            probe.observe_with_clock(
                || clock.next().unwrap(),
                |_| {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Sighting::Recreated {
                        parent_in_use: true,
                    }
                },
            )
        });
        let mut worker = RegretWorker::default();
        assert!(
            worker
                .poll_with(&detector, at, Arc::clone(&observe))
                .is_empty()
        );
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // Neither config reload nor a newly completed deletion needs to wait
        // for the worker's native observation.
        {
            let mut live = detector.try_lock().expect("observer held detector lock");
            live.set_window(Duration::from_secs(180));
            live.watch(watch("new", at + Duration::from_secs(31)));
        }
        assert!(
            worker
                .poll_with(
                    &detector,
                    at + Duration::from_secs(31),
                    Arc::clone(&observe)
                )
                .is_empty()
        );
        assert!(worker.pending.is_some(), "timeout must retain the worker");
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        let outcomes = worker.poll_with(
            &detector,
            at + Duration::from_secs(61),
            Arc::clone(&observe),
        );
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].decision_id, "old");
        assert_eq!(outcomes[0].outcome, Outcome::Unknown);
        assert_eq!(outcomes[0].after_secs, 61);
        assert_eq!(detector.lock().pending(), 1);
        assert!(
            worker
                .poll_with(
                    &detector,
                    at + Duration::from_secs(62),
                    Arc::clone(&observe)
                )
                .is_empty()
        );
        assert!(worker.pending.is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        release_tx.send(()).unwrap();
        assert!(
            reap(
                &mut worker,
                &detector,
                at + Duration::from_secs(62),
                &observe,
            )
            .is_empty(),
            "an expired registration must reject its late receipt"
        );
        assert_eq!(detector.lock().pending(), 1);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_fully_streamed_batch_does_not_expire_other_watches_before_thread_exit() {
        let at = Instant::now();
        let detector = Mutex::new(RegretDetector::new(Duration::from_secs(60)));
        for id in ["first", "second", "unvisited"] {
            detector.lock().watch(watch(id, at));
        }
        let mut probes = detector.lock().probe_batch(2).into_iter();
        let first = probes.next().unwrap();
        let second = probes.next().unwrap();
        let (sender, receiver) = bounded(BATCH_LIMIT);
        let (first_tx, first_rx) = bounded(1);
        let (advance_tx, advance_rx) = bounded(1);
        let (complete_tx, complete_rx) = bounded(1);
        let (release_tx, release_rx) = bounded(1);
        let handle = thread::spawn(move || {
            let first = first.observe_with_clock(
                || at + Duration::from_secs(59),
                |_| Sighting::Recreated {
                    parent_in_use: true,
                },
            );
            sender.send(first).unwrap();
            first_tx.send(()).unwrap();
            let second = second.observe_with_clock(
                || at + Duration::from_secs(59),
                |_| {
                    advance_rx.recv().unwrap();
                    Sighting::Absent
                },
            );
            sender.send(second).unwrap();
            complete_tx.send(()).unwrap();
            // Simulate preemption after the last receipt but before exit.
            release_rx.recv().unwrap();
        });
        let mut worker = RegretWorker {
            pending: Some(Pending {
                receiver,
                worker: handle,
                stop: Arc::new(AtomicBool::new(false)),
                started_at: at,
                issued: 2,
                received: 0,
            }),
            last_attempt: Some(at),
        };
        let observe: Observer = Arc::new(|_| panic!("must not launch another worker"));
        first_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let first = worker.poll_with(
            &detector,
            at + Duration::from_secs(59),
            Arc::clone(&observe),
        );
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].outcome, Outcome::Regret);
        assert_eq!(worker.pending.as_ref().unwrap().received, 1);

        advance_tx.send(()).unwrap();
        complete_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(
            worker
                .poll_with(
                    &detector,
                    at + Duration::from_secs(61),
                    Arc::clone(&observe)
                )
                .is_empty(),
            "a fully reported batch must not trigger unavailable-observer expiry"
        );
        assert_eq!(worker.pending.as_ref().unwrap().received, 2);
        assert_eq!(detector.lock().pending(), 2);

        release_tx.send(()).unwrap();
        assert!(
            reap(
                &mut worker,
                &detector,
                at + Duration::from_secs(61),
                &observe,
            )
            .is_empty()
        );
        assert_eq!(detector.lock().pending(), 2);
    }

    #[test]
    fn completed_regret_survives_a_later_stalled_lookup_and_delayed_poll() {
        let at = Instant::now();
        let detector = Mutex::new(RegretDetector::new(Duration::from_secs(60)));
        for id in ["observed", "blocked"] {
            detector.lock().watch(watch(id, at));
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = Arc::clone(&calls);
        let (blocked_tx, blocked_rx) = bounded(1);
        let (release_tx, release_rx) = bounded(1);
        let observe: Observer = Arc::new(move |probe| {
            let index = worker_calls.fetch_add(1, Ordering::Relaxed);
            let completed_secs = if index == 0 { 59 } else { 92 };
            let mut clock = [
                at + Duration::from_secs(58),
                at + Duration::from_secs(completed_secs),
            ]
            .into_iter();
            probe.observe_with_clock(
                || clock.next().unwrap(),
                |_| {
                    if index != 0 {
                        blocked_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                    }
                    Sighting::Recreated {
                        parent_in_use: true,
                    }
                },
            )
        });
        let mut worker = RegretWorker::default();
        assert!(
            worker
                .poll_with(&detector, at, Arc::clone(&observe))
                .is_empty()
        );
        // Seeing the second lookup start proves that the first receipt was
        // already sent; the second is still blocked when the monitor polls.
        blocked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let outcomes = worker.poll_with(
            &detector,
            at + Duration::from_secs(91),
            Arc::clone(&observe),
        );
        assert_eq!(
            outcomes
                .iter()
                .map(|outcome| (
                    outcome.decision_id.as_str(),
                    outcome.outcome,
                    outcome.after_secs,
                ))
                .collect::<Vec<_>>(),
            vec![
                ("observed", Outcome::Regret, 59),
                ("blocked", Outcome::Unknown, 91),
            ]
        );
        assert_eq!(detector.lock().pending(), 0);
        assert!(worker.pending.is_some());
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        release_tx.send(()).unwrap();
        assert!(
            reap(
                &mut worker,
                &detector,
                at + Duration::from_secs(92),
                &observe,
            )
            .is_empty()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }
}
