//! One retained publication worker with one coalesced pending snapshot.
//!
//! A native write may never return. Its slot and run lease must remain owned
//! until it does; a timeout reports lost telemetry without spawning another
//! writer that could race or exhaust threads.

use std::io;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// The error payload of a publication that is still in flight past its
/// stall budget. It is not a failed write: the native call may still succeed
/// (bd-mdkk: build I/O on a worker held 10 s+ writes dozens of times an hour).
#[derive(Debug)]
pub struct PublicationStalled;

impl std::fmt::Display for PublicationStalled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("state publication is stalled; retaining the occupied writer")
    }
}

impl std::error::Error for PublicationStalled {}

/// Whether `error` reports a slow in-flight publication rather than a write
/// that failed. Callers log it but must not treat it as lost evidence.
#[must_use]
pub fn is_publication_stall(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::TimedOut
        && error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<PublicationStalled>)
}

struct InFlight {
    sequence: u64,
    started: Instant,
    reported_stall: bool,
}

pub(super) struct LatestWriter<T> {
    requests: Option<SyncSender<(u64, T)>>,
    completions: Receiver<(u64, io::Result<()>)>,
    worker: Option<JoinHandle<()>>,
    pending: Option<(u64, T)>,
    in_flight: Option<InFlight>,
    published: u64,
    stall_after: Duration,
    dispatch_error: Option<io::Error>,
}

impl<T: Send + 'static> LatestWriter<T> {
    pub(super) fn start(
        mut publish: impl FnMut(T) -> io::Result<()> + Send + 'static,
        stall_after: Duration,
    ) -> io::Result<Self> {
        let (requests, incoming) = mpsc::sync_channel::<(u64, T)>(1);
        let (finished, completions) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("sbh-state-writer".to_string())
            .spawn(move || {
                while let Ok((sequence, snapshot)) = incoming.recv() {
                    if finished.send((sequence, publish(snapshot))).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            requests: Some(requests),
            completions,
            worker: Some(worker),
            pending: None,
            in_flight: None,
            published: 0,
            stall_after,
            dispatch_error: None,
        })
    }

    /// Supersede only work that has not started. The active native call keeps
    /// its slot, even after a timeout, until its exact completion is received.
    pub(super) fn submit(&mut self, sequence: u64, snapshot: T) {
        self.pending = Some((sequence, snapshot));
        self.dispatch();
    }

    pub(super) fn published(&self) -> u64 {
        self.published
    }

    /// Observe failures once, preserving an actual OS errno. A stalled or
    /// panicked worker has no ENOSPC authority and cannot acknowledge status.
    pub(super) fn poll(&mut self) -> Option<io::Error> {
        let mut failure = self.dispatch_error.take();
        if let Some(active) = &self.in_flight {
            match self.completions.try_recv() {
                Ok((sequence, result)) => {
                    debug_assert_eq!(active.sequence, sequence);
                    self.in_flight = None;
                    match result {
                        Ok(()) => self.published = sequence,
                        Err(error) => failure = Some(error),
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.in_flight = None;
                    self.pending = None;
                    self.requests = None;
                    failure = Some(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "state publication worker exited before completing its write",
                    ));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(active) = &mut self.in_flight
            && !active.reported_stall
            && active.started.elapsed() >= self.stall_after
        {
            active.reported_stall = true;
            failure = Some(io::Error::new(io::ErrorKind::TimedOut, PublicationStalled));
        }
        self.dispatch();
        failure.or_else(|| self.dispatch_error.take())
    }

    fn dispatch(&mut self) {
        if self.in_flight.is_some() {
            return;
        }
        let Some((sequence, snapshot)) = self.pending.take() else {
            return;
        };
        if self
            .requests
            .as_ref()
            .is_some_and(|sender| sender.try_send((sequence, snapshot)).is_ok())
        {
            self.in_flight = Some(InFlight {
                sequence,
                started: Instant::now(),
                reported_stall: false,
            });
        } else {
            self.dispatch_error = Some(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "state publication worker is unavailable",
            ));
        }
    }

    /// Best-effort shutdown flush. Closing the sender stops an idle worker;
    /// an occupied worker retains its closure (and daemon lease) until the
    /// native operation actually exits. Dropping a JoinHandle never joins it.
    pub(super) fn finish(&mut self, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        let mut succeeded = true;
        loop {
            if let Some(error) = self.poll() {
                eprintln!("[SBH-SELFMON] shutdown state publication failed: {error}");
                succeeded = false;
            }
            if self.in_flight.is_none() && self.pending.is_none() {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                succeeded = false;
                break;
            }
            thread::sleep(remaining.min(Duration::from_millis(5)));
        }
        self.pending = None;
        self.requests = None;
        if let Some(worker) = self.worker.take() {
            while !worker.is_finished() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                thread::sleep(remaining.min(Duration::from_millis(5)));
            }
            succeeded &= worker.join().is_ok();
        }
        succeeded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn until(writer: &mut LatestWriter<u64>, sequence: u64) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while writer.published() < sequence {
            assert!(writer.poll().is_none());
            assert!(Instant::now() < deadline, "writer did not complete");
            thread::yield_now();
        }
    }

    #[test]
    fn blocked_write_coalesces_pending_and_does_not_acknowledge_newer_state() {
        let (entered, observed) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let mut writer = LatestWriter::start(
            move |value| {
                entered.send(value).unwrap();
                if value == 1 {
                    wait.recv().unwrap();
                }
                Ok(())
            },
            Duration::from_secs(30),
        )
        .unwrap();
        writer.submit(1, 1);
        assert_eq!(observed.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        for sequence in 2..=1000 {
            writer.submit(sequence, sequence);
            assert!(writer.poll().is_none());
        }
        assert_eq!(writer.published(), 0);
        assert!(observed.try_recv().is_err());
        assert_eq!(writer.pending, Some((1000, 1000)));
        release.send(()).unwrap();
        until(&mut writer, 1000);
        assert_eq!(observed.recv_timeout(Duration::from_secs(5)).unwrap(), 1000);
        assert!(observed.try_recv().is_err());
        assert!(writer.finish(Duration::from_secs(1)));
    }

    #[test]
    fn stalled_write_reports_once_without_capacity_errno_and_retains_slot() {
        let (entered, observed) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let mut writer = LatestWriter::start(
            move |_| {
                entered.send(()).unwrap();
                wait.recv().unwrap();
                Ok(())
            },
            Duration::ZERO,
        )
        .unwrap();
        writer.submit(1, 1);
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        let error = writer.poll().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(error.raw_os_error(), None);
        assert!(is_publication_stall(&error), "a stall is typed as one");
        assert!(writer.poll().is_none());
        assert!(writer.in_flight.is_some());
        release.send(()).unwrap();
        until(&mut writer, 1);
        assert!(writer.finish(Duration::from_secs(1)));
    }

    #[test]
    fn native_timeout_is_not_mistaken_for_a_stall() {
        // A publish that itself returns ETIMEDOUT failed; only the stall
        // marker means "still in flight".
        let native = io::Error::from(io::ErrorKind::TimedOut);
        assert!(!is_publication_stall(&native));
        let wrapped = io::Error::new(io::ErrorKind::TimedOut, "remote write timed out");
        assert!(!is_publication_stall(&wrapped));
        let stall = io::Error::new(io::ErrorKind::TimedOut, PublicationStalled);
        assert!(is_publication_stall(&stall));
        assert_eq!(
            stall.to_string(),
            "state publication is stalled; retaining the occupied writer"
        );
    }

    #[test]
    fn native_failure_preserves_errno_without_acknowledging_failed_snapshot() {
        let mut writer = LatestWriter::start(
            |_| Err(io::Error::from_raw_os_error(28)),
            Duration::from_secs(30),
        )
        .unwrap();
        writer.submit(1, 1);
        let deadline = Instant::now() + Duration::from_secs(5);
        let error = loop {
            if let Some(error) = writer.poll() {
                break error;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        };
        assert_eq!(error.raw_os_error(), Some(28));
        assert_eq!(writer.published(), 0);
        assert!(writer.poll().is_none());
        assert!(writer.finish(Duration::from_secs(1)));
    }

    #[test]
    fn shutdown_is_bounded_and_keeps_run_lease_until_native_write_exits() {
        use std::sync::Arc;
        let lease = Arc::new(());
        let worker_lease = Arc::clone(&lease);
        let (entered, observed) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let mut writer = LatestWriter::start(
            move |_| {
                // Capture the lease so it lives exactly as long as this writer.
                let _ = &worker_lease;
                entered.send(()).unwrap();
                wait.recv().unwrap();
                Ok(())
            },
            Duration::from_secs(30),
        )
        .unwrap();
        writer.submit(1, 1);
        observed.recv_timeout(Duration::from_secs(5)).unwrap();
        writer.submit(2, 2);
        assert!(!writer.finish(Duration::ZERO));
        drop(writer);
        assert_eq!(Arc::strong_count(&lease), 2);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&lease) > 1 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert!(observed.try_recv().is_err(), "pending work was not started");
    }

    #[test]
    fn panicked_worker_fails_closed_without_replacement() {
        let mut writer = LatestWriter::start(
            |_| -> io::Result<()> { panic!("injected publication panic") },
            Duration::from_secs(30),
        )
        .unwrap();
        writer.submit(1, 1);
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(error) = writer.poll() {
                assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
                break;
            }
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert_eq!(writer.published(), 0);
        writer.submit(2, 2);
        assert_eq!(writer.poll().unwrap().kind(), io::ErrorKind::BrokenPipe);
        assert!(!writer.finish(Duration::from_secs(1)));
    }
}
