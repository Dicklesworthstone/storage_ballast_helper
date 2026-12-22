//! Admission and resolution regressions through the live calibrator API.

use super::*;
use std::time::Duration;

fn calibrator(window: usize) -> ConformalCalibrator {
    ConformalCalibrator::new(ConformalConfig {
        window,
        warmup: window.max(1),
        ..ConformalConfig::default()
    })
}

#[test]
fn frequent_polling_cannot_evict_every_forecast_before_its_horizon() {
    let start = Instant::now();
    let mut c = calibrator(4);
    let mut admitted = 0;
    let mut resolved = 0;
    for second in 0..=6000 {
        let now = start + Duration::from_secs(second);
        resolved += c.observe(now, false).resolved;
        admitted += usize::from(c.enroll(now, 1200.0));
        assert!(c.pending() <= 4);
        assert_eq!(admitted, resolved + c.pending());
    }
    // Evict-on-full resolved nothing in this trace: every pending forecast
    // was replaced within four seconds, far before its 1200-second horizon.
    assert!(resolved >= 16, "no completed horizons: {resolved}");
    assert_eq!(c.resolved_total(), resolved as u64);
    assert_eq!(c.samples(), 4);
    assert_eq!(c.coverage_state(), CoverageState::Calibrated);
    assert_eq!(c.coverage_empirical(), Some(1.0));
}

#[test]
fn a_full_window_preserves_issue_times_and_bounds_until_crossing() {
    let start = Instant::now();
    let mut c = calibrator(4);
    let mut reference = calibrator(4);
    for second in 0..4 {
        assert!(c.enroll(start + Duration::from_secs(second), 100.0));
    }
    let alpha = c.alpha();
    for second in 4..50 {
        let now = start + Duration::from_secs(second);
        assert_eq!(c.observe(now, false), ResolvedBatch::default());
        assert!(
            !c.enroll(now, 1.0),
            "full admission must not replace a forecast"
        );
    }
    assert_eq!(c.alpha(), alpha);
    assert_eq!(c.samples(), 0);
    let batch = c.observe(start + Duration::from_secs(50), true);
    assert_eq!((batch.resolved, batch.covered, batch.missed), (4, 0, 4));
    for second in 0..4 {
        assert_eq!(
            reference.record(100.0, f64::from(50 - second), 100.0),
            Some(false)
        );
    }
    assert_eq!(c.scores, reference.scores);
    assert_eq!(c.alpha(), reference.alpha());
    assert_eq!(c.pending(), 0);
    assert!(c.enroll(start + Duration::from_secs(50), 100.0));
}

#[test]
fn later_short_horizons_resolve_without_waiting_for_the_oldest_forecast() {
    let start = Instant::now();
    let mut c = calibrator(3);
    assert!(c.enroll(start, 300.0));
    assert!(c.enroll(start + Duration::from_secs(1), 10.0));
    assert!(c.enroll(start + Duration::from_secs(2), 200.0));
    assert!(!c.enroll(start + Duration::from_secs(3), 1.0));
    assert_eq!(
        c.observe(start + Duration::from_secs(11), false).resolved,
        1
    );
    assert_eq!(c.pending(), 2);
    assert!(c.enroll(start + Duration::from_secs(11), 1.0));
    assert_eq!(
        c.observe(start + Duration::from_secs(12), false).resolved,
        1
    );
    assert_eq!(
        c.observe(start + Duration::from_secs(300), false).resolved,
        2
    );
    assert_eq!(c.resolved_total(), 4);
    assert_eq!(c.pending(), 0);
}

#[test]
fn duplicate_timestamps_cannot_manufacture_calibration_samples() {
    let start = Instant::now();
    let mut c = calibrator(4);
    assert!(c.enroll(start, 60.0));
    for _ in 0..1000 {
        assert!(!c.enroll(start, 60.0));
    }
    assert_eq!(c.observe(start, true), ResolvedBatch::default());
    assert_eq!(
        c.pending(),
        1,
        "a forecast cannot evaluate its own issuing sample"
    );
    let next = start + Duration::from_secs(60);
    assert_eq!(c.observe(next, false).resolved, 1);
    assert!(c.enroll(next, 60.0));
    assert_eq!(c.observe(next, true), ResolvedBatch::default());
    assert_eq!(c.pending(), 1);
    assert_eq!(c.resolved_total(), 1);
}

#[test]
fn out_of_order_observations_leave_pending_and_resolved_evidence_unchanged() {
    let start = Instant::now();
    let mut c = calibrator(4);
    assert!(c.enroll(start + Duration::from_secs(10), 100.0));
    let alpha = c.alpha();
    assert_eq!(c.observe(start, true), ResolvedBatch::default());
    assert!(!c.enroll(start, 1.0));
    assert_eq!(c.pending(), 1);
    assert_eq!(c.samples(), 0);
    assert_eq!(c.alpha(), alpha);
    assert_eq!(
        c.observe(start + Duration::from_secs(20), false).resolved,
        0
    );
    assert_eq!(c.observe(start + Duration::from_secs(15), true).resolved, 0);
    assert!(!c.enroll(start + Duration::from_secs(15), 1.0));
    assert_eq!(
        c.observe(start + Duration::from_secs(110), false).resolved,
        1
    );
    assert_eq!(c.coverage_empirical(), Some(1.0));
}

#[test]
fn intervention_releases_capacity_without_creating_resolution_evidence() {
    let start = Instant::now();
    let mut c = calibrator(2);
    c.record(100.0, 50.0, 100.0).unwrap();
    assert!(c.enroll(start, 100.0));
    assert!(c.enroll(start + Duration::from_secs(1), 100.0));
    let alpha = c.alpha();
    assert_eq!(c.discard_pending(), 2);
    assert_eq!(c.samples(), 1);
    assert_eq!(c.resolved_total(), 1);
    assert_eq!(c.alpha(), alpha);
    assert!(c.enroll(start + Duration::from_secs(2), 100.0));
    c.reset();
    assert_eq!(c.pending(), 0);
    assert_eq!(c.samples(), 0);
    assert_eq!(c.resolved_total(), 0);
    assert!(
        c.enroll(start, 100.0),
        "reset establishes a fresh clock history"
    );
}

#[test]
fn spaced_admission_does_not_depend_on_how_often_the_mount_is_polled() {
    let start = Instant::now();
    let resolved = [1_u64, 5, 20].map(|poll| {
        let mut c = ConformalCalibrator::new(ConformalConfig::default());
        for tick in 0..=6000 / poll {
            let now = start + Duration::from_secs(tick * poll);
            c.observe(now, false);
            c.enroll_spaced(now, 1200.0);
            assert!(c.pending() <= 11);
        }
        assert_eq!(c.missed_total(), 0);
        c.resolved_total()
    });
    // Four horizons' worth have ended, at up to eleven each.
    assert!(
        resolved.iter().all(|n| (40..=44).contains(n)),
        "{resolved:?}"
    );
}

#[test]
fn one_missed_crossing_cannot_use_up_the_miss_allowance() {
    let start = Instant::now();
    for (coverage_target, overlap) in [(0.75, 33), (0.80, 24), (0.90, 11), (0.95, 5), (0.999, 1)] {
        let mut c = ConformalCalibrator::new(ConformalConfig {
            coverage_target,
            ..ConformalConfig::default()
        });
        for second in 0..3600 {
            c.enroll_spaced(start + Duration::from_secs(second), 3600.0);
        }
        assert_eq!(c.pending(), overlap, "{coverage_target}");
        c.observe(start + Duration::from_secs(3600), true);
        assert_eq!(c.pending(), 0);
        // The first forecast came true to the second. The rest missed.
        assert_eq!(c.missed_total(), overlap as u64 - 1, "{coverage_target}");
        assert!(c.alpha() > 0.0, "{coverage_target}: {}", c.alpha());
    }
}

/// A zero bound means full urgency. Right after a start it must not follow
/// from the misses of one crossing.
#[test]
fn a_crossing_during_the_warmup_leaves_the_point_estimate_and_then_a_bound() {
    let mut c = ConformalCalibrator::new(ConformalConfig::default());
    let mut now = Instant::now();
    for _ in 0..3600 {
        c.enroll_spaced(now, 3600.0);
        now += Duration::from_secs(1);
    }
    c.observe(now, true);
    assert_eq!((c.samples(), c.missed_total()), (11, 10));
    let interval = c.lower_bound(1800.0);
    assert_eq!(interval.coverage_state, CoverageState::Warming);
    assert_eq!(interval.lo_secs, 1800.0);

    // No bound was stated for the next forecasts, so an early crossing
    // misses none and the bound does not move further out of reach.
    for _ in 0..1800 {
        c.enroll_spaced(now, 3600.0);
        now += Duration::from_secs(1);
    }
    let again = c.observe(now, true);
    assert!(again.resolved > 1 && again.missed == 0, "{again:?}");
    assert_eq!(c.coverage_state(), CoverageState::Warming);

    while c.samples() < 2 * c.config().warmup {
        assert!(c.enroll_spaced(now, 60.0));
        now += Duration::from_secs(60);
        c.observe(now, false);
    }
    let interval = c.lower_bound(1800.0);
    assert_eq!(interval.coverage_state, CoverageState::Calibrated);
    assert!(
        interval.lo_secs > 0.0 && interval.lo_secs < 1800.0,
        "{interval:?}"
    );
}

#[test]
fn a_bound_the_samples_support_ends_the_warmup_early() {
    let mut c = ConformalCalibrator::new(ConformalConfig::default());
    for sample in 1..=MIN_SAMPLES {
        assert_eq!(c.coverage_state(), CoverageState::Warming);
        let stated = if sample <= 2 { 100.0 } else { 0.0 };
        c.record(100.0, 80.0, stated);
    }
    assert_eq!(c.missed_total(), 2);
    // Two misses in ten leave a rank only the unseen sample could fill.
    assert_eq!(c.coverage_state(), CoverageState::Warming);
    while c.coverage_state() == CoverageState::Warming {
        c.record(100.0, 80.0, 0.0);
    }
    assert!(c.samples() < c.config().warmup, "{}", c.samples());
    assert!((c.lower_bound(100.0).lo_secs - 80.0).abs() < 1e-9);
}

#[test]
fn spaced_admission_follows_a_shorter_horizon_and_restarts_after_an_intervention() {
    let start = Instant::now();
    let at = |seconds| start + Duration::from_secs(seconds);
    let mut c = ConformalCalibrator::new(ConformalConfig::default());
    assert!(c.enroll_spaced(at(0), 6600.0));
    assert!(
        !c.enroll_spaced(at(30), 6600.0),
        "not a tenth of the horizon"
    );
    assert!(
        c.enroll_spaced(at(30), 110.0),
        "a burst shortens the horizon"
    );
    assert!(!c.enroll_spaced(at(35), 110.0));
    assert_eq!(c.discard_pending(), 2);
    assert!(c.enroll_spaced(at(36), 6600.0));
    assert!(!c.enroll_spaced(at(37), f64::INFINITY));
    assert_eq!(c.pending(), 1);
}

#[test]
fn zero_capacity_and_invalid_forecasts_never_claim_admission() {
    let start = Instant::now();
    let mut disabled = calibrator(0);
    assert!(!disabled.enroll(start, 60.0));
    assert_eq!(disabled.pending(), 0);
    let mut c = calibrator(1);
    for point in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -1.0,
        0.0,
        7201.0,
    ] {
        assert!(!c.enroll(start, point));
    }
    assert!(
        c.enroll(start, 60.0),
        "rejected inputs must not reserve the timestamp"
    );
    assert_eq!(c.pending(), 1);
}
