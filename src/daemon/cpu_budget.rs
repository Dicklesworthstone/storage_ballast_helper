//! Q7: the daemon's CPU budget as one invariant across threads.
//!
//! One token bucket holds CPU-seconds. It refills from wall time at
//! `pct/100` of one core and drains by the process's own CPU time (rusage
//! deltas), so it charges everything the daemon does: scanner passes, the
//! priority pre-scan, maintenance passes, index work and the monitor tick.
//! Only a compression pass is left out ([`SEPARATE_CPU`]): it has a limit of
//! its own and must not hold back cleanup.
//! When the bucket is in deficit the monitor loop stretches its sleep; the
//! scanner starts a discretionary pass only with at least
//! [`PASS_MIN_TOKENS`] in the bucket and may then spend only as much CPU as
//! the bucket holds ([`CpuBudget::pass_cpu_allowance`]), *measured* while the
//! pass runs by [`PassCpuGuard`]. Documented bound: over any window of `w`
//! seconds the daemon's CPU time is at most `pct/100 * w + burst`, plus
//! what the protected operations, the executor and a compression pass cost.
//!
//! # Why the allowance is measured and not modelled
//!
//! Until 0.6.1 the allowance was converted to a *wall-clock* deadline as
//! `available_cpu_secs / scanner.parallelism`, i.e. assuming every walker
//! thread pegs a core for the whole pass. Two things made that catastrophic
//! in practice:
//!
//! * the bucket is clamped to `burst` (5 CPU-seconds by default), so the
//!   converted wall deadline had a hard ceiling of `burst / parallelism` —
//!   **0.6-0.7 s on a 14-16 core host** — that no amount of idling could
//!   raise; and
//! * a directory walk is I/O- and syscall-bound, and the priority pre-scan
//!   that the deadline actually killed is *single-threaded*, so dividing by
//!   the thread count was wrong twice over.
//!
//! The observable result was a daemon that logged
//! `scan complete: 0 entries, 0 candidates, 0.7s (timed out)` on every pass
//! for months while the disk filled. Charging the pass its *real* rusage
//! delta keeps the same documented CPU bound, exactly rather than
//! pessimistically, and lets an I/O-bound walk run to
//! `scanner.scan_time_budget_secs`.
//!
//! Protected operations never wait on the budget: ballast release, the
//! state write, the service-manager heartbeat and signal handling keep
//! their cadence because the per-tick yield is capped below the shortest
//! of those cadences, and Critical pressure disables yielding entirely
//! (disk safety wins). This is a monitor exemption, not unlimited permission
//! for a discretionary scan: a large volume can remain Critical by percentage
//! for days with hundreds of GiB still available (bd-gh0x, bd-51ti). Such passes
//! use the same measured CPU allowance as other levels. Operator and
//! config-reload scans continue to bypass pass admission at the caller.
//!
//! One exception to the bound: where watching alone costs more than the
//! refill, the bucket never fills, and scanning would stop for good
//! (bd-kun0). So under pressure a pass may start [`STARVED_AFTER`] after the
//! last one all the same ([`CpuBudget::starved_pass_allowance`]).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::daemon::policy::ScanAggressiveness;
use crate::monitor::pid::PressureLevel;
#[cfg(target_os = "linux")]
use crate::platform::linux::process::current_thread_id;

/// The budget percent to pace at while the behavior matrix selects `scan`.
///
/// `Aggressive` (disk Yellow..Red with healthy memory) doubles the
/// configured pace, capped at one core: at Orange the priority pre-scan on
/// fmd stopped on the budget ~150 times an hour (2026-09-30) while the
/// matrix asked for "increased scanner budget" and nothing read it.
/// `Light` and `DefiniteOnly` (memory Warn/Critical) halve the configured
/// pace. The scanner also restricts automatic DefiniteOnly discovery to
/// index replay, the shallow artifact pre-scan and catalog probes. A
/// configured 0 disables CPU pacing without disabling that scope limit.
#[must_use]
pub fn paced_pct(configured: u8, scan: ScanAggressiveness) -> u8 {
    match scan {
        _ if configured == 0 => 0,
        ScanAggressiveness::Aggressive => configured.saturating_mul(2).min(100),
        ScanAggressiveness::Light | ScanAggressiveness::DefiniteOnly => (configured / 2).max(1),
        ScanAggressiveness::Normal | ScanAggressiveness::Skip => configured,
    }
}

/// Default CPU-seconds the bucket can hold.
///
/// Short bursts (a pre-scan, an index load) run at full speed; sustained
/// work is paced at the budget rate. Overridable per host with
/// `telemetry.cpu_budget_burst_secs`.
pub const BURST_SECS: f64 = 5.0;

/// Floor for a configured burst. Below a CPU-second the bucket could never
/// satisfy [`PASS_MIN_TOKENS`] and no discretionary pass would ever start.
pub const MIN_BURST_SECS: f64 = PASS_MIN_TOKENS;

/// Ceiling for a configured burst, so a typo cannot hand the scanner an
/// effectively unbounded CPU allowance.
pub const MAX_BURST_SECS: f64 = 600.0;

/// Longest a single monitor tick stretches its sleep for the budget.
///
/// Kept well under the state-write interval (30 s) and the default watchdog
/// heartbeat so the protected operations never miss their cadence.
pub const MAX_TICK_YIELD: Duration = Duration::from_secs(10);

/// Deepest deficit the bucket records. Bounds how long a single very
/// expensive pass can hold the daemon back afterwards.
pub const MAX_DEFICIT_SECS: f64 = 60.0;

/// CPU-seconds a discretionary scan pass needs in the bucket before it may
/// start; below this the scanner waits for the refill instead of running a
/// pass that would be cut short at once.
pub const PASS_MIN_TOKENS: f64 = 1.0;

/// Fraction of the burst the bucket must hold before a discretionary pass
/// starts, so each pass gets a real slice rather than the first CPU-second.
pub const PASS_START_FILL: f64 = 0.95;

/// Longest the bucket may keep a pressured host without a scan pass, counted
/// from the start of the last one.
pub const STARVED_AFTER: Duration = Duration::from_mins(15);

/// Most CPU-seconds such a pass may use. On trj, where this was found, a whole
/// pass takes about 120 and the next one resumes where this one stopped.
pub const STARVED_PASS_SECS: f64 = 60.0;

/// The "budget exceeded" line is logged at most this often.
pub const EXCEEDED_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Minutes the Warning notification looks back on, and so the least spacing of
/// repeats.
pub const WARNING_AFTER_MINUTES: u32 = 5;

const WINDOW: Duration = Duration::from_secs(60);

/// What `sbh status` and `state.json` show about the budget.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CpuBudgetState {
    /// Budget as percent of one core (0 = disabled).
    pub pct: u8,
    /// CPU charged to the budget over the last minute as percent of one core,
    /// so without a compression pass ([`SEPARATE_CPU`]).
    pub used_pct_1m: f64,
    /// CPU-seconds the daemon is over budget right now (0 when within it).
    pub deficit_secs: f64,
}

/// What one observation asks the caller to do.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct BudgetTick {
    /// Log the once-per-minute "cpu budget exceeded" line now.
    pub log_exceeded: bool,
    /// Raise the Warning notification.
    pub sustained_excess: Option<SustainedExcess>,
}

/// Clearly more CPU than the budget over the last minutes.
///
/// The budget plus one full bucket is within the module's bound: a scan that
/// empties the bucket and then waits is no excess, though until v0.9.11 it was
/// reported as one (bd-n9d7). Another [`BURST_SECS`] are left for what a pass
/// uses until its guard looks again and for the executor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SustainedExcess {
    /// Whole minutes looked at, [`WARNING_AFTER_MINUTES`] or a little more.
    pub minutes: u32,
    /// Average over those minutes, as percent of one core.
    pub used_pct: f64,
    /// Average budget over those minutes; the behavior mode can change it.
    pub budget_pct: f64,
}

/// CPU-seconds used and allowed over some wall time.
#[derive(Debug, Clone, Copy, Default)]
struct CpuShare {
    wall: f64,
    used: f64,
    allowed: f64,
}

impl CpuShare {
    fn add(&mut self, other: Self) {
        self.wall += other.wall;
        self.used += other.used;
        self.allowed += other.allowed;
    }

    fn whole_minutes(&self) -> u32 {
        // Half a second of rounding room for sums of ticks.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let minutes = ((self.wall + 0.5) / 60.0) as u32;
        minutes
    }
}

/// The token bucket. One instance per daemon, observed by the monitor loop
/// and read by the scanner.
#[derive(Debug, Clone)]
pub struct CpuBudget {
    pct: u8,
    burst_secs: f64,
    tokens: f64,
    /// Wall time not observed yet, up to the last change of `pct`, and the
    /// CPU-seconds the percentages of that time allow.
    settled: CpuShare,
    last_wall: Instant,
    last_cpu_secs: f64,
    created: Instant,
    samples: VecDeque<(Instant, f64)>,
    last_exceeded_log: Option<Instant>,
    minute_started: Instant,
    /// `None` while the budget is off. CPU used then is no excess, so the
    /// first tick after it only starts the minute.
    minute: Option<CpuShare>,
    /// Minutes no notice has covered yet, at most [`WARNING_AFTER_MINUTES`].
    recent: VecDeque<CpuShare>,
    /// When a scan pass last started; before the first, the daemon's start.
    last_pass_started: Instant,
}

impl CpuBudget {
    /// A full bucket at `pct` percent of one core, calibrated to the
    /// process's current CPU time so earlier startup work is not charged.
    #[must_use]
    pub fn new(pct: u8, now: Instant, cpu_secs: f64) -> Self {
        Self {
            pct: pct.min(100),
            burst_secs: BURST_SECS,
            tokens: BURST_SECS,
            settled: CpuShare::default(),
            last_wall: now,
            last_cpu_secs: cpu_secs,
            created: now,
            samples: VecDeque::new(),
            last_exceeded_log: None,
            minute_started: now,
            minute: Some(CpuShare::default()),
            recent: VecDeque::new(),
            last_pass_started: now,
        }
    }

    /// Budget percent of one core; 0 disables pacing (accounting continues).
    #[must_use]
    pub const fn pct(&self) -> u8 {
        self.pct
    }

    /// Change the budget from `now` on (behavior mode, config reload). The
    /// time before keeps the old one: a tick can take a minute.
    pub fn set_pct(&mut self, pct: u8, now: Instant) {
        self.settle(now);
        self.pct = pct.min(100);
    }

    fn settle(&mut self, now: Instant) {
        let wall = now.saturating_duration_since(self.last_wall).as_secs_f64();
        self.settled.add(CpuShare {
            wall,
            used: 0.0,
            allowed: wall * self.rate(),
        });
        self.last_wall = now;
    }

    /// A bucket at `pct` percent of one core holding `burst` CPU-seconds.
    ///
    /// `burst` is clamped to `[MIN_BURST_SECS, MAX_BURST_SECS]`: a burst
    /// under [`PASS_MIN_TOKENS`] would stop every discretionary pass from
    /// ever starting.
    #[must_use]
    pub fn with_burst_secs(mut self, burst_secs: f64) -> Self {
        self.set_burst_secs(burst_secs);
        self.tokens = self.burst_secs;
        self
    }

    /// Change the burst depth (config reload), keeping the current balance
    /// but never above the new depth.
    pub fn set_burst_secs(&mut self, burst_secs: f64) {
        let burst = if burst_secs.is_finite() {
            burst_secs.clamp(MIN_BURST_SECS, MAX_BURST_SECS)
        } else {
            BURST_SECS
        };
        self.burst_secs = burst;
        self.tokens = self.tokens.min(burst);
    }

    /// CPU-seconds the bucket can hold.
    #[must_use]
    pub const fn burst_secs(&self) -> f64 {
        self.burst_secs
    }

    /// Whether pacing is on (a zero budget only keeps the accounting).
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.pct > 0
    }

    /// Refill rate in CPU-seconds per wall-second.
    #[must_use]
    pub fn rate(&self) -> f64 {
        f64::from(self.pct) / 100.0
    }

    /// CPU-seconds currently over budget (0 while within it).
    #[must_use]
    pub fn deficit_secs(&self) -> f64 {
        (-self.tokens).max(0.0)
    }

    /// CPU-seconds the bucket still holds (0 while in deficit): what a pass
    /// starting now may spend before the budget cuts it short.
    #[must_use]
    pub fn available_secs(&self) -> f64 {
        self.tokens.max(0.0)
    }

    /// What a discretionary scan pass may spend right now, in **CPU**-seconds:
    /// `None` means no limit (budget explicitly disabled). `Some(0.0)` means
    /// wait for the admission floor; otherwise the allowance is the currently
    /// available CPU-seconds. Critical affects urgency, not this resource bound.
    ///
    /// The monitor's [`Self::yield_for`] exemption keeps Critical ballast,
    /// heartbeat and state work responsive while the discretionary scanner
    /// waits. Forced/config-reload callers may still select an unlimited guard.
    /// The pressure argument is retained for source compatibility; a level
    /// transition must not create fresh credit or discard an existing deficit.
    ///
    /// The caller charges the pass its measured rusage delta through
    /// [`PassCpuGuard`] rather than converting this to a wall deadline; see
    /// the module docs for why the conversion was the bug that kept the
    /// scanner to 0.7 s passes.
    #[must_use]
    pub fn pass_cpu_allowance(&self, _level: PressureLevel) -> Option<f64> {
        if !self.enabled() {
            return None;
        }
        // Wait for a nearly full bucket, not merely PASS_MIN_TOKENS: a pass
        // started on one CPU-second spends it on per-pass setup and stops
        // after a handful of entries. Once the fleet's 10% systemd quota
        // was lifted (2026-09-28), fmd ran 98 such passes in 9 minutes,
        // every one cut after ~1 s and 1-80 entries. The average CPU is the
        // same either way; fewer, fuller passes make progress.
        let available = self.available_secs();
        if available < (self.burst_secs * PASS_START_FILL).max(PASS_MIN_TOKENS) {
            return Some(0.0);
        }
        Some(available)
    }

    /// Note that a scan pass of any kind starts.
    pub fn pass_started(&mut self, now: Instant) {
        self.last_pass_started = now;
    }

    /// What a pass may spend that [`Self::pass_cpu_allowance`] keeps waiting,
    /// in CPU-seconds; `None` means go on waiting.
    ///
    /// On trj watching took about 20% of a core, and tight memory had lowered
    /// the budget to 12%: no pass in 78 minutes with the disk at Red
    /// (bd-kun0). The allowance is what the budget earns in
    /// [`STARVED_AFTER`], so a small budget stays small. Do not pace such a
    /// pass by the refill: watching uses that up, and the pass would pause
    /// until its deadline.
    #[must_use]
    pub fn starved_pass_allowance(&self, level: PressureLevel, now: Instant) -> Option<f64> {
        if !self.enabled()
            || level < PressureLevel::Orange
            || now.saturating_duration_since(self.last_pass_started) < STARVED_AFTER
        {
            return None;
        }
        Some((self.rate() * STARVED_AFTER.as_secs_f64()).min(STARVED_PASS_SECS))
    }

    /// Account for the wall time since the last observation and the CPU the
    /// process spent in it. `cpu_secs` is the process's cumulative user +
    /// system time. A smaller value than before is a failed reading (0): the
    /// next good one then brings the CPU time of both.
    pub fn observe(&mut self, now: Instant, cpu_secs: f64) -> BudgetTick {
        self.settle(now);
        let mut share = std::mem::take(&mut self.settled);
        share.used = (cpu_secs - self.last_cpu_secs).max(0.0);
        let used = share.used;
        self.last_cpu_secs = self.last_cpu_secs.max(cpu_secs);

        self.tokens =
            (self.tokens + share.allowed - used).clamp(-MAX_DEFICIT_SECS, self.burst_secs);

        self.samples.push_back((now, used));
        while self
            .samples
            .front()
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) > WINDOW)
        {
            self.samples.pop_front();
        }

        let mut tick = BudgetTick::default();
        if !self.enabled() {
            self.minute = None;
            self.recent.clear();
            return tick;
        }
        if self.tokens < 0.0
            && self
                .last_exceeded_log
                .is_none_or(|at| now.saturating_duration_since(at) >= EXCEEDED_LOG_INTERVAL)
        {
            self.last_exceeded_log = Some(now);
            tick.log_exceeded = true;
        }
        let Some(minute) = &mut self.minute else {
            self.minute = Some(CpuShare::default());
            self.minute_started = now;
            return tick;
        };
        minute.add(share);
        if now.saturating_duration_since(self.minute_started) >= WINDOW {
            self.minute_started = now;
            self.recent.push_back(std::mem::take(minute));
            tick.sustained_excess = self.take_excess();
        }
        tick
    }

    /// The excess of the last [`WARNING_AFTER_MINUTES`], if there is one. The
    /// next one is looked for in the time after it.
    fn take_excess(&mut self) -> Option<SustainedExcess> {
        let mut last = CpuShare::default();
        let mut taken = 0;
        while last.whole_minutes() < WARNING_AFTER_MINUTES {
            // A long tick makes a "minute" longer, so fewer can be enough.
            taken += 1;
            last.add(*self.recent.iter().nth_back(taken - 1)?);
        }
        self.recent.drain(..self.recent.len() - taken);
        if last.used <= last.allowed + self.burst_secs + BURST_SECS {
            return None;
        }
        self.recent.clear();
        Some(SustainedExcess {
            minutes: last.whole_minutes(),
            used_pct: last.used / last.wall * 100.0,
            budget_pct: last.allowed / last.wall * 100.0,
        })
    }

    /// How long discretionary work should wait: the time the bucket needs
    /// to refill out of its deficit, capped at `cap`. Zero while within
    /// budget, when the budget is disabled, and at Critical pressure.
    #[must_use]
    pub fn yield_for(&self, level: PressureLevel, cap: Duration) -> Duration {
        if !self.enabled() || level >= PressureLevel::Critical || self.tokens >= 0.0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64(self.deficit_secs() / self.rate()).min(cap)
    }

    /// CPU charged over the last minute as percent of one core.
    #[must_use]
    pub fn used_pct_1m(&self, now: Instant) -> f64 {
        let used: f64 = self.samples.iter().map(|(_, cpu)| cpu).sum();
        let window = now
            .saturating_duration_since(self.created)
            .min(WINDOW)
            .as_secs_f64();
        if window <= 0.0 {
            return 0.0;
        }
        used / window * 100.0
    }

    /// The budget as `state.json` and `sbh status` show it.
    #[must_use]
    pub fn snapshot(&self, now: Instant) -> CpuBudgetState {
        CpuBudgetState {
            pct: self.pct,
            used_pct_1m: self.used_pct_1m(now),
            deficit_secs: self.deficit_secs(),
        }
    }
}

/// How often [`PassCpuGuard`] re-reads the process's CPU time.
///
/// Reading it costs a `/proc` open (Linux) or a Mach call (macOS), and the
/// scanner asks the guard on every directory entry, so the answer is cached
/// for this long. The overshoot that permits is bounded by the CPU the
/// daemon can burn in one interval, far under the burst.
pub const CPU_SAMPLE_INTERVAL: Duration = Duration::from_millis(250);

/// Charges a single scan pass its **measured** CPU time against the
/// allowance [`CpuBudget::pass_cpu_allowance`] handed out when the pass
/// started.
///
/// The guard latches: once the allowance is spent it keeps reporting
/// exhausted without re-sampling, so the pass unwinds through its nested
/// loops with one verdict rather than flapping.
pub struct PassCpuGuard {
    allowance_secs: Option<f64>,
    baseline_secs: Option<f64>,
    spent_secs: f64,
    last_sample: Instant,
    sample_interval: Duration,
    exhausted: bool,
    sampler: Box<dyn FnMut() -> Option<f64> + Send>,
    rate_sampler: Option<Box<dyn Fn() -> Option<f64> + Send>>,
    earned_secs: f64,
    last_credit_at: Instant,
    paused: bool,
}

impl std::fmt::Debug for PassCpuGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassCpuGuard")
            .field("allowance_secs", &self.allowance_secs)
            .field("spent_secs", &self.spent_secs)
            .field("exhausted", &self.exhausted)
            .finish_non_exhaustive()
    }
}

impl PassCpuGuard {
    /// A guard over `allowance_secs` CPU-seconds (`None` = unlimited),
    /// reading the process's cumulative user+system CPU seconds from
    /// `sampler`. Unavailable or invalid CPU readings do not invent a cost.
    /// Sampling continues at the configured interval, so a transient startup
    /// failure does not disable pacing for the entire pass. The first valid
    /// reading becomes the baseline; CPU before it is unknown, not the process's
    /// lifetime total. If no usable measurements arrive, only the caller's wall
    /// budget bounds the pass, preserving the unsupported-platform fallback.
    pub fn new(
        allowance_secs: Option<f64>,
        now: Instant,
        mut sampler: impl FnMut() -> Option<f64> + Send + 'static,
    ) -> Self {
        let baseline_secs = sampler().filter(|value| value.is_finite() && *value >= 0.0);
        Self {
            allowance_secs,
            baseline_secs,
            spent_secs: 0.0,
            last_sample: now,
            sample_interval: CPU_SAMPLE_INTERVAL,
            exhausted: false,
            sampler: Box::new(sampler),
            rate_sampler: None,
            earned_secs: allowance_secs.unwrap_or(0.0),
            last_credit_at: now,
            paused: false,
        }
    }

    /// Enable cooperative CPU pacing for this pass using a live refill-rate
    /// reader (`Some(cpu_secs_per_wall_sec)` while the budget is active, `None`
    /// if disabled). Instead of hard-aborting the pass once the initial burst
    /// runs out, callers poll [`Self::pace_delay`] to sleep briefly while
    /// wall-time credit refills, keeping total CPU strictly within
    /// `initial_allowance + rate * elapsed <= burst + (pct/100) * elapsed`.
    #[must_use]
    pub fn with_pacing(mut self, rate_sampler: impl Fn() -> Option<f64> + Send + 'static) -> Self {
        self.rate_sampler = Some(Box::new(rate_sampler));
        self
    }

    /// Whether cooperative CPU pacing is active on this guard.
    #[must_use]
    pub fn is_paced(&self) -> bool {
        self.rate_sampler.is_some()
    }

    /// When cooperative pacing is enabled and this pass has spent more CPU
    /// than its initial allowance plus wall-time refill credit, returns how
    /// long to pause before resuming so the daemon stays within its configured
    /// CPU percentage without aborting the scan mid-tree.
    ///
    /// Returns `None` when unpaced, unlimited, disabled, or currently within
    /// earned CPU credit.
    pub fn pace_delay(&mut self, now: Instant) -> Option<Duration> {
        let initial = self.allowance_secs?;
        let rate_sampler = self.rate_sampler.as_ref()?;
        if !self.paused
            && now
                .checked_duration_since(self.last_sample)
                .is_none_or(|elapsed| elapsed < self.sample_interval)
        {
            return None;
        }
        self.last_sample = now;
        let Some(rate) = rate_sampler().filter(|r| r.is_finite() && *r > 0.0) else {
            self.paused = false;
            return None;
        };
        let dt = now
            .checked_duration_since(self.last_credit_at)
            .map_or(0.0, |elapsed| elapsed.as_secs_f64());
        self.last_credit_at = now;
        self.sample();
        let cushion = (initial * 0.25).clamp(0.05, 0.25);
        if dt > 0.0 {
            // Never hoard more unspent headroom than the initial burst
            // allowance, while still permitting earned credit to reach the
            // resume cushion when `initial` is smaller than 0.05 CPU-s.
            let max_credit = self.spent_secs + initial.max(cushion);
            self.earned_secs = dt.mul_add(rate, self.earned_secs).min(max_credit);
        }
        let resume_target = if self.paused {
            self.spent_secs + cushion
        } else {
            self.spent_secs
        };
        if self.earned_secs >= resume_target {
            self.paused = false;
            return None;
        }
        self.paused = true;
        let deficit = (self.spent_secs + cushion - self.earned_secs).max(0.0);
        let wait_secs = (deficit / rate).clamp(0.05, 5.0);
        Some(Duration::from_secs_f64(wait_secs))
    }

    /// An inert guard: no allowance, nothing to sample. Used for operator
    /// and config-reload scans, which bypass the budget by contract.
    #[must_use]
    pub fn unlimited(now: Instant) -> Self {
        Self::new(None, now, || None)
    }

    /// Override the sampling interval (tests drive the clock directly).
    #[must_use]
    pub const fn with_sample_interval(mut self, interval: Duration) -> Self {
        self.sample_interval = interval;
        self
    }

    /// CPU-seconds this pass may spend in total, if it is limited at all.
    #[must_use]
    pub const fn allowance_secs(&self) -> Option<f64> {
        self.allowance_secs
    }

    /// Greatest valid CPU delta observed for this pass. A missing initial
    /// baseline leaves the unmeasured prefix out, so this can be a lower bound.
    #[must_use]
    pub const fn spent_secs(&self) -> f64 {
        self.spent_secs
    }

    /// Whether the pass has spent its CPU allowance, re-sampling at most
    /// once per [`CPU_SAMPLE_INTERVAL`].
    pub fn exhausted(&mut self, now: Instant) -> bool {
        if self.exhausted {
            return true;
        }
        let Some(allowance) = self.allowance_secs else {
            return false;
        };
        // A failed baseline must not make the guard permanently inert. Retry
        // at the same bounded cadence used after successful observations.
        // A regressing caller clock never renews the sampling allowance.
        if now
            .checked_duration_since(self.last_sample)
            .is_none_or(|elapsed| elapsed < self.sample_interval)
        {
            return false;
        }
        self.last_sample = now;
        self.sample();
        self.exhausted = self.spent_secs >= allowance;
        self.exhausted
    }

    /// Recover a missing baseline, then keep the largest observed delta.
    /// A later failed, malformed or regressing sample cannot erase CPU already
    /// charged. Retaining the original baseline also counts a temporary read
    /// gap when the cumulative process counter becomes available again.
    fn sample(&mut self) {
        let Some(current) = (self.sampler)().filter(|value| value.is_finite() && *value >= 0.0)
        else {
            return;
        };
        let baseline = *self.baseline_secs.get_or_insert(current);
        self.spent_secs = self.spent_secs.max((current - baseline).max(0.0));
    }

    /// Final accounting, ignoring the sampling interval. Call once when the
    /// pass ends. A failed final read preserves the greatest observed cost;
    /// this cannot reconstruct CPU spent before the first usable baseline.
    pub fn finish(&mut self) -> f64 {
        self.sample();
        self.spent_secs
    }
}

/// CPU time the budget leaves out, because the work has limits of its own.
///
/// That is the compression pass: one thread that starts no file after
/// `compress.policy.timeout_secs` and gives the last one a bounded allowance,
/// and the threads that read memory maps for it ([`SeparateCpu::for_helper`]).
/// It waits for those, so together they keep one core busy at most. The threads
/// that read one process's environment for it stay charged: they use far less
/// than the 10 ms the kernel counts in.
///
/// Charged to the budget, one pass kept cleanup from scanning for about seven
/// minutes with the disk at Critical, and a scan running beside it would have
/// been stopped for CPU it never used (bd-bbsg).
pub static SEPARATE_CPU: SeparateCpu = SeparateCpu::new();

/// See [`SEPARATE_CPU`], the one instance outside the tests.
#[derive(Debug)]
pub struct SeparateCpu {
    state: Mutex<SeparateState>,
}

#[derive(Debug)]
struct SeparateState {
    ended_micros: u64,
    running: Vec<SeparateRun>,
}

#[derive(Debug)]
struct SeparateRun {
    thread: i32,
    from_micros: u64,
    seen_micros: u64,
}

impl SeparateRun {
    /// What the thread has used since it registered. When it cannot be read,
    /// the last reading stands, so the sum never falls.
    fn used_micros(&mut self) -> u64 {
        if let Some(now) = thread_cpu_micros(self.thread) {
            self.seen_micros = self.seen_micros.max(now);
        }
        self.seen_micros - self.from_micros
    }
}

impl SeparateCpu {
    const fn new() -> Self {
        Self {
            state: Mutex::new(SeparateState {
                ended_micros: 0,
                running: Vec::new(),
            }),
        }
    }

    /// Leave out what the calling thread uses until the returned value drops.
    /// A thread whose CPU time cannot be read stays charged to the budget.
    pub fn enter(&self) -> SeparateThread<'_> {
        let thread = current_thread_id();
        if let Some(from_micros) = thread_cpu_micros(thread) {
            self.state.lock().running.push(SeparateRun {
                thread,
                from_micros,
                seen_micros: from_micros,
            });
        }
        SeparateThread {
            owner: self,
            thread,
        }
    }

    /// Microseconds left out so far. Ask this before the process's own CPU
    /// time, which then includes all of it.
    pub fn micros(&self) -> u64 {
        let mut state = self.state.lock();
        let running: u64 = state.running.iter_mut().map(SeparateRun::used_micros).sum();
        state.ended_micros + running
    }

    /// [`Self::micros`] in seconds.
    #[allow(clippy::cast_precision_loss)]
    pub fn secs(&self) -> f64 {
        self.micros() as f64 / 1_000_000.0
    }

    /// For a thread the caller is about to start for its own work: call the
    /// result on that thread, and its time is left out if the caller's is.
    pub fn for_helper<'a>(&'a self) -> impl FnOnce() -> Option<SeparateThread<'a>> + Send {
        let covered = self.covers_this_thread();
        move || covered.then(|| self.enter())
    }

    /// Whether what the calling thread uses is left out.
    pub fn covers_this_thread(&self) -> bool {
        let thread = current_thread_id();
        let state = self.state.lock();
        state.running.iter().any(|run| run.thread == thread)
    }
}

/// Ends the separate account of a thread. Drop it on that thread: once a
/// thread is gone, the time since the last reading is charged to the budget.
#[derive(Debug)]
pub struct SeparateThread<'a> {
    owner: &'a SeparateCpu,
    thread: i32,
}

impl Drop for SeparateThread<'_> {
    fn drop(&mut self) {
        let mut state = self.owner.state.lock();
        let found = state
            .running
            .iter()
            .position(|run| run.thread == self.thread);
        if let Some(index) = found {
            let used = state.running.swap_remove(index).used_micros();
            state.ended_micros += used;
        }
    }
}

#[cfg(target_os = "linux")]
fn thread_cpu_micros(thread: i32) -> Option<u64> {
    crate::platform::linux::process::thread_cpu_micros(thread).ok()
}

#[cfg(not(target_os = "linux"))]
const fn current_thread_id() -> i32 {
    0
}

/// The daemon compresses on btrfs only, so elsewhere nothing registers.
#[cfg(not(target_os = "linux"))]
const fn thread_cpu_micros(_thread: i32) -> Option<u64> {
    None
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    fn budget(pct: u8) -> (CpuBudget, Instant) {
        let now = Instant::now();
        (CpuBudget::new(pct, now, 100.0), now)
    }

    /// Keeps the calling thread busy for this much CPU time of its own.
    #[cfg(target_os = "linux")]
    pub(in crate::daemon) fn burn(micros: u64) {
        let thread = current_thread_id();
        let end = thread_cpu_micros(thread).unwrap() + micros;
        while thread_cpu_micros(thread).unwrap() < end {
            std::hint::black_box((0_u32..100_000).fold(0, u32::wrapping_add));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_registered_threads_cpu_is_left_out_and_it_stays_out_after_the_end() {
        const BURNT: u64 = 100_000;
        let separate = &SeparateCpu::new();
        let (tell, heard) = std::sync::mpsc::channel();
        let (go_on, wait) = std::sync::mpsc::channel::<()>();
        // `move`: a failed check drops `go_on`, which ends the thread's wait.
        std::thread::scope(move |scope| {
            scope.spawn(move || {
                burn(BURNT);
                let account = separate.enter();
                assert!(separate.covers_this_thread());
                tell.send(separate.micros()).unwrap();
                burn(BURNT);
                tell.send(separate.micros()).unwrap();
                wait.recv().unwrap();
                drop(account);
                assert!(!separate.covers_this_thread());
                tell.send(separate.micros()).unwrap();
                burn(BURNT);
            });
            assert!(heard.recv().unwrap() < BURNT, "time before the start");
            assert!(heard.recv().unwrap() >= BURNT);
            let running = separate.micros();
            assert!(running >= BURNT, "read from another thread");
            go_on.send(()).unwrap();
            let ended = heard.recv().unwrap();
            assert!(ended >= running);
            scope.spawn(|| burn(BURNT)).join().unwrap();
            assert_eq!(separate.micros(), ended, "a thread that never registered");
        });
        assert!(separate.micros() < 2 * BURNT, "time after the end");
    }

    #[test]
    fn a_thread_that_cannot_be_read_keeps_its_last_reading() {
        let mut run = SeparateRun {
            thread: -1,
            from_micros: 10,
            seen_micros: 40,
        };
        assert_eq!(run.used_micros(), 30);
    }

    fn secs(s: f64) -> Duration {
        Duration::from_secs_f64(s)
    }

    #[test]
    fn behavior_mode_scales_the_configured_pace() {
        use ScanAggressiveness::{Aggressive, DefiniteOnly, Light, Normal, Skip};
        assert_eq!(paced_pct(25, Normal), 25);
        assert_eq!(paced_pct(25, Skip), 25);
        assert_eq!(paced_pct(25, Aggressive), 50);
        assert_eq!(paced_pct(80, Aggressive), 100);
        assert_eq!(paced_pct(25, Light), 12);
        assert_eq!(paced_pct(25, DefiniteOnly), 12);
        assert_eq!(paced_pct(1, Light), 1, "halving never disables pacing");
        for scan in [Normal, Skip, Aggressive, Light, DefiniteOnly] {
            assert_eq!(paced_pct(0, scan), 0, "a disabled budget stays disabled");
        }
    }

    #[test]
    fn refills_from_wall_time_and_drains_by_cpu_deltas() {
        let (mut b, t0) = budget(25);
        // 5 s burst, 4 s of wall refill 1 s, 2 s of CPU used: 5 + 1 - 2 = 4.
        b.observe(t0 + secs(4.0), 102.0);
        assert!((b.tokens - 4.0).abs() < 1e-9, "{}", b.tokens);
        assert_eq!(b.deficit_secs(), 0.0);
        // The bucket never holds more than the burst.
        b.observe(t0 + secs(100.0), 102.0);
        assert!((b.tokens - BURST_SECS).abs() < 1e-9);
        // A 20 s CPU burn over 4 s of wall: 5 + 1 - 20 = -14 deficit.
        b.observe(t0 + secs(104.0), 122.0);
        assert!(
            (b.deficit_secs() - 14.0).abs() < 1e-9,
            "{}",
            b.deficit_secs()
        );
        // The deficit is bounded.
        b.observe(t0 + secs(105.0), 400.0);
        assert!((b.deficit_secs() - MAX_DEFICIT_SECS).abs() < 1e-9);
    }

    #[test]
    fn yield_is_the_refill_time_capped_and_zero_within_budget() {
        let (mut b, t0) = budget(25);
        assert_eq!(
            b.yield_for(PressureLevel::Green, MAX_TICK_YIELD),
            Duration::ZERO
        );
        b.observe(t0 + secs(1.0), 110.0); // 5 + 0.25 - 10 = -4.75
        let want = 4.75 / 0.25;
        let got = b.yield_for(PressureLevel::Orange, secs(60.0)).as_secs_f64();
        assert!((got - want).abs() < 1e-6, "{got} vs {want}");
        assert_eq!(
            b.yield_for(PressureLevel::Orange, MAX_TICK_YIELD),
            MAX_TICK_YIELD
        );
    }

    #[test]
    fn pass_cpu_allowance_is_the_bucket_balance_not_a_wall_deadline() {
        let (mut b, t0) = budget(25);
        // A full bucket is 5 CPU-seconds, whatever the walker's thread count.
        let full = b.pass_cpu_allowance(PressureLevel::Green).unwrap();
        assert!((full - BURST_SECS).abs() < 1e-9, "{full}");
        // Nearly empty: the pass must not start until a CPU-second is back.
        b.observe(t0 + secs(1.0), 104.5); // 5 + 0.25 - 4.5 = 0.75
        assert!(b.available_secs() < PASS_MIN_TOKENS);
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Orange), Some(0.0));
        b.observe(t0 + secs(3.0), 104.5); // +0.5 refill -> 1.25
        // A CPU-second is not enough any more: the pass waits for a nearly
        // full bucket so it does not spend its slice on setup alone.
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Orange), Some(0.0));
        b.observe(t0 + secs(17.0), 104.5); // +3.5 refill -> 4.75 = 95% of 5
        let refilled = b.pass_cpu_allowance(PressureLevel::Orange).unwrap();
        assert!((refilled - 4.75).abs() < 1e-9, "{refilled}");
        // A Critical pass has the same funded slice, not an unlimited bypass.
        assert_eq!(
            b.pass_cpu_allowance(PressureLevel::Critical),
            Some(refilled)
        );
        let (off, _) = budget(0);
        assert_eq!(off.pass_cpu_allowance(PressureLevel::Green), None);
    }

    /// The regression this whole change exists for: the old allowance was
    /// `available_cpu_secs / parallelism` **as wall time**, and because the
    /// bucket is clamped to the burst that gave a hard ceiling of
    /// `burst / parallelism` seconds — 0.625 s on a 16-core host at the
    /// default `parallelism = cores / 2`. A pass can now spend the whole
    /// bucket regardless of how many walker threads there are.
    #[test]
    fn allowance_no_longer_shrinks_with_the_thread_count() {
        let (b, _) = budget(25);
        let allowance = b.pass_cpu_allowance(PressureLevel::Orange).unwrap();
        // The value the fleet observed as a 0.7 s wall deadline.
        let legacy_wall_ceiling = BURST_SECS / 8.0;
        assert!(
            legacy_wall_ceiling < 1.0,
            "the legacy conversion really did produce a sub-second budget: {legacy_wall_ceiling}"
        );
        assert!(
            allowance >= PASS_MIN_TOKENS,
            "a full bucket must fund a real pass, got {allowance}"
        );
        assert!((allowance - BURST_SECS).abs() < 1e-9, "{allowance}");
    }

    #[test]
    fn burst_is_configurable_and_clamped() {
        let now = Instant::now();
        let wide = CpuBudget::new(25, now, 0.0).with_burst_secs(120.0);
        assert!((wide.burst_secs() - 120.0).abs() < 1e-9);
        assert!(
            (wide.pass_cpu_allowance(PressureLevel::Green).unwrap() - 120.0).abs() < 1e-9,
            "a wider bucket funds a longer pass"
        );
        // Below PASS_MIN_TOKENS no pass could ever start, so it is clamped up.
        let tiny = CpuBudget::new(25, now, 0.0).with_burst_secs(0.05);
        assert!((tiny.burst_secs() - MIN_BURST_SECS).abs() < 1e-9);
        let huge = CpuBudget::new(25, now, 0.0).with_burst_secs(1.0e9);
        assert!((huge.burst_secs() - MAX_BURST_SECS).abs() < 1e-9);
        let nan = CpuBudget::new(25, now, 0.0).with_burst_secs(f64::NAN);
        assert!((nan.burst_secs() - BURST_SECS).abs() < 1e-9);
        // A reload that narrows the bucket also caps the balance.
        let mut narrowed = wide;
        narrowed.set_burst_secs(2.0);
        assert!(narrowed.available_secs() <= 2.0 + 1e-9);
    }

    #[test]
    fn pass_guard_charges_measured_cpu_and_latches() {
        let t0 = Instant::now();
        let cpu = std::sync::Arc::new(std::sync::Mutex::new(10.0_f64));
        let handle = std::sync::Arc::clone(&cpu);
        let mut guard = PassCpuGuard::new(Some(2.0), t0, move || Some(*handle.lock().unwrap()))
            .with_sample_interval(Duration::from_millis(100));
        // Within the sample interval the guard does not even look.
        *cpu.lock().unwrap() = 99.0;
        assert!(!guard.exhausted(t0 + Duration::from_millis(50)));
        // Half the allowance spent: keep going.
        *cpu.lock().unwrap() = 11.0;
        assert!(!guard.exhausted(t0 + Duration::from_millis(200)));
        assert!((guard.spent_secs() - 1.0).abs() < 1e-9);
        // Over the allowance: exhausted, and it stays exhausted even if the
        // sampler goes backwards.
        *cpu.lock().unwrap() = 12.5;
        assert!(guard.exhausted(t0 + Duration::from_millis(400)));
        *cpu.lock().unwrap() = 10.0;
        assert!(guard.exhausted(t0 + Duration::from_millis(4000)));
    }

    /// An I/O-bound walk burns almost no CPU, so the guard must let it run.
    /// This is exactly the fleet case: enumerating a 100 GB `/data/projects`
    /// is syscall- and disk-bound, and the old model charged it as though
    /// every walker thread pegged a core.
    #[test]
    fn pass_guard_lets_an_io_bound_pass_run_long() {
        let t0 = Instant::now();
        let cpu = std::sync::Arc::new(std::sync::Mutex::new(0.0_f64));
        let handle = std::sync::Arc::clone(&cpu);
        let mut guard = PassCpuGuard::new(Some(5.0), t0, move || Some(*handle.lock().unwrap()))
            .with_sample_interval(Duration::from_millis(100));
        // 120 seconds of wall time at 2% of a core.
        for tick in 1_u64..=120 {
            #[allow(clippy::cast_precision_loss)]
            let cpu_secs = tick as f64 * 0.02;
            *cpu.lock().unwrap() = cpu_secs;
            assert!(
                !guard.exhausted(t0 + Duration::from_secs(tick)),
                "an I/O-bound pass must not be cut at t={tick}s"
            );
        }
        assert!(guard.finish() < 5.0);
    }

    #[test]
    fn pass_guard_is_inert_without_an_allowance_or_a_sampler() {
        let t0 = Instant::now();
        let mut unlimited = PassCpuGuard::unlimited(t0);
        assert!(!unlimited.exhausted(t0 + Duration::from_secs(3600)));
        assert_eq!(unlimited.allowance_secs(), None);
        // A platform that cannot report CPU time must not stop the pass.
        let mut blind = PassCpuGuard::new(Some(0.001), t0, || None)
            .with_sample_interval(Duration::from_millis(1));
        assert!(!blind.exhausted(t0 + Duration::from_secs(60)));
    }

    #[test]
    fn critical_pressure_and_a_disabled_budget_never_yield() {
        let (mut b, t0) = budget(25);
        b.observe(t0 + secs(1.0), 150.0);
        assert!(b.deficit_secs() > 0.0);
        assert_eq!(
            b.yield_for(PressureLevel::Critical, MAX_TICK_YIELD),
            Duration::ZERO
        );
        assert_ne!(
            b.yield_for(PressureLevel::Red, MAX_TICK_YIELD),
            Duration::ZERO
        );

        let (mut off, t0) = budget(0);
        let tick = off.observe(t0 + secs(1.0), 150.0);
        assert_eq!(
            off.yield_for(PressureLevel::Green, MAX_TICK_YIELD),
            Duration::ZERO
        );
        assert!(!tick.log_exceeded);
        assert!(!off.enabled());
    }

    #[test]
    fn critical_pass_is_finite_while_its_monitor_never_yields() {
        let (b, t0) = budget(25);
        let allowance = b.pass_cpu_allowance(PressureLevel::Critical);
        assert_eq!(allowance, Some(BURST_SECS));
        let cpu = std::sync::Arc::new(std::sync::Mutex::new(100.0));
        let sample = std::sync::Arc::clone(&cpu);
        let mut guard = PassCpuGuard::new(allowance, t0, move || Some(*sample.lock().unwrap()))
            .with_sample_interval(Duration::ZERO);
        *cpu.lock().unwrap() = 100.0 + BURST_SECS - 0.25;
        assert!(!guard.exhausted(t0));
        *cpu.lock().unwrap() = 100.0 + BURST_SECS;
        assert!(guard.exhausted(t0));
        assert_eq!(
            b.yield_for(PressureLevel::Critical, MAX_TICK_YIELD),
            Duration::ZERO
        );
    }

    #[test]
    fn critical_deficit_blocks_only_scan_admission_and_recovers_at_the_fill_floor() {
        let (mut b, t0) = budget(25);
        b.observe(t0 + secs(1.0), 106.0); // 5 + .25 - 6 = -.75.
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(0.0));
        assert_eq!(
            b.yield_for(PressureLevel::Critical, MAX_TICK_YIELD),
            Duration::ZERO
        );
        // At 22 seconds the balance is 4.5, still below the 4.75 start floor.
        b.observe(t0 + secs(22.0), 106.0);
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(0.0));
        b.observe(t0 + secs(23.0), 106.0);
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(4.75));
    }

    #[test]
    fn pressure_escalation_and_flapping_do_not_mint_scan_credit() {
        let (mut b, t0) = budget(25);
        b.observe(t0 + secs(1.0), 108.0);
        let before = b.snapshot(t0 + secs(1.0));
        for _ in 0..100 {
            for level in [
                PressureLevel::Green,
                PressureLevel::Critical,
                PressureLevel::Red,
            ] {
                assert_eq!(b.pass_cpu_allowance(level), Some(0.0));
            }
        }
        assert_eq!(b.snapshot(t0 + secs(1.0)), before);
        b.set_pct(50, t0 + secs(1.0));
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(0.0));
        assert_eq!(b.deficit_secs(), before.deficit_secs);
    }

    #[test]
    fn explicit_budget_disable_and_operator_guard_keep_their_bypass() {
        let (mut b, t0) = budget(25);
        b.observe(t0 + secs(1.0), 200.0);
        b.set_pct(0, t0 + secs(1.0));
        for level in [
            PressureLevel::Green,
            PressureLevel::Red,
            PressureLevel::Critical,
        ] {
            assert_eq!(b.pass_cpu_allowance(level), None);
        }
        let mut forced = PassCpuGuard::unlimited(t0);
        assert!(!forced.exhausted(t0 + secs(3600.0)));
        // Turning accounting back on does not erase the existing cost.
        b.set_pct(25, t0 + secs(2.0));
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(0.0));
    }

    #[test]
    fn memory_reduced_pace_still_applies_at_critical_disk_pressure() {
        let t0 = Instant::now();
        let mut b = CpuBudget::new(paced_pct(50, ScanAggressiveness::DefiniteOnly), t0, 0.0);
        assert_eq!(b.pct(), 25);
        b.observe(t0 + secs(1.0), 6.0);
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(0.0));
        b.observe(t0 + secs(23.0), 6.0);
        assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(4.75));
        let mut wider = CpuBudget::new(25, t0, 0.0).with_burst_secs(120.0);
        assert_eq!(
            wider.pass_cpu_allowance(PressureLevel::Critical),
            Some(120.0)
        );
        wider.set_burst_secs(2.0);
        assert_eq!(wider.pass_cpu_allowance(PressureLevel::Critical), Some(2.0));
    }

    /// bd-kun0: trj's numbers. Watching takes 20% of a core, the budget is 12%,
    /// so the bucket only gets deeper into debt.
    #[test]
    fn a_base_load_above_the_budget_delays_a_pressured_pass_but_never_stops_it() {
        let (mut b, t0) = budget(12);
        let mut starts = Vec::new();
        for minute in 1..=60_u32 {
            let now = t0 + secs(f64::from(minute) * 60.0);
            b.observe(now, f64::from(minute).mul_add(12.0, 100.0));
            if minute == 1 {
                continue; // The bucket was full at the start.
            }
            assert_eq!(b.pass_cpu_allowance(PressureLevel::Critical), Some(0.0));
            for calm in [PressureLevel::Green, PressureLevel::Yellow] {
                assert_eq!(b.starved_pass_allowance(calm, now), None);
            }
            if let Some(cpu_secs) = b.starved_pass_allowance(PressureLevel::Orange, now) {
                assert!((cpu_secs - STARVED_PASS_SECS).abs() < 1e-9);
                b.pass_started(now);
                starts.push(minute);
                assert_eq!(b.starved_pass_allowance(PressureLevel::Critical, now), None);
            }
        }
        assert_eq!(starts, [15, 30, 45, 60]);
        assert!((b.deficit_secs() - MAX_DEFICIT_SECS).abs() < 1e-9);
    }

    #[test]
    fn a_starved_pass_gets_no_more_than_a_small_budget_earns_meanwhile() {
        let (small, t0) = budget(2);
        let late = t0 + STARVED_AFTER;
        let allowed = small.starved_pass_allowance(PressureLevel::Critical, late);
        assert!((allowed.unwrap() - 18.0).abs() < 1e-9, "{allowed:?}");
        // Without a budget nothing waits, so nothing starves.
        let (off, t0) = budget(0);
        assert_eq!(
            off.starved_pass_allowance(PressureLevel::Critical, t0 + STARVED_AFTER),
            None
        );
    }

    #[test]
    fn sustained_critical_work_makes_progress_without_an_unlimited_scan() {
        // Drive the production bucket and pass guard with synthetic process
        // CPU. This verifies accounting, not a real host's scheduling latency.
        let t0 = Instant::now();
        let mut b = CpuBudget::new(25, t0, 0.0);
        let cpu = std::sync::Arc::new(std::sync::Mutex::new(0.0_f64));
        let mut guard: Option<PassCpuGuard> = None;
        let mut completed = 0;
        let mut deferred = 0;
        for tick in 0..6000_u32 {
            let now = t0 + Duration::from_millis(u64::from(tick) * 100);
            if guard.is_none() {
                match b.pass_cpu_allowance(PressureLevel::Critical) {
                    Some(allowance) if allowance > 0.0 => {
                        let sample = std::sync::Arc::clone(&cpu);
                        guard = Some(
                            PassCpuGuard::new(Some(allowance), now, move || {
                                Some(*sample.lock().unwrap())
                            })
                            .with_sample_interval(Duration::ZERO),
                        );
                    }
                    Some(_) => deferred += 1,
                    None => panic!("enabled Critical scanning must not be unlimited"),
                }
            }
            let end = now + Duration::from_millis(100);
            if let Some(active) = guard.as_mut() {
                *cpu.lock().unwrap() += 0.1;
                if active.exhausted(end) {
                    completed += 1;
                    guard = None;
                }
            }
            let consumed = *cpu.lock().unwrap();
            b.observe(end, consumed);
            assert_eq!(
                b.yield_for(PressureLevel::Critical, MAX_TICK_YIELD),
                Duration::ZERO
            );
            let elapsed = end.duration_since(t0).as_secs_f64();
            // One synthetic work quantum may cross the measured boundary.
            assert!(consumed <= elapsed.mul_add(b.rate(), BURST_SECS) + 0.100_001);
        }
        assert!(
            completed > 10,
            "finite slices must continue to make progress"
        );
        assert!(deferred > 0, "permanent Critical must not erase pacing");
    }

    #[test]
    fn exceeded_line_is_logged_at_most_once_a_minute() {
        let (mut b, t0) = budget(10);
        assert!(b.observe(t0 + secs(1.0), 120.0).log_exceeded);
        assert!(!b.observe(t0 + secs(2.0), 121.0).log_exceeded);
        assert!(!b.observe(t0 + secs(59.0), 122.0).log_exceeded);
        assert!(b.observe(t0 + secs(61.0), 123.0).log_exceeded);
    }

    #[test]
    fn warning_after_five_minutes_over_the_budget_then_every_five() {
        let (mut b, t0) = budget(10);
        let mut cpu = 100.0;
        let mut warned_at = Vec::new();
        // One observation per second, burning 0.5 s CPU each (5x the budget).
        for s in 1..=(60 * 12) {
            cpu += 0.5;
            let tick = b.observe(t0 + secs(f64::from(s)), cpu);
            if let Some(warning) = tick.sustained_excess {
                warned_at.push(s);
                assert_eq!(warning.minutes, 5);
                assert!((warning.used_pct - 50.0).abs() < 1e-6, "{warning:?}");
                assert!((warning.budget_pct - 10.0).abs() < 1e-6, "{warning:?}");
            }
        }
        assert_eq!(warned_at, [300, 600]);
    }

    /// bd-n9d7: 51 of 89 notices on 19 hosts named a usage below the budget
    /// they said was exceeded. One scan a minute that ran the bucket dry for a
    /// moment was enough.
    #[test]
    fn a_scan_that_empties_the_bucket_every_minute_is_not_a_sustained_excess() {
        // CPU per second: `busy` seconds of each minute at `load`.
        for (busy, load, warns) in [
            (20, 1.0, false),  // 33 % of a core
            (29, 1.0, false),  // 48 %
            (60, 0.53, false), // a full bucket spent, then paced; 4 s of overshoot
            (36, 1.0, true),   // 60 %
        ] {
            let (mut b, t0) = budget(50);
            let (mut cpu, mut dipped, mut warnings) = (100.0, 0, Vec::new());
            for s in 0..300 {
                cpu += if s % 60 < busy { load } else { 0.0 };
                let tick = b.observe(t0 + secs(f64::from(s + 1)), cpu);
                dipped += u32::from(tick.log_exceeded);
                warnings.extend(tick.sustained_excess);
            }
            assert_eq!(!warnings.is_empty(), warns, "{busy} s at {load}");
            assert!(dipped >= 5 || load < 1.0, "{busy} s: the bucket ran dry");
            for w in warnings {
                assert!(w.used_pct > w.budget_pct, "{w:?}");
            }
        }
    }

    #[test]
    fn a_budget_lowered_on_the_way_never_makes_the_notice_contradict_itself() {
        let (mut b, t0) = budget(50);
        let mut cpu = 100.0;
        let mut warnings = Vec::new();
        for s in 1..=300 {
            if s == 295 {
                b.set_pct(12, t0 + secs(294.0));
            }
            cpu += 0.4; // below 50 %, above 12 %
            warnings.extend(b.observe(t0 + secs(f64::from(s)), cpu).sustained_excess);
        }
        assert!(warnings.is_empty(), "{warnings:?}");
        for s in 301..=600 {
            cpu += 0.4;
            warnings.extend(b.observe(t0 + secs(f64::from(s)), cpu).sustained_excess);
        }
        // The first at 420 s: 174 s at 50 % and 126 s at 12 %.
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!((warnings[0].used_pct - 40.0).abs() < 1e-6, "{warnings:?}");
        assert!(
            (warnings[0].budget_pct - 34.04).abs() < 1e-6,
            "{warnings:?}"
        );
    }

    /// The minutes count together: a quiet one hides no excess, and a little
    /// more than the budget long ago is none.
    #[test]
    fn the_last_five_minutes_count_and_nothing_else() {
        let long_ago = [&[0.57][..], &[0.5; 20], &[0.53]].concat();
        // CPU per second in each minute.
        for (pct, minutes, used_pct) in [
            (25, &[0.4, 0.2, 0.4, 0.2, 0.4][..], Some(32.0)),
            // The bucket forgives a deficit past MAX_DEFICIT_SECS and is full
            // again at the end.
            (50, &[4.0, 4.0, 0.0, 0.0, 0.0], Some(160.0)),
            (50, &long_ago, None),
        ] {
            let (mut b, t0) = budget(pct);
            let (mut cpu, mut now, mut warnings) = (100.0, t0, Vec::new());
            for load in minutes {
                for _ in 0..60 {
                    cpu += load;
                    now += secs(1.0);
                    warnings.extend(b.observe(now, cpu).sustained_excess);
                }
            }
            assert_eq!(warnings.len(), usize::from(used_pct.is_some()));
            for (warning, used_pct) in warnings.iter().zip(used_pct) {
                assert_eq!(warning.minutes, 5);
                assert!((warning.used_pct - used_pct).abs() < 1e-6, "{warning:?}");
            }
        }
    }

    #[test]
    fn cpu_used_while_the_budget_was_off_is_no_excess() {
        let (mut b, t0) = budget(0);
        b.observe(t0 + secs(60.0), 160.0);
        b.set_pct(25, t0 + secs(119.0));
        let mut cpu = 220.0;
        b.observe(t0 + secs(120.0), cpu);
        for s in 121..=480 {
            cpu += 0.2;
            let tick = b.observe(t0 + secs(f64::from(s)), cpu);
            assert_eq!(tick.sustained_excess, None, "{s} s");
        }
    }

    /// Under pressure on a slow disk a tick can take most of a minute. All of
    /// it was charged at the budget in force at its end, and five ticks of two
    /// minutes each were called five minutes.
    #[test]
    fn a_long_tick_is_charged_at_the_budgets_of_its_time() {
        // CPU-seconds in a tick of 45 s: 40 % and 60 % of a core.
        for (load, warned_minutes) in [(18.0, None), (27.0, Some(6))] {
            let (mut b, t0) = budget(50);
            let (mut cpu, mut warning) = (100.0, None);
            for tick in 1..=8 {
                let end = f64::from(tick) * 45.0;
                b.set_pct(12, t0 + secs(end - 1.0));
                cpu += load;
                let seen = b.observe(t0 + secs(end), cpu).sustained_excess;
                warning = warning.or(seen);
                b.set_pct(50, t0 + secs(end));
            }
            assert_eq!(warning.map(|w| w.minutes), warned_minutes, "at {load}");
            if let Some(warning) = warning {
                let budget_pct = 2212.0 / 45.0; // 44 s at 50 %, 1 s at 12 %
                assert!(
                    (warning.budget_pct - budget_pct).abs() < 1e-6,
                    "{warning:?}"
                );
            }
        }
    }

    #[test]
    fn a_failed_cpu_reading_does_not_charge_the_whole_life_of_the_process() {
        let (mut b, t0) = budget(25);
        b.observe(t0 + secs(1.0), 101.0);
        b.observe(t0 + secs(2.0), 0.0);
        b.observe(t0 + secs(3.0), 102.0);
        assert!((b.available_secs() - 3.75).abs() < 1e-9, "{b:?}");
        assert!((b.used_pct_1m(t0 + secs(3.0)) - 200.0 / 3.0).abs() < 1e-6);
    }

    #[test]
    fn used_pct_covers_the_last_minute_only() {
        let (mut b, t0) = budget(25);
        b.observe(t0 + secs(30.0), 106.0); // 6 s in 30 s
        let pct = b.used_pct_1m(t0 + secs(30.0));
        assert!((pct - 20.0).abs() < 1e-6, "{pct}");
        b.observe(t0 + secs(120.0), 106.0); // the old sample ages out
        assert_eq!(b.used_pct_1m(t0 + secs(120.0)), 0.0);
        assert_eq!(b.snapshot(t0 + secs(120.0)).pct, 25);
    }

    #[test]
    fn reload_changes_the_rate_without_losing_the_deficit() {
        let (mut b, t0) = budget(25);
        b.observe(t0 + secs(1.0), 120.0);
        let before = b.deficit_secs();
        b.set_pct(50, t0 + secs(1.0));
        assert_eq!(b.pct(), 50);
        assert!((b.deficit_secs() - before).abs() < 1e-9);
        assert!(b.yield_for(PressureLevel::Green, secs(1000.0)) < secs(before / 0.25));
    }

    #[test]
    fn cooperative_pacing_extends_pass_within_rate_and_burst_bound() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};

        let t0 = Instant::now();
        let cpu_millis = Arc::new(AtomicU32::new(0));
        let reader = Arc::clone(&cpu_millis);
        let mut guard = PassCpuGuard::new(Some(5.0), t0, move || {
            Some(f64::from(reader.load(Ordering::Relaxed)) / 1000.0)
        })
        .with_sample_interval(Duration::ZERO)
        .with_pacing(|| Some(0.5)); // 50% of one core

        assert!(guard.is_paced());
        // Spending 4.5 CPU-s in 1s wall is inside initial 5.0 + 0.5*1 = 5.5 credit.
        cpu_millis.store(4_500, Ordering::Relaxed);
        assert_eq!(guard.pace_delay(t0 + secs(1.0)), None);

        // Spending 6.0 CPU-s by 1.5s wall exceeds earned 5.5 + 0.25 = 5.75 -> requests pause.
        cpu_millis.store(6_000, Ordering::Relaxed);
        let delay = guard
            .pace_delay(t0 + secs(1.5))
            .expect("overshoot must trigger cooperative pause");
        assert!(delay >= Duration::from_millis(50));

        // While paused with 0 additional CPU for 1.2s wall, credit refills by 0.6s
        // (earned = 5.75 + 0.6 = 6.35 >= 6.0 + 0.25 cushion) -> resumes without aborting!
        assert_eq!(guard.pace_delay(t0 + secs(2.7)), None);

        // Unspent headroom is capped at initial allowance (never hoards past burst).
        assert_eq!(guard.pace_delay(t0 + secs(1000.0)), None);
        cpu_millis.store(11_200, Ordering::Relaxed);
        assert!(
            guard.pace_delay(t0 + secs(1000.1)).is_some(),
            "hoarded idle time must not allow burning more than initial burst at once"
        );
    }

    #[test]
    fn cooperative_pacing_does_not_livelock_with_small_initial_allowance() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};

        for initial in [0.0, 0.01, 0.049] {
            let t0 = Instant::now();
            let cpu_millis = Arc::new(AtomicU32::new(0));
            let reader = Arc::clone(&cpu_millis);
            let mut guard = PassCpuGuard::new(Some(initial), t0, move || {
                Some(f64::from(reader.load(Ordering::Relaxed)) / 1000.0)
            })
            .with_sample_interval(Duration::ZERO)
            .with_pacing(|| Some(0.5)); // 50% of one core

            // Spend 0.08 CPU-s immediately, exceeding `initial` -> enters paused state.
            cpu_millis.store(80, Ordering::Relaxed);
            assert!(
                guard.pace_delay(t0 + secs(0.01)).is_some(),
                "overshoot at initial={initial} must pause"
            );

            // Waiting 1.0s wall at rate=0.5 earns 0.5 CPU-s (> 0.05 cushion) -> MUST resume.
            assert_eq!(
                guard.pace_delay(t0 + secs(1.01)),
                None,
                "initial={initial} must not livelock below the 0.05 CPU-s resume cushion"
            );
        }
    }

    proptest::proptest! {
        /// For any sequence of pressure levels, wall steps and CPU deltas the
        /// per-tick yield never exceeds its cap (so the protected operations
        /// keep their cadence), is zero at Critical, and the bucket never
        /// holds more than the burst or owes more than the deficit cap.
        #[test]
        fn yield_is_always_capped_and_critical_never_waits(
            pct in 0u8..=100,
            steps in proptest::collection::vec((0u8..5, 0.0f64..30.0, 0.0f64..20.0), 1..200),
        ) {
            let t0 = Instant::now();
            let mut b = CpuBudget::new(pct, t0, 0.0);
            let mut wall = 0.0;
            let mut cpu = 0.0;
            for (level, dt, used) in steps {
                wall += dt;
                cpu += used;
                b.observe(t0 + secs(wall), cpu);
                let level = match level {
                    0 => PressureLevel::Green,
                    1 => PressureLevel::Yellow,
                    2 => PressureLevel::Orange,
                    3 => PressureLevel::Red,
                    _ => PressureLevel::Critical,
                };
                let wait = b.yield_for(level, MAX_TICK_YIELD);
                let allowance = b.pass_cpu_allowance(level);
                if pct == 0 {
                    proptest::prop_assert_eq!(allowance, None);
                } else {
                    // prop_assert! turns its expression into a format string,
                    // so the closure's braces cannot appear inside it.
                    let bounded = allowance
                        .is_some_and(|value| value.is_finite() && (0.0..=BURST_SECS).contains(&value));
                    proptest::prop_assert!(bounded, "allowance {allowance:?} outside 0..={BURST_SECS}");
                    proptest::prop_assert_eq!(allowance, b.pass_cpu_allowance(PressureLevel::Green));
                }
                proptest::prop_assert!(wait <= MAX_TICK_YIELD);
                if level == PressureLevel::Critical || pct == 0 {
                    proptest::prop_assert_eq!(wait, Duration::ZERO);
                }
                proptest::prop_assert!(b.tokens <= BURST_SECS + 1e-9);
                proptest::prop_assert!(b.deficit_secs() <= MAX_DEFICIT_SECS + 1e-9);
            }
        }
    }
}

#[cfg(test)]
mod sampling_tests;
