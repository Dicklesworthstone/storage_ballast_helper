//! Write-burst statistics per mount and the emergency reserve they imply
//! (bd-rc-master-ajg1.2.18).
//!
//! The reserve on a mount has one job: absorb what lands on the mount between
//! the moment pressure is observed and the moment the first reclaim
//! completes, the *reaction window*. Every window's largest chronological
//! used-bytes increase is one sample, including writes after cleanup lowered
//! usage below the first reading. The reserve target is the 0.99 quantile of
//! those samples: read from a t-digest once enough windows exist, extrapolated
//! from a generalized Pareto fit to the tail before that, and never below two
//! ballast files.
//!
//! The samples come from the mount's own `statfs` readings, not from
//! per-process I/O counters: used-bytes growth is exactly what the reserve
//! must cover, it is free (the daemon already polls it), and it sees every
//! writer, including ones without `/proc` I/O accounting. The reaction window
//! is each mount's EWMA of positively observed native reclaim latency
//! (poll interval plus admission-to-completion time), with a five-minute prior.

#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

mod snapshot;

/// File beside `state.json` that carries the digests across restarts.
pub const SNAPSHOT_FILE_NAME: &str = "burst_stats.bin";
// Version 1 mixed every mount's timing and learned from unsuccessful batches.
// Its optional history cannot supply the scoped reaction evidence used here.
const SNAPSHOT_VERSION: u32 = 2;
/// t-digest compression: the centroid budget is about this many.
pub const DIGEST_COMPRESSION: usize = 100;
/// Unmerged samples buffered before a compaction.
const DIGEST_BUFFER: usize = 256;
/// Reaction window before any cycle has been observed.
pub const REACTION_WINDOW_PRIOR: Duration = Duration::from_mins(5);
const REACTION_WINDOW_ALPHA: f64 = 0.2;
const REACTION_WINDOW_MIN: Duration = Duration::from_secs(5);
const REACTION_WINDOW_MAX: Duration = Duration::from_mins(30);
/// Windows before the digest quantile is trusted on its own.
pub const QUANTILE_WINDOWS: u64 = 50;
/// Windows before the Pareto tail is fitted; below this only the floor.
pub const TAIL_WINDOWS: u64 = 10;
/// Raw window sums kept for the tail fit.
const RAW_WINDOWS_KEPT: usize = 256;
/// The reserve covers this share of reaction windows.
pub const RESERVE_QUANTILE: f64 = 0.99;
/// Exceedances above this empirical quantile feed the tail fit.
pub const TAIL_THRESHOLD_QUANTILE: f64 = 0.90;
/// The reserve is never smaller than this many ballast files.
pub const FLOOR_FILES: u64 = 2;
const PERSIST_INTERVAL: Duration = Duration::from_mins(5);

// ──────────────────── t-digest ────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Centroid {
    pub mean: f64,
    pub weight: f64,
}

/// A merging t-digest (Dunning & Ertl) with the `k1` scale function.
///
/// Exact for a few hundred samples, bounded at about `compression` centroids
/// afterwards, with the best resolution at the tails, which is where the
/// reserve quantile lives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TDigest {
    compression: usize,
    #[serde(deserialize_with = "snapshot::deserialize_centroids")]
    centroids: Vec<Centroid>,
    #[serde(deserialize_with = "snapshot::deserialize_buffer")]
    buffer: Vec<f64>,
    count: f64,
    min: f64,
    max: f64,
}

impl Default for TDigest {
    fn default() -> Self {
        Self::new(DIGEST_COMPRESSION)
    }
}

impl TDigest {
    #[must_use]
    pub fn new(compression: usize) -> Self {
        Self {
            compression: compression.max(10),
            centroids: Vec::new(),
            buffer: Vec::new(),
            count: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
        }
    }

    pub fn add(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.buffer.push(value);
        self.count += 1.0;
        self.min = self.min.min(value);
        self.max = self.max.max(value);
        if self.buffer.len() >= DIGEST_BUFFER {
            self.compress();
        }
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn count(&self) -> u64 {
        self.count.max(0.0) as u64
    }

    #[must_use]
    pub fn centroid_count(&self) -> usize {
        self.centroids.len() + self.buffer.len()
    }

    #[allow(clippy::cast_precision_loss)]
    fn scale(&self, q: f64) -> f64 {
        let compression = self.compression as f64;
        compression * 2.0f64.mul_add(q, -1.0).clamp(-1.0, 1.0).asin() / (2.0 * std::f64::consts::PI)
    }

    /// Merge the buffer into the centroids under the size bound.
    pub fn compress(&mut self) {
        if self.buffer.is_empty() && self.centroids.is_empty() {
            return;
        }
        let mut all: Vec<Centroid> = std::mem::take(&mut self.centroids);
        all.extend(
            self.buffer
                .drain(..)
                .map(|mean| Centroid { mean, weight: 1.0 }),
        );
        all.sort_by(|a, b| a.mean.total_cmp(&b.mean));
        let total: f64 = all.iter().map(|c| c.weight).sum();
        if total <= 0.0 {
            return;
        }
        let mut merged: Vec<Centroid> = Vec::with_capacity(self.compression * 2);
        let mut weight_before = 0.0;
        let mut current = all[0];
        let mut k_low = self.scale(0.0);
        for next in all.into_iter().skip(1) {
            let q_after = (weight_before + current.weight + next.weight) / total;
            if self.scale(q_after) - k_low <= 1.0 {
                let weight = current.weight + next.weight;
                current.mean = next
                    .mean
                    .mul_add(next.weight, current.mean * current.weight)
                    / weight;
                current.weight = weight;
            } else {
                merged.push(current);
                weight_before += current.weight;
                k_low = self.scale(weight_before / total);
                current = next;
            }
        }
        merged.push(current);
        self.centroids = merged;
    }

    /// Merge an older, already validated digest without expanding weighted
    /// centroids back into their individual samples.
    fn merge_older(&mut self, older: Self) {
        self.count += older.count;
        self.min = self.min.min(older.min);
        self.max = self.max.max(older.max);
        self.centroids.extend(older.centroids);
        self.buffer.extend(older.buffer);
        self.compress();
    }

    /// The `q` quantile by interpolation between centroid centers, clamped to
    /// the observed range; `None` before any sample.
    #[must_use]
    pub fn quantile(&self, q: f64) -> Option<f64> {
        if self.count <= 0.0 {
            return None;
        }
        let q = q.clamp(0.0, 1.0);
        let mut all: Vec<Centroid> = self.centroids.clone();
        all.extend(
            self.buffer
                .iter()
                .map(|&mean| Centroid { mean, weight: 1.0 }),
        );
        all.sort_by(|a, b| a.mean.total_cmp(&b.mean));
        let total: f64 = all.iter().map(|c| c.weight).sum();
        let target = q * total;

        let mut cumulative = 0.0;
        let mut previous: Option<(f64, f64)> = None; // (center, mean)
        for centroid in &all {
            let center = cumulative + centroid.weight / 2.0;
            if target <= center {
                let value = match previous {
                    None => {
                        // Below the first center: between the minimum and
                        // the first mean.
                        if center <= 0.0 {
                            centroid.mean
                        } else {
                            let t = (target / center).clamp(0.0, 1.0);
                            (centroid.mean - self.min).mul_add(t, self.min)
                        }
                    }
                    Some((prev_center, prev_mean)) => {
                        let span = center - prev_center;
                        let t = if span <= 0.0 {
                            1.0
                        } else {
                            ((target - prev_center) / span).clamp(0.0, 1.0)
                        };
                        (centroid.mean - prev_mean).mul_add(t, prev_mean)
                    }
                };
                return Some(value.clamp(self.min, self.max));
            }
            cumulative += centroid.weight;
            previous = Some((center, centroid.mean));
        }
        // Above the last center: between the last mean and the maximum.
        let (last_center, last_mean) = previous?;
        let span = total - last_center;
        let t = if span <= 0.0 {
            1.0
        } else {
            ((target - last_center) / span).clamp(0.0, 1.0)
        };
        Some(
            (self.max - last_mean)
                .mul_add(t, last_mean)
                .clamp(self.min, self.max),
        )
    }

    #[must_use]
    pub fn min(&self) -> Option<f64> {
        (self.count > 0.0).then_some(self.min)
    }

    #[must_use]
    pub fn max(&self) -> Option<f64> {
        (self.count > 0.0).then_some(self.max)
    }
}

// ──────────────────── generalized Pareto tail ────────────────────

/// A generalized Pareto fit to the exceedances above a threshold.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TailFit {
    pub threshold: f64,
    /// Share of samples above the threshold.
    pub exceed_fraction: f64,
    pub shape: f64,
    pub scale: f64,
    pub exceedances: usize,
}

/// Probability-weighted-moment fit (Hosking & Wallis 1987) of the GPD shape
/// and scale to positive exceedances.
///
/// Uses `a0 = E[Y]` and `a1 = E[Y (1 - F(Y))]`, estimated from the order
/// statistics; the exponential (`shape = 0`, `scale = mean`) when the
/// moments do not identify a shape. `None` without data.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn fit_gpd_pwm(exceedances: &[f64]) -> Option<(f64, f64)> {
    let mut sorted: Vec<f64> = exceedances
        .iter()
        .copied()
        .filter(|y| y.is_finite() && *y > 0.0)
        .collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    let b0 = sorted.iter().sum::<f64>() / n as f64;
    if n < 4 {
        return Some((0.0, b0));
    }
    // a1 weights the i-th smallest by its estimated survival (n - 1 - i) / (n - 1).
    let b1 = sorted
        .iter()
        .enumerate()
        .map(|(i, y)| ((n - 1 - i) as f64 / (n as f64 - 1.0)) * y)
        .sum::<f64>()
        / n as f64;
    let denominator = 2.0f64.mul_add(-b1, b0);
    if denominator.abs() < 1e-9 * b0.max(1.0) {
        return Some((0.0, b0));
    }
    let shape = (2.0 - b0 / denominator).clamp(-0.5, 0.95);
    let scale = (2.0 * b0 * b1 / denominator).abs().max(f64::MIN_POSITIVE);
    Some((shape, scale))
}

impl TailFit {
    /// Fit the tail above the empirical `threshold_quantile` of `samples`.
    #[must_use]
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub fn fit(samples: &[f64], threshold_quantile: f64) -> Option<Self> {
        let mut sorted: Vec<f64> = samples.iter().copied().filter(|x| x.is_finite()).collect();
        if sorted.is_empty() {
            return None;
        }
        sorted.sort_by(f64::total_cmp);
        let n = sorted.len();
        let index = ((n as f64) * threshold_quantile.clamp(0.0, 1.0))
            .ceil()
            .max(1.0) as usize;
        let threshold = sorted[index.min(n) - 1];
        let exceedances: Vec<f64> = sorted
            .iter()
            .filter(|x| **x > threshold)
            .map(|x| x - threshold)
            .collect();
        let exceed_fraction = exceedances.len() as f64 / n as f64;
        let (shape, scale) = fit_gpd_pwm(&exceedances).unwrap_or((0.0, 0.0));
        Some(Self {
            threshold,
            exceed_fraction,
            shape,
            scale,
            exceedances: exceedances.len(),
        })
    }

    /// The `q` quantile under the fitted tail, never below the threshold.
    #[must_use]
    pub fn quantile(&self, q: f64) -> f64 {
        let q = q.clamp(0.0, 1.0 - f64::EPSILON);
        if self.exceedances == 0 || self.scale <= 0.0 || self.exceed_fraction <= 0.0 {
            return self.threshold;
        }
        let ratio = self.exceed_fraction / (1.0 - q);
        if ratio <= 1.0 {
            // The requested quantile sits below the threshold.
            return self.threshold;
        }
        let excess = if self.shape.abs() < 1e-6 {
            self.scale * ratio.ln()
        } else {
            self.scale / self.shape * (ratio.powf(self.shape) - 1.0)
        };
        if excess.is_finite() && excess > 0.0 {
            self.threshold + excess
        } else {
            self.threshold
        }
    }
}

// ──────────────────── reaction window ────────────────────

/// EWMA of one mount's observed cycle latency: poll interval plus the original
/// request's queue, scan, preflight and reclaim time, clamped to `[5 s, 30 min]`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ReactionWindow {
    ewma_secs: f64,
    observations: u32,
}

impl Default for ReactionWindow {
    fn default() -> Self {
        Self {
            ewma_secs: REACTION_WINDOW_PRIOR.as_secs_f64(),
            observations: 0,
        }
    }
}

impl ReactionWindow {
    pub fn record(&mut self, cycle: Duration) {
        let secs = cycle
            .clamp(REACTION_WINDOW_MIN, REACTION_WINDOW_MAX)
            .as_secs_f64();
        if self.observations == 0 {
            self.ewma_secs = secs;
        } else {
            self.ewma_secs = REACTION_WINDOW_ALPHA.mul_add(secs - self.ewma_secs, self.ewma_secs);
        }
        self.observations = self.observations.saturating_add(1);
    }

    #[must_use]
    pub fn secs(&self) -> f64 {
        self.ewma_secs
    }

    #[must_use]
    pub fn observations(&self) -> u32 {
        self.observations
    }
}

// ──────────────────── per-mount tracker ────────────────────

/// How the reserve target was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReserveMethod {
    /// Fewer than [`TAIL_WINDOWS`] windows: the floor only.
    Floor,
    /// Generalized Pareto tail extrapolated from the exceedances.
    Tail,
    /// The digest's own quantile.
    Quantile,
}

impl ReserveMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Floor => "floor",
            Self::Tail => "tail",
            Self::Quantile => "quantile",
        }
    }
}

/// The reserve a mount needs, and where the number came from.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ReserveEstimate {
    /// Bytes the reserve should hold.
    pub bytes: u64,
    pub method: ReserveMethod,
    pub windows: u64,
    pub window_secs: f64,
    /// The 0.99 burst quantile before the floor.
    pub burst_q99_bytes: u64,
    pub floor_bytes: u64,
}

impl ReserveEstimate {
    /// Whole ballast files needed for `bytes`.
    #[must_use]
    pub fn file_count(&self, file_size_bytes: u64) -> u64 {
        if file_size_bytes == 0 {
            return 0;
        }
        self.bytes.div_ceil(file_size_bytes)
    }

    /// Bytes per second of the 0.99 burst spread over its window.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn burst_bytes_per_sec(&self) -> Option<f64> {
        (self.burst_q99_bytes > 0 && self.window_secs > 0.0)
            .then(|| self.burst_q99_bytes as f64 / self.window_secs)
    }

    /// Minutes `present_bytes` buys at the burst rate.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn horizon_minutes(&self, present_bytes: u64) -> Option<f64> {
        let rate = self.burst_bytes_per_sec()?;
        Some(present_bytes as f64 / rate / 60.0)
    }
}

/// One mount's window samples.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MountBurstTracker {
    reaction: ReactionWindow,
    digest: TDigest,
    #[serde(deserialize_with = "snapshot::deserialize_raw")]
    raw: VecDeque<f64>,
    windows: u64,
    #[serde(skip)]
    window: Option<OpenWindow>,
    /// Native readings predating a completed reserve allocation cannot seed
    /// a new workload window, even when delivered after that allocation.
    #[serde(skip)]
    resume_after: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct OpenWindow {
    started: Instant,
    last_observed: Instant,
    /// Lowest usage seen so far, not the minimum over future readings.
    lowest_used: u64,
    /// Largest increase from an earlier reading in this window.
    peak_growth: u64,
}

impl OpenWindow {
    fn new(now: Instant, used_bytes: u64) -> Self {
        Self {
            started: now,
            last_observed: now,
            lowest_used: used_bytes,
            peak_growth: 0,
        }
    }
}

impl Default for MountBurstTracker {
    fn default() -> Self {
        Self {
            reaction: ReactionWindow::default(),
            digest: TDigest::default(),
            raw: VecDeque::with_capacity(RAW_WINDOWS_KEPT),
            windows: 0,
            window: None,
            resume_after: None,
        }
    }
}

impl MountBurstTracker {
    /// Feed one `statfs` reading. A window closes after `window_secs`; its
    /// sample is the largest increase between chronologically ordered readings.
    /// Cleanup may lower the baseline for a later burst, but cannot erase an
    /// earlier peak or make an earlier high followed by a low count as growth.
    /// This measures peak headroom demand, not the sum of positive I/O deltas.
    pub fn observe(&mut self, now: Instant, used_bytes: u64, window_secs: f64) {
        if self.resume_after.is_some_and(|after| now <= after) {
            return;
        }
        self.resume_after = None;
        let Some(open) = self.window.as_mut() else {
            self.window = Some(OpenWindow::new(now, used_bytes));
            return;
        };
        // Replayed or delayed telemetry must not turn a past low reading into
        // a new baseline, nor move the active window backwards.
        if now < open.last_observed {
            return;
        }
        open.last_observed = now;
        open.peak_growth = open
            .peak_growth
            .max(used_bytes.saturating_sub(open.lowest_used));
        open.lowest_used = open.lowest_used.min(used_bytes);
        if now.duration_since(open.started).as_secs_f64() < window_secs.max(1.0) {
            return;
        }
        #[allow(clippy::cast_precision_loss)]
        let growth = open.peak_growth as f64;
        self.push_sample(growth);
        self.window = Some(OpenWindow::new(now, used_bytes));
    }

    /// Exclude a window containing sbh's own reserve allocation. Retain
    /// completed workload history, and require a new native baseline after
    /// the intervention; otherwise refill growth feeds back into its target.
    fn interrupt(&mut self, now: Instant) {
        self.window = None;
        self.resume_after = Some(self.resume_after.map_or(now, |old| old.max(now)));
    }

    fn observe_with_max_gap(
        &mut self,
        now: Instant,
        used_bytes: u64,
        window_secs: f64,
        max_gap: Option<Duration>,
    ) {
        if max_gap.is_some_and(|limit| {
            self.window.as_ref().is_some_and(|window| {
                now.checked_duration_since(window.last_observed)
                    .is_some_and(|gap| gap > limit)
            })
        }) {
            // Growth during an observation outage is not a measured burst
            // within one reaction window. Start again from this native sample.
            self.window = None;
        }
        self.observe(now, used_bytes, window_secs);
    }

    /// Record a closed window's growth directly (tests and replays).
    pub fn push_sample(&mut self, growth_bytes: f64) {
        if !growth_bytes.is_finite() || growth_bytes < 0.0 {
            return;
        }
        self.digest.add(growth_bytes);
        if self.raw.len() >= RAW_WINDOWS_KEPT {
            self.raw.pop_front();
        }
        self.raw.push_back(growth_bytes);
        self.windows = self.windows.saturating_add(1);
    }

    #[must_use]
    pub fn windows(&self) -> u64 {
        self.windows
    }

    /// A slow startup read may finish after live windows have closed. Keep
    /// their samples and active window, and retain only the bounded raw tail.
    fn merge_older(&mut self, mut older: Self) {
        // Live feedback wins over an optional older cache for this mount.
        if self.reaction.observations() == 0 {
            self.reaction = older.reaction;
        }
        older.reaction = self.reaction;
        if older.windows == 0 {
            return;
        }
        if self.windows == 0 {
            older.window = self.window;
            older.resume_after = self.resume_after;
            *self = older;
            return;
        }
        self.digest.merge_older(older.digest);
        older.raw.append(&mut self.raw);
        while older.raw.len() > RAW_WINDOWS_KEPT {
            older.raw.pop_front();
        }
        self.raw = older.raw;
        self.windows = self.windows.saturating_add(older.windows);
    }

    /// The reserve this mount needs for ballast files of `file_size_bytes`.
    #[must_use]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn estimate(&self, file_size_bytes: u64, window_secs: f64) -> ReserveEstimate {
        let floor_bytes = file_size_bytes.saturating_mul(FLOOR_FILES);
        let (q99, method) = if self.windows >= QUANTILE_WINDOWS {
            // Finite-sample correction, `(n + 1) / n`, as in the conformal
            // calibrator: with 60 windows the 0.99 quantile is the largest
            // burst seen, not an interpolation just below it.
            #[allow(clippy::cast_precision_loss)]
            let n = self.windows as f64;
            let q = (RESERVE_QUANTILE * (n + 1.0) / n).min(1.0);
            (
                self.digest.quantile(q).unwrap_or(0.0),
                ReserveMethod::Quantile,
            )
        } else if self.windows >= TAIL_WINDOWS {
            let raw: Vec<f64> = self.raw.iter().copied().collect();
            let tail = TailFit::fit(&raw, TAIL_THRESHOLD_QUANTILE)
                .map_or(0.0, |fit| fit.quantile(RESERVE_QUANTILE));
            (tail, ReserveMethod::Tail)
        } else {
            (0.0, ReserveMethod::Floor)
        };
        let burst_q99_bytes = q99.max(0.0).ceil() as u64;
        ReserveEstimate {
            bytes: burst_q99_bytes.max(floor_bytes),
            method,
            windows: self.windows,
            window_secs,
            burst_q99_bytes,
            floor_bytes,
        }
    }
}

// ──────────────────── all mounts, persisted ────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BurstSnapshot {
    version: u32,
    #[serde(deserialize_with = "snapshot::deserialize_mounts")]
    mounts: Vec<(PathBuf, MountBurstTracker)>,
}

/// Burst statistics for every mount the daemon watches, persisted beside
/// `state.json` so a restart does not forget a week of windows.
#[derive(Debug)]
pub struct BurstStats {
    snapshot_path: PathBuf,
    mounts: BTreeMap<PathBuf, MountBurstTracker>,
    /// Only uninterrupted native windows collected in this process may drive
    /// automatic allocations. Historical snapshots remain useful advice, but
    /// cannot prove filesystem identity or exclude older sbh-generated writes.
    automatic_mounts: BTreeMap<PathBuf, MountBurstTracker>,
    last_persist: Option<Instant>,
    dirty: bool,
    background: Option<snapshot::Background>,
    /// A reused or retired mount must never inherit the old cache after its
    /// tracker changed while the startup read was still outstanding.
    load_invalidated: BTreeSet<PathBuf>,
    /// Bound invalidation metadata even when native startup I/O never returns.
    /// Dropping the optional old cache never discards live measurements.
    load_discarded: bool,
}

impl BurstStats {
    #[must_use]
    pub fn new(snapshot_path: PathBuf) -> Self {
        Self {
            snapshot_path,
            mounts: BTreeMap::new(),
            automatic_mounts: BTreeMap::new(),
            last_persist: None,
            dirty: false,
            background: None,
            load_invalidated: BTreeSet::new(),
            load_discarded: false,
        }
    }

    #[must_use]
    pub fn snapshot_path_for_state_file(state_file: &Path) -> PathBuf {
        state_file
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(SNAPSHOT_FILE_NAME)
    }

    /// Load the snapshot beside `state.json`, or start empty when it is
    /// missing, unreadable, or from another version.
    #[must_use]
    pub fn load_or_new(snapshot_path: PathBuf) -> Self {
        let mut stats = Self::new(snapshot_path);
        if let Some(snapshot) = snapshot::read(&stats.snapshot_path) {
            stats.mounts = snapshot.mounts.into_iter().collect();
        }
        stats
    }

    /// Start with live statistics immediately. One retained worker loads and
    /// refreshes the optional cache without native I/O on the monitoring
    /// thread, even if the state filesystem stops responding.
    #[must_use]
    pub fn load_in_background(snapshot_path: PathBuf) -> Self {
        let mut stats = Self::new(snapshot_path.clone());
        stats.background = Some(snapshot::Background::new(snapshot_path, true));
        stats
    }

    fn poll_background(&mut self) {
        let Some(background) = self.background.as_mut() else {
            return;
        };
        let update = background.poll();
        self.dirty |= update.write_failed;
        let snapshot::LoadResult::Complete(loaded) = update.loaded else {
            return;
        };
        if let Some(loaded) = loaded.filter(|_| !self.load_discarded) {
            for (mount, older) in loaded.mounts {
                if self.load_invalidated.contains(&mount) {
                    continue;
                }
                match self.mounts.entry(mount) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(older);
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        entry.get_mut().merge_older(older);
                    }
                }
            }
        }
        self.load_invalidated.clear();
        self.load_discarded = false;
    }

    #[must_use]
    pub fn reaction_window(&self, mount: &Path) -> ReactionWindow {
        self.mounts
            .get(mount)
            .map_or_else(ReactionWindow::default, |tracker| tracker.reaction)
    }

    /// Record only a positively observed native reclaim from this mount's
    /// original admitted work. Other mounts keep their own conservative prior.
    pub fn record_cycle(&mut self, mount: &Path, cycle: Duration) {
        self.mounts
            .entry(mount.to_path_buf())
            .or_default()
            .reaction
            .record(cycle);
        self.automatic_mounts
            .entry(mount.to_path_buf())
            .or_default()
            .reaction
            .record(cycle);
        self.dirty = true;
    }

    /// Feed one mount's reading; persists every five minutes while windows
    /// keep closing.
    pub fn observe(&mut self, mount: &Path, now: Instant, used_bytes: u64) {
        self.observe_inner(mount, now, used_bytes, None);
    }

    /// Native daemon sampling, with the same maximum telemetry gap used by
    /// pressure forecasting. Outages cannot become artificial write bursts.
    pub fn observe_with_max_gap(
        &mut self,
        mount: &Path,
        now: Instant,
        used_bytes: u64,
        max_gap: Duration,
    ) {
        self.observe_inner(mount, now, used_bytes, Some(max_gap));
    }

    fn observe_inner(
        &mut self,
        mount: &Path,
        now: Instant,
        used_bytes: u64,
        max_gap: Option<Duration>,
    ) {
        self.poll_background();
        let tracker = self.mounts.entry(mount.to_path_buf()).or_default();
        let windows_before = tracker.windows;
        tracker.observe_with_max_gap(now, used_bytes, tracker.reaction.secs(), max_gap);
        if tracker.windows != windows_before {
            self.dirty = true;
        }
        let automatic = self
            .automatic_mounts
            .entry(mount.to_path_buf())
            .or_default();
        automatic.observe_with_max_gap(now, used_bytes, automatic.reaction.secs(), max_gap);
        if self.dirty
            && self
                .last_persist
                .is_none_or(|last| now.saturating_duration_since(last) >= PERSIST_INTERVAL)
            && self.persist_current()
        {
            self.last_persist = Some(now);
        }
    }

    #[must_use]
    pub fn mount(&self, mount: &Path) -> Option<&MountBurstTracker> {
        self.mounts.get(mount)
    }

    pub fn mount_mut(&mut self, mount: &Path) -> &mut MountBurstTracker {
        // Replacing filesystem history or importing a replay supplies no
        // continuing native authority for automatic reserve growth.
        self.automatic_mounts.remove(mount);
        self.dirty = true;
        self.invalidate_loaded_mount(mount);
        self.mounts.entry(mount.to_path_buf()).or_default()
    }

    /// Retire a filesystem only after its last watched owner has gone. A
    /// missing observation alone does not justify forgetting its history.
    #[cfg(feature = "daemon")]
    pub(crate) fn forget_mount(&mut self, mount: &Path) {
        self.mounts.remove(mount);
        self.automatic_mounts.remove(mount);
        self.dirty = true;
        self.invalidate_loaded_mount(mount);
    }

    fn invalidate_loaded_mount(&mut self, mount: &Path) {
        if !self.load_discarded
            && self
                .background
                .as_ref()
                .is_some_and(snapshot::Background::loading)
        {
            // A slow startup read must not resurrect the retired tracker.
            self.load_invalidated.insert(mount.to_path_buf());
            if self.load_invalidated.len() > snapshot::MAX_MOUNTS {
                // Forgetting individual tombstones could restore an old
                // filesystem. Ignore the optional cache as a whole instead.
                self.load_invalidated.clear();
                self.load_discarded = true;
            }
        }
    }

    /// Discard only this mount's unfinished window after reserve growth.
    /// Unlike replacing a tracker, this preserves older measured demand and
    /// permits the background cache to merge its completed windows normally.
    pub fn interrupt_window(&mut self, mount: &Path, now: Instant) {
        self.mounts
            .entry(mount.to_path_buf())
            .or_default()
            .interrupt(now);
        self.automatic_mounts
            .entry(mount.to_path_buf())
            .or_default()
            .interrupt(now);
    }

    /// A target derived exclusively from completed native windows in this
    /// daemon lifetime, with no allocation authority inherited from a cache.
    #[must_use]
    pub fn automatic_estimate(
        &self,
        mount: &Path,
        file_size_bytes: u64,
    ) -> Option<ReserveEstimate> {
        self.automatic_mounts
            .get(mount)
            .filter(|tracker| tracker.windows() > 0)
            .map(|tracker| tracker.estimate(file_size_bytes, tracker.reaction.secs()))
    }

    /// The reserve estimate for `mount`, or `None` when the mount has never
    /// been observed.
    #[must_use]
    pub fn estimate(&self, mount: &Path, file_size_bytes: u64) -> Option<ReserveEstimate> {
        self.mounts
            .get(mount)
            .map(|tracker| tracker.estimate(file_size_bytes, tracker.reaction.secs()))
    }

    pub fn mounts(&self) -> impl Iterator<Item = (&Path, &MountBurstTracker)> {
        self.mounts
            .iter()
            .map(|(mount, tracker)| (mount.as_path(), tracker))
    }

    fn snapshot(&self) -> BurstSnapshot {
        BurstSnapshot {
            version: SNAPSHOT_VERSION,
            mounts: self
                .mounts
                .iter()
                .map(|(mount, tracker)| (mount.clone(), tracker.clone()))
                .collect(),
        }
    }

    fn persist_current(&mut self) -> bool {
        // A stalled startup read cannot accept a refresh yet. Avoid cloning
        // all retained history on every pressure tick while it is blocked.
        if self
            .background
            .as_ref()
            .is_some_and(snapshot::Background::loading)
        {
            return false;
        }
        let snapshot = self.snapshot();
        let accepted = if let Some(background) = self.background.as_mut() {
            background.queue(snapshot)
        } else {
            snapshot::write(&self.snapshot_path, &snapshot)
        };
        if accepted {
            self.dirty = false;
        }
        accepted
    }

    /// Write atomically, or coalesce the newest snapshot when this instance
    /// uses background persistence. Failures retain the live statistics.
    pub fn persist(&mut self) {
        self.poll_background();
        self.persist_current();
    }

    /// Queue a best-effort final snapshot without waiting for native I/O.
    /// A stalled startup read leaves the older cache intact; an outstanding
    /// write keeps its one worker and at most one newer queued snapshot.
    pub fn persist_in_background(&mut self) {
        if self.background.is_none() {
            self.background = Some(snapshot::Background::new(self.snapshot_path.clone(), false));
        }
        self.persist();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn digest_of(values: &[f64]) -> TDigest {
        let mut digest = TDigest::default();
        for &value in values {
            digest.add(value);
        }
        digest
    }

    #[test]
    fn digest_is_exact_on_small_inputs_and_bounded_on_large_ones() {
        let digest = digest_of(&[5.0, 1.0, 3.0, 2.0, 4.0]);
        assert_eq!(digest.count(), 5);
        assert_eq!(digest.min(), Some(1.0));
        assert_eq!(digest.max(), Some(5.0));
        let median = digest.quantile(0.5).unwrap();
        assert!((median - 3.0).abs() < 1e-9, "{median}");
        assert_eq!(digest.quantile(0.0), Some(1.0));
        assert_eq!(digest.quantile(1.0), Some(5.0));

        let mut large = TDigest::default();
        for i in 0..100_000u32 {
            large.add(f64::from(i));
        }
        large.compress();
        assert!(
            large.centroid_count() <= 2 * DIGEST_COMPRESSION,
            "{} centroids",
            large.centroid_count()
        );
        let q99 = large.quantile(0.99).unwrap();
        assert!((q99 - 99_000.0).abs() < 500.0, "{q99}");
        let q50 = large.quantile(0.5).unwrap();
        assert!((q50 - 50_000.0).abs() < 2_000.0, "{q50}");
        assert!(TDigest::default().quantile(0.5).is_none());
    }

    #[test]
    fn digest_survives_serde() {
        let mut digest = digest_of(&(0..1000).map(f64::from).collect::<Vec<_>>());
        digest.compress();
        let json = serde_json::to_string(&digest).unwrap();
        let back: TDigest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.count(), 1000);
        assert_eq!(back.quantile(0.99), digest.quantile(0.99));
    }

    #[test]
    fn pwm_fit_recovers_an_exponential_tail() {
        // Exponential(mean 100) quantiles as a deterministic sample.
        let sample: Vec<f64> = (1..=400)
            .map(|i| -100.0 * (1.0 - f64::from(i) / 401.0).ln())
            .collect();
        let (shape, scale) = fit_gpd_pwm(&sample).unwrap();
        assert!(shape.abs() < 0.08, "shape {shape}");
        assert!((scale - 100.0).abs() < 10.0, "scale {scale}");

        let fit = TailFit::fit(&sample, 0.9).unwrap();
        assert!(fit.threshold > 0.0);
        let q99 = fit.quantile(0.99);
        // True q99 of Exponential(100) is 460.5.
        assert!((q99 - 460.5).abs() < 60.0, "{q99}");
        assert!(q99 >= fit.threshold);
        assert!(fit_gpd_pwm(&[]).is_none());
    }

    #[test]
    fn reaction_window_starts_at_the_prior_and_clamps() {
        let mut window = ReactionWindow::default();
        assert!((window.secs() - 300.0).abs() < 1e-9);
        window.record(Duration::from_secs(1));
        assert!((window.secs() - 5.0).abs() < 1e-9, "{}", window.secs());
        window.record(Duration::from_hours(3));
        assert!(window.secs() <= 1800.0);
        assert_eq!(window.observations(), 2);
    }

    #[test]
    fn reaction_windows_and_automatic_reserve_samples_belong_to_each_mount() {
        let dir = tempfile::tempdir().unwrap();
        let mut stats = BurstStats::new(dir.path().join(SNAPSHOT_FILE_NAME));
        let fast = Path::new("/fast");
        let slow = Path::new("/slow");
        let start = Instant::now();
        stats.record_cycle(fast, Duration::from_secs(5));
        for mount in [fast, slow] {
            stats.observe(mount, start, 0);
            stats.observe(mount, start + Duration::from_secs(6), 1_000);
        }
        assert_eq!(stats.reaction_window(fast).secs(), 5.0);
        assert_eq!(stats.reaction_window(slow).secs(), 300.0);
        assert_eq!(stats.reaction_window(slow).observations(), 0);
        assert_eq!(stats.mount(fast).unwrap().windows(), 1);
        assert_eq!(stats.mount(slow).unwrap().windows(), 0);
        assert_eq!(
            stats.automatic_estimate(fast, 100).unwrap().window_secs,
            5.0
        );
        assert!(stats.automatic_estimate(slow, 100).is_none());

        stats.record_cycle(slow, Duration::from_secs(60));
        stats.observe(slow, start + Duration::from_secs(60), 9_000);
        assert_eq!(
            stats.automatic_estimate(slow, 100).unwrap().window_secs,
            60.0
        );
        assert_eq!(stats.reaction_window(fast).observations(), 1);
        assert_eq!(stats.reaction_window(fast).secs(), 5.0);

        stats.persist();
        let mut loaded = BurstStats::load_or_new(stats.snapshot_path.clone());
        assert_eq!(loaded.reaction_window(fast).secs(), 5.0);
        assert_eq!(loaded.reaction_window(slow).secs(), 60.0);
        // Cached reaction timings remain advice; automatic allocation needs
        // a successful current-process reaction on this exact filesystem.
        for mount in [fast, slow] {
            loaded.observe(mount, start, 0);
            loaded.observe(mount, start + Duration::from_secs(60), 1_000);
            assert!(loaded.automatic_estimate(mount, 100).is_none());
        }
    }

    #[test]
    fn windows_close_on_the_reaction_window_and_take_the_peak() {
        let mut tracker = MountBurstTracker::default();
        let t0 = Instant::now();
        tracker.observe(t0, 1_000, 60.0);
        tracker.observe(t0 + Duration::from_secs(10), 5_000, 60.0);
        // Reclaimed inside the window: the peak still counts.
        tracker.observe(t0 + Duration::from_secs(20), 1_000, 60.0);
        assert_eq!(tracker.windows(), 0);
        tracker.observe(t0 + Duration::from_secs(61), 1_500, 60.0);
        assert_eq!(tracker.windows(), 1);
        assert_eq!(tracker.raw.back().copied(), Some(4_000.0));
        // A shrinking mount contributes a zero, never a negative.
        tracker.observe(t0 + Duration::from_secs(130), 200, 60.0);
        assert_eq!(tracker.raw.back().copied(), Some(0.0));

        let estimate = tracker.estimate(4096, 60.0);
        assert_eq!(estimate.method, ReserveMethod::Floor);
        assert_eq!(estimate.bytes, 8192);
        assert_eq!(estimate.file_count(4096), 2);
        assert_eq!(estimate.horizon_minutes(8192), None);
    }

    #[test]
    fn adaptive_reserve_automatic_demand_does_not_inherit_saved_history() {
        let dir = tempfile::tempdir().unwrap();
        let mount = Path::new("/data");
        let mut stats = BurstStats::new(dir.path().join(SNAPSHOT_FILE_NAME));
        for _ in 0..60 {
            stats.mount_mut(mount).push_sample(1_000_000_000.0);
        }
        assert!(stats.persist_current());
        let mut loaded = BurstStats::load_or_new(stats.snapshot_path.clone());
        assert!(loaded.estimate(mount, 8192).unwrap().bytes >= 1_000_000_000);
        assert!(loaded.automatic_estimate(mount, 8192).is_none());
        loaded.record_cycle(mount, Duration::from_secs(5));
        let start = Instant::now();
        for step in 0..=60 {
            loaded.observe_with_max_gap(
                mount,
                start + Duration::from_secs(step * 6),
                step * 100,
                Duration::from_secs(30),
            );
        }
        assert_eq!(
            loaded.automatic_estimate(mount, 8192).unwrap().bytes,
            16_384
        );
        *loaded.mount_mut(mount) = MountBurstTracker::default();
        assert!(
            loaded.automatic_estimate(mount, 8192).is_none(),
            "a replacement filesystem starts fresh"
        );
    }

    #[test]
    fn adaptive_reserve_telemetry_outage_is_not_a_reaction_window_burst() {
        let mut tracker = MountBurstTracker::default();
        let start = Instant::now();
        let gap = Some(Duration::from_secs(30));
        tracker.observe_with_max_gap(start, 0, 60.0, gap);
        tracker.observe_with_max_gap(start + Duration::from_secs(15), 100, 60.0, gap);
        tracker.observe_with_max_gap(start + Duration::from_secs(3600), 1_000_000, 60.0, gap);
        assert_eq!(tracker.windows(), 0);
        for step in 1..=4 {
            tracker.observe_with_max_gap(
                start + Duration::from_secs(3600 + step * 15),
                1_000_000 + step * 100,
                60.0,
                gap,
            );
        }
        assert_eq!(tracker.raw.back(), Some(&400.0));
    }

    #[test]
    fn adaptive_reserve_windows_exclude_own_growth_and_delayed_samples() {
        let mut tracker = MountBurstTracker::default();
        let t0 = Instant::now();
        tracker.push_sample(4_000.0);
        tracker.observe(t0, 1_000, 60.0);
        tracker.observe(t0 + Duration::from_secs(10), 5_000, 60.0);
        tracker.interrupt(t0 + Duration::from_secs(20));
        // These native observations completed before the allocation receipt.
        tracker.observe(t0 + Duration::from_secs(15), 1_000, 60.0);
        tracker.observe(t0 + Duration::from_secs(20), 1_000, 60.0);
        assert!(tracker.window.is_none());
        // The 1 MB reserve itself must never become a workload burst.
        tracker.observe(t0 + Duration::from_secs(21), 1_001_000, 60.0);
        tracker.observe(t0 + Duration::from_secs(82), 1_001_500, 60.0);
        assert_eq!(tracker.windows(), 2);
        assert_eq!(
            tracker.raw.iter().copied().collect::<Vec<_>>(),
            [4_000.0, 500.0]
        );
    }

    #[test]
    fn adaptive_reserve_window_interruption_survives_history_merge() {
        let t0 = Instant::now();
        let mut live = MountBurstTracker::default();
        live.interrupt(t0);
        let mut older = MountBurstTracker::default();
        older.push_sample(500.0);
        live.merge_older(older);
        live.observe(t0, 0, 60.0);
        assert!(live.window.is_none());
        live.observe(t0 + Duration::from_secs(1), 1_000_000, 60.0);
        live.observe(t0 + Duration::from_secs(62), 1_000_000, 60.0);
        assert_eq!(live.windows(), 2);
        assert_eq!(live.raw.back(), Some(&0.0));
    }

    fn window_sample(readings: &[u64]) -> f64 {
        let mut tracker = MountBurstTracker::default();
        let now = Instant::now();
        let count = u64::try_from(readings.len()).unwrap();
        #[allow(clippy::cast_precision_loss)]
        let window_secs = (count + 1) as f64;
        for (index, &used) in readings.iter().enumerate() {
            tracker.observe(
                now + Duration::from_secs(u64::try_from(index).unwrap()),
                used,
                window_secs,
            );
        }
        tracker.observe(
            now + Duration::from_secs(count + 1),
            *readings.last().unwrap(),
            window_secs,
        );
        assert_eq!(tracker.windows(), 1);
        tracker.raw.back().copied().unwrap()
    }

    #[test]
    fn regrowth_after_cleanup_is_a_nonzero_window_sample() {
        // A mount starts at 100 GiB used, releases 12 GiB, then receives
        // 8 GiB of writes. All later readings are below the initial usage.
        let gib = 1u64 << 30;
        assert_eq!(
            window_sample(&[100 * gib, 88 * gib, 96 * gib]),
            8.0 * 1_073_741_824.0
        );
    }

    #[test]
    fn growth_preserves_chronology_instead_of_using_the_global_range() {
        assert_eq!(window_sample(&[1_000, 5_000, 0, 2_000]), 4_000.0);
        assert_eq!(window_sample(&[9_000, 8_000, 2_000, 0]), 0.0);
    }

    #[test]
    fn repeated_cleanup_cycles_measure_peak_headroom_not_total_io() {
        assert_eq!(window_sample(&[10, 20, 10, 20]), 10.0);
        assert_eq!(window_sample(&[9_000, 1_000, 3_000, 500, 4_000]), 3_500.0);
    }

    #[test]
    fn window_rotation_does_not_reuse_the_previous_low_water_mark() {
        let mut tracker = MountBurstTracker::default();
        let now = Instant::now();
        tracker.observe(now, 100, 60.0);
        tracker.observe(now + Duration::from_secs(10), 10, 60.0);
        tracker.observe(now + Duration::from_secs(60), 80, 60.0);
        assert_eq!(tracker.raw.back().copied(), Some(70.0));
        tracker.observe(now + Duration::from_secs(120), 85, 60.0);
        assert_eq!(tracker.raw.back().copied(), Some(5.0));
    }

    #[test]
    fn stale_readings_do_not_create_bursts_or_delay_completion() {
        let mut tracker = MountBurstTracker::default();
        let now = Instant::now();
        tracker.observe(now, 100, 60.0);
        tracker.observe(now + Duration::from_secs(20), 110, 60.0);
        tracker.observe(now + Duration::from_secs(10), 0, 60.0);
        tracker.observe(now + Duration::from_secs(60), 120, 60.0);
        assert_eq!(tracker.raw.back().copied(), Some(20.0));
        tracker.observe(now + Duration::from_secs(30), 0, 60.0);
        tracker.observe(now + Duration::from_secs(120), 125, 60.0);
        assert_eq!(tracker.raw.back().copied(), Some(5.0));
        assert_eq!(tracker.windows(), 2);
    }

    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn growth_handles_u64_extremes_without_wrapping() {
        assert_eq!(window_sample(&[u64::MAX, 0]), 0.0);
        assert_eq!(window_sample(&[u64::MAX, 0, u64::MAX]), u64::MAX as f64);
    }

    #[test]
    fn repeated_readings_do_not_manufacture_reserve_demand() {
        assert_eq!(window_sample(&[100, 100, 100, 100]), 0.0);
        assert_eq!(window_sample(&[100, 20, 20, 60, 60]), 40.0);
    }

    #[test]
    fn reclaimed_then_refilled_mount_rebuilds_and_persists_its_measured_reserve() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SNAPSHOT_FILE_NAME);
        let mut stats = BurstStats::new(path.clone());
        let mount = Path::new("/data");
        stats.record_cycle(mount, Duration::from_secs(60));
        let now = Instant::now();
        let gib = 1u64 << 30;
        stats.observe(mount, now, 100 * gib);
        for window in 0..QUANTILE_WINDOWS {
            let start = now + Duration::from_secs(window * 60);
            stats.observe(mount, start + Duration::from_secs(10), 88 * gib);
            stats.observe(mount, start + Duration::from_secs(20), 96 * gib);
            stats.observe(mount, start + Duration::from_secs(60), 100 * gib);
        }
        let estimate = stats.estimate(mount, gib).unwrap();
        assert_eq!(estimate.method, ReserveMethod::Quantile);
        assert_eq!(estimate.windows, QUANTILE_WINDOWS);
        assert_eq!(estimate.burst_q99_bytes, 12 * gib);
        assert_eq!(estimate.bytes, 12 * gib);
        assert_eq!(estimate.file_count(gib), 12);
        stats.persist();
        let loaded = BurstStats::load_or_new(path);
        assert_eq!(loaded.estimate(mount, gib), Some(estimate));
        assert!(loaded.mount(mount).unwrap().window.is_none());
    }

    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn estimate_uses_the_tail_then_the_quantile() {
        let mut tracker = MountBurstTracker::default();
        for i in 0..TAIL_WINDOWS {
            #[allow(clippy::cast_precision_loss)]
            tracker.push_sample(1_000.0 * (i + 1) as f64);
        }
        let tail = tracker.estimate(100, 300.0);
        assert_eq!(tail.method, ReserveMethod::Tail);
        // Never below the empirical 0.9 quantile of the samples (9_000).
        assert!(tail.burst_q99_bytes >= 9_000, "{tail:?}");
        assert!(tail.bytes >= tail.floor_bytes);

        for _ in TAIL_WINDOWS..QUANTILE_WINDOWS {
            tracker.push_sample(500.0);
        }
        let quantile = tracker.estimate(100, 300.0);
        assert_eq!(quantile.method, ReserveMethod::Quantile);
        assert!(quantile.burst_q99_bytes >= 9_000, "{quantile:?}");
        assert!(quantile.burst_q99_bytes <= 10_000, "{quantile:?}");
        let rate = quantile.burst_bytes_per_sec().unwrap();
        assert!((rate - quantile.burst_q99_bytes as f64 / 300.0).abs() < 1e-9);
    }

    /// A writer that lands 1 GiB in 30 s every 10 min (and is reclaimed in
    /// between) must yield a reserve of at least 1 GiB.
    #[test]
    fn bursty_writer_yields_a_reserve_of_at_least_one_gib() {
        let gib = 1u64 << 30;
        let mut stats = BurstStats::new(PathBuf::from("/nonexistent/burst.bin"));
        let mount = Path::new("/data");
        let t0 = Instant::now();
        let base = 100 * gib;
        // 24 hours at 15 s: cycle of 600 s, the burst fills over 0..30 s
        // and is reclaimed at 300 s.
        for step in 0..(24 * 3600 / 15) {
            let secs = step * 15;
            let phase = secs % 600;
            let used = if phase < 30 {
                base + gib * phase / 30
            } else if phase < 300 {
                base + gib
            } else {
                base
            };
            stats.observe(mount, t0 + Duration::from_secs(secs), used);
        }
        let estimate = stats.estimate(mount, 64 << 20).unwrap();
        assert!(estimate.windows >= QUANTILE_WINDOWS, "{estimate:?}");
        assert_eq!(estimate.method, ReserveMethod::Quantile);
        assert!(estimate.bytes >= gib, "{estimate:?}");
        assert_eq!(estimate.file_count(64 << 20), 16);
        let horizon = estimate.horizon_minutes(gib).unwrap();
        assert!((horizon - 5.0).abs() < 0.5, "{horizon}");
    }

    #[test]
    fn snapshot_round_trips_and_ignores_other_versions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SNAPSHOT_FILE_NAME);
        let mut stats = BurstStats::new(path.clone());
        let mount = Path::new("/data");
        stats.record_cycle(mount, Duration::from_secs(120));
        for i in 0..20 {
            stats.mount_mut(mount).push_sample(f64::from(i) * 1e6);
        }
        stats.persist();
        assert!(path.exists());

        let loaded = BurstStats::load_or_new(path.clone());
        assert_eq!(loaded.reaction_window(mount).observations(), 1);
        assert_eq!(
            loaded.mount(mount).map(MountBurstTracker::windows),
            Some(20)
        );
        assert_eq!(
            loaded.estimate(mount, 4096).map(|e| e.burst_q99_bytes),
            stats.estimate(mount, 4096).map(|e| e.burst_q99_bytes)
        );

        fs::write(&path, b"not a snapshot").unwrap();
        let fresh = BurstStats::load_or_new(path);
        assert!(fresh.mount(mount).is_none());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(200))]

        /// Compare the streaming measurement against every ordered pair,
        /// not another implementation of the running-minimum recurrence.
        #[test]
        fn window_growth_matches_the_chronological_all_pairs_reference(
            readings in proptest::collection::vec(0u32..1_000_000, 1..80),
        ) {
            let mut expected = 0u32;
            for (index, &earlier) in readings.iter().enumerate() {
                for &later in &readings[index..] {
                    expected = expected.max(later.saturating_sub(earlier));
                }
            }
            let values: Vec<u64> = readings.iter().map(|&value| u64::from(value)).collect();
            // Samples are whole byte counts carried in f64 (exact below 2^53):
            // within half a byte is integer equality.
            let same = |sample: f64| (sample - f64::from(expected)).abs() < 0.5;
            proptest::prop_assert!(same(window_sample(&values)));
            // Demand does not depend on how much unrelated data was already
            // present when the window began.
            let shifted: Vec<u64> = values.iter().map(|value| value + (1u64 << 40)).collect();
            proptest::prop_assert!(same(window_sample(&shifted)));
        }

        /// Quantiles are monotone in `q`, bounded by the sample range, and
        /// with enough samples the median lies between the order statistics
        /// five percent of ranks either side. A t-digest bounds rank error,
        /// not value error: with an even count it returns the midpoint of the
        /// two middle values, which can be far from either (16 zeros and 16
        /// values near 1e12 give a median near 3e11).
        #[test]
        fn digest_quantiles_are_monotone_and_bounded(
            // A quarter zeros: idle windows make real samples bimodal.
            values in proptest::collection::vec(
                proptest::prop_oneof![3 => 0.0f64..1e12, 1 => proptest::strategy::Just(0.0)],
                1..600,
            ),
        ) {
            let digest = digest_of(&values);
            let mut sorted = values;
            sorted.sort_by(f64::total_cmp);
            let (min, max) = (sorted[0], sorted[sorted.len() - 1]);
            let mut previous = f64::NEG_INFINITY;
            for step in 0..=100 {
                let q = f64::from(step) / 100.0;
                let value = digest.quantile(q).unwrap();
                proptest::prop_assert!(value >= previous - 1e-6, "q={q} {value} < {previous}");
                proptest::prop_assert!(value >= min && value <= max);
                previous = value;
            }
            if sorted.len() >= 30 {
                let n = sorted.len();
                let (low, high) = (sorted[n * 45 / 100], sorted[(n * 55 / 100).min(n - 1)]);
                let median = digest.quantile(0.5).unwrap();
                proptest::prop_assert!(
                    median >= low && median <= high,
                    "median {median} outside [{low}, {high}]"
                );
            }
        }

        /// A bigger burst never lowers the reserve: feeding samples in
        /// non-decreasing order keeps the top quantile non-decreasing.
        #[test]
        fn larger_samples_never_lower_the_top_quantile(
            values in proptest::collection::vec(0.0f64..1e9, 2..300),
        ) {
            let mut ascending = values;
            ascending.sort_by(f64::total_cmp);
            let mut digest = TDigest::default();
            let mut best = 0.0f64;
            for &value in &ascending {
                digest.add(value);
                let q99 = digest.quantile(0.99).unwrap();
                proptest::prop_assert!(q99 >= best - 1e-6, "{q99} < {best}");
                best = best.max(q99);
                proptest::prop_assert!(q99 <= digest.max().unwrap() + 1e-6);
            }
        }

        /// The tail extrapolation never falls below the empirical threshold
        /// quantile and stays finite.
        #[test]
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        fn tail_extrapolation_never_below_threshold(
            values in proptest::collection::vec(0.0f64..1e9, 10..200),
        ) {
            let fit = TailFit::fit(&values, TAIL_THRESHOLD_QUANTILE).unwrap();
            let q = fit.quantile(RESERVE_QUANTILE);
            proptest::prop_assert!(q.is_finite());
            proptest::prop_assert!(q >= fit.threshold);
            let mut sorted = values;
            sorted.sort_by(f64::total_cmp);
            let n = sorted.len();
            let index = ((n as f64) * TAIL_THRESHOLD_QUANTILE).ceil().max(1.0) as usize;
            proptest::prop_assert!(q >= sorted[index.min(n) - 1]);
        }
    }
}
