//! Configuration system: TOML file + env var overrides + smart defaults.

#![allow(missing_docs)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::errors::{Result, SbhError};
use crate::daemon::notifications::NotificationConfig;
use crate::daemon::policy::{BehaviorConfig, BehaviorDispatchTable, BehaviorPreset, PolicyConfig};

/// Supplemental protection file written by `sbh protect`.
pub const SACRED_CONFIG_FILENAME: &str = "sacred.toml";

/// A key in the config file that no section declares.
///
/// Collected (not fatal) by [`Config::load`]; `sbh config validate` lists
/// them and fails under `--strict` or `[core] strict_config = true`, and the
/// daemon warns per key at startup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnknownConfigKey {
    /// Dotted key path as written, e.g. `scoring.weights` or `monitor`.
    pub path: String,
    /// "did you mean `x`?" or the replacement for a legacy README key.
    pub suggestion: Option<String>,
}

impl std::fmt::Display for UnknownConfigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.suggestion {
            Some(suggestion) => write!(f, "unknown config key `{}` ({suggestion})", self.path),
            None => write!(f, "unknown config key `{}`", self.path),
        }
    }
}

/// `[core]`: behaviour of the config loader itself and daemon-wide toggles.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CoreConfig {
    /// Refuse to start the daemon (and fail `config validate`) when the file
    /// contains keys no section declares, instead of warning about them.
    pub strict_config: bool,
    /// Serve the daemon control socket (`control.sock` beside `state.json`)
    /// that `sbh daemon ping|scan-now|reload|shutdown`, `sbh policy` and a
    /// live `sbh status` talk to. Off, the daemon answers only signals and
    /// the state file.
    pub control_socket_enabled: bool,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            strict_config: false,
            control_socket_enabled: true,
        }
    }
}

/// Full SBH configuration model.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub core: CoreConfig,
    pub pressure: PressureConfig,
    pub scanner: ScannerConfig,
    pub scoring: ScoringConfig,
    pub ballast: BallastConfig,
    pub scheduler: VoiConfig,
    pub update: UpdateConfig,
    pub telemetry: TelemetryConfig,
    pub paths: PathsConfig,
    pub notifications: NotificationConfig,
    pub dashboard: DashboardConfig,
    pub policy: PolicyConfig,
    /// Memory-by-disk behavior matrix (`preset`, `memory_never_reduces_cleanup`,
    /// `cells`). See [`BehaviorConfig`].
    pub behavior: BehaviorConfig,
    pub special_locations: SpecialLocationsConfig,
    pub system_tuning: SystemTuningConfig,
    /// Opt-in lossless compression of cold btrfs files (`[compress]`).
    pub compress: CompressConfig,
    /// Keys the loaded file contained that no section declares. Not part
    /// of the file format (never serialized; excluded from `stable_hash`).
    #[serde(skip)]
    pub unknown_keys: Vec<UnknownConfigKey>,
}

/// Parse a config file leniently: every struct rejects unknown keys, so the
/// parser is run repeatedly, removing each reported unknown key from the raw
/// table until it succeeds. The removed keys come back with did-you-mean
/// suggestions; the returned config is what a lenient parse would have
/// produced. Any other parse error is returned as-is.
fn parse_config_lenient(raw: &str) -> Result<(Config, Vec<UnknownConfigKey>)> {
    const MAX_UNKNOWN_KEYS: usize = 256;
    let mut table: toml::Table = toml::from_str(raw)?;
    let mut unknown = Vec::new();
    loop {
        match table.clone().try_into::<Config>() {
            Ok(config) => return Ok((config, unknown)),
            Err(err) => {
                let message = err.to_string();
                let Some((field, expected)) = parse_unknown_field_error(&message) else {
                    return Err(err.into());
                };
                let Some(path) = remove_unknown_key(&mut table, &field, &expected) else {
                    return Err(err.into());
                };
                let suggestion = suggest_config_key(&field, &expected, &path);
                unknown.push(UnknownConfigKey { path, suggestion });
                if unknown.len() > MAX_UNKNOWN_KEYS {
                    return Err(SbhError::InvalidConfig {
                        details: format!(
                            "more than {MAX_UNKNOWN_KEYS} unknown keys; this is not an sbh config file"
                        ),
                    });
                }
            }
        }
    }
}

/// Extract (`field`, expected keys) from serde's `unknown field` message,
/// which reads "unknown field `x`, expected one of `a`, `b`" or
/// "unknown field `x`, expected `a`".
fn parse_unknown_field_error(message: &str) -> Option<(String, Vec<String>)> {
    let rest = message.split("unknown field `").nth(1)?;
    let (field, after) = rest.split_once('`')?;
    let expected_part = after.split("expected").nth(1).unwrap_or("");
    let expected_line = expected_part.lines().next().unwrap_or("");
    let expected = expected_line
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect();
    Some((field.to_string(), expected))
}

/// Remove `field` from the table the parser complained about and return its
/// dotted path. Prefers a table whose other keys are all in `expected` (the
/// keys the complaining struct declares); falls back to the first table that
/// holds the key at all (a section with several unknown keys).
fn remove_unknown_key(table: &mut toml::Table, field: &str, expected: &[String]) -> Option<String> {
    let mut prefix = Vec::new();
    remove_unknown_key_in(table, field, expected, true, &mut prefix)
        .or_else(|| remove_unknown_key_in(table, field, expected, false, &mut prefix))
}

fn remove_unknown_key_in(
    table: &mut toml::Table,
    field: &str,
    expected: &[String],
    siblings_must_be_known: bool,
    prefix: &mut Vec<String>,
) -> Option<String> {
    if table.contains_key(field) {
        let siblings_known = table
            .keys()
            .filter(|key| key.as_str() != field)
            .all(|key| expected.iter().any(|known| known == key));
        if !siblings_must_be_known || siblings_known {
            table.remove(field);
            let mut path = prefix.clone();
            path.push(field.to_string());
            return Some(path.join("."));
        }
    }
    for (key, value) in table.iter_mut() {
        prefix.push(key.clone());
        let found = match value {
            toml::Value::Table(inner) => {
                remove_unknown_key_in(inner, field, expected, siblings_must_be_known, prefix)
            }
            toml::Value::Array(items) => items.iter_mut().enumerate().find_map(|(index, item)| {
                let toml::Value::Table(inner) = item else {
                    return None;
                };
                prefix.push(format!("[{index}]"));
                let found =
                    remove_unknown_key_in(inner, field, expected, siblings_must_be_known, prefix);
                prefix.pop();
                found
            }),
            _ => None,
        };
        prefix.pop();
        if found.is_some() {
            return found;
        }
    }
    None
}

/// Replacements for keys that older READMEs and configs used.
fn legacy_config_key_hint(path: &str) -> Option<&'static str> {
    let leaf = path.rsplit('.').next().unwrap_or(path);
    let hint = match path {
        "monitor" => {
            "the [monitor] section became [pressure]: green_min_free_pct, yellow_min_free_pct, orange_min_free_pct, red_min_free_pct, poll_interval_ms"
        }
        "logging" => "the [logging] section became [paths]: sqlite_db, jsonl_log",
        "guardrails" => {
            "guardrail settings live in [scoring] calibration_floor and [telemetry] guardrail_window_size / guardrail_min_observations"
        }
        "scoring.weights" => {
            "weights are flat keys: [scoring] location_weight, name_weight, age_weight, size_weight, structure_weight"
        }
        "ballast.per_volume_file_count" => "use [ballast] file_count",
        "ballast.per_volume_file_size_mb" => "use [ballast] file_size_bytes",
        "policy.mode" => "use [policy] initial_mode = \"observe\" | \"canary\" | \"enforce\"",
        "policy.canary_delete_cap_per_hour" => "use [policy] max_canary_deletes_per_hour",
        "policy.fallback_safe" => {
            "use [policy] kill_switch = true to hold the daemon in fallback-safe"
        }
        "scheduler.exploration_quota_fraction"
        | "scheduler.fp_risk_weight"
        | "scheduler.exploration_weight" => {
            "removed: it had no effect (the scheduler's hazard index replaced it); delete the line"
        }
        "update.background_refresh" => "removed: nothing read it; delete the line",
        "platform" => {
            "removed: [platform.macos] query_foundation_purgeable had no effect; SBH_MACOS_QUERY_FOUNDATION_PURGEABLE=0 in the environment stops the Foundation query"
        }
        _ => match leaf {
            "file_size_mb" => "use file_size_bytes",
            "scan_interval_secs" | "sample_interval_seconds" => "use [pressure] poll_interval_ms",
            "max_ballast_mb" => "use [ballast] file_count and file_size_bytes",
            "log_level" => "removed; there is no log level setting",
            _ => return None,
        },
    };
    Some(hint)
}

/// A did-you-mean for an unknown key: a legacy-key hint when the key is a
/// known relic, else the closest declared key by edit distance.
fn suggest_config_key(field: &str, expected: &[String], path: &str) -> Option<String> {
    if let Some(hint) = legacy_config_key_hint(path) {
        return Some(hint.to_string());
    }
    let threshold = (field.len() / 3).max(2);
    expected
        .iter()
        .map(|candidate| (levenshtein(field, candidate), candidate))
        .filter(|(distance, _)| *distance <= threshold)
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, candidate)| format!("did you mean `{candidate}`?"))
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            current[j + 1] = (previous[j + 1] + 1).min(current[j] + 1).min(substitution);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

/// Expand a leading `~`, `~/`, `$HOME` or `${HOME}` in a path. Anything
/// else is returned unchanged; without a `HOME` the path is left alone.
#[must_use]
pub fn expand_home_path(path: &Path) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    PathBuf::from(expand_home_str(text))
}

/// [`expand_home_path`] for string-typed paths and globs.
#[must_use]
pub fn expand_home_str(text: &str) -> String {
    let Some(home) = env::var_os("HOME") else {
        return text.to_string();
    };
    let home = home.to_string_lossy();
    for prefix in ["~/", "$HOME/", "${HOME}/"] {
        if let Some(rest) = text.strip_prefix(prefix) {
            return format!("{}/{rest}", home.trim_end_matches('/'));
        }
    }
    if text == "~" || text == "$HOME" || text == "${HOME}" {
        return home.to_string();
    }
    text.to_string()
}

/// Pressure thresholds and control knobs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PressureConfig {
    pub green_min_free_pct: f64,
    pub yellow_min_free_pct: f64,
    pub orange_min_free_pct: f64,
    pub red_min_free_pct: f64,
    /// Absolute free-space floors in bytes for the green, yellow, orange and
    /// red levels; 0 (the default) disables them. When set, all four must be
    /// set and strictly descend. A mount's level is then the less severe of
    /// the percentage rule and this one (see
    /// [`floored_free_pct_thresholds`]): on a 2 TB volume,
    /// `green_min_free_bytes = 107374182400` (100 GiB) keeps 160 GB free (8%)
    /// at Green instead of treating a fixed share of a large disk as an
    /// emergency. Small volumes are unaffected, because a floor above a
    /// level's percentage never raises that level's threshold.
    pub green_min_free_bytes: u64,
    pub yellow_min_free_bytes: u64,
    pub orange_min_free_bytes: u64,
    pub red_min_free_bytes: u64,
    pub poll_interval_ms: u64,
    /// Seconds between routine maintenance passes at Green (Q6): the
    /// hazard-driven scheduler picks the roots within `[scheduler]
    /// scan_budget_per_interval`; only high-confidence candidates are
    /// reclaimed. 0 disables maintenance passes.
    pub maintenance_interval_secs: u64,
    /// Minimum seconds between repeated behavior transitions in the same direction.
    pub behavior_hysteresis_secs: u64,
    /// Predictive pre-emption settings.
    pub prediction: PredictionConfig,
    /// `[pressure.controller]`: the per-mount PID's gains.
    pub controller: ControllerConfig,
    /// Independent finite-inode capacity thresholds (`[pressure.inodes]`).
    pub inodes: InodePressureConfig,
}

/// Available-inode pressure, independent of byte capacity and byte floors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct InodePressureConfig {
    pub enabled: bool,
    pub green_min_free_pct: f64,
    pub yellow_min_free_pct: f64,
    pub orange_min_free_pct: f64,
    pub red_min_free_pct: f64,
    /// Additional percentage points required before recovering a level.
    pub hysteresis_pct: f64,
}

impl InodePressureConfig {
    /// Strictly descending thresholds with a reachable recovery goal.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let thresholds = [
            self.green_min_free_pct,
            self.yellow_min_free_pct,
            self.orange_min_free_pct,
            self.red_min_free_pct,
        ];
        thresholds
            .iter()
            .all(|value| value.is_finite() && *value > 0.0)
            && thresholds.windows(2).all(|pair| pair[0] > pair[1])
            && self.hysteresis_pct.is_finite()
            && self.hysteresis_pct >= 0.0
            && self.green_min_free_pct + self.hysteresis_pct <= 100.0
    }
}

impl Default for InodePressureConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            green_min_free_pct: 10.0,
            yellow_min_free_pct: 5.0,
            orange_min_free_pct: 2.0,
            red_min_free_pct: 1.0,
            hysteresis_pct: 0.5,
        }
    }
}

/// Gains of the per-mount PID pressure controller (`[pressure.controller]`).
/// The setpoint and level thresholds come from `[pressure]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ControllerConfig {
    /// Proportional gain at `reference_total_bytes`.
    pub kp: f64,
    /// Integral gain.
    pub ki: f64,
    /// Derivative gain.
    pub kd: f64,
    /// Forecast feedforward gain: `kf * clamp(1 - seconds_to_red /
    /// action_horizon, 0, 1)` is added to the raw output.
    pub kf: f64,
    /// Clamp on the integral term (percent-seconds).
    pub integral_cap: f64,
    /// Points of free space a mount must clear beyond a threshold before
    /// its level steps down.
    pub hysteresis_pct: f64,
    /// Volume size at which `kp` applies unscaled; `kp` is multiplied by
    /// `sqrt(total_bytes / reference_total_bytes)`, clamped to
    /// `[kp_scale_min, kp_scale_max]`.
    pub reference_total_bytes: u64,
    pub kp_scale_min: f64,
    pub kp_scale_max: f64,
}

impl Default for ControllerConfig {
    fn default() -> Self {
        Self {
            kp: 0.25,
            ki: 0.08,
            kd: 0.02,
            kf: 0.8,
            integral_cap: 100.0,
            hysteresis_pct: 1.0,
            reference_total_bytes: 1 << 40,
            kp_scale_min: 0.5,
            kp_scale_max: 2.0,
        }
    }
}

/// Knobs for predictive pre-emptive action (EWMA → graduated response).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PredictionConfig {
    /// Master switch — when false, predictive pipeline is disabled.
    pub enabled: bool,
    /// Start pre-emptive cleanup when predicted exhaustion is within this many minutes.
    pub action_horizon_minutes: f64,
    /// Emit early-warning events when predicted exhaustion is within this many minutes.
    pub warning_horizon_minutes: f64,
    /// Minimum EWMA confidence required before any pre-emptive action.
    pub min_confidence: f64,
    /// Minimum EWMA sample count before any pre-emptive action.
    pub min_samples: u64,
    /// Threshold below which we escalate to imminent danger.
    pub imminent_danger_minutes: f64,
    /// Threshold below which imminent danger becomes critical.
    pub critical_danger_minutes: f64,
    /// Minimum confidence required during detected bursts. Higher than normal
    /// min_confidence to avoid false alarms from transient compilation spikes.
    pub burst_min_confidence: f64,
    /// Target probability that the conformal lower bound on time-to-red
    /// covers the true time (`monitor::conformal`); 0.5 <= value < 1.
    pub coverage_target: f64,
}

/// Scanner runtime implementation selector.
///
/// `V1` is the current directory-walker implementation. `V2` enables the
/// event/index-assisted scanner path behind the rollout flag while keeping all
/// destructive actions behind the existing policy and deletion gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ScannerEngineMode {
    /// Current production scanner implementation.
    #[default]
    V1,
    /// Event/index-assisted scanner rollout path.
    V2,
}

impl std::fmt::Display for ScannerEngineMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V1 => f.write_str("v1"),
            Self::V2 => f.write_str("v2"),
        }
    }
}

impl std::str::FromStr for ScannerEngineMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "v1" => Ok(Self::V1),
            "v2" => Ok(Self::V2),
            other => Err(format!(
                "invalid scanner engine {other:?}: expected \"v1\" or \"v2\""
            )),
        }
    }
}

/// Filesystem event backend selection for scanner v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ScannerEventSourceMode {
    /// Prefer a safe kernel backend when one is available; otherwise fall back
    /// to reconciliation.
    #[default]
    Auto,
    /// Force stat/mtime reconciliation without a kernel event source.
    ReconciliationOnly,
}

impl std::fmt::Display for ScannerEventSourceMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::ReconciliationOnly => f.write_str("reconciliation-only"),
        }
    }
}

impl std::str::FromStr for ScannerEventSourceMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "reconciliation-only" | "reconciliation_only" => Ok(Self::ReconciliationOnly),
            other => Err(format!(
                "invalid scanner event source {other:?}: expected \"auto\" or \"reconciliation-only\""
            )),
        }
    }
}

/// Special-location alerting (Q2): time-to-harm instead of percent alone.
///
/// A temp root is an incident when it would run out within
/// `alert_horizon_minutes` at its observed write rate, or when it is short
/// of room: below its percent buffer capped at `absolute_floor_bytes` for
/// disk-backed roots (760 GiB free on a 5.5 TiB volume is not short of
/// room), below 20% free for RAM-backed ones. What gets worse is reported at
/// once, an unchanged alert again after `alert_interval_minutes`, then after
/// twice as long each time, up to a day. Recovery counts once it has lasted
/// `alert_interval_minutes`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SpecialLocationsConfig {
    /// Cap on the percent buffer for disk-backed temp roots, in bytes.
    pub absolute_floor_bytes: u64,
    /// Alert when a location would be exhausted within this many minutes.
    pub alert_horizon_minutes: u64,
    /// Minutes until an unchanged alert is repeated for the first time.
    pub alert_interval_minutes: u64,
}

impl Default for SpecialLocationsConfig {
    fn default() -> Self {
        Self {
            absolute_floor_bytes: 32 * 1024 * 1024 * 1024,
            alert_horizon_minutes: 30,
            alert_interval_minutes: 15,
        }
    }
}

/// Scanner behavior and safety constraints.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
// Independent operator toggles on a config struct, not an encoded state machine.
#[allow(clippy::struct_excessive_bools)]
pub struct ScannerConfig {
    pub engine: ScannerEngineMode,
    pub event_source: ScannerEventSourceMode,
    pub event_watch_budget: usize,
    pub root_paths: Vec<PathBuf>,
    /// Explicitly authorize scanner reclamation beneath configured roots that
    /// are inside, are themselves, or contain Git work trees. Defaults to false
    /// for both new and existing configurations. This does not bypass candidate
    /// vetoes and does not authorize roots whose inspection is inconclusive.
    /// Ballast management is independent of this scanner-only policy.
    ///
    /// Report-only in this release (#33): the policy is not enforced, so this
    /// only clears the `doctor` / `config validate` warning for such roots.
    pub allow_source_tree_roots: bool,
    pub excluded_paths: Vec<PathBuf>,
    pub protected_paths: Vec<String>,
    /// Roots, usually excluded or protected as a whole, inside which sbh may
    /// still remove pure, idle cargo target directories (bd-232u). An agent's
    /// session scratch holds temp clones and evidence, but agents also build
    /// there with `CARGO_TARGET_DIR`. Each entry is an absolute path that may
    /// contain `*` inside a segment, as in `log_truncation.paths`. Everything
    /// else under the root stays untouchable; the checks are in
    /// `src/daemon/target_tier.rs`. Empty turns the tier off. macOS default:
    /// the agent scratch root `/private/tmp/claude-*`.
    pub target_only_roots: Vec<PathBuf>,
    /// Hours nothing inside a target-only candidate may have changed.
    pub target_only_idle_hours: u64,
    /// rch staging bases (rch's `transfer.remote_base` on a worker) that the
    /// daemon prunes through rch itself when their mount is at Orange or
    /// worse. rch keeps a copy of each synced project's source under
    /// `<base>/<project>/<tree>`; sbh rightly keeps any project source it
    /// finds, so these trees only go through `rch cache clean`, which keeps
    /// trees modified within its `--older` window and validates every path.
    /// sbh first checks each tree rch would prune for `.sbh-protect` markers,
    /// protected paths and processes using it, and leaves any project
    /// directory holding one. Linux default `/data/tmp/rch`; empty turns the
    /// tier off. See `src/daemon/rch_staging.rs`.
    pub rch_staging_bases: Vec<PathBuf>,
    /// The `rch` binary for the staging tier. Unset: the first trusted one of
    /// `/usr/local/bin/rch`, `/usr/bin/rch`, `/root/.local/bin/rch`,
    /// `/root/.cargo/bin/rch` (and the daemon user's `~/.local/bin` and
    /// `~/.cargo/bin` when it is not root). Trusted means the file and every
    /// directory above it belong to root or the daemon's user and are not
    /// group- or world-writable; anything else is never run.
    pub rch_binary: Option<PathBuf>,
    /// The daemon, `scan` and `clean` leave alone what was written to more
    /// recently than this, except that the daemon waits less for build output
    /// in temporary storage from Orange on (the temp fast-track,
    /// `scoring::TEMP_FAST_TRACK_IDLE_MINUTES`). With 5 or 10 minutes, build
    /// folders went while somebody read the build's output, and came back with
    /// the next build (bd-shbs).
    pub min_file_age_minutes: u64,
    pub max_depth: usize,
    pub parallelism: usize,
    pub follow_symlinks: bool,
    pub cross_devices: bool,
    pub dry_run: bool,
    pub max_delete_batch: usize,
    pub repeat_deletion_base_cooldown_secs: u64,
    pub repeat_deletion_max_cooldown_secs: u64,
    /// Minimum seconds to wait after a scan pass that found nothing reclaimable
    /// before running another pass triggered by the *same* sustained pressure.
    ///
    /// Belt-and-suspenders against CPU hot-loops (B6): if a pass yields zero
    /// reclaimable candidates, re-scanning immediately just burns a core. This
    /// cooldown forces a pause. Forced/operator scans and rising pressure (Red/
    /// Critical) bypass it. `0` disables the cooldown (legacy behavior).
    pub min_rescan_interval_secs: u64,
    /// Ceiling on the share of wall-clock time the scanner may spend scanning,
    /// as a percentage. `0` — or any value `>= 100` — disables the limiter
    /// (legacy behavior).
    ///
    /// `min_rescan_interval_secs` only paces *unproductive* passes. On a
    /// chronically-full host every pass reclaims a trickle, so the empty-pass
    /// counter resets forever, the Red/Critical bypass never expires, and the
    /// daemon re-walks back-to-back and pins a core (#15). This is the missing
    /// floor: after a pass lasting `T`, the next pressure-driven pass waits at
    /// least `T * (100 - pct) / pct`.
    ///
    /// Bounds *scanning time*, not core count — the scan is parallel (see
    /// `parallelism`), so the process-wide CPU share lands near
    /// `pct * parallelism`, not `pct` of one core. The wait is clamped to a 5s
    /// floor and a 5min ceiling so a fast pass cannot busy-wait and a
    /// budget-exhausting pass cannot stall reclaim on a filling disk.
    ///
    /// Forced/operator scans and config reloads always bypass it.
    pub max_scan_duty_cycle_pct: u8,
    /// Maximum wall-clock seconds for a single scan pass. 0 = use built-in default.
    pub scan_time_budget_secs: u64,
    /// Maximum wall-clock seconds the *priority pre-scan* phase may take
    /// before the pass moves on to the general walker. 0 = no separate
    /// limit (the pre-scan may use the whole pass budget).
    ///
    /// The pre-scan is the shallow depth-1..3 sweep for the big obvious
    /// artifact directories. It runs first because it finds multi-GB
    /// `target/` and `node_modules/` trees in seconds; but on a host with
    /// hundreds of repositories it cannot finish, and before 0.6.2 that
    /// aborted the whole pass — the general walker never ran at all, and the
    /// pre-scan restarted from the same leading directories every time
    /// (`scan complete: 0 entries, 0 candidates`). Truncating only the
    /// *phase*, with `scanner.prescan_cursor` resuming where it stopped,
    /// makes a large tree get covered across passes instead of never.
    pub prescan_time_budget_secs: u64,
    /// Layer 7: at Green (and for manual `clean`) candidates are moved into
    /// `<mount>/.sbh/quarantine` instead of unlinked, restorable with
    /// `sbh undo <decision-id>`; pressure drains the quarantine oldest-first
    /// before any new deletion.
    pub quarantine_enabled: bool,
    /// Hours a quarantined entry is kept before it is unlinked for good.
    pub quarantine_ttl_hours: u64,
    /// Share of the volume the quarantine may hold; beyond it the oldest
    /// entries are unlinked.
    pub quarantine_max_bytes_pct: u8,
    /// Seconds to reuse active file/process/mmap evidence before refreshing.
    /// 0 disables caching and forces a fresh probe on demand.
    pub active_reference_cache_ttl_secs: u64,
    /// Minimum candidate size before running expensive active-reference probes.
    /// 0 checks every candidate.
    pub active_reference_min_size_bytes: u64,
    /// When a pressured device has no configured `root_paths` on any of its
    /// mounts (and `cross_devices` is off), scan the known-safe cache
    /// locations on that device (`~/.cache/pip`, cargo registry caches, npm
    /// `_cacache`, Trash, `/var/tmp/*`, ...) as opaque candidates instead of
    /// doing nothing.
    /// Every veto and the executor pre-flight still apply. Turn off on shared
    /// multi-user hosts where other users' caches must stay untouched.
    pub catalog_roots_on_pressured_device: bool,
    /// macOS: also scan the per-user temp dir (`$TMPDIR`,
    /// `/var/folders/<x>/<y>/T`), where cargo test tempdirs and most tools
    /// write. The default roots (`/tmp`, `/var/tmp`) resolve to
    /// `/private/...` there and never reach it. Added at load unless a root
    /// already covers it. No effect on other platforms. A temp dir root,
    /// added here or configured, also brings its sibling `X` with the v2
    /// engine, where crashed browsers leave their app clones.
    pub include_user_temp_dir: bool,
    /// How often (seconds) a catalog scan may repeat on the same mount at the
    /// same pressure level; a rising level re-arms it immediately.
    pub catalog_rescan_interval_secs: u64,
    /// Active append-only log truncation policy.
    ///
    /// Standard delete is blocked by the FileOpen veto when a process holds a
    /// write fd on a growing log. This policy lets the daemon reclaim space by
    /// `ftruncate`-ing matching files in place, which preserves the open fd so
    /// the writer keeps logging into the same (now sparse) file.
    pub log_truncation: LogTruncationConfig,
}

/// Active-log truncate-in-place policy.
///
/// Matches by a small custom path-pattern language to avoid pulling in a glob
/// dependency. Each `paths` entry is an absolute path that may contain a
/// literal `*` wildcard inside a segment — matched against direct children of
/// that segment (e.g. `/home/*/.codex/log/codex-tui.log` expands to one file
/// per home). Other wildcard characters such as `?` are treated literally.
/// `~` and `$HOME` are NOT expanded; configure absolute paths explicitly.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct LogTruncationConfig {
    /// Master switch. Disabled by default for backward compatibility with
    /// existing deployments; enable explicitly per-host once paths are vetted.
    pub enabled: bool,
    /// Path patterns to consider. See struct-level docs for the pattern grammar.
    pub paths: Vec<String>,
    /// Minimum file size before truncation is attempted. Set high enough that
    /// a routine ad-hoc log isn't truncated mid-write under low pressure.
    pub min_size_bytes: u64,
    /// Free-percent ceiling below which truncation is allowed even on files
    /// younger than `min_age_minutes`. Above this threshold, only files that
    /// have not been modified for `min_age_minutes` are eligible. 100 disables
    /// the pressure gate (always-eligible if size threshold met).
    pub pressure_free_pct_ceiling: u8,
    /// Minimum file mtime age (minutes) before truncation in non-pressure mode.
    /// Prevents truncating a log that's actively being written under healthy
    /// disk conditions just because it crossed the size threshold.
    pub min_age_minutes: u64,
}

/// Multi-factor score weights and decision-theoretic losses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringConfig {
    pub min_score: f64,
    pub location_weight: f64,
    pub name_weight: f64,
    pub age_weight: f64,
    pub size_weight: f64,
    pub structure_weight: f64,
    pub false_positive_loss: f64,
    pub false_negative_loss: f64,
    pub calibration_floor: f64,
    /// Posterior-abandoned floor applied to candidates whose *structural*
    /// evidence is definite (validated `CACHEDIR.TAG`, Rust build markers, Go
    /// build cache, `node_modules` under a temp root, DerivedData, Electron
    /// caches). The floor changes only the prior fed into the expected-loss
    /// decision; every veto still runs first. Default 0.85.
    pub posterior_floor_definite: f64,
    /// Hours a candidate must have been idle before a Green or Yellow daemon
    /// pass deletes it, and before `posterior_floor_definite` applies there
    /// (bd-i9uh). Without it a definite cargo target 30 minutes idle was
    /// deleted on a disk with room to spare and rebuilt the same day. Orange
    /// and above, and an operator's own `sbh scan` or `sbh clean`, delete
    /// and apply the floor at any age past `scanner.min_file_age_minutes`.
    /// 0 turns the requirement off. Default 12, rch's own idle floor for a
    /// per-job target.
    pub definite_floor_maintenance_idle_hours: u64,
    /// Regret labels (Q4): a deletion recreated within this many minutes
    /// while a process uses the parent directory is a regret.
    pub regret_window_minutes: u64,
    /// Tolerated regret rate for categories whose decisions are mostly
    /// Definite, and for the rest; the Clopper-Pearson bound's excess over
    /// it lowers the category's calibration factor.
    pub regret_alpha_definite: f64,
    pub regret_alpha_likely: f64,
    /// How long a category's deletions pause after its regret e-process
    /// alarms.
    pub regret_suspend_minutes: u64,
    /// W1 batch planner: the expected loss one batch may risk per pressure
    /// level, as a multiple of `false_positive_loss` (Critical unbounded).
    pub batch_risk_budget_by_level: crate::scanner::planner::RiskBudgetByLevel,
}

/// Ballast allocation settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct BallastConfig {
    pub file_count: usize,
    pub file_size_bytes: u64,
    pub replenish_cooldown_minutes: u64,
    /// Automatically provision ballast pools on each monitored volume.
    pub auto_provision: bool,
    /// Per-volume overrides keyed by mount-point path (e.g., "/data").
    /// Uses BTreeMap for stable ordering in hash generation.
    #[serde(default)]
    pub overrides: BTreeMap<String, BallastVolumeOverride>,
}

/// Per-volume override for ballast pool settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct BallastVolumeOverride {
    /// Whether to provision a ballast pool on this volume (default: true).
    pub enabled: bool,
    /// Override file count for this volume.
    pub file_count: Option<usize>,
    /// Override file size in bytes for this volume.
    pub file_size_bytes: Option<u64>,
}

impl Default for BallastVolumeOverride {
    fn default() -> Self {
        Self {
            enabled: true,
            file_count: None,
            file_size_bytes: None,
        }
    }
}

impl BallastConfig {
    /// Resolve effective file_count for a given mount point, applying overrides.
    #[must_use]
    pub fn effective_file_count(&self, mount_path: &str) -> usize {
        let key = strip_trailing_separator(mount_path);
        self.overrides
            .get(key)
            .and_then(|o| o.file_count)
            .unwrap_or(self.file_count)
    }

    /// Resolve effective file_size_bytes for a given mount point, applying overrides.
    #[must_use]
    pub fn effective_file_size_bytes(&self, mount_path: &str) -> u64 {
        let key = strip_trailing_separator(mount_path);
        self.overrides
            .get(key)
            .and_then(|o| o.file_size_bytes)
            .unwrap_or(self.file_size_bytes)
    }

    /// Check whether a volume is enabled for ballast (disabled via override).
    #[must_use]
    pub fn is_volume_enabled(&self, mount_path: &str) -> bool {
        let key = strip_trailing_separator(mount_path);
        self.overrides.get(key).is_none_or(|o| o.enabled)
    }
}

/// Tuning knobs for the VOI scan scheduler.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct VoiConfig {
    /// Master switch.
    pub enabled: bool,
    /// Maximum number of paths to scan per scheduling interval.
    pub scan_budget_per_interval: usize,
    /// Weight for the visit-cost penalty (`w_c` in the Q6 index).
    pub io_cost_weight: f64,
    /// Forecast-error threshold: if MAPE exceeds this, switch to fallback.
    pub forecast_error_threshold: f64,
    /// Number of consecutive windows with high forecast error before triggering fallback.
    pub fallback_trigger_windows: u32,
    /// Number of consecutive windows with acceptable error to exit fallback.
    pub recovery_trigger_windows: u32,
    /// Minimum scans of a path before its forecast is considered reliable.
    pub min_observations_for_forecast: u32,
    /// Alpha value for EWMA smoothing of per-path statistics.
    pub ewma_alpha: f64,
}

impl Default for VoiConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            scan_budget_per_interval: 5,
            io_cost_weight: 0.1,
            forecast_error_threshold: 0.5,
            fallback_trigger_windows: 3,
            recovery_trigger_windows: 5,
            min_observations_for_forecast: 3,
            ewma_alpha: 0.3,
        }
    }
}

/// Logging and stats-collector tuning.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryConfig {
    pub fs_cache_ttl_ms: u64,
    pub ewma_base_alpha: f64,
    pub ewma_min_alpha: f64,
    pub ewma_max_alpha: f64,
    pub ewma_min_samples: u64,
    /// Size of the EWMA rate history ring buffer for burst detection.
    pub ewma_rate_history_size: usize,
    /// Rolling window size for the adaptive guard calibration tracking.
    pub guardrail_window_size: usize,
    /// Minimum observations before the adaptive guard can transition to PASS.
    pub guardrail_min_observations: usize,
    /// RSS threshold that emits self-monitor warnings.
    pub daemon_rss_warning_bytes: u64,
    /// RSS hard cap that makes the daemon exit nonzero for service restart.
    pub daemon_rss_hard_limit_bytes: u64,
    /// CPU budget for the daemon as percent of one core (Q7): a token bucket
    /// with a 5 s burst that scanner passes, pre-scans, maintenance, index work
    /// and the monitor tick all draw from, but not a compression pass; in
    /// deficit the daemon yields. Critical monitor ticks, ballast release, state
    /// writes and heartbeats never wait; automatic Critical scans still use a
    /// finite funded slice. 0 disables pacing; accounting still shows in
    /// `sbh status`.
    pub cpu_budget_pct: u8,
    /// Depth of the CPU token bucket in CPU-seconds: the most a single
    /// discretionary scan pass may spend, and the size of the burst the
    /// daemon may take above `cpu_budget_pct` before it is paced.
    ///
    /// Clamped to `[1.0, 600.0]`. Raise it on a host with a very large tree
    /// whose passes are genuinely CPU-hungry; the default 5 s is ample for
    /// the I/O-bound case because the pass is charged its *measured* rusage
    /// delta, not a worst-case `threads x wall` model.
    pub cpu_budget_burst_secs: f64,
    /// Write a Prometheus textfile export (`metrics.prom` beside
    /// `state.json`) with every state write, for node_exporter's textfile
    /// collector. Off removes any stale export at startup.
    pub metrics_enabled: bool,
}

/// Update-check behavior, cache policy, and opt-out controls.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateConfig {
    pub enabled: bool,
    pub metadata_cache_ttl_seconds: u64,
    pub metadata_cache_file: PathBuf,
    pub notices_enabled: bool,
}

/// System-level (OS kernel) tuning that complements sbh's own controls.
///
/// Currently models kernel writeback (dirty-page) limit tuning. On high-RAM
/// hosts the default percentage-based `vm.dirty_ratio` knobs let many GB of
/// dirty pages pile up and then flush in bursts through kernel writeback threads
/// that ignore `ionice`, stalling interactive I/O. sbh recommends — and, when
/// invoked with privilege, applies — absolute byte limits sized to the backing
/// device's write bandwidth. This is never done by the daemon at runtime: it is
/// surfaced by `sbh doctor --system` and applied by `sbh tune --apply` or `sbh
/// install` (both root-gated, backup-first, reversible).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct SystemTuningConfig {
    /// Master switch for writeback tuning detection/recommendation.
    pub writeback_enabled: bool,
    /// Apply + persist writeback tuning during `sbh install` when run as root.
    pub writeback_auto_apply_on_install: bool,
    /// Target seconds for the background dirty pool to drain at device bandwidth.
    pub writeback_target_drain_secs: f64,
    /// Hard-limit (`vm.dirty_bytes`) multiple of the background limit.
    pub writeback_hard_ratio: u64,
    /// Floor for `vm.dirty_background_bytes`.
    pub writeback_min_background_bytes: u64,
    /// Ceiling for `vm.dirty_background_bytes`.
    pub writeback_max_background_bytes: u64,
    /// Run the on-volume bandwidth micro-benchmark when applying.
    pub writeback_benchmark_enabled: bool,
    /// Byte budget for the bandwidth micro-benchmark write.
    pub writeback_benchmark_bytes: u64,
    /// Effective dirty-pool size above which `doctor` warns (ratio-mode hosts).
    pub writeback_pool_warn_bytes: u64,
    /// Path of the persisted sysctl.d snippet.
    pub writeback_sysctl_path: PathBuf,
}

impl Default for SystemTuningConfig {
    fn default() -> Self {
        Self {
            writeback_enabled: true,
            writeback_auto_apply_on_install: true,
            writeback_target_drain_secs: 1.0,
            writeback_hard_ratio: 4,
            writeback_min_background_bytes: 256 * 1024 * 1024,
            writeback_max_background_bytes: 2 * 1024 * 1024 * 1024,
            writeback_benchmark_enabled: true,
            writeback_benchmark_bytes: 96 * 1024 * 1024,
            writeback_pool_warn_bytes: 4 * 1024 * 1024 * 1024,
            writeback_sysctl_path: PathBuf::from("/etc/sysctl.d/99-sbh-writeback.conf"),
        }
    }
}

/// Daemon tier that rewrites cold files on btrfs compressed (`[compress]`).
///
/// Off by default. Lossless: each rewritten file's stamp is rechecked between
/// chunks and its SHA-256 re-read from disk. Files that are open, mapped,
/// leased, younger than `policy.min_age_secs` or share extents are skipped,
/// and a root on another filesystem is never touched.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CompressConfig {
    /// Run compression passes from the daemon. Enabling it stands in for the
    /// CLI's `--quiescent`: a snapshot or reflink made during a pass keeps
    /// the old extents alive, so those bytes are not freed until it goes.
    pub enabled: bool,
    /// Directories whose cold files may be compressed (absolute, at most 32).
    pub roots: Vec<PathBuf>,
    /// Lowest pressure level of a root's mount at which a pass may start:
    /// green, yellow, orange, red or critical.
    pub start_level: String,
    /// Minimum minutes between the starts of two passes.
    pub interval_minutes: u64,
    /// Consent to btrfs's COMPRESS_ZSTD incompat flag, which the first zstd
    /// write sets for good (mounting then needs Linux 4.14 or later).
    pub allow_zstd_feature: bool,
    /// Admission and work limits of one pass.
    pub policy: crate::scanner::compression::CompressionPolicy,
}

impl Default for CompressConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            roots: Vec::new(),
            start_level: "yellow".to_string(),
            interval_minutes: 30,
            allow_zstd_feature: false,
            policy: crate::scanner::compression::CompressionPolicy::default(),
        }
    }
}

/// Most walker threads the default gives a host.
///
/// A walk is syscall-bound, and past a few threads the kernel's shared
/// locks cost more than the threads gain. Measured on a 64-thread host
/// (2026-12-09, 60,913 directories, the same scan): 1 thread 21.5 CPU-s in
/// 21.5 s, 4 threads 25.1 CPU-s in 12.9 s, 8 threads 30.4 CPU-s in 11.5 s,
/// 32 threads (the old `nproc / 2`) 68.9 CPU-s in 11.2 s. Under the daemon's
/// CPU budget the extra threads only shrank how far a pass got.
pub const MAX_DEFAULT_SCANNER_PARALLELISM: usize = 8;

fn default_scanner_parallelism() -> usize {
    std::thread::available_parallelism()
        .map_or(2, |n| n.get().saturating_div(2).max(1))
        .min(MAX_DEFAULT_SCANNER_PARALLELISM)
}

/// The rch staging bases the daemon prunes by default.
///
/// This is where rch workers on this fleet stage synced sources
/// (`transfer.remote_base`). An absent base is skipped.
#[must_use]
pub fn default_rch_staging_bases() -> Vec<PathBuf> {
    if cfg!(target_os = "linux") {
        vec![PathBuf::from("/data/tmp/rch")]
    } else {
        Vec::new()
    }
}

/// Whether a root a tier walks names a directory below the filesystem root:
/// not `/` itself, and with no `..` that would walk out of the directory it
/// names (`Path::components` already drops an inner `.`).
fn names_a_directory_below_root(root: &Path) -> bool {
    use std::path::Component;
    !root
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
        && root
            .components()
            .any(|component| matches!(component, Component::Normal(_)))
}

impl ScannerConfig {
    /// Reject target-only roots the tier could not bound: relative paths, the
    /// filesystem root, `.` or `..` components (which would walk outside the
    /// directory the pattern names), and more roots or a shorter idle window
    /// than an operator plausibly means.
    fn validate_target_only(&self) -> Result<()> {
        let invalid = |details: String| SbhError::InvalidConfig { details };
        if self.target_only_roots.len() > 32 {
            return Err(invalid(format!(
                "scanner.target_only_roots lists at most 32 roots, got {}",
                self.target_only_roots.len()
            )));
        }
        if let Some(root) = self
            .target_only_roots
            .iter()
            .find(|root| !root.is_absolute())
        {
            return Err(invalid(format!(
                "scanner.target_only_roots must be absolute: {}",
                root.display()
            )));
        }
        if let Some(root) = self
            .target_only_roots
            .iter()
            .find(|root| !names_a_directory_below_root(root))
        {
            return Err(invalid(format!(
                "scanner.target_only_roots must name a directory below the filesystem root, without . or ..: {}",
                root.display()
            )));
        }
        if self.target_only_idle_hours == 0 {
            return Err(invalid(
                "scanner.target_only_idle_hours must be at least 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Reject rch staging settings the tier could not bound: more than a
    /// handful of bases, relative paths, the filesystem root, `.` or `..`.
    fn validate_rch_staging(&self) -> Result<()> {
        let invalid = |details: String| SbhError::InvalidConfig { details };
        if self.rch_staging_bases.len() > 8 {
            return Err(invalid(format!(
                "scanner.rch_staging_bases lists at most 8 bases, got {}",
                self.rch_staging_bases.len()
            )));
        }
        if let Some(base) = self
            .rch_staging_bases
            .iter()
            .find(|base| !base.is_absolute() || !names_a_directory_below_root(base))
        {
            return Err(invalid(format!(
                "scanner.rch_staging_bases must be absolute directories below the filesystem root, without . or ..: {}",
                base.display()
            )));
        }
        if let Some(binary) = self
            .rch_binary
            .as_ref()
            .filter(|binary| !binary.is_absolute() || !names_a_directory_below_root(binary))
        {
            return Err(invalid(format!(
                "scanner.rch_binary must be an absolute path without . or ..: {}",
                binary.display()
            )));
        }
        Ok(())
    }
}

impl CompressConfig {
    /// `start_level` as a pressure level, if it names one.
    #[must_use]
    pub fn start_pressure_level(&self) -> Option<crate::monitor::pid::PressureLevel> {
        use crate::monitor::pid::PressureLevel;
        match self.start_level.as_str() {
            "green" => Some(PressureLevel::Green),
            "yellow" => Some(PressureLevel::Yellow),
            "orange" => Some(PressureLevel::Orange),
            "red" => Some(PressureLevel::Red),
            "critical" => Some(PressureLevel::Critical),
            _ => None,
        }
    }

    /// Reject an enabled tier that could never run, or could run unbounded.
    fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let invalid = |details: String| SbhError::InvalidConfig { details };
        if self.roots.is_empty() || self.roots.len() > 32 {
            return Err(invalid(format!(
                "compress.roots must list 1..32 directories when compress.enabled, got {}",
                self.roots.len()
            )));
        }
        if let Some(root) = self.roots.iter().find(|root| !root.is_absolute()) {
            return Err(invalid(format!(
                "compress.roots must be absolute: {}",
                root.display()
            )));
        }
        if let Some(root) = self
            .roots
            .iter()
            .find(|root| !names_a_directory_below_root(root))
        {
            return Err(invalid(format!(
                "compress.roots must name a directory below the filesystem root, without ..: {}",
                root.display()
            )));
        }
        if self.start_pressure_level().is_none() {
            return Err(invalid(format!(
                "compress.start_level must be green, yellow, orange, red or critical, got {:?}",
                self.start_level
            )));
        }
        if self.interval_minutes == 0 {
            return Err(invalid(
                "compress.interval_minutes must be at least 1".to_string(),
            ));
        }
        if !self.allow_zstd_feature {
            return Err(invalid(
                "compress.enabled needs compress.allow_zstd_feature = true: the first zstd \
                 write sets btrfs's COMPRESS_ZSTD incompat flag for good"
                    .to_string(),
            ));
        }
        self.policy
            .validate()
            .map_err(|error| invalid(format!("compress.policy: {error}")))
    }
}

/// Dashboard runtime selection mode.
///
/// Controls which TUI implementation `sbh dashboard` uses during phased rollout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DashboardMode {
    /// Use the legacy crossterm-based dashboard (pre-overhaul).
    Legacy,
    /// Use the new FrankentUI-based cockpit (post-overhaul).
    #[default]
    New,
}

impl std::fmt::Display for DashboardMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Legacy => f.write_str("legacy"),
            Self::New => f.write_str("new"),
        }
    }
}

impl std::str::FromStr for DashboardMode {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "legacy" => Ok(Self::Legacy),
            "new" => Ok(Self::New),
            other => Err(format!(
                "invalid dashboard mode {other:?}: expected \"legacy\" or \"new\""
            )),
        }
    }
}

/// Dashboard rollout controls.
///
/// Provides phased rollout semantics for the TUI overhaul:
/// - `mode`: selects runtime (legacy vs new) as the config-level default
/// - `kill_switch`: emergency override that forces legacy regardless of other settings
///
/// Resolution priority (highest wins):
/// 1. `SBH_DASHBOARD_KILL_SWITCH=true` env var → Legacy
/// 2. `--legacy-dashboard` CLI flag → Legacy
/// 3. `--new-dashboard` CLI flag → New
/// 4. `SBH_DASHBOARD_MODE` env var → parsed mode
/// 5. `dashboard.mode` config field → configured mode
/// 6. Hardcoded default → New
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DashboardConfig {
    /// Default runtime mode when no CLI flag or env var overrides.
    pub mode: DashboardMode,
    /// Emergency kill switch: forces legacy dashboard regardless of all other settings.
    pub kill_switch: bool,
}

impl Default for DashboardConfig {
    fn default() -> Self {
        Self {
            mode: DashboardMode::New,
            kill_switch: false,
        }
    }
}

/// Filesystem paths used by sbh.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PathsConfig {
    pub config_file: PathBuf,
    pub ballast_dir: PathBuf,
    pub state_file: PathBuf,
    pub sqlite_db: PathBuf,
    pub jsonl_log: PathBuf,
}

impl PathsConfig {
    /// Native user-scope paths for macOS.
    #[must_use]
    pub fn macos_native_for_home(home_dir: &Path) -> Self {
        let data_dir = macos_data_dir(home_dir);
        paths_from_config_data_and_ballast_dir(
            macos_config_file_for_home(home_dir),
            &data_dir,
            macos_native_ballast_dir_for_data_dir(&data_dir),
        )
    }

    /// XDG user-scope paths for users who explicitly choose that layout.
    #[must_use]
    pub fn xdg_for_home(home_dir: &Path) -> Self {
        let data_dir = xdg_data_dir(home_dir);
        paths_from_config_and_data_dir(xdg_config_file_for_home(home_dir), &data_dir)
    }

    /// System-scope paths used when a service process has no user home.
    #[must_use]
    pub fn system_default() -> Self {
        let data_dir = system_data_dir();
        paths_from_config_data_and_ballast_dir(
            system_config_file(),
            &data_dir,
            system_ballast_dir_for_data_dir(&data_dir),
        )
    }

    /// Default paths for a service scope.
    #[must_use]
    pub fn for_service_scope(user_scope: bool) -> Self {
        if user_scope {
            Self::default()
        } else {
            Self::system_default()
        }
    }

    /// Durable scanner v2 candidate-index checkpoint.
    #[must_use]
    pub fn scanner_index_file(&self) -> PathBuf {
        data_dir_for_paths(self).join("scanner-index-v2.json")
    }

    /// Durable resume point for the priority pre-scan, so a tree too large to
    /// enumerate in one pass is covered across passes and across restarts.
    #[must_use]
    pub fn prescan_cursor_file(&self) -> PathBuf {
        data_dir_for_paths(self).join("prescan-cursor.json")
    }
}

/// User-managed protection paths kept separate from the generated main config.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SacredConfig {
    #[serde(alias = "paths")]
    pub protected_paths: Vec<String>,
}

impl SacredConfig {
    pub fn normalize(&mut self) {
        let mut normalized = Vec::new();
        for path in self.protected_paths.drain(..) {
            let trimmed = path.trim();
            if !trimmed.is_empty() && !normalized.iter().any(|known| known == trimmed) {
                normalized.push(trimmed.to_string());
            }
        }
        self.protected_paths = normalized;
    }

    pub fn add_protected_path(&mut self, path: impl Into<String>) -> bool {
        let path = path.into();
        if self.protected_paths.iter().any(|known| known == &path) {
            false
        } else {
            self.protected_paths.push(path);
            true
        }
    }

    pub fn remove_protected_path(&mut self, path: &str) -> bool {
        let before = self.protected_paths.len();
        self.protected_paths
            .retain(|known| !protected_path_matches(known, path));
        before != self.protected_paths.len()
    }
}

fn protected_path_matches(known: &str, path: &str) -> bool {
    known == path
        || crate::core::paths::resolve_absolute_path(Path::new(known))
            == crate::core::paths::resolve_absolute_path(Path::new(path))
}

impl PressureConfig {
    /// `[green, yellow, orange, red]` minimum free percentages.
    #[must_use]
    pub const fn free_pct_thresholds(&self) -> [f64; 4] {
        [
            self.green_min_free_pct,
            self.yellow_min_free_pct,
            self.orange_min_free_pct,
            self.red_min_free_pct,
        ]
    }

    /// `[green, yellow, orange, red]` absolute floors in bytes (0 = off).
    #[must_use]
    pub const fn min_free_bytes(&self) -> [u64; 4] {
        [
            self.green_min_free_bytes,
            self.yellow_min_free_bytes,
            self.orange_min_free_bytes,
            self.red_min_free_bytes,
        ]
    }

    /// The free-percentage thresholds in force on a volume of `total_bytes`.
    #[must_use]
    pub fn free_pct_thresholds_for(&self, total_bytes: u64) -> [f64; 4] {
        floored_free_pct_thresholds(
            self.free_pct_thresholds(),
            self.min_free_bytes(),
            total_bytes,
        )
    }
}

/// Each level's free-percentage threshold on a volume of `total_bytes`.
///
/// bd-ud9s: with absolute floors, a threshold is the lower of the percentage
/// and the floor expressed as a percentage of this volume, so a level is the
/// less severe of the two rules. With every floor 0, or an unknown volume
/// size, the percentages apply unchanged.
#[must_use]
pub fn floored_free_pct_thresholds(pct: [f64; 4], floors: [u64; 4], total_bytes: u64) -> [f64; 4] {
    if total_bytes == 0 || floors.iter().all(|floor| *floor == 0) {
        return pct;
    }
    let mut thresholds = pct;
    for (threshold, floor) in thresholds.iter_mut().zip(floors) {
        if floor > 0 {
            #[allow(clippy::cast_precision_loss)]
            let floor_pct = floor as f64 * 100.0 / total_bytes as f64;
            *threshold = threshold.min(floor_pct);
        }
    }
    thresholds
}

impl Default for PressureConfig {
    fn default() -> Self {
        Self {
            green_min_free_pct: 20.0,
            yellow_min_free_pct: 14.0,
            orange_min_free_pct: 10.0,
            red_min_free_pct: 6.0,
            green_min_free_bytes: 0,
            yellow_min_free_bytes: 0,
            orange_min_free_bytes: 0,
            red_min_free_bytes: 0,
            poll_interval_ms: 5_000,
            maintenance_interval_secs: 1_800,
            behavior_hysteresis_secs: 5,
            controller: ControllerConfig::default(),
            prediction: PredictionConfig::default(),
            inodes: InodePressureConfig::default(),
        }
    }
}

impl Default for PredictionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            action_horizon_minutes: 30.0,
            warning_horizon_minutes: 60.0,
            min_confidence: 0.7,
            min_samples: 5,
            imminent_danger_minutes: 5.0,
            critical_danger_minutes: 2.0,
            burst_min_confidence: 0.85,
            coverage_target: 0.90,
        }
    }
}

impl Default for ScannerConfig {
    fn default() -> Self {
        // Default scan roots are ephemeral temp directories, not source or
        // personal directories. Roots containing Git work trees additionally
        // require allow_source_tree_roots, even when root_paths was explicitly
        // configured by an older setup wizard. Candidate-level source, lease,
        // sacred-path and active-reference vetoes remain independent defenses.
        Self {
            // V2 (opaque-pruning) is the default engine: it is the modern
            // traversal path that reuses v1's scoring/guardrail/deletion safety
            // surfaces, is what the production fleet runs (systemd sets
            // SBH_SCANNER_ENGINE=v2), and is required for structural artifact
            // detection — notably Go GOCACHE/GOMODCACHE caches that live under
            // arbitrary names no name pattern can match. Pin `engine = "v1"` in
            // config to opt back into the legacy full-descent walker.
            engine: ScannerEngineMode::V2,
            event_source: ScannerEventSourceMode::Auto,
            event_watch_budget: 8192,
            // `/data/tmp` is the fleet's Linux scratch volume. macOS has no
            // `/data`, and an absent root there was reported as a permanent
            // event-coverage gap (bd-9acu).
            // Explicit configured roots remain eligible for later admission;
            // event planning tracks initial absence without discarding them.
            root_paths: if cfg!(target_os = "linux") {
                vec![
                    PathBuf::from("/tmp"),
                    PathBuf::from("/data/tmp"),
                    PathBuf::from("/var/tmp"),
                ]
            } else {
                vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
            },
            allow_source_tree_roots: false,
            // Do not silently rewrite or exclude operator-configured roots.
            // The source-root policy reports and blocks unsafe roots instead;
            // an explicit opt-in can admit build output without weakening any
            // of the existing candidate-level deletion vetoes.
            excluded_paths: vec![
                PathBuf::from("/"),
                PathBuf::from("/boot"),
                PathBuf::from("/etc"),
                PathBuf::from("/usr"),
                PathBuf::from("/bin"),
                PathBuf::from("/sbin"),
                PathBuf::from("/proc"),
                PathBuf::from("/sys"),
                PathBuf::from("/var/log"),
            ],
            protected_paths: Vec::new(),
            // Coding agents keep their session scratch here on macOS
            // (`claude-<uid>`); on other hosts it is wherever the agent's
            // temp dir points, so there is no default.
            target_only_roots: if cfg!(target_os = "macos") {
                vec![PathBuf::from("/private/tmp/claude-*")]
            } else {
                Vec::new()
            },
            target_only_idle_hours: 24,
            // Unit tests build daemons from this default on rch workers, where
            // the real base exists; they start with none.
            rch_staging_bases: if cfg!(test) {
                Vec::new()
            } else {
                default_rch_staging_bases()
            },
            rch_binary: None,
            min_file_age_minutes: 30,
            max_depth: 10,
            parallelism: default_scanner_parallelism(),
            follow_symlinks: false,
            cross_devices: false,
            dry_run: false,
            max_delete_batch: 20,
            repeat_deletion_base_cooldown_secs: 300,
            repeat_deletion_max_cooldown_secs: 3600,
            min_rescan_interval_secs: 90,
            catalog_roots_on_pressured_device: true,
            include_user_temp_dir: true,
            catalog_rescan_interval_secs: 900,
            // 25% => after a pass of T seconds, wait 3T before the next
            // pressure-driven pass. Keeps reclaim continuous on a full
            // disk while capping the scanner near a quarter of one core.
            max_scan_duty_cycle_pct: 25,
            // 300s is too short for /data/tmp on agent-swarm machines where
            // a single directory can hold tens of thousands of test artifact
            // entries. Scans timing out before identifying candidates was the
            // failure mode behind the 2026-04-30 100%-disk incident on ts1.
            scan_time_budget_secs: 900,
            // 60s of shallow read_dir covers a few thousand depth-1..3
            // entries. Past that the general walker (which has its own
            // incremental cursor and computes real recursive sizes) is the
            // better use of the remaining pass budget; the pre-scan resumes
            // from its cursor next pass.
            prescan_time_budget_secs: 60,
            quarantine_enabled: true,
            quarantine_ttl_hours: 24,
            quarantine_max_bytes_pct: 5,
            active_reference_cache_ttl_secs: 30,
            active_reference_min_size_bytes: 100 * 1024 * 1024,
            log_truncation: LogTruncationConfig::default(),
        }
    }
}

impl Default for LogTruncationConfig {
    fn default() -> Self {
        // Defaults target the AI-coding-agent log patterns that drove the
        // 2026-05-13 css/ts2/trj fill incident: codex held write fds on
        // 81G–318G `codex-tui.log` files that sbh could not delete. Patterns
        // are listed but the feature is off by default so existing deployments
        // pick it up only after operator review.
        Self {
            enabled: false,
            paths: vec![
                "/home/*/.codex/log/codex-tui.log".to_string(),
                "/root/.codex/log/codex-tui.log".to_string(),
                "/home/*/.codex/log/*.log".to_string(),
            ],
            min_size_bytes: 1_073_741_824, // 1 GiB
            pressure_free_pct_ceiling: 15,
            min_age_minutes: 60,
        }
    }
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            min_score: 0.35,
            location_weight: 0.25,
            name_weight: 0.25,
            age_weight: 0.20,
            size_weight: 0.15,
            structure_weight: 0.15,
            false_positive_loss: 50.0,
            false_negative_loss: 30.0,
            calibration_floor: 0.40,
            posterior_floor_definite: 0.85,
            definite_floor_maintenance_idle_hours: 12,
            regret_window_minutes: 30,
            regret_alpha_definite: 0.02,
            regret_alpha_likely: 0.005,
            regret_suspend_minutes: 60,
            batch_risk_budget_by_level: crate::scanner::planner::RiskBudgetByLevel::default(),
        }
    }
}

impl Default for BallastConfig {
    fn default() -> Self {
        Self {
            file_count: 10,
            file_size_bytes: 1_073_741_824,
            replenish_cooldown_minutes: 10,
            auto_provision: true,
            overrides: BTreeMap::new(),
        }
    }
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            fs_cache_ttl_ms: 1_000,
            ewma_base_alpha: 0.30,
            ewma_min_alpha: 0.10,
            ewma_max_alpha: 0.75,
            ewma_min_samples: 3,
            ewma_rate_history_size: 200,
            guardrail_window_size: 500,
            guardrail_min_observations: 60,
            daemon_rss_warning_bytes: crate::daemon::self_monitor::DEFAULT_DAEMON_RSS_WARNING_BYTES,
            daemon_rss_hard_limit_bytes:
                crate::daemon::self_monitor::DEFAULT_DAEMON_RSS_HARD_LIMIT_BYTES,
            cpu_budget_pct: 25,
            cpu_budget_burst_secs: crate::daemon::cpu_budget::BURST_SECS,
            metrics_enabled: true,
        }
    }
}

impl Default for UpdateConfig {
    fn default() -> Self {
        let paths = PathsConfig::default();
        Self {
            enabled: true,
            metadata_cache_ttl_seconds: 30 * 60,
            metadata_cache_file: default_update_metadata_cache_file(&paths),
            notices_enabled: true,
        }
    }
}

impl Default for PathsConfig {
    fn default() -> Self {
        env::var_os("HOME").map_or_else(Self::system_default, |home| {
            default_user_paths_for_home(&PathBuf::from(home))
        })
    }
}

fn default_user_paths_for_home(home_dir: &Path) -> PathsConfig {
    #[cfg(target_os = "macos")]
    {
        if macos_prefers_xdg_paths(home_dir) {
            xdg_paths_from_env_or_home(home_dir)
        } else {
            PathsConfig::macos_native_for_home(home_dir)
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        xdg_paths_from_env_or_home(home_dir)
    }
}

fn paths_from_config_and_data_dir(config_file: PathBuf, data_dir: &Path) -> PathsConfig {
    paths_from_config_data_and_ballast_dir(config_file, data_dir, data_dir.join("ballast"))
}

fn paths_from_config_data_and_ballast_dir(
    config_file: PathBuf,
    data_dir: &Path,
    ballast_dir: PathBuf,
) -> PathsConfig {
    PathsConfig {
        config_file,
        ballast_dir,
        state_file: data_dir.join("state.json"),
        sqlite_db: data_dir.join("activity.sqlite3"),
        jsonl_log: data_dir.join("activity.jsonl"),
    }
}

fn xdg_config_file_for_home(home_dir: &Path) -> PathBuf {
    home_dir.join(".config").join("sbh").join("config.toml")
}

fn xdg_data_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(".local").join("share").join("sbh")
}

fn xdg_paths_from_env_or_home(home_dir: &Path) -> PathsConfig {
    let data_dir = xdg_data_dir_from_env_or_home(home_dir);
    paths_from_config_and_data_dir(xdg_config_file_from_env_or_home(home_dir), &data_dir)
}

fn xdg_config_file_from_env_or_home(home_dir: &Path) -> PathBuf {
    env::var_os("XDG_CONFIG_HOME").map_or_else(
        || xdg_config_file_for_home(home_dir),
        |dir| PathBuf::from(dir).join("sbh").join("config.toml"),
    )
}

fn xdg_data_dir_from_env_or_home(home_dir: &Path) -> PathBuf {
    env::var_os("XDG_DATA_HOME").map_or_else(
        || xdg_data_dir(home_dir),
        |dir| PathBuf::from(dir).join("sbh"),
    )
}

fn macos_config_file_for_home(home_dir: &Path) -> PathBuf {
    macos_data_dir(home_dir).join("config.toml")
}

fn macos_data_dir(home_dir: &Path) -> PathBuf {
    home_dir
        .join("Library")
        .join("Application Support")
        .join("sbh")
}

fn macos_native_ballast_dir_for_data_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("ballast.bin")
}

fn system_ballast_dir_for_data_dir(data_dir: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        data_dir.join("ballast.bin")
    }
    #[cfg(not(target_os = "macos"))]
    {
        data_dir.join("ballast")
    }
}

#[cfg(target_os = "macos")]
fn macos_prefers_xdg_paths(home_dir: &Path) -> bool {
    if env_truthy("SBH_USE_XDG_PATHS")
        || env::var_os("XDG_CONFIG_HOME").is_some()
        || env::var_os("XDG_DATA_HOME").is_some()
    {
        return true;
    }

    let native_config = macos_config_file_for_home(home_dir);
    let xdg_config = xdg_config_file_from_env_or_home(home_dir);
    xdg_config.exists() && !native_config.exists()
}

#[cfg(target_os = "macos")]
fn env_truthy(name: &str) -> bool {
    env::var_os(name).is_some_and(|value| {
        matches!(
            value.to_string_lossy().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn system_config_file() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library")
            .join("Application Support")
            .join("sbh")
            .join("config.toml")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/etc/sbh/config.toml")
    }
}

/// Which file an invocation with no explicit `--config` / `SBH_CONFIG` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImplicitConfigChoice {
    /// The per-user config (or, when it is absent, built-in defaults).
    User,
    /// No per-user config exists but the system one does: read it so an
    /// unprivileged `sbh status` sees what the system service sees.
    SystemFallback,
    /// The process is root and a system config exists. Root is the identity
    /// the system service and `sudo sbh …` share, so both must resolve the
    /// same file; `shadowed_user_config` records that root's own per-user
    /// file also exists and is being ignored.
    SystemForRoot { shadowed_user_config: bool },
}

/// Decide the implicit config file. Privilege must not silently change which
/// config is in force: before this rule `sudo sbh ballast provision` read
/// `~root/.config/sbh/config.toml`, so the pool declared by
/// `/etc/sbh/config.toml` (root-owned, hence only writable via sudo) could
/// never be provisioned, and `sbh status` and `sudo sbh status` reported two
/// different pools. An explicit `--config` / `SBH_CONFIG` still wins and is
/// handled by the caller.
fn choose_implicit_config(
    is_root: bool,
    user_config_exists: bool,
    system_config_exists: bool,
) -> ImplicitConfigChoice {
    if is_root && system_config_exists {
        ImplicitConfigChoice::SystemForRoot {
            shadowed_user_config: user_config_exists,
        }
    } else if !user_config_exists && system_config_exists {
        ImplicitConfigChoice::SystemFallback
    } else {
        ImplicitConfigChoice::User
    }
}

/// Why `sbh` reads a particular config file. Printed by `sbh config path`
/// and used by [`Config::load`], so the two can never disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigPathSource {
    /// `--config PATH`.
    Explicit,
    /// The `SBH_CONFIG` environment variable.
    Env,
    /// The platform's per-user (or service-scope) default path.
    Default,
    /// No per-user config exists but the system one does.
    SystemFallback,
    /// Running as root with a system config present.
    SystemForRoot,
    /// The installed sbh service starts the daemon with `--config PATH`
    /// (or `SBH_CONFIG_PATH`), and this process can read that file.
    Service,
}

impl ConfigPathSource {
    /// Whether the operator named this file (so its absence is an error).
    #[must_use]
    pub const fn is_explicit(self) -> bool {
        matches!(self, Self::Explicit | Self::Env)
    }

    /// Whether the system config (and system data paths) are in force.
    #[must_use]
    pub const fn is_system(self) -> bool {
        matches!(self, Self::SystemFallback | Self::SystemForRoot)
    }
}

impl std::fmt::Display for ConfigPathSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Explicit => "--config",
            Self::Env => "SBH_CONFIG",
            Self::Default => "default",
            Self::SystemFallback => "system fallback",
            Self::SystemForRoot => "system (root)",
            Self::Service => "installed service",
        })
    }
}

/// The config file an invocation reads, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResolvedConfigPath {
    pub path: PathBuf,
    pub source: ConfigPathSource,
    pub exists: bool,
    /// Root's own per-user config, ignored in favour of the system one.
    pub shadowed_user_config: Option<PathBuf>,
    /// One sentence for humans.
    pub reason: String,
}

/// Pure resolution over already-observed inputs (testable without touching
/// the environment or the real filesystem layout).
fn resolve_config_path_from(
    explicit: Option<&Path>,
    env_config: Option<&Path>,
    default_path: &Path,
    system_config: &Path,
    is_root: bool,
    allow_system_fallback: bool,
) -> ResolvedConfigPath {
    if let Some(path) = explicit {
        return ResolvedConfigPath {
            path: path.to_path_buf(),
            source: ConfigPathSource::Explicit,
            exists: path.exists(),
            shadowed_user_config: None,
            reason: "--config names this file".to_string(),
        };
    }
    if let Some(path) = env_config {
        return ResolvedConfigPath {
            path: path.to_path_buf(),
            source: ConfigPathSource::Env,
            exists: path.exists(),
            shadowed_user_config: None,
            reason: "SBH_CONFIG names this file".to_string(),
        };
    }
    let choice = if allow_system_fallback {
        choose_implicit_config(is_root, default_path.exists(), system_config.exists())
    } else {
        ImplicitConfigChoice::User
    };
    match choice {
        ImplicitConfigChoice::User => {
            let exists = default_path.exists();
            let reason = if exists {
                "the default config for this user".to_string()
            } else if allow_system_fallback {
                format!(
                    "no config file for this user and none at {}; built-in defaults apply",
                    system_config.display()
                )
            } else {
                "no config file at the service-scope default; built-in defaults apply".to_string()
            };
            ResolvedConfigPath {
                path: default_path.to_path_buf(),
                source: ConfigPathSource::Default,
                exists,
                shadowed_user_config: None,
                reason,
            }
        }
        ImplicitConfigChoice::SystemFallback => ResolvedConfigPath {
            path: system_config.to_path_buf(),
            source: ConfigPathSource::SystemFallback,
            exists: true,
            shadowed_user_config: None,
            reason: format!(
                "no per-user config at {}; reading the system config the service uses",
                default_path.display()
            ),
        },
        ImplicitConfigChoice::SystemForRoot {
            shadowed_user_config,
        } => ResolvedConfigPath {
            path: system_config.to_path_buf(),
            source: ConfigPathSource::SystemForRoot,
            exists: true,
            shadowed_user_config: shadowed_user_config.then(|| default_path.to_path_buf()),
            reason: "running as root: the system config is the one the service and sudo share"
                .to_string(),
        },
    }
}

fn resolve_config_path_with(
    explicit: Option<&Path>,
    default_paths: &PathsConfig,
    allow_system_fallback: bool,
) -> ResolvedConfigPath {
    let env_config = if explicit.is_none() {
        env::var_os("SBH_CONFIG").map(PathBuf::from)
    } else {
        None
    };
    if explicit.is_none()
        && env_config.is_none()
        && allow_system_fallback
        && let Some(path) = installed_service_config()
    {
        return ResolvedConfigPath {
            reason: format!(
                "the installed sbh service runs the daemon with --config {}",
                path.display()
            ),
            path,
            source: ConfigPathSource::Service,
            exists: true,
            shadowed_user_config: None,
        };
    }
    resolve_config_path_from(
        explicit,
        env_config.as_deref(),
        &default_paths.config_file,
        &system_config_file(),
        effective_uid_is_root(),
        allow_system_fallback,
    )
}

fn effective_uid_is_root() -> bool {
    #[cfg(unix)]
    {
        nix::unistd::Uid::effective().is_root()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The config file the installed sbh service starts the daemon with, when
/// this process can read it.
///
/// Without this, an invocation with no `--config` resolved by user and
/// privilege alone, while fleet units start the daemon with an explicit
/// `--config /root/.config/sbh/config.toml`: `sudo sbh status` then read a
/// stale `/etc/sbh/config.toml`, reported the daemon as not running and
/// zero deletions on most hosts, and `sbh config set` edited a file the
/// daemon never loads (fleet audit 2026-09-24). The service definition is
/// the one place that names the daemon's file. Root checks the system
/// service first; other users check their own user service first. Ignored
/// under `SBH_TEST_MODE` and in unit tests, which must not read the host's
/// units.
/// The ballast pool the installed sbh service manages, if one is installed
/// and its config loads.
///
/// That pool is live: another process (a CLI or test daemon with a different
/// config) must not adopt it as a stranded reserve, count it as its own, or
/// release from it. "Installed service" is the one [`installed_service_config`]
/// finds: root sees the system service first and then its own user service;
/// another user's user-scope service is not discovered. The config is loaded
/// with this process's default paths, which is what the daemon itself does,
/// so a default-located pool resolves correctly when the caller runs as the
/// service's user.
#[must_use]
pub fn installed_service_ballast_dir() -> Option<PathBuf> {
    let path = installed_service_config()?;
    Config::load(Some(&path))
        .ok()
        .map(|config| config.paths.ballast_dir)
}

fn installed_service_config() -> Option<PathBuf> {
    if cfg!(test) || env::var_os("SBH_TEST_MODE").is_some() {
        return None;
    }
    let home = env::var_os("HOME").map(PathBuf::from);
    let system_units = PathBuf::from("/etc/systemd/system");
    let user_units = home.as_ref().map(|h| h.join(".config/systemd/user"));
    let system_plist = PathBuf::from("/Library/LaunchDaemons/com.sbh.daemon.plist");
    let user_plist = home
        .as_ref()
        .map(|h| h.join("Library/LaunchAgents/com.sbh.daemon.plist"));

    let from_unit = |dir: &Path| config_from_systemd_unit_dir(dir);
    let from_plist = |plist: &Path| {
        fs::read_to_string(plist)
            .ok()
            .and_then(|text| config_from_launchd_plist(&text))
    };
    let system = || from_unit(&system_units).or_else(|| from_plist(&system_plist));
    let user = || {
        user_units
            .as_deref()
            .and_then(from_unit)
            .or_else(|| user_plist.as_deref().and_then(from_plist))
    };
    let candidate = if effective_uid_is_root() {
        system().or_else(user)
    } else {
        user().or_else(system)
    };
    candidate.filter(|path| fs::File::open(path).is_ok())
}

/// The filesystem sandbox of the installed systemd service, if one is installed.
///
/// It is read from the unit and its drop-ins, searched in
/// [`installed_service_config`]'s order: root sees the system unit first,
/// another user its own user unit first. A root CLI run outside that sandbox
/// can write paths the service cannot, so whether the service can release a
/// reserve is judged against this.
#[must_use]
pub fn installed_service_sandbox() -> Option<crate::daemon::service::ServiceSandbox> {
    if cfg!(test) || env::var_os("SBH_TEST_MODE").is_some() {
        return None;
    }
    let system = Some(PathBuf::from("/etc/systemd/system"));
    let user = env::var_os("HOME").map(|home| PathBuf::from(home).join(".config/systemd/user"));
    let dirs = if effective_uid_is_root() {
        [system, user]
    } else {
        [user, system]
    };
    dirs.into_iter()
        .flatten()
        .find_map(|dir| systemd_unit_texts(&dir))
        .map(|texts| crate::daemon::service::ServiceSandbox::from_unit_texts(&texts))
}

/// `--config` of the effective `ExecStart=` in `<dir>/sbh.service` and its
/// `sbh.service.d/*.conf` drop-ins (the last assignment wins, as in systemd).
pub(crate) fn config_from_systemd_unit_dir(dir: &Path) -> Option<PathBuf> {
    config_from_systemd_texts(&systemd_unit_texts(dir)?)
}

/// `<dir>/sbh.service` followed by its `sbh.service.d/*.conf` drop-ins in
/// name order, which is the order systemd applies them.
fn systemd_unit_texts(dir: &Path) -> Option<Vec<String>> {
    let unit = fs::read_to_string(dir.join("sbh.service")).ok()?;
    let mut texts = vec![unit];
    if let Ok(entries) = fs::read_dir(dir.join("sbh.service.d")) {
        let mut dropins: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
            .collect();
        dropins.sort();
        texts.extend(dropins.iter().filter_map(|p| fs::read_to_string(p).ok()));
    }
    Some(texts)
}

fn config_from_systemd_texts(texts: &[String]) -> Option<PathBuf> {
    let exec_start = texts
        .iter()
        .rev()
        .flat_map(|text| text.lines().rev())
        .filter_map(|line| line.trim().strip_prefix("ExecStart="))
        .find(|value| !value.trim().is_empty())?;
    config_flag_value(exec_start.split_whitespace())
}

fn config_flag_value<'a>(mut args: impl Iterator<Item = &'a str>) -> Option<PathBuf> {
    while let Some(arg) = args.next() {
        if arg == "--config" {
            return args.next().map(PathBuf::from);
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            return Some(PathBuf::from(value));
        }
    }
    None
}

/// `--config` in `ProgramArguments`, else `SBH_CONFIG_PATH` in
/// `EnvironmentVariables`, of a launchd plist.
fn config_from_launchd_plist(text: &str) -> Option<PathBuf> {
    let strings: Vec<&str> = text
        .split("<string>")
        .skip(1)
        .filter_map(|chunk| chunk.split("</string>").next())
        .collect();
    if let Some(path) = config_flag_value(strings.iter().copied()) {
        return Some(path);
    }
    let after_key = text.split("<key>SBH_CONFIG_PATH</key>").nth(1)?;
    let value = after_key
        .split("<string>")
        .nth(1)?
        .split("</string>")
        .next()?;
    Some(PathBuf::from(value.trim()))
}

/// Platform data directory of a system-scope service.
///
/// `/var/lib/sbh` on Linux, `/private/var/sbh` on macOS. Read-side CLI
/// commands use it to point an unprivileged operator at the daemon's real
/// activity database.
#[must_use]
pub fn system_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/private/var/sbh")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/var/lib/sbh")
    }
}

fn default_update_metadata_cache_file(paths: &PathsConfig) -> PathBuf {
    data_dir_for_paths(paths).join("update-metadata.json")
}

fn default_notification_file(paths: &PathsConfig) -> PathBuf {
    data_dir_for_paths(paths).join("notifications.jsonl")
}

fn data_dir_for_paths(paths: &PathsConfig) -> PathBuf {
    paths
        .state_file
        .parent()
        .map_or_else(system_data_dir, PathBuf::from)
}

fn apply_missing_path_defaults(
    paths: &mut PathsConfig,
    raw_value: &toml::Value,
    defaults: &PathsConfig,
) {
    if !raw_paths_contains_key(raw_value, "ballast_dir") {
        paths.ballast_dir.clone_from(&defaults.ballast_dir);
    }
    if !raw_paths_contains_key(raw_value, "state_file") {
        paths.state_file.clone_from(&defaults.state_file);
    }
    if !raw_paths_contains_key(raw_value, "sqlite_db") {
        paths.sqlite_db.clone_from(&defaults.sqlite_db);
    }
    if !raw_paths_contains_key(raw_value, "jsonl_log") {
        paths.jsonl_log.clone_from(&defaults.jsonl_log);
    }
}

fn raw_paths_contains_key(raw_value: &toml::Value, key: &str) -> bool {
    raw_value
        .get("paths")
        .and_then(toml::Value::as_table)
        .is_some_and(|paths| paths.contains_key(key))
}

fn raw_has_update_metadata_cache_file(raw_value: &toml::Value) -> bool {
    raw_value
        .get("update")
        .and_then(toml::Value::as_table)
        .is_some_and(|u| u.contains_key("metadata_cache_file"))
}

fn raw_has_notification_file_path(raw_value: &toml::Value) -> bool {
    raw_value
        .get("notifications")
        .and_then(toml::Value::as_table)
        .and_then(|n| n.get("file"))
        .and_then(toml::Value::as_table)
        .is_some_and(|f| f.contains_key("path"))
}

impl Config {
    /// Build a default config with an explicit path layout.
    #[must_use]
    pub fn with_paths(paths: PathsConfig) -> Self {
        let mut config = Self::default();
        config.update.metadata_cache_file = default_update_metadata_cache_file(&paths);
        config.notifications.file.path = default_notification_file(&paths);
        config.paths = paths;
        config
    }

    /// Default configuration path.
    #[must_use]
    pub fn default_path() -> PathBuf {
        PathsConfig::default().config_file
    }

    /// Load config using service-scope defaults when no explicit config path is given.
    pub fn load_for_service_scope(path: Option<&Path>, user_scope: bool) -> Result<Self> {
        Self::load_with_default_paths(path, PathsConfig::for_service_scope(user_scope), false)
    }

    /// The config file [`Config::load`] would read for this invocation, and
    /// why. `sbh config path` prints it; the two share one resolver.
    #[must_use]
    pub fn resolve_config_path(explicit: Option<&Path>) -> ResolvedConfigPath {
        resolve_config_path_with(explicit, &PathsConfig::default(), true)
    }

    /// The config file a *write* must target — `sbh config set`,
    /// `sbh config reset`, `sbh tune --apply` — and why.
    ///
    /// Writes resolve exactly as reads do, and that is the whole point of this
    /// existing. They did not always: the writers used the raw per-user
    /// default, so as root on a host carrying `/etc/sbh/config.toml` a
    /// `sbh config set` wrote `~root/.config/sbh/config.toml` — a file the
    /// daemon never reads and `sbh config show` never reports — and exited 0.
    /// A config write that silently goes nowhere is the worst failure mode
    /// available to a daemon that gets tuned in the middle of an incident.
    ///
    /// Reads and writes therefore share one resolver, the same way
    /// `sbh config path` and [`Config::load`] already do.
    #[must_use]
    pub fn resolve_config_write_path(explicit: Option<&Path>) -> ResolvedConfigPath {
        Self::resolve_config_path(explicit)
    }

    /// Load config from default or explicit path, then apply env overrides.
    ///
    /// Resolution order for config file path:
    /// 1. Explicit `path` argument (from `--config` CLI flag)
    /// 2. `SBH_CONFIG` environment variable
    /// 3. Platform-native default path
    ///    - Linux/XDG: `~/.config/sbh/config.toml`
    ///    - macOS: `~/Library/Application Support/sbh/config.toml`
    ///      unless XDG env vars or an existing XDG config opt into XDG layout.
    /// 4. System fallback when no user/default config exists
    ///    - Linux: `/etc/sbh/config.toml`
    ///    - macOS: `/Library/Application Support/sbh/config.toml`
    ///
    /// Missing config file is not an error when loading from default path; defaults are used.
    /// Parse config text the way `load` does (lenient on unknown keys,
    /// which come back alongside the config) without touching the
    /// filesystem, the environment or the sacred catalog. The fuzz harness
    /// and tests use it; `load` remains the daemon's entry point.
    pub fn parse_toml(raw: &str) -> Result<(Self, Vec<UnknownConfigKey>)> {
        parse_config_lenient(raw)
    }

    pub fn load(path: Option<&Path>) -> Result<Self> {
        Self::load_with_default_paths(path, PathsConfig::default(), true)
    }

    /// Validate replacement text with the destination's normal defaults,
    /// environment overrides and supplemental protection file, without writing.
    /// Staging filenames must not change the configuration being validated.
    pub fn validate_for_write(path: &Path, raw: &str) -> Result<Self> {
        Self::load_with_default_paths_from(Some(path), PathsConfig::default(), true, Some(raw))
    }

    fn load_with_default_paths(
        path: Option<&Path>,
        default_paths: PathsConfig,
        allow_system_fallback: bool,
    ) -> Result<Self> {
        Self::load_with_default_paths_from(path, default_paths, allow_system_fallback, None)
    }

    fn load_with_default_paths_from(
        path: Option<&Path>,
        default_paths: PathsConfig,
        allow_system_fallback: bool,
        candidate: Option<&str>,
    ) -> Result<Self> {
        // Which file: `--config`, then `SBH_CONFIG`, then the implicit choice
        // (a regular user without a per-user config reads the system config so
        // `sbh status` sees what the service sees; root always prefers the
        // system config so `sudo sbh …` and the service agree on which ballast
        // pool is real). `sbh config path` prints this same resolution.
        let resolved = resolve_config_path_with(path, &default_paths, allow_system_fallback);
        let is_explicit_path = resolved.source.is_explicit();
        let is_system_fallback = resolved.source.is_system();
        if let Some(shadowed) = &resolved.shadowed_user_config {
            eprintln!(
                "[SBH-CONFIG] Running as root: using system config at {} \
                 (ignoring {}; pass --config to read that file instead)",
                resolved.path.display(),
                shadowed.display()
            );
        }
        let announce_system_fallback = resolved.source == ConfigPathSource::SystemFallback;
        let effective_path = resolved.path;

        let raw = match candidate {
            Some(raw) => Some(raw.to_string()),
            None if effective_path.exists() => Some(fs::read_to_string(&effective_path).map_err(
                |source| SbhError::Io {
                    path: effective_path.clone(),
                    source,
                },
            )?),
            None => None,
        };
        let mut cfg = if let Some(raw) = raw {
            let raw_value: toml::Value = toml::from_str(&raw)?;
            let (mut parsed, unknown_keys) = parse_config_lenient(&raw)?;
            parsed.unknown_keys = unknown_keys;
            let system_path_defaults;
            let path_defaults = if is_system_fallback || effective_path == system_config_file() {
                system_path_defaults = PathsConfig::system_default();
                &system_path_defaults
            } else {
                &default_paths
            };
            apply_missing_path_defaults(&mut parsed.paths, &raw_value, path_defaults);
            if !raw_has_update_metadata_cache_file(&raw_value) {
                parsed.update.metadata_cache_file =
                    default_update_metadata_cache_file(&parsed.paths);
            }
            if !raw_has_notification_file_path(&raw_value) {
                parsed.notifications.file.path = default_notification_file(&parsed.paths);
            }
            if announce_system_fallback {
                eprintln!(
                    "[SBH-CONFIG] Using system config at {}",
                    effective_path.display()
                );
            }
            parsed
        } else if is_explicit_path {
            return Err(SbhError::MissingConfig {
                path: effective_path,
            });
        } else {
            Self::with_paths(default_paths)
        };

        cfg.paths.config_file = effective_path;
        cfg.apply_env_overrides()?;
        cfg.merge_sacred_config()?;
        cfg.normalize_paths();
        if cfg.scanner.include_user_temp_dir
            && let Some(dir) = darwin_user_temp_dir()
        {
            add_root_unless_covered(&mut cfg.scanner.root_paths, dir);
        }
        // A user's temp dir root brings the browser code-sign clones beside
        // it (bd-39da). Only v2 knows which entries there are clones: the v1
        // walker would descend into a running browser's app copy.
        if cfg.scanner.engine == ScannerEngineMode::V2 {
            let clone_areas: Vec<PathBuf> = cfg
                .scanner
                .root_paths
                .iter()
                .filter_map(|root| {
                    crate::scanner::patterns::darwin_code_sign_clone_area_for_temp_root(root)
                })
                .filter(|area| area.is_dir())
                .collect();
            for area in clone_areas {
                add_root_unless_covered(&mut cfg.scanner.root_paths, area);
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Deterministic hash of the effective config for logging/telemetry.
    ///
    /// Uses FNV-1a for cross-process-stable hashing (M11: no `DefaultHasher`
    /// whose seed may vary across Rust releases).
    pub fn stable_hash(&self) -> Result<String> {
        let canonical = serde_json::to_string(self)?;
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in canonical.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        Ok(format!("{hash:016x}"))
    }

    #[allow(clippy::too_many_lines)]
    fn apply_env_overrides(&mut self) -> Result<()> {
        // pressure
        set_env_f64(
            "SBH_PRESSURE_GREEN_MIN_FREE_PCT",
            &mut self.pressure.green_min_free_pct,
        )?;
        set_env_f64(
            "SBH_PRESSURE_YELLOW_MIN_FREE_PCT",
            &mut self.pressure.yellow_min_free_pct,
        )?;
        set_env_f64(
            "SBH_PRESSURE_ORANGE_MIN_FREE_PCT",
            &mut self.pressure.orange_min_free_pct,
        )?;
        set_env_f64(
            "SBH_PRESSURE_RED_MIN_FREE_PCT",
            &mut self.pressure.red_min_free_pct,
        )?;
        set_env_u64(
            "SBH_PRESSURE_POLL_INTERVAL_MS",
            &mut self.pressure.poll_interval_ms,
        )?;
        set_env_u64(
            "SBH_PRESSURE_BEHAVIOR_HYSTERESIS_SECS",
            &mut self.pressure.behavior_hysteresis_secs,
        )?;

        // prediction
        set_env_bool(
            "SBH_PREDICTION_ENABLED",
            &mut self.pressure.prediction.enabled,
        )?;
        set_env_f64(
            "SBH_PREDICTION_ACTION_HORIZON_MINUTES",
            &mut self.pressure.prediction.action_horizon_minutes,
        )?;
        set_env_f64(
            "SBH_PREDICTION_WARNING_HORIZON_MINUTES",
            &mut self.pressure.prediction.warning_horizon_minutes,
        )?;
        set_env_f64(
            "SBH_PREDICTION_MIN_CONFIDENCE",
            &mut self.pressure.prediction.min_confidence,
        )?;
        set_env_u64(
            "SBH_PREDICTION_MIN_SAMPLES",
            &mut self.pressure.prediction.min_samples,
        )?;
        set_env_f64(
            "SBH_PREDICTION_IMMINENT_DANGER_MINUTES",
            &mut self.pressure.prediction.imminent_danger_minutes,
        )?;
        set_env_f64(
            "SBH_PREDICTION_CRITICAL_DANGER_MINUTES",
            &mut self.pressure.prediction.critical_danger_minutes,
        )?;

        // scanner
        set_env_u64(
            "SBH_SCANNER_MIN_FILE_AGE_MINUTES",
            &mut self.scanner.min_file_age_minutes,
        )?;
        self.apply_scanner_env_overrides_from(env_var)?;
        set_env_usize("SBH_SCANNER_MAX_DEPTH", &mut self.scanner.max_depth)?;
        set_env_usize("SBH_SCANNER_PARALLELISM", &mut self.scanner.parallelism)?;
        set_env_u64(
            "SBH_SCANNER_PRESCAN_TIME_BUDGET_SECS",
            &mut self.scanner.prescan_time_budget_secs,
        )?;
        set_env_bool(
            "SBH_SCANNER_FOLLOW_SYMLINKS",
            &mut self.scanner.follow_symlinks,
        )?;
        set_env_bool("SBH_SCANNER_CROSS_DEVICES", &mut self.scanner.cross_devices)?;
        set_env_bool("SBH_SCANNER_DRY_RUN", &mut self.scanner.dry_run)?;
        set_env_usize(
            "SBH_SCANNER_MAX_DELETE_BATCH",
            &mut self.scanner.max_delete_batch,
        )?;
        set_env_u64(
            "SBH_SCANNER_REPEAT_DELETION_BASE_COOLDOWN_SECS",
            &mut self.scanner.repeat_deletion_base_cooldown_secs,
        )?;
        set_env_u64(
            "SBH_SCANNER_REPEAT_DELETION_MAX_COOLDOWN_SECS",
            &mut self.scanner.repeat_deletion_max_cooldown_secs,
        )?;
        set_env_u64(
            "SBH_SCANNER_MIN_RESCAN_INTERVAL_SECS",
            &mut self.scanner.min_rescan_interval_secs,
        )?;
        set_env_u8(
            "SBH_SCANNER_MAX_SCAN_DUTY_CYCLE_PCT",
            &mut self.scanner.max_scan_duty_cycle_pct,
        )?;
        set_env_u64(
            "SBH_SCANNER_ACTIVE_REFERENCE_CACHE_TTL_SECS",
            &mut self.scanner.active_reference_cache_ttl_secs,
        )?;
        set_env_u64(
            "SBH_SCANNER_ACTIVE_REFERENCE_MIN_SIZE_BYTES",
            &mut self.scanner.active_reference_min_size_bytes,
        )?;

        // scoring
        set_env_f64("SBH_SCORING_MIN_SCORE", &mut self.scoring.min_score)?;
        set_env_f64(
            "SBH_SCORING_LOCATION_WEIGHT",
            &mut self.scoring.location_weight,
        )?;
        set_env_f64("SBH_SCORING_NAME_WEIGHT", &mut self.scoring.name_weight)?;
        set_env_f64("SBH_SCORING_AGE_WEIGHT", &mut self.scoring.age_weight)?;
        set_env_f64("SBH_SCORING_SIZE_WEIGHT", &mut self.scoring.size_weight)?;
        set_env_f64(
            "SBH_SCORING_STRUCTURE_WEIGHT",
            &mut self.scoring.structure_weight,
        )?;
        set_env_f64(
            "SBH_SCORING_FALSE_POSITIVE_LOSS",
            &mut self.scoring.false_positive_loss,
        )?;
        set_env_f64(
            "SBH_SCORING_FALSE_NEGATIVE_LOSS",
            &mut self.scoring.false_negative_loss,
        )?;
        set_env_f64(
            "SBH_SCORING_CALIBRATION_FLOOR",
            &mut self.scoring.calibration_floor,
        )?;
        set_env_f64(
            "SBH_SCORING_POSTERIOR_FLOOR_DEFINITE",
            &mut self.scoring.posterior_floor_definite,
        )?;
        set_env_u64(
            "SBH_SCORING_DEFINITE_FLOOR_MAINTENANCE_IDLE_HOURS",
            &mut self.scoring.definite_floor_maintenance_idle_hours,
        )?;

        // telemetry
        set_env_u64(
            "SBH_TELEMETRY_FS_CACHE_TTL_MS",
            &mut self.telemetry.fs_cache_ttl_ms,
        )?;
        set_env_f64(
            "SBH_TELEMETRY_EWMA_BASE_ALPHA",
            &mut self.telemetry.ewma_base_alpha,
        )?;
        set_env_f64(
            "SBH_TELEMETRY_EWMA_MIN_ALPHA",
            &mut self.telemetry.ewma_min_alpha,
        )?;
        set_env_f64(
            "SBH_TELEMETRY_EWMA_MAX_ALPHA",
            &mut self.telemetry.ewma_max_alpha,
        )?;
        set_env_u64(
            "SBH_TELEMETRY_EWMA_MIN_SAMPLES",
            &mut self.telemetry.ewma_min_samples,
        )?;
        set_env_u64(
            "SBH_TELEMETRY_DAEMON_RSS_WARNING_BYTES",
            &mut self.telemetry.daemon_rss_warning_bytes,
        )?;
        set_env_u64(
            "SBH_TELEMETRY_DAEMON_RSS_HARD_LIMIT_BYTES",
            &mut self.telemetry.daemon_rss_hard_limit_bytes,
        )?;
        set_env_u8(
            "SBH_TELEMETRY_CPU_BUDGET_PCT",
            &mut self.telemetry.cpu_budget_pct,
        )?;
        set_env_f64(
            "SBH_TELEMETRY_CPU_BUDGET_BURST_SECS",
            &mut self.telemetry.cpu_budget_burst_secs,
        )?;

        // update
        self.apply_update_env_overrides_from(env_var)?;

        // dashboard
        if let Some(raw) = env_var("SBH_DASHBOARD_MODE") {
            self.dashboard.mode =
                raw.parse::<DashboardMode>()
                    .map_err(|details| SbhError::ConfigParse {
                        context: "env",
                        details: format!("SBH_DASHBOARD_MODE={raw:?}: {details}"),
                    })?;
        }
        set_env_bool("SBH_DASHBOARD_KILL_SWITCH", &mut self.dashboard.kill_switch)?;

        // policy
        set_env_bool("SBH_POLICY_KILL_SWITCH", &mut self.policy.kill_switch)?;

        // behavior matrix (rollback: SBH_BEHAVIOR_PRESET=v0.5)
        if let Some(raw) = env_var("SBH_BEHAVIOR_PRESET") {
            self.behavior.preset =
                raw.parse::<BehaviorPreset>()
                    .map_err(|details| SbhError::ConfigParse {
                        context: "env",
                        details: format!("SBH_BEHAVIOR_PRESET={raw:?}: {details}"),
                    })?;
        }

        // system tuning (kernel writeback)
        set_env_bool(
            "SBH_SYSTEM_TUNING_WRITEBACK_ENABLED",
            &mut self.system_tuning.writeback_enabled,
        )?;
        set_env_bool(
            "SBH_SYSTEM_TUNING_WRITEBACK_AUTO_APPLY_ON_INSTALL",
            &mut self.system_tuning.writeback_auto_apply_on_install,
        )?;
        set_env_f64(
            "SBH_SYSTEM_TUNING_WRITEBACK_TARGET_DRAIN_SECS",
            &mut self.system_tuning.writeback_target_drain_secs,
        )?;
        set_env_u64(
            "SBH_SYSTEM_TUNING_WRITEBACK_HARD_RATIO",
            &mut self.system_tuning.writeback_hard_ratio,
        )?;
        set_env_u64(
            "SBH_SYSTEM_TUNING_WRITEBACK_MIN_BACKGROUND_BYTES",
            &mut self.system_tuning.writeback_min_background_bytes,
        )?;
        set_env_u64(
            "SBH_SYSTEM_TUNING_WRITEBACK_MAX_BACKGROUND_BYTES",
            &mut self.system_tuning.writeback_max_background_bytes,
        )?;
        set_env_bool(
            "SBH_SYSTEM_TUNING_WRITEBACK_BENCHMARK_ENABLED",
            &mut self.system_tuning.writeback_benchmark_enabled,
        )?;
        set_env_u64(
            "SBH_SYSTEM_TUNING_WRITEBACK_BENCHMARK_BYTES",
            &mut self.system_tuning.writeback_benchmark_bytes,
        )?;
        set_env_u64(
            "SBH_SYSTEM_TUNING_WRITEBACK_POOL_WARN_BYTES",
            &mut self.system_tuning.writeback_pool_warn_bytes,
        )?;

        Ok(())
    }

    fn apply_scanner_env_overrides_from<F>(&mut self, mut lookup: F) -> Result<()>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if let Some(raw) = lookup("SBH_SCANNER_ALLOW_SOURCE_TREE_ROOTS") {
            self.scanner.allow_source_tree_roots =
                parse_env_bool("SBH_SCANNER_ALLOW_SOURCE_TREE_ROOTS", &raw)?;
        }
        if let Some(raw) = lookup("SBH_SCANNER_ENGINE") {
            self.scanner.engine =
                raw.parse::<ScannerEngineMode>()
                    .map_err(|details| SbhError::ConfigParse {
                        context: "env",
                        details: format!("SBH_SCANNER_ENGINE={raw:?}: {details}"),
                    })?;
        }
        if let Some(raw) = lookup("SBH_SCANNER_EVENT_SOURCE") {
            self.scanner.event_source =
                raw.parse::<ScannerEventSourceMode>()
                    .map_err(|details| SbhError::ConfigParse {
                        context: "env",
                        details: format!("SBH_SCANNER_EVENT_SOURCE={raw:?}: {details}"),
                    })?;
        }
        if let Some(raw) = lookup("SBH_SCANNER_EVENT_WATCH_BUDGET") {
            self.scanner.event_watch_budget =
                parse_env_usize("SBH_SCANNER_EVENT_WATCH_BUDGET", &raw)?;
        }

        Ok(())
    }

    fn apply_update_env_overrides_from<F>(&mut self, mut lookup: F) -> Result<()>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if let Some(raw) = lookup("SBH_UPDATE_ENABLED") {
            self.update.enabled = parse_env_bool("SBH_UPDATE_ENABLED", &raw)?;
        }

        if let Some(raw) = lookup("SBH_UPDATE_METADATA_CACHE_TTL_SECONDS") {
            self.update.metadata_cache_ttl_seconds =
                parse_env_u64("SBH_UPDATE_METADATA_CACHE_TTL_SECONDS", &raw)?;
        }

        if let Some(raw) = lookup("SBH_UPDATE_METADATA_CACHE_FILE") {
            self.update.metadata_cache_file = PathBuf::from(raw);
        }

        if let Some(raw) = lookup("SBH_UPDATE_NOTICES_ENABLED") {
            self.update.notices_enabled = parse_env_bool("SBH_UPDATE_NOTICES_ENABLED", &raw)?;
        }

        // Global opt-out: disables checks and update notices.
        if let Some(raw) = lookup("SBH_UPDATE_OPT_OUT")
            && parse_env_bool("SBH_UPDATE_OPT_OUT", &raw)?
        {
            self.update.enabled = false;
            self.update.notices_enabled = false;
        }

        Ok(())
    }

    /// Normalize paths for consistent comparison (M27).
    fn normalize_paths(&mut self) {
        // `~` and `$HOME` in path-typed fields: a literal `~` directory is
        // never what an operator meant.
        for path in [
            &mut self.paths.config_file,
            &mut self.paths.ballast_dir,
            &mut self.paths.state_file,
            &mut self.paths.sqlite_db,
            &mut self.paths.jsonl_log,
            &mut self.update.metadata_cache_file,
            &mut self.system_tuning.writeback_sysctl_path,
            &mut self.notifications.file.path,
        ] {
            *path = expand_home_path(path);
        }
        for path in self
            .scanner
            .root_paths
            .iter_mut()
            .chain(self.scanner.excluded_paths.iter_mut())
            .chain(self.scanner.target_only_roots.iter_mut())
        {
            *path = expand_home_path(path);
        }
        for pattern in self
            .scanner
            .protected_paths
            .iter_mut()
            .chain(self.scanner.log_truncation.paths.iter_mut())
        {
            *pattern = expand_home_str(pattern);
        }

        // Strip trailing slashes from ballast override keys.
        // Uses BTreeMap for stable iteration order.
        let old_overrides = std::mem::take(&mut self.ballast.overrides);
        let normalized: BTreeMap<String, BallastVolumeOverride> = old_overrides
            .into_iter()
            .map(|(k, v)| {
                // Older normalization serialized the Unix root as an empty
                // key. Restore it before trimming; BTreeMap order ensures an
                // explicit "/" override takes precedence over that legacy key.
                let key = if k.is_empty() {
                    "/".to_owned()
                } else {
                    strip_trailing_separator(&k).to_string()
                };
                (key, v)
            })
            .collect();
        self.ballast.overrides = normalized;

        // Strip trailing slashes from scanner root_paths.
        for path in &mut self.scanner.root_paths {
            let s = path.to_string_lossy();
            // Don't strip if it looks like a root ("/" or "C:\").
            let is_unix_root = s.len() == 1;
            let is_win_root = s.len() == 3 && s.chars().nth(1) == Some(':');

            if !is_unix_root && !is_win_root {
                let stripped = strip_trailing_separator(&s);
                if stripped.len() != s.len() {
                    *path = PathBuf::from(stripped);
                }
            }
        }
    }

    /// Inspect source-root safety without making configuration loading depend
    /// on filesystem availability. A blocked scanner root must not disable
    /// ballast provisioning, monitoring or emergency ballast release.
    #[must_use]
    pub fn source_root_report(&self) -> crate::scanner::source_roots::SourceRootReport {
        crate::scanner::source_roots::inspect_roots(
            &self.scanner.root_paths,
            self.scanner.allow_source_tree_roots,
            crate::scanner::source_roots::InspectionLimits {
                cross_devices: self.scanner.cross_devices,
                ..Default::default()
            },
        )
    }

    /// Additional filesystem-dependent validation for operator diagnostics.
    /// Runtime enforcement uses a shared `SourceRootPolicy`, not this snapshot.
    pub fn validate_source_roots(&self) -> Result<()> {
        let failures = self.source_root_report().failures();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(SbhError::InvalidConfig {
                details: failures.join("; "),
            })
        }
    }

    /// Percent of a volume that must remain free after each ballast file is
    /// created, before absolute byte floors apply; on a given volume use
    /// [`Self::ballast_provision_floor`], which honors them.
    ///
    /// With the default thresholds and behavior matrix this is 15%: ballast
    /// is released from Orange (below 14% free), so a new file must leave the
    /// volume at least `hysteresis_pct` above that.
    #[must_use]
    pub fn ballast_provision_floor_pct(&self) -> f64 {
        self.ballast_provision_floor().pct_on(0)
    }

    /// The ballast headroom floor as a rule each volume is checked against.
    ///
    /// A new file must leave the volume outside the least severe level at
    /// which the behavior matrix releases ballast (in any memory row), with
    /// `pressure.controller.hysteresis_pct` to spare, and never below the
    /// Orange threshold or two points above Red. Otherwise a refill can
    /// push a volume into a releasing level and the daemon releases the
    /// files it just wrote (#38). The thresholds are those in force on each
    /// volume, so `pressure.*_min_free_bytes` lower the floor on a large
    /// volume exactly as they lower that volume's pressure levels.
    #[must_use]
    pub fn ballast_provision_floor(&self) -> crate::ballast::manager::ProvisionFloor {
        // The daemon runs the v0.6 matrix when this one does not resolve
        // (`behavior_table_from_config`); validation rejects that at load.
        let release_level = BehaviorDispatchTable::from_config(&self.behavior)
            .unwrap_or_default()
            .least_severe_ballast_release_level();
        crate::ballast::manager::ProvisionFloor::Thresholds {
            pct: self.pressure.free_pct_thresholds(),
            bytes: self.pressure.min_free_bytes(),
            release_level,
            margin_pct: self.pressure.controller.hysteresis_pct,
        }
    }

    #[allow(clippy::too_many_lines)]
    /// Check every invariant the daemon relies on (thresholds ordered, budgets
    /// in range, paths sane); `load` runs it, the fuzz harness re-runs it.
    pub fn validate(&self) -> Result<()> {
        // Behavior matrix: custom cell keys must name a real cell.
        BehaviorDispatchTable::from_config(&self.behavior).map_err(|details| {
            SbhError::InvalidConfig {
                details: format!("behavior: {details}"),
            }
        })?;
        self.compress.validate()?;

        // I31: Thresholds must be in 0.0..=100.0.
        for (name, val) in [
            ("green_min_free_pct", self.pressure.green_min_free_pct),
            ("yellow_min_free_pct", self.pressure.yellow_min_free_pct),
            ("orange_min_free_pct", self.pressure.orange_min_free_pct),
            ("red_min_free_pct", self.pressure.red_min_free_pct),
        ] {
            if !(0.0..=100.0).contains(&val) {
                return Err(SbhError::InvalidConfig {
                    details: format!("pressure.{name} must be in [0, 100], got {val}"),
                });
            }
        }

        if !(self.pressure.green_min_free_pct > self.pressure.yellow_min_free_pct
            && self.pressure.yellow_min_free_pct > self.pressure.orange_min_free_pct
            && self.pressure.orange_min_free_pct > self.pressure.red_min_free_pct)
        {
            return Err(SbhError::InvalidConfig {
                details: "pressure thresholds must strictly descend: green > yellow > orange > red"
                    .to_string(),
            });
        }

        // Partial or non-descending floors would let a level's effective
        // threshold cross its neighbour's.
        let floors = self.pressure.min_free_bytes();
        if floors.iter().any(|floor| *floor > 0)
            && !(floors.iter().all(|floor| *floor > 0)
                && floors.windows(2).all(|pair| pair[0] > pair[1]))
        {
            return Err(SbhError::InvalidConfig {
                details: "pressure.*_min_free_bytes must be all 0 (off) or all set and strictly \
                          descending: green > yellow > orange > red"
                    .to_string(),
            });
        }

        // Prevent CPU spin from zero poll interval.
        if self.pressure.poll_interval_ms < 100 {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "pressure.poll_interval_ms must be >= 100, got {}",
                    self.pressure.poll_interval_ms
                ),
            });
        }

        if self.pressure.prediction.enabled {
            let pred = &self.pressure.prediction;

            // NaN bypasses ordinary ordering checks. Horizons must also stay
            // finite when converted to seconds by the runtime controllers.
            // A zero critical horizon is supported; the others are positive.
            for (name, val, allow_zero) in [
                ("action_horizon_minutes", pred.action_horizon_minutes, false),
                (
                    "warning_horizon_minutes",
                    pred.warning_horizon_minutes,
                    false,
                ),
                (
                    "imminent_danger_minutes",
                    pred.imminent_danger_minutes,
                    false,
                ),
                (
                    "critical_danger_minutes",
                    pred.critical_danger_minutes,
                    true,
                ),
            ] {
                if !val.is_finite()
                    || val < 0.0
                    || (!allow_zero && val == 0.0)
                    || !(val * 60.0).is_finite()
                {
                    let bound = if allow_zero { ">= 0" } else { "> 0" };
                    return Err(SbhError::InvalidConfig {
                        details: format!(
                            "prediction.{name} must be finite, {bound}, and remain finite in seconds; got {val}"
                        ),
                    });
                }
            }
            // The mount state machine stores this horizon as a Duration.
            // Finite floating-point seconds can still exceed its range.
            if std::time::Duration::try_from_secs_f64(pred.action_horizon_minutes * 60.0).is_err() {
                return Err(SbhError::InvalidConfig {
                    details:
                        "prediction.action_horizon_minutes must convert to a representable duration"
                            .to_string(),
                });
            }

            if pred.warning_horizon_minutes <= pred.action_horizon_minutes {
                return Err(SbhError::InvalidConfig {
                    details: "prediction.warning_horizon_minutes must be > action_horizon_minutes"
                        .to_string(),
                });
            }
            if pred.action_horizon_minutes <= pred.imminent_danger_minutes {
                return Err(SbhError::InvalidConfig {
                    details: "prediction.action_horizon_minutes must be > imminent_danger_minutes"
                        .to_string(),
                });
            }
            if pred.imminent_danger_minutes <= pred.critical_danger_minutes {
                return Err(SbhError::InvalidConfig {
                    details: "prediction.imminent_danger_minutes must be > critical_danger_minutes"
                        .to_string(),
                });
            }
            validate_prob("prediction.min_confidence", pred.min_confidence)?;
            validate_prob("prediction.burst_min_confidence", pred.burst_min_confidence)?;
        }

        if self.scanner.parallelism == 0 {
            return Err(SbhError::InvalidConfig {
                details: "scanner.parallelism must be >= 1".to_string(),
            });
        }
        if self.scanner.max_depth == 0 {
            return Err(SbhError::InvalidConfig {
                details: "scanner.max_depth must be >= 1".to_string(),
            });
        }
        if self.scanner.max_delete_batch == 0 {
            return Err(SbhError::InvalidConfig {
                details: "scanner.max_delete_batch must be >= 1".to_string(),
            });
        }
        if self.scanner.repeat_deletion_base_cooldown_secs == 0 {
            return Err(SbhError::InvalidConfig {
                details: "scanner.repeat_deletion_base_cooldown_secs must be >= 1".to_string(),
            });
        }
        if self.scanner.repeat_deletion_max_cooldown_secs == 0 {
            return Err(SbhError::InvalidConfig {
                details: "scanner.repeat_deletion_max_cooldown_secs must be >= 1".to_string(),
            });
        }
        if self.scanner.repeat_deletion_max_cooldown_secs
            < self.scanner.repeat_deletion_base_cooldown_secs
        {
            return Err(SbhError::InvalidConfig {
                details: "scanner.repeat_deletion_max_cooldown_secs must be >= scanner.repeat_deletion_base_cooldown_secs".to_string(),
            });
        }

        validate_prob("scoring.min_score", self.scoring.min_score)?;
        validate_prob("scoring.calibration_floor", self.scoring.calibration_floor)?;
        validate_prob(
            "scoring.posterior_floor_definite",
            self.scoring.posterior_floor_definite,
        )?;

        // I35: min_score must be <= calibration_floor.
        if self.scoring.min_score > self.scoring.calibration_floor {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "scoring.min_score ({}) must be <= scoring.calibration_floor ({})",
                    self.scoring.min_score, self.scoring.calibration_floor
                ),
            });
        }

        // I32: Individual scoring weights must be finite and non-negative.
        for (name, val) in [
            ("location_weight", self.scoring.location_weight),
            ("name_weight", self.scoring.name_weight),
            ("age_weight", self.scoring.age_weight),
            ("size_weight", self.scoring.size_weight),
            ("structure_weight", self.scoring.structure_weight),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(SbhError::InvalidConfig {
                    details: format!("scoring.{name} must be a finite value >= 0.0, got {val}"),
                });
            }
        }

        // M13: Loss values must be finite and non-negative.
        if !self.scoring.false_positive_loss.is_finite()
            || !self.scoring.false_negative_loss.is_finite()
            || self.scoring.false_positive_loss < 0.0
            || self.scoring.false_negative_loss < 0.0
        {
            return Err(SbhError::InvalidConfig {
                details: "scoring.false_positive_loss and false_negative_loss must be finite values >= 0.0"
                    .to_string(),
            });
        }

        validate_prob("scheduler.ewma_alpha", self.scheduler.ewma_alpha)?;
        if self.scheduler.scan_budget_per_interval == 0 {
            return Err(SbhError::InvalidConfig {
                details: "scheduler.scan_budget_per_interval must be >= 1".to_string(),
            });
        }
        if self.scheduler.min_observations_for_forecast == 0 {
            return Err(SbhError::InvalidConfig {
                details: "scheduler.min_observations_for_forecast must be >= 1".to_string(),
            });
        }
        for (name, val) in [
            ("io_cost_weight", self.scheduler.io_cost_weight),
            (
                "forecast_error_threshold",
                self.scheduler.forecast_error_threshold,
            ),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(SbhError::InvalidConfig {
                    details: format!("scheduler.{name} must be a finite value >= 0.0, got {val}"),
                });
            }
        }

        let sum = self.scoring.location_weight
            + self.scoring.name_weight
            + self.scoring.age_weight
            + self.scoring.size_weight
            + self.scoring.structure_weight;
        if (sum - 1.0).abs() > 1e-9 {
            return Err(SbhError::InvalidConfig {
                details: format!("scoring weights must sum to 1.0; got {sum:.6}"),
            });
        }

        if !(self.telemetry.ewma_min_alpha > 0.0
            && self.telemetry.ewma_min_alpha <= self.telemetry.ewma_base_alpha
            && self.telemetry.ewma_base_alpha <= self.telemetry.ewma_max_alpha
            && self.telemetry.ewma_max_alpha < 1.0)
        {
            return Err(SbhError::InvalidConfig {
                details: "EWMA alpha values must satisfy 0 < min <= base <= max < 1".to_string(),
            });
        }
        for (name, value) in [
            (
                "ewma_rate_history_size",
                self.telemetry.ewma_rate_history_size,
            ),
            (
                "guardrail_window_size",
                self.telemetry.guardrail_window_size,
            ),
            (
                "guardrail_min_observations",
                self.telemetry.guardrail_min_observations,
            ),
        ] {
            if value == 0 {
                return Err(SbhError::InvalidConfig {
                    details: format!("telemetry.{name} must be >= 1"),
                });
            }
        }
        if self.telemetry.guardrail_min_observations > self.telemetry.guardrail_window_size {
            return Err(SbhError::InvalidConfig {
                details: "telemetry.guardrail_min_observations must be <= telemetry.guardrail_window_size"
                    .to_string(),
            });
        }
        if self.telemetry.daemon_rss_warning_bytes == 0 {
            return Err(SbhError::InvalidConfig {
                details: "telemetry.daemon_rss_warning_bytes must be > 0".to_string(),
            });
        }
        if self.telemetry.daemon_rss_hard_limit_bytes == 0 {
            return Err(SbhError::InvalidConfig {
                details: "telemetry.daemon_rss_hard_limit_bytes must be > 0".to_string(),
            });
        }
        if self.telemetry.daemon_rss_warning_bytes > self.telemetry.daemon_rss_hard_limit_bytes {
            return Err(SbhError::InvalidConfig {
                details: "telemetry.daemon_rss_warning_bytes must be <= telemetry.daemon_rss_hard_limit_bytes"
                    .to_string(),
            });
        }
        if !self.telemetry.cpu_budget_burst_secs.is_finite()
            || self.telemetry.cpu_budget_burst_secs < crate::daemon::cpu_budget::MIN_BURST_SECS
            || self.telemetry.cpu_budget_burst_secs > crate::daemon::cpu_budget::MAX_BURST_SECS
        {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "telemetry.cpu_budget_burst_secs must be {}..={} CPU-seconds",
                    crate::daemon::cpu_budget::MIN_BURST_SECS,
                    crate::daemon::cpu_budget::MAX_BURST_SECS
                ),
            });
        }
        if self.scanner.prescan_time_budget_secs > 0
            && self.scanner.scan_time_budget_secs > 0
            && self.scanner.prescan_time_budget_secs > self.scanner.scan_time_budget_secs
        {
            return Err(SbhError::InvalidConfig {
                details:
                    "scanner.prescan_time_budget_secs must be <= scanner.scan_time_budget_secs"
                        .to_string(),
            });
        }
        if self.telemetry.cpu_budget_pct > 100 {
            return Err(SbhError::InvalidConfig {
                details: "telemetry.cpu_budget_pct must be 0..=100 (percent of one core)"
                    .to_string(),
            });
        }
        {
            let table = &self.scoring.batch_risk_budget_by_level;
            for (name, value) in [
                ("green", table.green),
                ("yellow", table.yellow),
                ("orange", table.orange),
                ("red", table.red),
                ("critical", table.critical.unwrap_or(0.0)),
            ] {
                if !value.is_finite() || value < 0.0 {
                    return Err(SbhError::InvalidConfig {
                        details: format!(
                            "scoring.batch_risk_budget_by_level.{name} must be a finite number >= 0"
                        ),
                    });
                }
            }
        }
        for (name, value) in [
            ("regret_alpha_definite", self.scoring.regret_alpha_definite),
            ("regret_alpha_likely", self.scoring.regret_alpha_likely),
        ] {
            if !(value.is_finite() && value > 0.0 && value <= 0.5) {
                return Err(SbhError::InvalidConfig {
                    details: format!("scoring.{name} must be in (0, 0.5]"),
                });
            }
        }
        if !(0.5..1.0).contains(&self.pressure.prediction.coverage_target) {
            return Err(SbhError::InvalidConfig {
                details: "pressure.prediction.coverage_target must be in [0.5, 1.0)".to_string(),
            });
        }
        if !self.pressure.inodes.is_valid() {
            return Err(SbhError::InvalidConfig {
                details: "pressure.inodes thresholds must be finite and satisfy 0 < red < orange < yellow < green, with nonnegative hysteresis and green + hysteresis <= 100"
                    .to_string(),
            });
        }
        let controller = &self.pressure.controller;
        for (name, value) in [
            ("kp", controller.kp),
            ("ki", controller.ki),
            ("kd", controller.kd),
            ("kf", controller.kf),
            ("integral_cap", controller.integral_cap),
            ("hysteresis_pct", controller.hysteresis_pct),
            ("kp_scale_min", controller.kp_scale_min),
            ("kp_scale_max", controller.kp_scale_max),
        ] {
            if !value.is_finite() || value < 0.0 {
                return Err(SbhError::InvalidConfig {
                    details: format!("pressure.controller.{name} must be a finite number >= 0"),
                });
            }
        }
        if self.pressure.green_min_free_pct + controller.hysteresis_pct > 100.0 {
            return Err(SbhError::InvalidConfig {
                details: "pressure.green_min_free_pct + pressure.controller.hysteresis_pct must be <= 100 so Green recovery is reachable"
                    .to_string(),
            });
        }
        if controller.kp_scale_min > controller.kp_scale_max {
            return Err(SbhError::InvalidConfig {
                details: "pressure.controller.kp_scale_min must not exceed kp_scale_max"
                    .to_string(),
            });
        }
        if controller.reference_total_bytes == 0 {
            return Err(SbhError::InvalidConfig {
                details: "pressure.controller.reference_total_bytes must be > 0".to_string(),
            });
        }
        if self.scanner.quarantine_max_bytes_pct > 100 {
            return Err(SbhError::InvalidConfig {
                details: "scanner.quarantine_max_bytes_pct must be 0..=100".to_string(),
            });
        }

        if self.ballast.file_count == 0 || self.ballast.file_size_bytes == 0 {
            return Err(SbhError::InvalidConfig {
                details: "ballast.file_count and ballast.file_size_bytes must be > 0".to_string(),
            });
        }

        // BallastManager iterates file indices in a tight loop — absurdly large
        // counts cause hangs. Cap at 100_000 (with default 1 GiB file size =
        // 100 TiB of ballast, which is far beyond any realistic use).
        if self.ballast.file_count > 100_000 {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "ballast.file_count ({}) exceeds maximum (100000)",
                    self.ballast.file_count,
                ),
            });
        }

        // Ballast files need a 4096-byte header; anything smaller is unusable.
        if self.ballast.file_size_bytes < 4096 {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "ballast.file_size_bytes ({}) must be >= 4096 (header size)",
                    self.ballast.file_size_bytes,
                ),
            });
        }

        // Per-volume overrides must also satisfy the same constraints.
        for (mount, ovr) in &self.ballast.overrides {
            if let Some(count) = ovr.file_count {
                if count == 0 {
                    return Err(SbhError::InvalidConfig {
                        details: format!("ballast.overrides[\"{mount}\"].file_count must be > 0"),
                    });
                }
                if count > u32::MAX as usize {
                    return Err(SbhError::InvalidConfig {
                        details: format!(
                            "ballast.overrides[\"{mount}\"].file_count ({count}) exceeds maximum ({})",
                            u32::MAX,
                        ),
                    });
                }
            }
            if let Some(size) = ovr.file_size_bytes
                && size < 4096
            {
                return Err(SbhError::InvalidConfig {
                    details: format!(
                        "ballast.overrides[\"{mount}\"].file_size_bytes ({size}) must be >= 4096 (header size)"
                    ),
                });
            }
        }

        if self.update.metadata_cache_ttl_seconds == 0 {
            return Err(SbhError::InvalidConfig {
                details: "update.metadata_cache_ttl_seconds must be > 0".to_string(),
            });
        }

        // Validate protected_paths glob patterns are compilable.
        for pattern in &self.scanner.protected_paths {
            crate::scanner::protection::validate_glob_pattern(pattern)?;
        }
        self.scanner.validate_target_only()?;
        self.scanner.validate_rch_staging()?;

        // System tuning (kernel writeback).
        let tuning = &self.system_tuning;
        if !tuning.writeback_target_drain_secs.is_finite()
            || tuning.writeback_target_drain_secs <= 0.0
            || tuning.writeback_target_drain_secs > 30.0
        {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "system_tuning.writeback_target_drain_secs must be in (0, 30], got {}",
                    tuning.writeback_target_drain_secs
                ),
            });
        }
        // The hard limit (`vm.dirty_bytes`) must sit strictly above the background
        // limit, or the kernel silently halves the background threshold. Bound the
        // ratio so it can never collapse to the background limit (1) nor saturate
        // `vm.dirty_bytes` to an effectively-unlimited value.
        if tuning.writeback_hard_ratio < 2 || tuning.writeback_hard_ratio > 64 {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "system_tuning.writeback_hard_ratio must be in [2, 64], got {}",
                    tuning.writeback_hard_ratio
                ),
            });
        }
        if tuning.writeback_min_background_bytes < 4096 {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "system_tuning.writeback_min_background_bytes ({}) must be >= 4096",
                    tuning.writeback_min_background_bytes
                ),
            });
        }
        if tuning.writeback_max_background_bytes < tuning.writeback_min_background_bytes {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "system_tuning.writeback_max_background_bytes ({}) must be >= writeback_min_background_bytes ({})",
                    tuning.writeback_max_background_bytes, tuning.writeback_min_background_bytes
                ),
            });
        }
        if tuning.writeback_benchmark_bytes < 1024 * 1024 {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "system_tuning.writeback_benchmark_bytes ({}) must be >= 1 MiB",
                    tuning.writeback_benchmark_bytes
                ),
            });
        }
        if tuning.writeback_pool_warn_bytes == 0 {
            return Err(SbhError::InvalidConfig {
                details: "system_tuning.writeback_pool_warn_bytes must be > 0".to_string(),
            });
        }
        // `sysctl --system` only loads files matching `*.conf` on boot, so a path
        // without that suffix would apply at runtime yet silently fail to persist
        // across a reboot.
        if tuning
            .writeback_sysctl_path
            .extension()
            .and_then(|ext| ext.to_str())
            != Some("conf")
        {
            return Err(SbhError::InvalidConfig {
                details: format!(
                    "system_tuning.writeback_sysctl_path must end in .conf (sysctl loads only *.conf files), got {}",
                    tuning.writeback_sysctl_path.display()
                ),
            });
        }

        Ok(())
    }

    fn merge_sacred_config(&mut self) -> Result<()> {
        let sacred_path = sacred_config_path_for(&self.paths.config_file);
        let sacred = load_sacred_config(&sacred_path)?;
        for protected_path in sacred.protected_paths {
            if !self
                .scanner
                .protected_paths
                .iter()
                .any(|known| known == &protected_path)
            {
                self.scanner.protected_paths.push(protected_path);
            }
        }
        Ok(())
    }
}

#[must_use]
pub fn sacred_config_path_for(config_file: &Path) -> PathBuf {
    config_file.parent().map_or_else(
        || PathBuf::from(SACRED_CONFIG_FILENAME),
        |dir| dir.join(SACRED_CONFIG_FILENAME),
    )
}

pub fn load_sacred_config(path: &Path) -> Result<SacredConfig> {
    if !path.exists() {
        return Ok(SacredConfig::default());
    }

    let raw = fs::read_to_string(path).map_err(|source| SbhError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut sacred: SacredConfig = toml::from_str(&raw)?;
    sacred.normalize();
    Ok(sacred)
}

/// Own a configuration's resolved directory before reading or replacing it.
///
/// On Unix, a nonblocking directory-inode lock survives atomic replacement and
/// is shared by symlink aliases of the same destination. Contention fails before
/// reading a mutable snapshot or creating staging/backup files. Readers do not
/// need the lock: publication always replaces the complete file atomically.
///
/// Read-modify-write callers must derive their replacement from [Self::contents]
/// after acquisition. Keep this transaction local to file work; do not hold it
/// while prompting users, running subprocesses, or contacting a service.
#[derive(Debug)]
pub struct ConfigWriteTransaction {
    path: PathBuf,
    destination: PathBuf,
    directory: fs::File,
    owner_pid: u32,
    original: Option<(fs::Metadata, Vec<u8>)>,
}

impl ConfigWriteTransaction {
    pub fn acquire(path: &Path) -> std::io::Result<Self> {
        fs::create_dir_all(config_write_parent(path)?)?;
        let destination = config_write_destination(path)?;
        let directory = lock_config_directory(&destination)?;
        let mut transaction = Self {
            path: path.to_path_buf(),
            destination,
            directory,
            owner_pid: std::process::id(),
            original: None,
        };
        if !transaction.is_bound()? {
            return Err(config_write_conflict());
        }
        transaction.original = config_file_snapshot(&transaction.destination)?;
        Ok(transaction)
    }

    /// The original text, read after ownership was acquired; None means absent.
    pub fn contents(&self) -> std::io::Result<Option<&str>> {
        self.original
            .as_ref()
            .map(|(_, bytes)| {
                std::str::from_utf8(bytes)
                    .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
            })
            .transpose()
    }

    /// Copy a legacy configuration only if this owned destination is absent.
    ///
    /// Preserve the source's permission bits before writing staged bytes. An
    /// existing destination is never replaced, including after a contended retry.
    pub fn copy_if_absent(self, source: &Path) -> std::io::Result<bool> {
        if self.original.is_some() {
            return Ok(false);
        }
        let source = config_write_destination(source)?;
        let (metadata, bytes) = config_file_snapshot(&source)?.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("configuration source does not exist: {}", source.display()),
            )
        })?;
        let contents = std::str::from_utf8(&bytes)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        self.publish_with_creation_permissions(contents, |_| Ok(()), Some(metadata.permissions()))?;
        Ok(true)
    }

    /// Validate and publish a complete replacement, then release ownership.
    ///
    /// An existing destination must be writable. Readers and no-op updates can
    /// still acquire the transaction without publishing.
    /// Existing bytes, permissions and Unix ownership are preserved in a unique,
    /// synced backup. The conflict check still protects observed external edits;
    /// it is not a compare-and-swap against arbitrary noncooperating writers.
    pub fn publish<F>(self, contents: &str, validate: F) -> std::io::Result<Option<PathBuf>>
    where
        F: FnOnce(&Path) -> std::io::Result<()>,
    {
        self.publish_with_creation_permissions(contents, validate, None)
    }

    fn publish_with_creation_permissions<F>(
        self,
        contents: &str,
        validate: F,
        creation_permissions: Option<fs::Permissions>,
    ) -> std::io::Result<Option<PathBuf>>
    where
        F: FnOnce(&Path) -> std::io::Result<()>,
    {
        use std::io::Write as _;

        self.check_write_access()?;
        let mut staged = ConfigWriteFile::create(
            &self.destination,
            "tmp",
            self.original.as_ref().map(|(metadata, _)| metadata),
        )?;
        if self.original.is_none()
            && let Some(permissions) = &creation_permissions
        {
            staged.file.set_permissions(permissions.clone())?;
        }
        staged.file.write_all(contents.as_bytes())?;
        if let Some((metadata, _)) = &self.original {
            preserve_config_permissions(&staged.file, metadata)?;
        } else if let Some(permissions) = creation_permissions {
            staged.file.set_permissions(permissions)?;
        }
        staged.file.sync_all()?;
        validate(&staged.path)?;

        if !staged.is_bound()
            || config_file_snapshot(&staged.path)?
                .is_none_or(|(_, bytes)| bytes != contents.as_bytes())
        {
            return Err(std::io::Error::other(
                "staged configuration changed before publication",
            ));
        }
        // Cooperating writers cannot change this snapshot while owned. An
        // external editor can still race the final rename; there is no CAS.
        let current = config_file_snapshot(&self.destination)?;
        let unchanged = match (&self.original, &current) {
            (None, None) => true,
            (Some((before, old)), Some((after, new))) => {
                same_config_file(before, after) && old == new
            }
            _ => false,
        };
        if !unchanged || !self.is_bound()? {
            return Err(config_write_conflict());
        }
        self.check_write_access()?;

        let backup = if let Some((metadata, bytes)) = &self.original {
            let mut backup = ConfigWriteFile::create(&self.destination, "bak", Some(metadata))?;
            backup.file.write_all(bytes)?;
            preserve_config_permissions(&backup.file, metadata)?;
            backup.file.sync_all()?;
            let backup_path = backup.path.clone();
            backup.retain = true;
            Some(backup_path)
        } else {
            None
        };

        #[cfg(unix)]
        self.directory.sync_all()?;

        fs::rename(&staged.path, &self.destination)?;
        staged.retain = true;
        #[cfg(unix)]
        if let Err(error) = self.directory.sync_all() {
            let recovery = backup.as_ref().map_or_else(
                || "no previous configuration existed".to_string(),
                |backup| format!("backup retained at {}", backup.display()),
            );
            return Err(std::io::Error::new(
                error.kind(),
                format!(
                    "configuration was published at {}, but directory durability could not be \
                     confirmed: {error}; {recovery}",
                    self.destination.display()
                ),
            ));
        }
        Ok(backup)
    }

    // Rename only requires a writable parent. Respect a read-only policy even
    // for privileged callers, and check effective access on the resolved file.
    fn check_write_access(&self) -> std::io::Result<()> {
        let Some((metadata, _)) = &self.original else {
            return Ok(());
        };
        if metadata.permissions().readonly() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "configuration is read-only",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use rustix::fs::{Access, AtFlags, accessat};

            let name = self
                .destination
                .file_name()
                .ok_or_else(config_write_conflict)?;
            accessat(&self.directory, name, Access::WRITE_OK, AtFlags::EACCESS)?;
        }
        Ok(())
    }

    fn is_bound(&self) -> std::io::Result<bool> {
        let parent = config_write_parent(&self.destination)?;
        let opened = self.directory.metadata()?;
        let named = fs::metadata(parent)?;
        Ok(named.is_dir()
            && same_config_file(&opened, &named)
            && config_write_destination(&self.path)? == self.destination)
    }
}

impl Drop for ConfigWriteTransaction {
    fn drop(&mut self) {
        // Release explicitly even if another thread briefly forked a duplicate
        // descriptor before exec; closing only our descriptor may retain flock.
        if self.owner_pid == std::process::id() {
            let _ = self.directory.unlock();
        }
    }
}

fn lock_config_directory(destination: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        let parent = config_write_parent(destination)?;
        let directory = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)?;
        match directory.try_lock() {
            Ok(()) => Ok(directory),
            Err(fs::TryLockError::WouldBlock) => Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!(
                    "another configuration update owns {}; retry after it finishes",
                    parent.display()
                ),
            )),
            Err(fs::TryLockError::Error(error)) => Err(std::io::Error::new(
                error.kind(),
                format!(
                    "cannot lock configuration directory {}: {error}",
                    parent.display()
                ),
            )),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = destination;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "configuration transactions require Unix directory locking",
        ))
    }
}

fn config_write_conflict() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        "configuration changed while preparing the update; retry with the current file",
    )
}

/// Publish a complete configuration from an exclusively created sibling file.
///
/// This full-replacement API shares ownership with read-modify-write callers.
/// For an edit that must preserve other settings, acquire a
/// [ConfigWriteTransaction] and derive the replacement from its current contents.
/// Existing symlinks keep pointing at their resolved regular-file target.
/// Dangling links and non-file destinations are refused.
pub fn write_config_atomic<F>(
    path: &Path,
    contents: &str,
    validate: F,
) -> std::io::Result<Option<PathBuf>>
where
    F: FnOnce(&Path) -> std::io::Result<()>,
{
    ConfigWriteTransaction::acquire(path)?.publish(contents, validate)
}

fn config_write_parent(path: &Path) -> std::io::Result<&Path> {
    if path.file_name().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "configuration destination must name a file",
        ));
    }
    Ok(path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new(".")))
}

fn config_write_destination(path: &Path) -> std::io::Result<PathBuf> {
    let parent = config_write_parent(path)?;
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "configuration destination must name a file",
        )
    })?;
    let destination = fs::canonicalize(parent)?.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) if metadata.file_type().is_symlink() => fs::canonicalize(&destination),
        Ok(metadata) if !metadata.is_file() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("configuration is not a regular file: {}", path.display()),
        )),
        Ok(_) => Ok(destination),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(destination),
        Err(error) => Err(error),
    }
}

fn config_file_snapshot(path: &Path) -> std::io::Result<Option<(fs::Metadata, Vec<u8>)>> {
    use std::io::Read as _;

    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Refuse a symlink or FIFO swapped in after destination resolution.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("configuration is not a regular file: {}", path.display()),
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some((metadata, bytes)))
}

fn preserve_config_permissions(file: &fs::File, metadata: &fs::Metadata) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let staged = file.metadata()?;
        if staged.uid() != metadata.uid() || staged.gid() != metadata.gid() {
            nix::unistd::fchown(
                file,
                Some(nix::unistd::Uid::from_raw(metadata.uid())),
                Some(nix::unistd::Gid::from_raw(metadata.gid())),
            )?;
        }
    }
    file.set_permissions(metadata.permissions())
}

fn same_config_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.uid() == after.uid()
            && before.gid() == after.gid()
            && before.mode() == after.mode()
    }
    #[cfg(not(unix))]
    {
        before.is_file() == after.is_file()
            && before.len() == after.len()
            && before.created().ok() == after.created().ok()
            && before.modified().ok() == after.modified().ok()
            && before.permissions() == after.permissions()
    }
}

struct ConfigWriteFile {
    path: PathBuf,
    file: fs::File,
    retain: bool,
}

impl ConfigWriteFile {
    fn create(
        destination: &Path,
        kind: &str,
        original: Option<&fs::Metadata>,
    ) -> std::io::Result<Self> {
        let name = destination.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "configuration destination must name a file",
            )
        })?;
        for _ in 0..32 {
            let mut temporary_name = name.to_os_string();
            temporary_name.push(format!(
                ".sbh-{}-{:032x}.{kind}",
                std::process::id(),
                rand::random::<u128>()
            ));
            let path = destination.with_file_name(temporary_name);
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                // New configurations keep the ordinary file-creation umask.
                // Existing files start private until their owner/mode is set.
                options.mode(if original.is_some() { 0o600 } else { 0o666 });
            }
            match options.open(&path) {
                Ok(file) => {
                    let staged = Self {
                        path,
                        file,
                        retain: false,
                    };
                    if let Some(metadata) = original {
                        preserve_config_permissions(&staged.file, metadata)?;
                    }
                    return Ok(staged);
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a unique configuration staging file",
        ))
    }

    fn is_bound(&self) -> bool {
        self.file.metadata().is_ok_and(|opened| {
            fs::symlink_metadata(&self.path)
                .is_ok_and(|named| named.is_file() && same_config_file(&opened, &named))
        })
    }
}

impl Drop for ConfigWriteFile {
    fn drop(&mut self) {
        if !self.retain && self.is_bound() {
            // Remove only our own exclusively created staging inode.
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn write_sacred_config(path: &Path, sacred: &SacredConfig) -> Result<()> {
    let mut normalized = sacred.clone();
    normalized.normalize();
    let raw = toml::to_string_pretty(&normalized).map_err(|source| SbhError::Serialization {
        context: "toml",
        details: source.to_string(),
    })?;

    write_config_atomic(path, &raw, validate_sacred_staging)
        .map(|_| ())
        .map_err(|source| SbhError::io(path, source))
}

/// Apply a path mutation to an owned, fresh protection document.
///
/// Only the protection list is replaced; unrelated TOML keys survive. A
/// successful no-op leaves the file and its backups untouched. The callback
/// must perform only the in-memory mutation, without subprocesses or user input.
pub fn update_sacred_config<F>(transaction: ConfigWriteTransaction, update: F) -> Result<bool>
where
    F: FnOnce(&mut SacredConfig) -> bool,
{
    let path = transaction.path.clone();
    let raw = transaction
        .contents()
        .map_err(|source| SbhError::io(&path, source))?
        .unwrap_or("");
    let mut sacred: SacredConfig = toml::from_str(raw)?;
    let mut document: toml::Table = toml::from_str(raw)?;
    sacred.normalize();
    let changed = update(&mut sacred);
    if !changed {
        return Ok(false);
    }
    sacred.normalize();
    // The legacy alias is the same list, not an unrelated operator key.
    document.remove("paths");
    document.insert(
        "protected_paths".to_string(),
        toml::Value::Array(
            sacred
                .protected_paths
                .into_iter()
                .map(toml::Value::String)
                .collect(),
        ),
    );
    let raw = toml::to_string_pretty(&document).map_err(|source| SbhError::Serialization {
        context: "toml",
        details: source.to_string(),
    })?;
    transaction
        .publish(&raw, validate_sacred_staging)
        .map_err(|source| SbhError::io(&path, source))?;
    Ok(true)
}

fn validate_sacred_staging(staged: &Path) -> std::io::Result<()> {
    let raw = fs::read_to_string(staged)?;
    toml::from_str::<SacredConfig>(&raw)
        .map(|_| ())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

fn validate_prob(name: &str, value: f64) -> Result<()> {
    if !(0.0..=1.0).contains(&value) {
        return Err(SbhError::InvalidConfig {
            details: format!("{name} must be in [0,1], got {value}"),
        });
    }
    Ok(())
}

fn env_var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|raw| !raw.trim().is_empty())
}

fn set_env_f64(name: &str, slot: &mut f64) -> Result<()> {
    if let Some(raw) = env_var(name) {
        *slot = raw.parse::<f64>().map_err(|error| SbhError::ConfigParse {
            context: "env",
            details: format!("{name}={raw:?}: {error}"),
        })?;
    }
    Ok(())
}

fn set_env_u64(name: &str, slot: &mut u64) -> Result<()> {
    if let Some(raw) = env_var(name) {
        *slot = raw.parse::<u64>().map_err(|error| SbhError::ConfigParse {
            context: "env",
            details: format!("{name}={raw:?}: {error}"),
        })?;
    }
    Ok(())
}

fn set_env_u8(name: &str, slot: &mut u8) -> Result<()> {
    if let Some(raw) = env_var(name) {
        *slot = raw.parse::<u8>().map_err(|error| SbhError::ConfigParse {
            context: "env",
            details: format!("{name}={raw:?}: {error}"),
        })?;
    }
    Ok(())
}

fn set_env_usize(name: &str, slot: &mut usize) -> Result<()> {
    if let Some(raw) = env_var(name) {
        *slot = raw
            .parse::<usize>()
            .map_err(|error| SbhError::ConfigParse {
                context: "env",
                details: format!("{name}={raw:?}: {error}"),
            })?;
    }
    Ok(())
}

fn set_env_bool(name: &str, slot: &mut bool) -> Result<()> {
    if let Some(raw) = env_var(name) {
        *slot = parse_env_bool(name, &raw)?;
    }
    Ok(())
}

fn parse_env_u64(name: &str, raw: &str) -> Result<u64> {
    raw.parse::<u64>().map_err(|error| SbhError::ConfigParse {
        context: "env",
        details: format!("{name}={raw:?}: {error}"),
    })
}

fn parse_env_usize(name: &str, raw: &str) -> Result<usize> {
    raw.parse::<usize>().map_err(|error| SbhError::ConfigParse {
        context: "env",
        details: format!("{name}={raw:?}: {error}"),
    })
}

fn parse_env_bool(name: &str, raw: &str) -> Result<bool> {
    raw.parse::<bool>().map_err(|error| SbhError::ConfigParse {
        context: "env",
        details: format!("{name}={raw:?}: {error}"),
    })
}

fn strip_trailing_separator(s: &str) -> &str {
    if s == "/" {
        return s;
    }
    s.strip_suffix('/')
        .or_else(|| s.strip_suffix('\\'))
        .unwrap_or(s)
}

/// macOS per-user temp dir, when it exists: `$TMPDIR` if it is one
/// (`/var/folders/<x>/<y>/T`), else `getconf DARWIN_USER_TEMP_DIR` (launchd
/// jobs do not always inherit `$TMPDIR`).
#[cfg(target_os = "macos")]
fn darwin_user_temp_dir() -> Option<PathBuf> {
    // `is_darwin_user_temp_path` matches entries *inside* `T`.
    let is_temp_dir = |dir: &Path| {
        dir.file_name().is_some_and(|name| name == "T")
            && crate::scanner::patterns::is_darwin_user_temp_path(&dir.join("entry"))
    };
    let from_env = std::env::var("TMPDIR").ok();
    let text = match from_env {
        Some(dir) if is_temp_dir(Path::new(strip_trailing_separator(&dir))) => dir,
        _ => {
            let out = std::process::Command::new("/usr/bin/getconf")
                .arg("DARWIN_USER_TEMP_DIR")
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            String::from_utf8(out.stdout).ok()?.trim().to_string()
        }
    };
    let dir = PathBuf::from(strip_trailing_separator(&text));
    (is_temp_dir(&dir) && dir.is_dir()).then_some(dir)
}

#[cfg(not(target_os = "macos"))]
const fn darwin_user_temp_dir() -> Option<PathBuf> {
    None
}

/// Append `dir` to `roots` unless a root already is, contains, or lies
/// inside it: a root inside it means the operator (or a test's tempdir
/// config) already chose how much of it to scan. macOS's `/var` and `/tmp`
/// are links into `/private`, so both spellings match.
fn add_root_unless_covered(roots: &mut Vec<PathBuf>, dir: PathBuf) {
    fn without_private(path: &Path) -> PathBuf {
        path.strip_prefix("/private")
            .map_or_else(|_| path.to_path_buf(), |rest| Path::new("/").join(rest))
    }
    let wanted = without_private(&dir);
    if !roots.iter().any(|root| {
        let root = without_private(root);
        wanted.starts_with(&root) || root.starts_with(&wanted)
    }) {
        roots.push(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BehaviorPreset, Config, InodePressureConfig, PathsConfig, SacredConfig, SbhError,
        ScannerEngineMode, add_root_unless_covered, load_sacred_config, sacred_config_path_for,
        write_sacred_config,
    };

    #[test]
    fn atomic_config_write_preserves_original_in_unique_backups() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, b"# operator settings\n").unwrap();
        let backup = super::write_config_atomic(&path, "config_version = 2\n", |staged| {
            assert_ne!(staged, path.as_path());
            assert_eq!(std::fs::read(&path).unwrap(), b"# operator settings\n");
            assert_eq!(std::fs::read(staged).unwrap(), b"config_version = 2\n");
            Ok(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"config_version = 2\n");
        assert_eq!(std::fs::read(&backup).unwrap(), b"# operator settings\n");
        let next = super::write_config_atomic(&path, "# replacement\n", |_| Ok(()))
            .unwrap()
            .unwrap();
        assert_ne!(backup, next);
        assert_eq!(std::fs::read(&backup).unwrap(), b"# operator settings\n");
        assert_eq!(std::fs::read(&next).unwrap(), b"config_version = 2\n");
    }

    #[test]
    fn atomic_config_write_keeps_failed_validation_and_concurrent_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "original").unwrap();
        let error = super::write_config_atomic(&path, "candidate", |_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid configuration",
            ))
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

        let error = super::write_config_atomic(&path, "candidate", |_| {
            std::fs::write(&path, "edited while validating")
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "edited while validating"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn atomic_config_write_refuses_modified_staging_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "original").unwrap();
        assert!(
            super::write_config_atomic(&path, "validated", |staged| {
                std::fs::write(staged, "unvalidated replacement")
            })
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_config_edits_preserve_accepted_changes_after_contention() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "[operator]\nnote = \"keep this unknown table\"\n";
        std::fs::write(&path, original).unwrap();
        let first = super::ConfigWriteTransaction::acquire(&path).unwrap();
        let mut first_document: toml::Table =
            toml::from_str(first.contents().unwrap().unwrap()).unwrap();
        first_document.insert("first".to_string(), toml::Value::Boolean(true));
        let first_contents = toml::to_string_pretty(&first_document).unwrap();

        let edit_second = |transformed: &mut bool| -> std::io::Result<Option<std::path::PathBuf>> {
            let second = super::ConfigWriteTransaction::acquire(&path)?;
            *transformed = true;
            let mut document: toml::Table = toml::from_str(second.contents()?.unwrap()).unwrap();
            assert_eq!(document["first"].as_bool(), Some(true));
            document.insert("second".to_string(), toml::Value::Boolean(true));
            let contents = toml::to_string_pretty(&document).unwrap();
            second.publish(&contents, |_| Ok(()))
        };
        let mut transformed = false;
        let error = edit_second(&mut transformed).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert!(
            !transformed,
            "a refused writer must not derive stale replacement text"
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);

        let first_backup = first
            .publish(&first_contents, |staged| {
                assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
                assert_eq!(std::fs::read_to_string(staged).unwrap(), first_contents);
                let mut validated = false;
                let error = super::write_config_atomic(&path, "stale replacement", |_| {
                    validated = true;
                    Ok(())
                })
                .unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
                assert!(
                    !validated,
                    "full replacements must share transaction ownership"
                );
                Ok(())
            })
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::read_to_string(&first_backup).unwrap(), original);

        let second_backup = edit_second(&mut transformed).unwrap().unwrap();
        assert!(transformed);
        assert_ne!(first_backup, second_backup);
        assert_eq!(
            std::fs::read_to_string(second_backup).unwrap(),
            first_contents
        );
        let accepted: toml::Table =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(accepted["first"].as_bool(), Some(true));
        assert_eq!(accepted["second"].as_bool(), Some(true));
        assert_eq!(
            accepted["operator"]["note"].as_str(),
            Some("keep this unknown table")
        );
        assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_none_or(|ext| ext != "tmp")
        }));
    }

    #[cfg(unix)]
    #[test]
    fn config_transactions_share_resolved_directory_ownership() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings");
        let aliases = dir.path().join("aliases");
        std::fs::create_dir(&settings).unwrap();
        std::fs::create_dir(&aliases).unwrap();
        let path = settings.join("config.toml");
        let alias = aliases.join("config.toml");
        std::fs::write(&path, "original").unwrap();
        symlink(&path, &alias).unwrap();
        let owner = super::ConfigWriteTransaction::acquire(&alias).unwrap();
        let error = super::ConfigWriteTransaction::acquire(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);

        let sacred_path = sacred_config_path_for(&path);
        let error = write_sacred_config(
            &sacred_path,
            &SacredConfig {
                protected_paths: vec!["/important".to_string()],
            },
        )
        .unwrap_err();
        assert!(matches!(
            error,
            SbhError::Io { source, .. } if source.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert!(!sacred_path.exists());
        // Ownership is local to the effective directory, not process-global.
        let independent = aliases.join("independent.toml");
        super::write_config_atomic(&independent, "unrelated", |_| Ok(())).unwrap();
        drop(owner);
        super::write_config_atomic(&alias, "accepted", |_| Ok(())).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "accepted");
        assert!(
            std::fs::symlink_metadata(alias)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn readonly_sacred_config_allows_noop_but_refuses_atomic_replacement() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sacred.toml");
        let alias = dir.path().join("alias.toml");
        let original = "protected_paths = [\"/existing\"]\n";
        std::fs::write(&path, original).unwrap();
        symlink(&path, &alias).unwrap();
        let set_mode = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o444);
        let inode = std::fs::metadata(&path).unwrap().ino();
        let add = |candidate: &str| {
            let owner = super::ConfigWriteTransaction::acquire(&alias).unwrap();
            super::update_sacred_config(owner, |policy| policy.add_protected_path(candidate))
        };
        assert!(!add("/existing").unwrap());
        assert!(matches!(
            add("/new"),
            Err(SbhError::Io { source, .. }) if source.kind() == std::io::ErrorKind::PermissionDenied
        ));
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        assert_eq!(std::fs::read_to_string(&alias).unwrap(), original);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        set_mode(0o644);
        assert!(add("/new").unwrap());
        assert_eq!(
            load_sacred_config(&path).unwrap().protected_paths,
            ["/existing", "/new"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn sacred_updates_are_atomic_and_preserve_interleaved_path_edits() {
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sacred.toml");
        let original =
            "paths = [\"/existing\"]\n\n[operator]\nnote = \"preserve unrelated policy\"\n";
        std::fs::write(&path, original).unwrap();
        let mut original_reader = std::fs::File::open(&path).unwrap();
        let original_inode = original_reader.metadata().unwrap().ino();
        let first = super::ConfigWriteTransaction::acquire(&path).unwrap();
        let mut second_transformed = false;
        let edit_second = |transformed: &mut bool| -> super::Result<bool> {
            let second = super::ConfigWriteTransaction::acquire(&path)
                .map_err(|error| SbhError::io(&path, error))?;
            super::update_sacred_config(second, |sacred| {
                *transformed = true;
                assert!(sacred.protected_paths.iter().any(|known| known == "/first"));
                sacred.add_protected_path("/second")
            })
        };
        assert!(matches!(
            edit_second(&mut second_transformed),
            Err(SbhError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::WouldBlock
        ));
        assert!(!second_transformed);

        assert!(
            super::update_sacred_config(first, |sacred| { sacred.add_protected_path("/first") })
                .unwrap()
        );
        assert!(edit_second(&mut second_transformed).unwrap());
        assert!(second_transformed);

        // A reader opened before publication keeps a complete old document.
        // In-place truncate/rewrite would change this same inode's contents.
        let mut retained = String::new();
        original_reader.read_to_string(&mut retained).unwrap();
        assert_eq!(retained, original);
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), original_inode);
        let current = load_sacred_config(&path).unwrap();
        assert_eq!(current.protected_paths, ["/existing", "/first", "/second"]);
        let document: toml::Table =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(!document.contains_key("paths"));
        assert_eq!(
            document["operator"]["note"].as_str(),
            Some("preserve unrelated policy")
        );

        let before_noop = std::fs::read(&path).unwrap();
        let entries_before = std::fs::read_dir(dir.path()).unwrap().count();
        let noop = super::ConfigWriteTransaction::acquire(&path).unwrap();
        assert!(
            !super::update_sacred_config(noop, |sacred| { sacred.add_protected_path("/second") })
                .unwrap()
        );
        assert_eq!(std::fs::read(&path).unwrap(), before_noop);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            entries_before
        );

        let removal = super::ConfigWriteTransaction::acquire(&path).unwrap();
        assert!(
            super::update_sacred_config(removal, |sacred| {
                sacred.remove_protected_path("/existing")
            })
            .unwrap()
        );
        assert_eq!(
            load_sacred_config(&path).unwrap().protected_paths,
            ["/first", "/second"]
        );
        let after_removal: toml::Table =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            after_removal["operator"]["note"].as_str(),
            Some("preserve unrelated policy")
        );
    }

    #[cfg(unix)]
    #[test]
    fn sacred_full_replacements_leave_open_readers_on_complete_old_documents() {
        use std::io::Read as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sacred.toml");
        let original = SacredConfig {
            protected_paths: vec!["/before".to_string()],
        };
        write_sacred_config(&path, &original).unwrap();
        let original_bytes = std::fs::read_to_string(&path).unwrap();
        let mut reader = std::fs::File::open(&path).unwrap();
        let replacement = SacredConfig {
            protected_paths: vec!["/after".to_string()],
        };
        write_sacred_config(&path, &replacement).unwrap();
        let mut retained = String::new();
        reader.read_to_string(&mut retained).unwrap();
        assert_eq!(retained, original_bytes);
        assert_eq!(load_sacred_config(&path).unwrap(), replacement);
    }

    #[cfg(unix)]
    #[test]
    fn config_migration_preserves_modes_and_never_overwrites_an_accepted_writer() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("legacy");
        let canonical = dir.path().join("canonical");
        std::fs::create_dir(&legacy).unwrap();
        std::fs::create_dir(&canonical).unwrap();
        let source = legacy.join("config.toml");
        let source_alias = legacy.join("linked.toml");
        let original = "operator_note = \"keep exact legacy contents\"\n";
        std::fs::write(&source, original).unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&source, &source_alias).unwrap();
        let destination = canonical.join("config.toml");

        let owner = super::ConfigWriteTransaction::acquire(&destination).unwrap();
        let error = super::ConfigWriteTransaction::acquire(&destination).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        let accepted = "operator_note = \"a new accepted configuration\"\n";
        owner.publish(accepted, |_| Ok(())).unwrap();
        let retry = super::ConfigWriteTransaction::acquire(&destination).unwrap();
        assert!(!retry.copy_if_absent(&source_alias).unwrap());
        assert_eq!(std::fs::read_to_string(&destination).unwrap(), accepted);
        assert_eq!(std::fs::read_dir(&canonical).unwrap().count(), 1);

        let absent = canonical.join("sacred.toml");
        let migration = super::ConfigWriteTransaction::acquire(&absent).unwrap();
        assert!(migration.copy_if_absent(&source_alias).unwrap());
        assert_eq!(std::fs::read_to_string(&absent).unwrap(), original);
        assert_eq!(
            std::fs::metadata(&absent).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(std::fs::read_to_string(&source).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_config_write_preserves_links_permissions_and_unrelated_tmp_targets() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let victim = dir.path().join("unrelated.txt");
        std::fs::write(&path, "original").unwrap();
        std::fs::write(&victim, "leave alone").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        symlink(&victim, path.with_extension("toml.tmp")).unwrap();
        let original = std::fs::metadata(&path).unwrap();
        let backup = super::write_config_atomic(&path, "replacement", |_| Ok(()))
            .unwrap()
            .unwrap();
        for preserved in [&path, &backup] {
            let metadata = std::fs::metadata(preserved).unwrap();
            assert_eq!(metadata.mode() & 0o777, 0o640);
            assert_eq!(metadata.uid(), original.uid());
            assert_eq!(metadata.gid(), original.gid());
        }
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "leave alone");
        assert!(
            std::fs::symlink_metadata(path.with_extension("toml.tmp"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let alias = dir.path().join("linked.toml");
        symlink(&path, &alias).unwrap();
        let linked_backup = super::write_config_atomic(&alias, "through link", |_| Ok(()))
            .unwrap()
            .unwrap();
        assert!(
            std::fs::symlink_metadata(&alias)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "through link");
        assert_eq!(
            std::fs::read_to_string(linked_backup).unwrap(),
            "replacement"
        );
    }

    #[cfg(unix)]
    #[test]
    fn atomic_config_write_refuses_dangling_links_and_non_file_destinations() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("missing.toml");
        let dangling = dir.path().join("dangling.toml");
        symlink(&absent, &dangling).unwrap();
        assert!(super::write_config_atomic(&dangling, "new", |_| Ok(())).is_err());
        assert!(!absent.exists());
        assert!(
            std::fs::symlink_metadata(&dangling)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let directory = dir.path().join("not-a-file");
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("keep"), "untouched").unwrap();
        assert!(super::write_config_atomic(&directory, "new", |_| Ok(())).is_err());
        assert_eq!(
            std::fs::read_to_string(directory.join("keep")).unwrap(),
            "untouched"
        );
    }

    #[test]
    fn replacement_validation_uses_destination_without_changing_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let raw = "[ballast]\nauto_provision = false\n";
        let cfg = Config::validate_for_write(&path, raw).unwrap();
        assert_eq!(cfg.paths.config_file, path);
        assert!(!cfg.ballast.auto_provision);
        assert!(!path.exists());

        std::fs::write(&path, "original").unwrap();
        assert!(Config::validate_for_write(&path, "[ballast]\nfile_count = 0\n").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "original");
    }

    #[cfg(unix)]
    #[test]
    fn replacement_validation_keeps_the_symlink_destinations_sacred_overlay() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings");
        let links = dir.path().join("links");
        std::fs::create_dir(&settings).unwrap();
        std::fs::create_dir(&links).unwrap();
        let target = settings.join("config.toml");
        let alias = links.join("config.toml");
        std::fs::write(&target, "# previous configuration\n").unwrap();
        std::os::unix::fs::symlink(&target, &alias).unwrap();
        let protected = dir.path().join("protected").to_string_lossy().into_owned();
        let sacred = SacredConfig {
            protected_paths: vec![protected.clone()],
        };
        write_sacred_config(&sacred_config_path_for(&alias), &sacred).unwrap();
        // The daemon loads the overlay beside the named config, not its target.
        std::fs::write(sacred_config_path_for(&target), "not valid TOML").unwrap();
        let cfg =
            Config::validate_for_write(&alias, "[ballast]\nauto_provision = false\n").unwrap();
        assert_eq!(cfg.paths.config_file, alias);
        assert!(cfg.scanner.protected_paths.contains(&protected));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "# previous configuration\n"
        );
    }

    #[test]
    fn source_root_opt_in_defaults_false_and_is_a_known_roundtrippable_key() {
        for raw in ["", "[scanner]\nroot_paths = [\"/data/projects\"]\n"] {
            let (cfg, unknown) = Config::parse_toml(raw).unwrap();
            assert!(unknown.is_empty());
            assert!(!cfg.scanner.allow_source_tree_roots);
        }
        let (cfg, unknown) =
            Config::parse_toml("[scanner]\nallow_source_tree_roots = true\n").unwrap();
        assert!(unknown.is_empty());
        assert!(cfg.scanner.allow_source_tree_roots);
        let text = toml::to_string_pretty(&cfg).unwrap();
        let roundtrip: Config = toml::from_str(&text).unwrap();
        assert!(roundtrip.scanner.allow_source_tree_roots);
        let mut denied = cfg.clone();
        denied.scanner.allow_source_tree_roots = false;
        assert_ne!(cfg.stable_hash().unwrap(), denied.stable_hash().unwrap());
        assert!(Config::parse_toml("[scanner]\nallow_source_tree_roots = \"true\"\n",).is_err());
    }

    #[test]
    fn source_root_env_override_can_grant_and_revoke_but_rejects_invalid_values() {
        let mut cfg = Config::default();
        for (raw, expected) in [("true", true), ("false", false)] {
            cfg.apply_scanner_env_overrides_from(|name| {
                (name == "SBH_SCANNER_ALLOW_SOURCE_TREE_ROOTS").then(|| raw.to_string())
            })
            .unwrap();
            assert_eq!(cfg.scanner.allow_source_tree_roots, expected);
        }
        let error = cfg
            .apply_scanner_env_overrides_from(|name| {
                (name == "SBH_SCANNER_ALLOW_SOURCE_TREE_ROOTS").then(|| "yes".to_string())
            })
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("SBH_SCANNER_ALLOW_SOURCE_TREE_ROOTS")
        );
        assert!(!cfg.scanner.allow_source_tree_roots);
    }

    #[test]
    fn source_root_safety_validation_does_not_disable_ballast_configuration() {
        let dir = crate::tempdir_outside_git();
        let repository = dir.path().join("nested/project");
        std::fs::create_dir_all(repository.join(".git")).unwrap();
        let mut cfg = Config::default();
        cfg.scanner.root_paths = vec![dir.path().to_path_buf()];
        let ballast = cfg.ballast.clone();
        assert!(
            cfg.validate().is_ok(),
            "structural validation must permit ballast"
        );
        let report = cfg.source_root_report();
        assert_eq!(report.roots.len(), 1);
        assert!(!report.roots[0].reclaim_allowed);
        assert_eq!(
            report.roots[0].repositories,
            vec![std::fs::canonicalize(&repository).unwrap()]
        );
        assert!(cfg.validate_source_roots().is_err());
        cfg.scanner.allow_source_tree_roots = true;
        assert!(cfg.validate_source_roots().is_ok());
        assert_eq!(cfg.ballast, ballast);
        cfg.scanner.root_paths = vec![dir.path().join("missing")];
        assert!(
            cfg.validate_source_roots().is_err(),
            "opt-in is not an I/O-error bypass"
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn default_temp_roots_preserve_linux_policy_without_adding_data_on_other_platforms() {
        let roots = super::ScannerConfig::default().root_paths;
        let expected = if cfg!(target_os = "linux") {
            vec!["/tmp", "/data/tmp", "/var/tmp"]
        } else {
            vec!["/tmp", "/var/tmp"]
        };
        assert_eq!(
            roots,
            expected
                .into_iter()
                .map(std::path::PathBuf::from)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn absolute_floors_relax_large_volumes_only() {
        const GIB: u64 = 1 << 30;
        let pct = [17.0, 14.0, 10.0, 6.0];
        let floors = [100 * GIB, 80 * GIB, 50 * GIB, 30 * GIB];
        // 2 TB: every floor binds; 8% free (~160 GB) is above the 100 GiB green floor.
        let large = super::floored_free_pct_thresholds(pct, floors, 2_000_000_000_000);
        assert!(
            large[0] < 8.0 && large[3] < large[2] && large[2] < large[1] && large[1] < large[0]
        );
        // 200 GB: each floor is above its percentage, so nothing changes.
        assert_eq!(
            super::floored_free_pct_thresholds(pct, floors, 200_000_000_000),
            pct
        );
        // Floors off, or an unknown size: the percentages apply as-is.
        assert_eq!(
            super::floored_free_pct_thresholds(pct, [0; 4], 2_000_000_000_000),
            pct
        );
        assert_eq!(super::floored_free_pct_thresholds(pct, floors, 0), pct);
    }

    #[test]
    fn absolute_floors_must_be_all_off_or_all_set_and_descending() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok(), "floors default to off");
        cfg.pressure.green_min_free_bytes = 100;
        assert!(cfg.validate().is_err(), "a partial set is rejected");
        cfg.pressure.yellow_min_free_bytes = 80;
        cfg.pressure.orange_min_free_bytes = 90;
        cfg.pressure.red_min_free_bytes = 30;
        assert!(cfg.validate().is_err(), "floors must strictly descend");
        cfg.pressure.orange_min_free_bytes = 50;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn the_user_temp_dir_is_added_once_and_only_when_uncovered() {
        use std::path::PathBuf;
        let temp = PathBuf::from("/var/folders/vt/n2xy/T");
        let mut roots = vec![PathBuf::from("/private/tmp"), PathBuf::from("/var/tmp")];
        add_root_unless_covered(&mut roots, temp.clone());
        assert_eq!(roots.last(), Some(&temp));
        add_root_unless_covered(&mut roots, temp.clone());
        assert_eq!(roots.len(), 3, "already a root: {roots:?}");
        // A containing root covers it, through the /private link as well.
        for covering in [
            "/",
            "/var",
            "/private/var/folders",
            "/var/folders/vt/n2xy/T",
        ] {
            let mut roots = vec![PathBuf::from(covering)];
            add_root_unless_covered(&mut roots, temp.clone());
            assert_eq!(roots.len(), 1, "{covering} covers it");
        }
        let mut roots = vec![PathBuf::from("/var/folders/vt/n2xy/T")];
        add_root_unless_covered(&mut roots, PathBuf::from("/private/var/folders/vt/n2xy/T"));
        assert_eq!(roots.len(), 1, "the /private spelling is the same dir");
        // A root inside it is a deliberate narrower scope (a test's tempdir).
        let mut roots = vec![PathBuf::from("/private/var/folders/vt/n2xy/T/.tmpAbc")];
        add_root_unless_covered(&mut roots, temp.clone());
        assert_eq!(roots.len(), 1, "a scoped root inside it wins");
        // A sibling does not cover it.
        for other in [
            "/var/folders/vt/n2xy/C",
            "/var/folders/vt/n2xy/Tx",
            "/var/tmp",
        ] {
            let mut roots = vec![PathBuf::from(other)];
            add_root_unless_covered(&mut roots, temp.clone());
            assert_eq!(roots.len(), 2, "{other} does not cover it");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_loaded_config_scans_the_user_temp_dir_unless_opted_out() {
        let temp = super::darwin_user_temp_dir().expect("macOS has a per-user temp dir");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[scanner]\nroot_paths = [\"/private/tmp\"]\n").unwrap();
        let cfg = Config::load(Some(&path)).unwrap();
        assert!(
            cfg.scanner.root_paths.contains(&temp),
            "{:?}",
            cfg.scanner.root_paths
        );
        // The browser code-sign clone area beside it comes along (bd-39da),
        // when this account has one.
        let clone_area = temp.with_file_name("X");
        assert_eq!(
            cfg.scanner.root_paths.contains(&clone_area),
            clone_area.is_dir(),
            "{:?}",
            cfg.scanner.root_paths
        );
        std::fs::write(
            &path,
            "[scanner]\nroot_paths = [\"/private/tmp\"]\ninclude_user_temp_dir = false\n",
        )
        .unwrap();
        let cfg = Config::load(Some(&path)).unwrap();
        assert!(
            !cfg.scanner.root_paths.contains(&temp),
            "{:?}",
            cfg.scanner.root_paths
        );
        assert!(!cfg.scanner.root_paths.contains(&clone_area));
        // Only v2 knows which entries there are clones.
        std::fs::write(
            &path,
            "[scanner]\nroot_paths = [\"/private/tmp\"]\nengine = \"v1\"\n",
        )
        .unwrap();
        let cfg = Config::load(Some(&path)).unwrap();
        assert!(cfg.scanner.root_paths.contains(&temp));
        assert!(!cfg.scanner.root_paths.contains(&clone_area));
    }
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    /// The service definition names the daemon's config: the last
    /// `ExecStart=` across unit and drop-ins wins, both flag spellings parse,
    /// and a unit without `--config` names nothing.
    #[test]
    fn service_config_comes_from_the_effective_exec_start() {
        use super::config_from_systemd_texts;
        let unit = "[Service]\nExecStart=/usr/local/bin/sbh daemon --config /etc/sbh/config.toml\n"
            .to_string();
        assert_eq!(
            config_from_systemd_texts(std::slice::from_ref(&unit)),
            Some(PathBuf::from("/etc/sbh/config.toml"))
        );
        let dropin =
            "[Service]\nExecStart=\nExecStart=/usr/local/bin/sbh daemon --config=/root/.config/sbh/config.toml\n"
                .to_string();
        assert_eq!(
            config_from_systemd_texts(&[unit, dropin]),
            Some(PathBuf::from("/root/.config/sbh/config.toml"))
        );
        let bare = "[Service]\nExecStart=/usr/local/bin/sbh daemon\n".to_string();
        assert_eq!(config_from_systemd_texts(&[bare]), None);
    }

    #[test]
    fn launchd_plist_names_the_config_by_argument_or_environment() {
        use super::config_from_launchd_plist;
        let by_argument = "<key>ProgramArguments</key><array><string>/usr/local/bin/sbh</string>\
            <string>daemon</string><string>--config</string><string>/Users/op/sbh.toml</string></array>";
        assert_eq!(
            config_from_launchd_plist(by_argument),
            Some(PathBuf::from("/Users/op/sbh.toml"))
        );
        let by_env = "<key>ProgramArguments</key><array><string>sbh</string><string>daemon</string>\
            </array><key>EnvironmentVariables</key><dict><key>SBH_CONFIG_PATH</key>\
            <string>/Users/op/Library/Application Support/sbh/config.toml</string></dict>";
        assert_eq!(
            config_from_launchd_plist(by_env),
            Some(PathBuf::from(
                "/Users/op/Library/Application Support/sbh/config.toml"
            ))
        );
        assert_eq!(
            config_from_launchd_plist("<array><string>sbh</string></array>"),
            None
        );
    }

    fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn default_config_is_valid() {
        let cfg = Config::default();
        assert!(cfg.validate().is_ok());
    }

    /// The ballast headroom floor follows the pressure thresholds and the
    /// behavior matrix (#38): a new file must leave the volume outside the
    /// least severe level that releases ballast, `hysteresis_pct` to spare,
    /// and never below Orange or within two points of Red.
    #[test]
    fn ballast_provision_floor_tracks_pressure_thresholds() {
        fn assert_floor(cfg: &Config, want: f64) {
            let got = cfg.ballast_provision_floor_pct();
            assert!((got - want).abs() < 1e-9, "floor {got}, want {want}");
        }
        // A custom matrix whose ballast column is `none` for `disks`, in
        // every memory row (the never-reduce rule only raises rows).
        fn without_release_at(disks: &[&str]) -> Config {
            let cells: String = ["normal", "warn", "critical"]
                .into_iter()
                .flat_map(|memory| {
                    disks.iter().map(move |disk| {
                        format!(
                            "[behavior.cells.{memory}_{disk}]\nscan = \"aggressive\"\n\
                             cleanup = \"identify_only\"\nballast = \"none\"\nnotify = \"low\"\n"
                        )
                    })
                })
                .collect();
            let toml = format!("[behavior]\npreset = \"custom\"\n{cells}");
            let (cfg, unknown) = Config::parse_toml(&toml).unwrap();
            assert!(unknown.is_empty(), "{unknown:?}");
            cfg.validate().unwrap();
            cfg
        }

        // v0.6 releases from Orange (below 14% free): Yellow plus 1 point.
        let mut cfg = Config::default();
        assert_floor(&cfg, 15.0);
        cfg.pressure.controller.hysteresis_pct = 0.0;
        assert_floor(&cfg, 14.0);
        cfg.pressure.controller.hysteresis_pct = 2.5;
        assert_floor(&cfg, 16.5);

        // The v0.5 matrix releases from Yellow under memory pressure, so a
        // file must leave the volume at Green: 20 plus 1 point.
        let mut cfg = Config::default();
        cfg.behavior.preset = BehaviorPreset::V0_5;
        assert_floor(&cfg, 21.0);

        // Released only at Critical: Red plus 1 point is under the older
        // lower bound, the Orange threshold (10).
        assert_floor(&without_release_at(&["orange", "red"]), 10.0);
        // Never released by level: only the lower bound applies.
        assert_floor(&without_release_at(&["orange", "red", "critical"]), 10.0);

        // The lower bound still wins when the thresholds crowd Red: Yellow
        // 7.5 + 1 = 8.5 is under Red 6.8 + 2 = 8.8.
        let mut cfg = Config::default();
        cfg.pressure.green_min_free_pct = 10.0;
        cfg.pressure.yellow_min_free_pct = 7.5;
        cfg.pressure.orange_min_free_pct = 7.0;
        cfg.pressure.red_min_free_pct = 6.8;
        cfg.validate().unwrap();
        assert_floor(&cfg, 8.8);
        cfg.pressure.orange_min_free_pct = 7.2;
        cfg.pressure.red_min_free_pct = 5.0;
        assert_floor(&cfg, 8.5);
    }

    /// With byte floors off, the per-volume rule is the percentage floor on
    /// every volume; with them set it follows each volume's own thresholds and
    /// never rises above the percentage floor.
    #[test]
    fn ballast_provision_floor_rule_follows_each_volumes_thresholds() {
        const GIB: u64 = 1 << 30;
        let mut cfg = Config::default();
        cfg.pressure.green_min_free_pct = 10.0;
        cfg.pressure.yellow_min_free_pct = 8.0;
        cfg.pressure.orange_min_free_pct = 5.0;
        cfg.pressure.red_min_free_pct = 3.0;
        let pct_floor = cfg.ballast_provision_floor_pct();
        assert!((pct_floor - 9.0).abs() < 1e-12, "{pct_floor}");
        for total in [0, 100_000_000_000, 2_000_000_000_000] {
            assert!((cfg.ballast_provision_floor().pct_on(total) - pct_floor).abs() < 1e-12);
        }

        cfg.pressure.green_min_free_bytes = 80 * GIB;
        cfg.pressure.yellow_min_free_bytes = 60 * GIB;
        cfg.pressure.orange_min_free_bytes = 40 * GIB;
        cfg.pressure.red_min_free_bytes = 25 * GIB;
        cfg.validate().unwrap();
        let rule = cfg.ballast_provision_floor();
        // 2 TB: Yellow in force is 60 GiB (3.22%), so the floor is 4.22%
        // (~84 GB) instead of 9% (180 GB). Orange (2.15%) and Red + 2
        // (3.34%) sit below it.
        let total = 2_000_000_000_000_u64;
        #[allow(clippy::cast_precision_loss)]
        let expected = (60 * GIB) as f64 * 100.0 / total as f64 + 1.0;
        assert!((rule.pct_on(total) - expected).abs() < 1e-9);
        assert!(rule.pct_on(total) < pct_floor);
        // 100 GB: each byte floor is above its percentage, so nothing changes.
        assert!((rule.pct_on(100_000_000_000) - pct_floor).abs() < 1e-12);
        // Unknown capacity falls back to the percentage floor.
        assert!((rule.pct_on(0) - pct_floor).abs() < 1e-12);
    }

    #[test]
    fn scoring_definite_floor_maintenance_idle_defaults_and_parses() {
        let cfg = Config::default();
        assert_eq!(cfg.scoring.definite_floor_maintenance_idle_hours, 12);
        let parsed: Config =
            toml::from_str("[scoring]\ndefinite_floor_maintenance_idle_hours = 0\n").unwrap();
        assert_eq!(parsed.scoring.definite_floor_maintenance_idle_hours, 0);
        parsed.validate().unwrap();
    }

    #[test]
    fn scoring_posterior_floor_definite_defaults_parses_and_validates() {
        let cfg = Config::default();
        assert!((cfg.scoring.posterior_floor_definite - 0.85).abs() < f64::EPSILON);

        let parsed: Config = toml::from_str("[scoring]\nposterior_floor_definite = 0.9\n")
            .expect("floor should parse");
        assert!((parsed.scoring.posterior_floor_definite - 0.9).abs() < f64::EPSILON);
        assert!(parsed.validate().is_ok());

        let mut bad = Config::default();
        bad.scoring.posterior_floor_definite = 1.5;
        let err = bad
            .validate()
            .expect_err("floor above 1.0 must be rejected");
        assert!(err.to_string().contains("posterior_floor_definite"));
    }

    #[test]
    fn behavior_preset_env_override_and_custom_cell_validation() {
        let mut cfg = Config::default();
        assert_eq!(cfg.behavior.preset, BehaviorPreset::V0_6);
        assert!(cfg.behavior.memory_never_reduces_cleanup);

        let parsed: Config = toml::from_str(
            "[behavior]\npreset = \"custom\"\n[behavior.cells.normal_orange]\nscan = \"aggressive\"\ncleanup = \"identify_only\"\nballast = \"none\"\nnotify = \"low\"\n",
        )
        .expect("custom behavior config should parse");
        assert_eq!(parsed.behavior.preset, BehaviorPreset::Custom);
        assert!(parsed.validate().is_ok());

        cfg.behavior.preset = BehaviorPreset::Custom;
        cfg.behavior.cells.insert(
            "normal_purple".to_string(),
            parsed.behavior.cells["normal_orange"],
        );
        let err = cfg
            .validate()
            .expect_err("unknown disk level must be rejected");
        assert!(err.to_string().contains("normal_purple"), "{err}");

        let mut env_cfg = Config::default();
        env_cfg
            .apply_scanner_env_overrides_from(|_| None)
            .expect("no-op");
        // The env parser is the same FromStr the daemon uses.
        assert_eq!(
            "v0.5".parse::<BehaviorPreset>().expect("parses"),
            BehaviorPreset::V0_5
        );
        assert!(
            toml::from_str::<Config>("[behavior]\npreset = \"v9\"\n").is_err(),
            "unknown preset must fail to parse"
        );
    }

    #[test]
    fn pressure_behavior_hysteresis_defaults_and_toml_override() {
        let cfg = Config::default();
        assert_eq!(cfg.pressure.behavior_hysteresis_secs, 5);

        let toml_str = "[pressure]\nbehavior_hysteresis_secs = 9\n";
        let parsed: Config = toml::from_str(toml_str).expect("should parse");
        assert_eq!(parsed.pressure.behavior_hysteresis_secs, 9);
    }

    #[test]
    fn inode_pressure_defaults_overrides_and_validation() {
        let defaults = Config::default();
        assert_eq!(defaults.pressure.inodes, InodePressureConfig::default());
        assert!(defaults.pressure.inodes.enabled);
        let parsed: Config = toml::from_str(
            "[pressure.inodes]\nenabled = false\ngreen_min_free_pct = 12.0\nhysteresis_pct = 1.0\n",
        )
        .expect("inode config parses");
        assert!(!parsed.pressure.inodes.enabled);
        assert_eq!(parsed.pressure.inodes.green_min_free_pct, 12.0);
        assert!(parsed.validate().is_ok());

        for (green, yellow, orange, red, hysteresis) in [
            (10.0, 10.0, 2.0, 1.0, 0.5),
            (10.0, 5.0, 2.0, 0.0, 0.5),
            (10.0, 5.0, 2.0, 1.0, -0.1),
            (100.0, 5.0, 2.0, 1.0, 0.5),
            (f64::NAN, 5.0, 2.0, 1.0, 0.5),
            (10.0, 5.0, 2.0, 1.0, f64::INFINITY),
        ] {
            let mut config = Config::default();
            config.pressure.inodes = InodePressureConfig {
                enabled: true,
                green_min_free_pct: green,
                yellow_min_free_pct: yellow,
                orange_min_free_pct: orange,
                red_min_free_pct: red,
                hysteresis_pct: hysteresis,
            };
            let error = config.validate().expect_err("invalid inode thresholds");
            assert!(error.to_string().contains("pressure.inodes"));
        }
    }

    #[test]
    fn macos_native_paths_use_application_support() {
        let home = Path::new("/Users/operator");
        let paths = PathsConfig::macos_native_for_home(home);

        let app_support = home.join("Library").join("Application Support").join("sbh");
        assert_eq!(paths.config_file, app_support.join("config.toml"));
        assert_eq!(paths.ballast_dir, app_support.join("ballast.bin"));
        assert_eq!(paths.state_file, app_support.join("state.json"));
        assert_eq!(paths.sqlite_db, app_support.join("activity.sqlite3"));
        assert_eq!(paths.jsonl_log, app_support.join("activity.jsonl"));
    }

    #[test]
    fn xdg_paths_preserve_linux_and_opt_in_layout() {
        let home = Path::new("/home/operator");
        let paths = PathsConfig::xdg_for_home(home);

        assert_eq!(
            paths.config_file,
            home.join(".config").join("sbh").join("config.toml")
        );
        assert_eq!(
            paths.state_file,
            home.join(".local")
                .join("share")
                .join("sbh")
                .join("state.json")
        );
    }

    #[test]
    fn system_default_paths_follow_platform_scope() {
        let paths = PathsConfig::system_default();

        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                paths.config_file,
                PathBuf::from("/Library/Application Support/sbh/config.toml")
            );
            assert_eq!(
                paths.state_file,
                PathBuf::from("/private/var/sbh/state.json")
            );
            assert_eq!(
                paths.ballast_dir,
                PathBuf::from("/private/var/sbh/ballast.bin")
            );
        }

        #[cfg(target_os = "linux")]
        {
            assert_eq!(paths.config_file, PathBuf::from("/etc/sbh/config.toml"));
            assert_eq!(paths.state_file, PathBuf::from("/var/lib/sbh/state.json"));
            assert_eq!(paths.ballast_dir, PathBuf::from("/var/lib/sbh/ballast"));
        }
    }

    #[test]
    fn root_prefers_system_config_whenever_it_exists() {
        use super::{ImplicitConfigChoice, choose_implicit_config};
        // The sudo/system-service identity must resolve the same file the
        // unprivileged CLI falls back to, even when root has a per-user config.
        assert_eq!(
            choose_implicit_config(true, true, true),
            ImplicitConfigChoice::SystemForRoot {
                shadowed_user_config: true
            }
        );
        assert_eq!(
            choose_implicit_config(true, false, true),
            ImplicitConfigChoice::SystemForRoot {
                shadowed_user_config: false
            }
        );
        // Without a system config root behaves like any user.
        assert_eq!(
            choose_implicit_config(true, true, false),
            ImplicitConfigChoice::User
        );
        assert_eq!(
            choose_implicit_config(true, false, false),
            ImplicitConfigChoice::User
        );
    }

    #[test]
    fn unprivileged_user_config_still_wins_over_system_config() {
        use super::{ImplicitConfigChoice, choose_implicit_config};
        assert_eq!(
            choose_implicit_config(false, true, true),
            ImplicitConfigChoice::User
        );
        assert_eq!(
            choose_implicit_config(false, false, true),
            ImplicitConfigChoice::SystemFallback
        );
        assert_eq!(
            choose_implicit_config(false, false, false),
            ImplicitConfigChoice::User
        );
    }

    #[test]
    fn unknown_keys_are_collected_with_suggestions_and_the_rest_still_loads() {
        use super::parse_config_lenient;
        let raw = "[monitor]\nsample_interval_seconds = 2\n\n\
                   [scanner]\nmax_dpeth = 3\nparallelism = 2\n\n\
                   [scoring.weights]\nlocation = 0.25\n\n\
                   [ballast]\nper_volume_file_count = 5\nper_volume_file_size_mb = 1024\nfile_count = 3\n\n\
                   [policy]\nmode = \"observe\"\n";
        let (config, unknown) = parse_config_lenient(raw).expect("lenient parse succeeds");
        assert_eq!(
            config.scanner.parallelism, 2,
            "known keys next to unknown ones still apply"
        );
        assert_eq!(config.ballast.file_count, 3);

        let paths: Vec<&str> = unknown.iter().map(|k| k.path.as_str()).collect();
        for expected in [
            "monitor",
            "scanner.max_dpeth",
            "scoring.weights",
            "ballast.per_volume_file_count",
            "ballast.per_volume_file_size_mb",
            "policy.mode",
        ] {
            assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
        }
        let suggestion = |path: &str| {
            unknown
                .iter()
                .find(|k| k.path == path)
                .and_then(|k| k.suggestion.clone())
                .unwrap_or_default()
        };
        assert!(
            suggestion("scanner.max_dpeth").contains("max_depth"),
            "{}",
            suggestion("scanner.max_dpeth")
        );
        assert!(suggestion("monitor").contains("[pressure]"));
        assert!(suggestion("ballast.per_volume_file_size_mb").contains("file_size_bytes"));
        assert!(suggestion("policy.mode").contains("initial_mode"));
        assert!(suggestion("scoring.weights").contains("location_weight"));

        // The same text refuses a strict parse: unknown keys are never silent.
        assert!(toml::from_str::<Config>(raw).is_err());
        // A genuinely malformed file is still an error, not an "unknown key".
        assert!(parse_config_lenient("[scanner]\nparallelism = \"two\"\n").is_err());
    }

    /// bd-65vb: a file written before the five no-effect keys were removed
    /// (mac-mini-max's carried four of them) still loads, and each removed
    /// key is reported with a note saying it did nothing.
    #[test]
    fn a_config_setting_the_removed_no_effect_keys_still_loads() {
        use super::parse_config_lenient;
        let raw = "[scheduler]\nscan_budget_per_interval = 7\nexploration_quota_fraction = 0.2\n\
                   exploration_weight = 0.25\nfp_risk_weight = 0.15\n\n\
                   [update]\nenabled = false\nbackground_refresh = true\n\n\
                   [platform.macos]\nquery_foundation_purgeable = false\n";
        let (config, unknown) = parse_config_lenient(raw).expect("lenient parse succeeds");
        assert_eq!(config.scheduler.scan_budget_per_interval, 7);
        assert!(!config.update.enabled);
        config.validate().expect("what remains is a valid config");

        let mut paths: Vec<&str> = unknown.iter().map(|k| k.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(
            paths,
            [
                "platform",
                "scheduler.exploration_quota_fraction",
                "scheduler.exploration_weight",
                "scheduler.fp_risk_weight",
                "update.background_refresh",
            ]
        );
        for key in &unknown {
            let note = key.suggestion.as_deref().unwrap_or_default();
            assert!(note.starts_with("removed:"), "{}: {note}", key.path);
        }
    }

    #[test]
    fn config_load_reports_unknown_keys_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[scanner]\nparalellism = 2\nmax_depth = 4\n").unwrap();
        let config = Config::load(Some(&path)).expect("load stays lenient");
        assert_eq!(config.scanner.max_depth, 4);
        assert_eq!(config.unknown_keys.len(), 1);
        assert_eq!(config.unknown_keys[0].path, "scanner.paralellism");
        assert_eq!(
            config.unknown_keys[0].suggestion.as_deref(),
            Some("did you mean `parallelism`?")
        );
        assert!(!config.core.strict_config, "strict mode is opt-in");
        // The hash and serialized form ignore the diagnostics.
        assert!(!toml::to_string(&config).unwrap().contains("unknown_keys"));
    }

    #[test]
    fn parse_unknown_field_error_handles_both_serde_forms() {
        use super::{levenshtein, parse_unknown_field_error};
        let (field, expected) = parse_unknown_field_error(
            "TOML parse error at line 1, column 1\n  |\n1 | [x]\n  | ^^^\nunknown field `x`, expected one of `a`, `b_c`, `d`\n",
        )
        .unwrap();
        assert_eq!(field, "x");
        assert_eq!(expected, vec!["a", "b_c", "d"]);
        let (field, expected) =
            parse_unknown_field_error("unknown field `only`, expected `single`").unwrap();
        assert_eq!(
            (field.as_str(), expected),
            ("only", vec!["single".to_string()])
        );
        assert!(parse_unknown_field_error("invalid type: string, expected integer").is_none());
        assert_eq!(levenshtein("max_dpeth", "max_depth"), 2);
        assert_eq!(levenshtein("", "abc"), 3);
    }

    #[test]
    fn home_expansion_applies_to_path_fields() {
        use super::expand_home_str;
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let home = home.trim_end_matches('/').to_string();
        assert_eq!(expand_home_str("~/x"), format!("{home}/x"));
        assert_eq!(expand_home_str("$HOME/y"), format!("{home}/y"));
        assert_eq!(expand_home_str("${HOME}"), home);
        assert_eq!(expand_home_str("/abs/~/not"), "/abs/~/not");
        let mut config = Config::default();
        config.notifications.file.path = PathBuf::from("~/n.jsonl");
        config.scanner.root_paths = vec![PathBuf::from("$HOME/projects/")];
        config.scanner.protected_paths = vec!["~/keep-*".to_string()];
        config.normalize_paths();
        assert_eq!(
            config.notifications.file.path,
            PathBuf::from(format!("{home}/n.jsonl"))
        );
        assert_eq!(
            config.scanner.root_paths,
            vec![PathBuf::from(format!("{home}/projects"))]
        );
        assert_eq!(
            config.scanner.protected_paths,
            vec![format!("{home}/keep-*")]
        );
    }

    /// The README's configuration example is parsed here, so it cannot drift
    /// from the declared keys again (it once had six sections nobody read).
    #[test]
    fn readme_configuration_example_has_no_unknown_keys() {
        use super::parse_config_lenient;
        let readme = include_str!("../../README.md");
        let section = readme
            .find("## Configuration Example")
            .map(|start| &readme[start..])
            .expect("README has a Configuration Example section");
        let open = section.find("```toml").expect("toml block") + "```toml".len();
        let close = section[open..].find("```").expect("block end");
        let example = &section[open..open + close];
        let (config, unknown) = parse_config_lenient(example).expect("README example parses");
        assert!(
            unknown.is_empty(),
            "README example uses keys the config does not declare: {unknown:?}"
        );
        config.validate().expect("README example passes validation");
        assert_eq!(config.ballast.file_count, 5);
        assert!(!config.policy.kill_switch);
    }

    #[test]
    fn resolve_config_path_reports_source_and_reason() {
        use super::{ConfigPathSource, resolve_config_path_from};
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.toml");
        let system = dir.path().join("system.toml");
        let explicit = dir.path().join("explicit.toml");

        // --config wins even when the file is absent (its absence is an error later).
        let r = resolve_config_path_from(Some(&explicit), Some(&user), &user, &system, true, true);
        assert_eq!(
            (r.source, r.exists, &r.path),
            (ConfigPathSource::Explicit, false, &explicit)
        );
        assert!(r.source.is_explicit() && !r.source.is_system());

        // SBH_CONFIG next.
        let r = resolve_config_path_from(None, Some(&explicit), &user, &system, false, true);
        assert_eq!((r.source, &r.path), (ConfigPathSource::Env, &explicit));

        // Nothing on disk: the default path, built-in defaults.
        let r = resolve_config_path_from(None, None, &user, &system, false, true);
        assert_eq!(
            (r.source, r.exists, &r.path),
            (ConfigPathSource::Default, false, &user)
        );
        assert!(r.reason.contains("built-in defaults"), "{}", r.reason);

        // Only a system config: an unprivileged user falls back to it.
        std::fs::write(&system, "").unwrap();
        let r = resolve_config_path_from(None, None, &user, &system, false, true);
        assert_eq!(
            (r.source, r.exists, &r.path),
            (ConfigPathSource::SystemFallback, true, &system)
        );
        assert!(r.source.is_system());
        assert!(
            r.reason.contains(&user.display().to_string()),
            "{}",
            r.reason
        );

        // A per-user config wins for an unprivileged user...
        std::fs::write(&user, "").unwrap();
        let r = resolve_config_path_from(None, None, &user, &system, false, true);
        assert_eq!((r.source, &r.path), (ConfigPathSource::Default, &user));
        // ...but root reads the system config and reports the shadowed file.
        let r = resolve_config_path_from(None, None, &user, &system, true, true);
        assert_eq!(
            (r.source, &r.path),
            (ConfigPathSource::SystemForRoot, &system)
        );
        assert_eq!(r.shadowed_user_config.as_deref(), Some(user.as_path()));

        // Service-scope loads never fall back.
        let r = resolve_config_path_from(None, None, &user, &system, true, false);
        assert_eq!(r.source, ConfigPathSource::Default);
        assert!(r.shadowed_user_config.is_none());
    }

    /// bd-config-set-wrong-path-3gp1: a write must land on the file a read
    /// comes from. `config set`, `config reset` and `tune --apply` used the
    /// raw per-user default instead of the resolver, so as root on a host
    /// carrying a system config they wrote `~root/.config/sbh/config.toml`,
    /// which the daemon never reads, and still exited 0.
    #[test]
    fn config_writes_resolve_to_the_same_file_as_reads() {
        use super::{ConfigPathSource, resolve_config_path_from};
        use std::path::Path;
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.toml");
        let system = dir.path().join("system.toml");
        let explicit = dir.path().join("explicit.toml");

        // (is_root, user exists, system exists) -> the one file both sides use.
        let cases: &[(bool, bool, bool, ConfigPathSource, &Path)] = &[
            // The regression: root, both present. Writes went to `user`.
            (true, true, true, ConfigPathSource::SystemForRoot, &system),
            (true, false, true, ConfigPathSource::SystemForRoot, &system),
            (true, true, false, ConfigPathSource::Default, &user),
            (true, false, false, ConfigPathSource::Default, &user),
            (
                false,
                false,
                true,
                ConfigPathSource::SystemFallback,
                &system,
            ),
            (false, true, true, ConfigPathSource::Default, &user),
            (false, true, false, ConfigPathSource::Default, &user),
            (false, false, false, ConfigPathSource::Default, &user),
        ];
        for &(is_root, user_exists, system_exists, source, expected) in cases {
            for (path, should_exist) in [(&user, user_exists), (&system, system_exists)] {
                if should_exist {
                    std::fs::write(path, "").unwrap();
                } else {
                    std::fs::remove_file(path).ok();
                }
            }
            let resolved = resolve_config_path_from(None, None, &user, &system, is_root, true);
            assert_eq!(
                (resolved.source, resolved.path.as_path()),
                (source, expected),
                "root={is_root} user_exists={user_exists} system_exists={system_exists}"
            );
        }

        // The write helper must *be* the read resolver, not a copy that can
        // drift away from it again.
        assert_eq!(
            Config::resolve_config_write_path(Some(&explicit)),
            Config::resolve_config_path(Some(&explicit)),
        );
        assert_eq!(
            Config::resolve_config_write_path(None),
            Config::resolve_config_path(None),
        );
    }

    #[test]
    fn service_scope_defaults_use_system_paths_for_system_services() {
        let paths = PathsConfig::for_service_scope(false);
        assert_eq!(paths, PathsConfig::system_default());
    }

    #[test]
    fn config_with_paths_keeps_update_cache_in_same_data_dir() {
        let paths = PathsConfig {
            config_file: PathBuf::from("/tmp/sbh/config.toml"),
            ballast_dir: PathBuf::from("/tmp/sbh/ballast"),
            state_file: PathBuf::from("/tmp/sbh/state.json"),
            sqlite_db: PathBuf::from("/tmp/sbh/activity.sqlite3"),
            jsonl_log: PathBuf::from("/tmp/sbh/activity.jsonl"),
        };

        let cfg = Config::with_paths(paths);

        assert_eq!(
            cfg.update.metadata_cache_file,
            PathBuf::from("/tmp/sbh/update-metadata.json")
        );
        assert_eq!(
            cfg.notifications.file.path,
            PathBuf::from("/tmp/sbh/notifications.jsonl")
        );
    }

    #[test]
    fn load_with_scoped_defaults_fills_missing_paths_from_scope() {
        let tmp = TempDir::new().expect("tempdir");
        let config_path = tmp.path().join("config.toml");
        std::fs::write(&config_path, "[ballast]\nfile_count = 3\n").expect("write config");
        let scoped_paths = PathsConfig {
            config_file: config_path.clone(),
            ballast_dir: tmp.path().join("system").join("ballast.bin"),
            state_file: tmp.path().join("system").join("state.json"),
            sqlite_db: tmp.path().join("system").join("activity.sqlite3"),
            jsonl_log: tmp.path().join("system").join("activity.jsonl"),
        };

        let cfg = Config::load_with_default_paths(Some(&config_path), scoped_paths.clone(), false)
            .expect("config should load");

        assert_eq!(cfg.ballast.file_count, 3);
        assert_eq!(cfg.paths.config_file, config_path);
        assert_eq!(cfg.paths.ballast_dir, scoped_paths.ballast_dir);
        assert_eq!(cfg.paths.state_file, scoped_paths.state_file);
        assert_eq!(cfg.paths.sqlite_db, scoped_paths.sqlite_db);
        assert_eq!(cfg.paths.jsonl_log, scoped_paths.jsonl_log);
        assert_eq!(
            cfg.update.metadata_cache_file,
            tmp.path().join("system").join("update-metadata.json")
        );
        assert_eq!(
            cfg.notifications.file.path,
            tmp.path().join("system").join("notifications.jsonl")
        );
    }

    #[test]
    fn system_config_fallback_derives_metadata_and_notifications_in_system_dir() {
        let tmp = TempDir::new().expect("tempdir");
        let config_path = tmp.path().join("config.toml");
        std::fs::write(&config_path, "[ballast]\nfile_count = 2\n").expect("write config");
        let cfg = Config::load_with_default_paths(
            Some(&config_path),
            PathsConfig::system_default(),
            false,
        )
        .expect("config should load");
        let system_data = PathsConfig::system_default()
            .state_file
            .parent()
            .unwrap()
            .to_path_buf();
        assert_eq!(
            cfg.update.metadata_cache_file,
            system_data.join("update-metadata.json")
        );
        assert_eq!(
            cfg.notifications.file.path,
            system_data.join("notifications.jsonl")
        );
    }

    #[test]
    fn scanner_active_reference_defaults_bound_expensive_probes() {
        let cfg = Config::default();
        assert_eq!(cfg.scanner.active_reference_cache_ttl_secs, 30);
        assert_eq!(
            cfg.scanner.active_reference_min_size_bytes,
            100 * 1024 * 1024
        );
    }

    #[test]
    fn scanner_engine_defaults_to_v2_and_parses_toml() {
        let cfg = Config::default();
        assert_eq!(cfg.scanner.engine, ScannerEngineMode::V2);

        // v1 remains explicitly selectable for operators who want the legacy
        // full-descent walker.
        let parsed: Config =
            toml::from_str("[scanner]\nengine = \"v1\"\n").expect("scanner engine should parse");
        assert_eq!(parsed.scanner.engine, ScannerEngineMode::V1);

        let shown = toml::to_string_pretty(&parsed).expect("config should serialize");
        assert!(shown.contains("engine = \"v1\""));
    }

    #[test]
    fn scanner_engine_rejects_invalid_toml() {
        let err = toml::from_str::<Config>("[scanner]\nengine = \"v3\"\n")
            .expect_err("invalid scanner engine should fail parsing");

        assert!(err.to_string().contains("unknown variant"));
    }

    #[test]
    fn scanner_engine_env_override_parses() {
        let mut cfg = Config::default();
        let overrides = vars(&[("SBH_SCANNER_ENGINE", "v2")]);

        cfg.apply_scanner_env_overrides_from(|name| overrides.get(name).cloned())
            .expect("scanner env override should parse");

        assert_eq!(cfg.scanner.engine, ScannerEngineMode::V2);
    }

    #[test]
    fn scanner_engine_invalid_env_override_is_rejected() {
        let mut cfg = Config::default();
        let overrides = vars(&[("SBH_SCANNER_ENGINE", "evented")]);

        let err = cfg
            .apply_scanner_env_overrides_from(|name| overrides.get(name).cloned())
            .expect_err("invalid scanner engine should fail");
        match err {
            SbhError::ConfigParse { context, details } => {
                assert_eq!(context, "env");
                assert!(details.contains("SBH_SCANNER_ENGINE"));
                assert!(details.contains("expected \"v1\" or \"v2\""));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn scoring_weights_must_sum_to_one() {
        let mut cfg = Config::default();
        cfg.scoring.location_weight = 0.9;
        cfg.scoring.name_weight = 0.9;
        let err = cfg.validate().expect_err("expected invalid weights");
        match err {
            SbhError::InvalidConfig { details } => {
                assert!(details.contains("sum to 1.0"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn target_only_roots_default_to_the_macos_agent_scratch_and_must_be_bounded() {
        let default = Config::default();
        let expected: Vec<PathBuf> = if cfg!(target_os = "macos") {
            vec![PathBuf::from("/private/tmp/claude-*")]
        } else {
            Vec::new()
        };
        assert_eq!(default.scanner.target_only_roots, expected);
        assert_eq!(default.scanner.target_only_idle_hours, 24);
        default.validate().unwrap();

        let with = |roots: Vec<PathBuf>, idle_hours: u64| {
            let mut config = Config::default();
            config.scanner.target_only_roots = roots;
            config.scanner.target_only_idle_hours = idle_hours;
            config.validate()
        };
        with(vec![PathBuf::from("/data/tmp/claude-*")], 1).unwrap();
        assert!(with(vec![PathBuf::from("tmp/claude-*")], 24).is_err());
        assert!(with(vec![PathBuf::from("/data/tmp")], 0).is_err());
        assert!(with(vec![PathBuf::from("/data/tmp"); 33], 24).is_err());
        // The filesystem root, and a `..` that walks out of the named dir.
        for root in ["/", "/data/tmp/claude-501/..", "/data/../etc"] {
            assert!(with(vec![PathBuf::from(root)], 24).is_err(), "{root}");
        }

        let parsed: Config = toml::from_str(
            "[scanner]\ntarget_only_roots = [\"/data/tmp/claude-*\"]\ntarget_only_idle_hours = 48\n",
        )
        .unwrap();
        parsed.validate().unwrap();
        assert_eq!(
            parsed.scanner.target_only_roots,
            vec![PathBuf::from("/data/tmp/claude-*")]
        );
        assert_eq!(parsed.scanner.target_only_idle_hours, 48);
    }

    #[test]
    fn rch_staging_defaults_to_the_fleet_base_on_linux_and_must_be_bounded() {
        let expected: Vec<PathBuf> = if cfg!(target_os = "linux") {
            vec![PathBuf::from("/data/tmp/rch")]
        } else {
            Vec::new()
        };
        assert_eq!(super::default_rch_staging_bases(), expected);
        // A unit-test daemon on an rch worker must not reach its real base.
        let default = Config::default();
        assert!(default.scanner.rch_staging_bases.is_empty());
        assert_eq!(default.scanner.rch_binary, None);
        default.validate().unwrap();
        let mut production = Config::default();
        production.scanner.rch_staging_bases = super::default_rch_staging_bases();
        production.validate().unwrap();

        let with = |bases: Vec<PathBuf>, binary: Option<&str>| {
            let mut config = Config::default();
            config.scanner.rch_staging_bases = bases;
            config.scanner.rch_binary = binary.map(PathBuf::from);
            config.validate()
        };
        with(
            vec![PathBuf::from("/tmp/rch-sync")],
            Some("/usr/local/bin/rch"),
        )
        .unwrap();
        with(Vec::new(), None).unwrap();
        assert!(with(vec![PathBuf::from("data/tmp/rch")], None).is_err());
        assert!(with(vec![PathBuf::from("/data/tmp/rch"); 9], None).is_err());
        for base in ["/", "/data/tmp/rch/..", "/data/../etc"] {
            assert!(with(vec![PathBuf::from(base)], None).is_err(), "{base}");
        }
        for binary in ["rch", "bin/rch", "/usr/local/bin/../rch"] {
            assert!(with(Vec::new(), Some(binary)).is_err(), "{binary}");
        }

        let parsed: Config = toml::from_str(
            "[scanner]\nrch_staging_bases = [\"/tmp/rch-sync\"]\nrch_binary = \"/usr/local/bin/rch\"\n",
        )
        .unwrap();
        parsed.validate().unwrap();
        assert_eq!(
            parsed.scanner.rch_staging_bases,
            vec![PathBuf::from("/tmp/rch-sync")]
        );
        assert_eq!(
            parsed.scanner.rch_binary,
            Some(PathBuf::from("/usr/local/bin/rch"))
        );
    }

    #[test]
    fn compress_tier_is_off_by_default_and_rejects_configs_that_could_not_run() {
        use super::CompressConfig;
        use crate::monitor::pid::PressureLevel;
        use crate::scanner::compression::CompressionPolicy;
        type Edit = fn(&mut CompressConfig);

        let default = Config::default();
        assert!(!default.compress.enabled);
        default.validate().unwrap();

        let enabled = |edit: Edit| {
            let mut config = Config::default();
            config.compress.enabled = true;
            config.compress.roots = vec![PathBuf::from("/data/tmp")];
            config.compress.allow_zstd_feature = true;
            edit(&mut config.compress);
            config.validate()
        };
        enabled(|_| {}).unwrap();
        let rejected: [(&str, Edit); 8] = [
            ("no roots", |c| c.roots.clear()),
            ("relative root", |c| {
                c.roots = vec![PathBuf::from("data/tmp")];
            }),
            ("the filesystem root", |c| {
                c.roots = vec![PathBuf::from("/")];
            }),
            ("a root with ..", |c| {
                c.roots = vec![PathBuf::from("/data/tmp/../etc")];
            }),
            ("unknown level", |c| c.start_level = "amber".to_string()),
            ("zero interval", |c| c.interval_minutes = 0),
            ("no zstd consent", |c| c.allow_zstd_feature = false),
            ("policy under an hour", |c| c.policy.min_age_secs = 60),
        ];
        for (what, edit) in rejected {
            assert!(enabled(edit).is_err(), "{what}");
        }

        let parsed: Config = toml::from_str(
            "[compress]\nenabled = true\nroots = [\"/data/tmp\"]\nallow_zstd_feature = true\n\
             start_level = \"orange\"\n[compress.policy]\nmin_age_secs = 172800\n",
        )
        .unwrap();
        parsed.validate().unwrap();
        assert_eq!(
            parsed.compress.start_pressure_level(),
            Some(PressureLevel::Orange)
        );
        assert_eq!(parsed.compress.policy.min_age_secs, 172_800);
        assert_eq!(
            parsed.compress.policy.max_files,
            CompressionPolicy::default().max_files,
            "unset policy keys keep their defaults"
        );
    }

    #[test]
    fn stable_hash_changes_when_config_changes() {
        let cfg = Config::default();
        let hash_before = cfg.stable_hash().expect("hash should compute");
        let mut modified = Config::default();
        modified.scanner.max_depth += 1;
        let hash_after = modified.stable_hash().expect("hash should compute");
        assert_ne!(hash_before, hash_after);
    }

    #[test]
    fn pressure_thresholds_must_descend() {
        let mut cfg = Config::default();
        cfg.pressure.yellow_min_free_pct = cfg.pressure.green_min_free_pct + 1.0;
        let err = cfg.validate().expect_err("expected validation error");
        assert!(err.to_string().contains("strictly descend"));
    }

    #[test]
    fn ewma_alpha_ordering_enforced() {
        let mut cfg = Config::default();
        cfg.telemetry.ewma_min_alpha = 0.9;
        cfg.telemetry.ewma_base_alpha = 0.1;
        let err = cfg.validate().expect_err("expected alpha validation error");
        assert!(err.to_string().contains("alpha"));
    }

    #[test]
    fn telemetry_calibration_windows_must_hold_the_required_evidence() {
        for field in [
            "ewma_rate_history_size",
            "guardrail_window_size",
            "guardrail_min_observations",
        ] {
            let mut config = Config::default();
            match field {
                "ewma_rate_history_size" => config.telemetry.ewma_rate_history_size = 0,
                "guardrail_window_size" => config.telemetry.guardrail_window_size = 0,
                _ => config.telemetry.guardrail_min_observations = 0,
            }
            let error = config.validate().expect_err("zero calibration bound");
            assert!(error.to_string().contains(field));
        }
        let mut config = Config::default();
        config.telemetry.guardrail_min_observations = config.telemetry.guardrail_window_size + 1;
        let error = config.validate().expect_err("unreachable warmup minimum");
        assert!(
            error
                .to_string()
                .contains("guardrail_min_observations must be <=")
        );

        config.telemetry.ewma_rate_history_size = 1;
        config.telemetry.guardrail_window_size = 1;
        config.telemetry.guardrail_min_observations = 1;
        config
            .validate()
            .expect("one-sample windows are meaningful");
    }

    #[test]
    fn daemon_rss_limits_default_to_512_mib_and_1_gib() {
        let cfg = Config::default();
        assert_eq!(cfg.telemetry.daemon_rss_warning_bytes, 512 * 1024 * 1024);
        assert_eq!(
            cfg.telemetry.daemon_rss_hard_limit_bytes,
            1024 * 1024 * 1024
        );
    }

    #[test]
    fn daemon_rss_hard_limit_must_not_be_below_warning_limit() {
        let mut cfg = Config::default();
        cfg.telemetry.daemon_rss_warning_bytes = 1024;
        cfg.telemetry.daemon_rss_hard_limit_bytes = 512;
        let err = cfg
            .validate()
            .expect_err("expected daemon rss threshold validation error");
        assert!(
            err.to_string()
                .contains("daemon_rss_warning_bytes must be <=")
        );
    }

    #[test]
    fn min_observations_for_forecast_zero_rejected() {
        let mut cfg = Config::default();
        cfg.scheduler.min_observations_for_forecast = 0;
        let err = cfg
            .validate()
            .expect_err("expected min_observations validation error");
        assert!(err.to_string().contains("min_observations_for_forecast"));
    }

    #[test]
    fn ballast_zero_count_rejected() {
        let mut cfg = Config::default();
        cfg.ballast.file_count = 0;
        let err = cfg
            .validate()
            .expect_err("expected ballast validation error");
        assert!(err.to_string().contains("ballast"));
    }

    #[test]
    fn update_zero_cache_ttl_rejected() {
        let mut cfg = Config::default();
        cfg.update.metadata_cache_ttl_seconds = 0;
        let err = cfg
            .validate()
            .expect_err("expected update ttl validation error");
        assert!(err.to_string().contains("metadata_cache_ttl_seconds"));
    }

    /// bd-65vb: `update.enabled = false` on its own is a valid config. The
    /// removed `update.background_refresh` defaulted to true and was refused
    /// alongside disabled updates, so this failed validation.
    #[test]
    fn disabling_updates_alone_is_a_valid_config() {
        let mut cfg = Config::default();
        cfg.update.enabled = false;
        cfg.validate().expect("updates off is a valid config");
        let parsed: Config = toml::from_str("[update]\nenabled = false\n").unwrap();
        parsed
            .validate()
            .expect("a file that turns updates off validates");
    }

    #[test]
    fn update_default_cache_file_name_is_stable() {
        let cfg = Config::default();
        assert!(
            cfg.update
                .metadata_cache_file
                .to_string_lossy()
                .ends_with("update-metadata.json")
        );
    }

    #[test]
    fn update_env_opt_out_disables_all_update_controls() {
        let mut cfg = Config::default();
        let overrides = vars(&[
            ("SBH_UPDATE_ENABLED", "true"),
            ("SBH_UPDATE_NOTICES_ENABLED", "true"),
            ("SBH_UPDATE_OPT_OUT", "true"),
        ]);

        cfg.apply_update_env_overrides_from(|name| overrides.get(name).cloned())
            .expect("update env overrides should parse");

        assert!(!cfg.update.enabled);
        assert!(!cfg.update.notices_enabled);
    }

    #[test]
    fn update_env_cache_fields_override_defaults() {
        let mut cfg = Config::default();
        let overrides = vars(&[
            ("SBH_UPDATE_METADATA_CACHE_TTL_SECONDS", "7200"),
            (
                "SBH_UPDATE_METADATA_CACHE_FILE",
                "/tmp/sbh/custom-update-metadata.json",
            ),
        ]);

        cfg.apply_update_env_overrides_from(|name| overrides.get(name).cloned())
            .expect("update env overrides should parse");

        assert_eq!(cfg.update.metadata_cache_ttl_seconds, 7_200);
        assert_eq!(
            cfg.update.metadata_cache_file,
            std::path::PathBuf::from("/tmp/sbh/custom-update-metadata.json")
        );
    }

    #[test]
    fn update_env_invalid_boolean_rejected() {
        let mut cfg = Config::default();
        let overrides = vars(&[("SBH_UPDATE_NOTICES_ENABLED", "yes-please")]);

        let err = cfg
            .apply_update_env_overrides_from(|name| overrides.get(name).cloned())
            .expect_err("invalid bool should fail");
        match err {
            SbhError::ConfigParse { context, details } => {
                assert_eq!(context, "env");
                assert!(details.contains("SBH_UPDATE_NOTICES_ENABLED"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn scanner_zero_parallelism_rejected() {
        let mut cfg = Config::default();
        cfg.scanner.parallelism = 0;
        let err = cfg.validate().expect_err("expected parallelism error");
        assert!(err.to_string().contains("parallelism"));
    }

    #[test]
    fn scanner_repeat_deletion_base_cooldown_must_be_positive() {
        let mut cfg = Config::default();
        cfg.scanner.repeat_deletion_base_cooldown_secs = 0;
        let err = cfg.validate().expect_err("expected base cooldown error");
        assert!(
            err.to_string()
                .contains("repeat_deletion_base_cooldown_secs")
        );
    }

    #[test]
    fn scanner_repeat_deletion_max_cooldown_must_be_positive() {
        let mut cfg = Config::default();
        cfg.scanner.repeat_deletion_max_cooldown_secs = 0;
        let err = cfg.validate().expect_err("expected max cooldown error");
        assert!(
            err.to_string()
                .contains("repeat_deletion_max_cooldown_secs")
        );
    }

    #[test]
    fn system_tuning_defaults_are_valid() {
        assert!(Config::default().validate().is_ok());
    }

    #[test]
    fn system_tuning_hard_ratio_must_be_in_range() {
        // 1 would make the background limit equal the hard limit (kernel halves it).
        let mut low = Config::default();
        low.system_tuning.writeback_hard_ratio = 1;
        let err = low.validate().expect_err("expected hard_ratio error");
        assert!(err.to_string().contains("writeback_hard_ratio"));

        // An absurd ratio would saturate vm.dirty_bytes to an unlimited value.
        let mut high = Config::default();
        high.system_tuning.writeback_hard_ratio = 65;
        let err = high.validate().expect_err("expected hard_ratio error");
        assert!(err.to_string().contains("writeback_hard_ratio"));
    }

    #[test]
    fn system_tuning_max_background_must_not_be_below_min() {
        let mut cfg = Config::default();
        cfg.system_tuning.writeback_min_background_bytes = 2 * 1024 * 1024 * 1024;
        cfg.system_tuning.writeback_max_background_bytes = 256 * 1024 * 1024;
        let err = cfg.validate().expect_err("expected max<min error");
        assert!(err.to_string().contains("writeback_max_background_bytes"));
    }

    #[test]
    fn system_tuning_drain_secs_must_be_in_range() {
        let mut cfg = Config::default();
        cfg.system_tuning.writeback_target_drain_secs = 0.0;
        let err = cfg.validate().expect_err("expected drain_secs error");
        assert!(err.to_string().contains("writeback_target_drain_secs"));
    }

    #[test]
    fn system_tuning_sysctl_path_must_end_in_conf() {
        let mut cfg = Config::default();
        // sysctl only loads *.conf on boot; a non-.conf path would not persist.
        cfg.system_tuning.writeback_sysctl_path = PathBuf::from("/etc/sysctl.d/99-sbh-writeback");
        let err = cfg.validate().expect_err("expected sysctl_path error");
        assert!(err.to_string().contains("writeback_sysctl_path"));
    }

    #[test]
    fn scanner_repeat_deletion_max_cooldown_must_not_be_lower_than_base() {
        let mut cfg = Config::default();
        cfg.scanner.repeat_deletion_base_cooldown_secs = 600;
        cfg.scanner.repeat_deletion_max_cooldown_secs = 60;
        let err = cfg
            .validate()
            .expect_err("expected cooldown ordering validation error");
        assert!(err.to_string().contains("must be >="));
    }

    #[test]
    fn scoring_min_score_out_of_range_rejected() {
        let mut cfg = Config::default();
        cfg.scoring.min_score = 2.0;
        let err = cfg.validate().expect_err("expected min_score error");
        assert!(err.to_string().contains("min_score"));
    }

    #[test]
    fn ballast_volume_override_effective_file_count() {
        use super::BallastConfig;
        use std::collections::BTreeMap;
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "/data".to_string(),
            super::BallastVolumeOverride {
                enabled: true,
                file_count: Some(20),
                file_size_bytes: None,
            },
        );
        let cfg = BallastConfig {
            file_count: 10,
            file_size_bytes: 1_000_000,
            replenish_cooldown_minutes: 30,
            auto_provision: true,
            overrides,
        };
        assert_eq!(cfg.effective_file_count("/data"), 20);
        assert_eq!(cfg.effective_file_count("/other"), 10);
    }

    #[test]
    fn ballast_volume_disabled_override() {
        use super::BallastConfig;
        use std::collections::BTreeMap;
        let mut overrides = BTreeMap::new();
        overrides.insert(
            "/tmp".to_string(),
            super::BallastVolumeOverride {
                enabled: false,
                file_count: None,
                file_size_bytes: None,
            },
        );
        let cfg = BallastConfig {
            file_count: 10,
            file_size_bytes: 1_000_000,
            replenish_cooldown_minutes: 30,
            auto_provision: true,
            overrides,
        };
        assert!(!cfg.is_volume_enabled("/tmp"));
        assert!(cfg.is_volume_enabled("/data"));
    }

    #[test]
    fn ballast_root_volume_override_survives_normalization_and_roundtrip() {
        let mut cfg = Config::default();
        cfg.ballast.overrides.insert(
            "/".to_owned(),
            super::BallastVolumeOverride {
                enabled: false,
                file_count: Some(3),
                file_size_bytes: Some(12_288),
            },
        );
        // The native owner may be root before configuration is serialized.
        assert_eq!(cfg.ballast.effective_file_count("/"), 3);
        assert_eq!(cfg.ballast.effective_file_size_bytes("/"), 12_288);
        assert!(!cfg.ballast.is_volume_enabled("/"));

        cfg.normalize_paths();
        assert!(cfg.ballast.overrides.contains_key("/"));
        assert!(!cfg.ballast.overrides.contains_key(""));
        let encoded = toml::to_string(&cfg).unwrap();
        let mut decoded: Config = toml::from_str(&encoded).unwrap();
        decoded.normalize_paths();
        assert_eq!(decoded.ballast, cfg.ballast);
        assert_eq!(decoded.ballast.effective_file_count("/"), 3);
        assert!(!decoded.ballast.is_volume_enabled("/"));
    }

    #[test]
    fn ballast_root_volume_override_restores_previously_serialized_empty_key() {
        let mut cfg = Config::default();
        cfg.ballast.overrides.insert(
            String::new(),
            super::BallastVolumeOverride {
                enabled: false,
                file_count: Some(3),
                file_size_bytes: Some(12_288),
            },
        );
        cfg.normalize_paths();
        assert!(cfg.ballast.overrides.contains_key("/"));
        assert!(!cfg.ballast.overrides.contains_key(""));
        assert_eq!(cfg.ballast.effective_file_count("/"), 3);
        assert_eq!(cfg.ballast.effective_file_size_bytes("/"), 12_288);
        assert!(!cfg.ballast.is_volume_enabled("/"));

        cfg.ballast.overrides.insert(
            String::new(),
            super::BallastVolumeOverride {
                file_count: Some(1),
                ..super::BallastVolumeOverride::default()
            },
        );
        cfg.normalize_paths();
        assert_eq!(cfg.ballast.effective_file_count("/"), 3);
        assert!(!cfg.ballast.is_volume_enabled("/"));
        assert_eq!(cfg.ballast.overrides.len(), 1);
    }

    #[test]
    fn normalize_paths_trims_trailing_slashes_and_keeps_root() {
        let mut cfg = Config::default();
        cfg.ballast.overrides.insert(
            "/data/".to_string(),
            super::BallastVolumeOverride::default(),
        );
        cfg.scanner.root_paths = vec![PathBuf::from("/"), PathBuf::from("/data/")];

        cfg.normalize_paths();

        assert!(cfg.ballast.overrides.contains_key("/data"));
        assert!(!cfg.ballast.overrides.contains_key("/data/"));
        assert!(cfg.scanner.root_paths.contains(&PathBuf::from("/")));
        assert!(cfg.scanner.root_paths.contains(&PathBuf::from("/data")));
    }

    #[test]
    fn windows_path_normalization() {
        let mut cfg = Config::default();
        // Override with Windows-style trailing slash
        cfg.ballast.overrides.insert(
            "C:\\Data\\".to_string(),
            super::BallastVolumeOverride::default(),
        );
        // Root path with Windows-style trailing slash
        cfg.scanner.root_paths = vec![PathBuf::from("C:\\"), PathBuf::from("C:\\Data\\")];

        cfg.normalize_paths();

        // Key should be stripped
        assert!(cfg.ballast.overrides.contains_key("C:\\Data"));
        assert!(!cfg.ballast.overrides.contains_key("C:\\Data\\"));

        // Roots check
        // C:\ is root, should be preserved (len=3)
        assert!(cfg.scanner.root_paths.contains(&PathBuf::from("C:\\")));
        // C:\Data\ is not root, should be stripped
        assert!(cfg.scanner.root_paths.contains(&PathBuf::from("C:\\Data")));
    }

    #[test]
    fn load_returns_error_for_explicit_missing_path() {
        let result = Config::load(Some(Path::new("/nonexistent/sbh/config.toml")));
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, SbhError::MissingConfig { .. }));
    }

    #[test]
    fn prediction_horizon_ordering_enforced() {
        let mut cfg = Config::default();
        // warning_horizon must be > action_horizon
        cfg.pressure.prediction.warning_horizon_minutes = 10.0;
        cfg.pressure.prediction.action_horizon_minutes = 30.0;
        let err = cfg.validate().expect_err("expected prediction error");
        assert!(err.to_string().contains("warning_horizon"));
    }

    #[test]
    fn prediction_rejects_nonfinite_and_overflowing_horizons_from_toml() {
        for field in [
            "action_horizon_minutes",
            "warning_horizon_minutes",
            "imminent_danger_minutes",
            "critical_danger_minutes",
        ] {
            for value in ["nan", "inf", "-inf", "1e308"] {
                let raw = format!("[pressure.prediction]\n{field} = {value}\n");
                let cfg: Config = toml::from_str(&raw).expect("valid TOML float syntax");
                let err = cfg
                    .validate()
                    .expect_err("invalid horizon must fail before reaching the controller");
                assert!(
                    err.to_string().contains(&format!("prediction.{field}")),
                    "{field}={value}: {err}"
                );
            }
        }
    }

    #[test]
    fn prediction_action_horizon_must_fit_the_mount_controller_duration() {
        // The seconds are finite, and the horizons are ordered, but the
        // action horizon exceeds Duration's range and used to panic at startup.
        let cfg: Config = toml::from_str(
            "[pressure.prediction]\naction_horizon_minutes = 1e20\nwarning_horizon_minutes = 1e21\n",
        )
        .expect("valid TOML");
        let err = cfg.validate().expect_err("unrepresentable duration");
        assert!(err.to_string().contains("action_horizon_minutes"));
        assert!(err.to_string().contains("representable duration"));
    }

    #[test]
    fn prediction_burst_confidence_uses_the_probability_contract() {
        for value in ["nan", "inf", "-inf", "-0.1", "1.1"] {
            let raw = format!("[pressure.prediction]\nburst_min_confidence = {value}\n");
            let cfg: Config = toml::from_str(&raw).expect("valid TOML float syntax");
            let err = cfg.validate().expect_err("invalid burst confidence");
            assert!(err.to_string().contains("burst_min_confidence"), "{err}");
        }
        // Both probability endpoints remain supported. The predictive policy
        // itself applies max(min_confidence, burst_min_confidence).
        for value in ["0.0", "1.0"] {
            let raw = format!("[pressure.prediction]\nburst_min_confidence = {value}\n");
            let cfg: Config = toml::from_str(&raw).expect("valid TOML");
            cfg.validate().expect("valid probability endpoint");
        }
    }

    #[test]
    fn prediction_retains_zero_critical_and_large_representable_horizons() {
        Config::default().validate().expect("valid defaults");
        // Do not impose an arbitrary wall-clock cap. Only the action horizon
        // needs to fit Duration; a warning horizon beyond that range is valid
        // while its conversion to floating-point seconds remains finite.
        let cfg: Config = toml::from_str(
            "[pressure.prediction]\naction_horizon_minutes = 1e16\nwarning_horizon_minutes = 1e100\ncritical_danger_minutes = 0.0\n",
        )
        .expect("valid TOML");
        cfg.validate()
            .expect("large finite horizons and zero critical");
    }

    #[test]
    fn disabled_prediction_keeps_inactive_settings_inert() {
        let cfg: Config = toml::from_str(
            "[pressure.prediction]\nenabled = false\naction_horizon_minutes = inf\nwarning_horizon_minutes = nan\nimminent_danger_minutes = -1.0\ncritical_danger_minutes = -1.0\nburst_min_confidence = nan\n",
        )
        .expect("valid TOML float syntax");
        cfg.validate()
            .expect("disabled prediction does not use these settings");
    }

    #[test]
    fn byte_pressure_recovery_must_be_reachable() {
        for (green, hysteresis) in [(100.0, 1.0), (99.5, 1.0), (20.0, 81.0), (20.0, f64::MAX)] {
            let mut cfg = Config::default();
            cfg.pressure.green_min_free_pct = green;
            cfg.pressure.controller.hysteresis_pct = hysteresis;
            let err = cfg.validate().expect_err("unreachable Green recovery");
            assert!(err.to_string().contains("hysteresis_pct"), "{err}");
            assert!(err.to_string().contains("Green recovery"), "{err}");
        }
    }

    #[test]
    fn valid_byte_pressure_settings_recover_to_green_at_full_capacity() {
        use crate::monitor::pid::{
            PidConfig, PidPressureController, PressureLevel, PressureReading,
        };
        use std::time::{Duration, Instant};

        for (green, hysteresis) in [(20.0, 0.0), (20.0, 1.0), (99.0, 1.0), (100.0, 0.0)] {
            let mut cfg = Config::default();
            cfg.pressure.green_min_free_pct = green;
            cfg.pressure.controller.hysteresis_pct = hysteresis;
            cfg.validate().expect("reachable recovery boundary");
            let mut controller =
                PidPressureController::new(&PidConfig::from(&cfg.pressure), Duration::from_secs(1));
            let reading = |free_bytes| PressureReading {
                free_bytes,
                total_bytes: 100,
                mount: PathBuf::from("/"),
            };
            let now = Instant::now();
            let mut response = controller.update(reading(0), None, now);
            assert_eq!(response.level, PressureLevel::Critical);
            for step in 1..=4 {
                response = controller.update(reading(100), None, now + Duration::from_secs(step));
            }
            assert_eq!(
                response.level,
                PressureLevel::Green,
                "green={green}, hysteresis={hysteresis}"
            );
        }
    }

    #[test]
    fn valid_protected_paths_accepted() {
        let mut cfg = Config::default();
        cfg.scanner.protected_paths = vec![
            "/data/important/**".to_string(),
            "/home/*/projects".to_string(),
        ];
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn sacred_config_round_trips_and_deduplicates_paths() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("sacred.toml");
        let sacred = SacredConfig {
            protected_paths: vec![
                "/data/projects/critical".to_string(),
                "/data/projects/critical".to_string(),
                "  /Users/jemanuel/Pictures/*.photoslibrary  ".to_string(),
            ],
        };

        write_sacred_config(&path, &sacred).unwrap();
        let loaded = load_sacred_config(&path).unwrap();

        assert_eq!(
            loaded.protected_paths,
            vec![
                "/data/projects/critical".to_string(),
                "/Users/jemanuel/Pictures/*.photoslibrary".to_string(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn sacred_config_removes_canonical_equivalent_paths() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        let alias = tmp.path().join("alias");
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let mut sacred = SacredConfig {
            protected_paths: vec![alias.to_string_lossy().to_string()],
        };

        let real_path = real.to_string_lossy();
        assert!(sacred.remove_protected_path(real_path.as_ref()));
        assert!(
            sacred.protected_paths.is_empty(),
            "removing the only protected path must leave none, got {:?}",
            sacred.protected_paths
        );
    }

    #[test]
    fn load_merges_sacred_config_protected_paths() {
        let tmp = TempDir::new().unwrap();
        let config_path = tmp.path().join("config.toml");
        std::fs::write(
            &config_path,
            "[scanner]\nprotected_paths = [\"/data/base\"]\n",
        )
        .unwrap();
        std::fs::write(
            sacred_config_path_for(&config_path),
            "protected_paths = [\"/data/critical\", \"/data/base\"]\n",
        )
        .unwrap();

        let loaded = Config::load(Some(&config_path)).unwrap();

        assert_eq!(
            loaded.scanner.protected_paths,
            vec!["/data/base".to_string(), "/data/critical".to_string()]
        );
    }

    #[test]
    fn ballast_file_size_below_header_rejected() {
        let mut cfg = Config::default();
        cfg.ballast.file_size_bytes = 2048; // below 4096 header size
        let err = cfg.validate().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("4096"),
            "error should mention header size: {msg}"
        );
    }

    #[test]
    fn ballast_file_count_exceeding_cap_rejected() {
        let mut cfg = Config::default();
        cfg.ballast.file_count = 100_001;
        let err = cfg.validate().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("exceeds maximum"),
            "error should mention exceeds maximum: {msg}"
        );
    }

    #[test]
    fn stable_hash_deterministic() {
        let cfg = Config::default();
        let h1 = cfg.stable_hash().expect("hash");
        let h2 = cfg.stable_hash().expect("hash");
        assert_eq!(h1, h2);
    }

    // ── Dashboard rollout config ─────────────────────────────────

    #[test]
    fn dashboard_mode_default_is_new() {
        let cfg = Config::default();
        assert_eq!(cfg.dashboard.mode, super::DashboardMode::New);
        assert!(!cfg.dashboard.kill_switch);
    }

    #[test]
    fn dashboard_mode_parse_roundtrip() {
        use super::DashboardMode;
        for (input, expected) in [
            ("legacy", DashboardMode::Legacy),
            ("new", DashboardMode::New),
        ] {
            let parsed: DashboardMode = input.parse().unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), input);
        }
    }

    #[test]
    fn dashboard_mode_parse_case_insensitive() {
        use super::DashboardMode;
        for input in ["LEGACY", "Legacy", "NEW", "New", "  new  "] {
            let parsed: DashboardMode = input.parse().unwrap();
            assert!(parsed == DashboardMode::Legacy || parsed == DashboardMode::New);
        }
    }

    #[test]
    fn dashboard_mode_parse_invalid_rejected() {
        use super::DashboardMode;
        let err = "auto".parse::<DashboardMode>().unwrap_err();
        assert!(err.contains("invalid dashboard mode"));
    }

    #[test]
    fn dashboard_config_deserializes_from_toml() {
        let toml_str = r#"
[dashboard]
mode = "new"
kill_switch = true
"#;
        let cfg: Config = toml::from_str(toml_str).expect("should parse");
        assert_eq!(cfg.dashboard.mode, super::DashboardMode::New);
        assert!(cfg.dashboard.kill_switch);
    }

    #[test]
    fn dashboard_config_defaults_when_absent_from_toml() {
        let toml_str = "[pressure]\npoll_interval_ms = 500\n";
        let cfg: Config = toml::from_str(toml_str).expect("should parse");
        assert_eq!(cfg.dashboard.mode, super::DashboardMode::New);
        assert!(!cfg.dashboard.kill_switch);
    }
}
