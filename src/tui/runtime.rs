//! Canonical runtime entrypoint for dashboard execution.
//!
//! The new cockpit path opens the terminal through
//! [`TerminalGuard`](super::terminal_guard::TerminalGuard) (ftui-tty
//! underneath), which restores it on exit, on a panic and on a termination
//! signal. The legacy fallback retains its own cleanup logic.

#![allow(missing_docs)]

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use ftui::{Buffer, BufferDiff, Event, Frame, GraphemePool, KeyEventKind};
use ftui_backend::{Backend, BackendEventSource, BackendFeatures, BackendPresenter};
use ftui_tty::TtySessionOptions;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::adapters::DashboardStateAdapter;
use super::model::{
    DashboardCmd, DashboardModel, DashboardMsg, NotificationLevel, Overlay, PreferenceAction,
    PreferenceProfileMode, Screen,
};
use super::preferences::{self, ResolvedPreferences, StartScreen, UserPreferences};
use super::telemetry::{
    CompositeTelemetryAdapter, NullTelemetryHook, TelemetryHook, TelemetryQueryAdapter,
    TelemetrySample,
};
use super::terminal_guard::{TerminalGuard, Wait};
use super::theme::AccessibilityProfile;
use super::{input, render, update};
use crate::ballast::coordinator::{BallastPoolCoordinator, ballast_discovery_paths};
#[cfg(feature = "legacy-crossterm-dashboard")]
use crate::cli::dashboard::{self, DashboardConfig as LegacyDashboardConfig};
use crate::core::config::Config;
use crate::core::hex_lower;
use crate::daemon::control;
#[cfg(test)]
use crate::daemon::self_monitor::DaemonState;
use crate::daemon::self_monitor::{DaemonLockProbe, probe_daemon_lock};
use crate::platform::pal::Platform;

/// Which runtime path to execute.
///
/// `NewCockpit` is the canonical modern entrypoint. During the migration it can
/// intentionally delegate to legacy rendering while we wire model/update/view
/// internals behind the same external contract.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DashboardRuntimeMode {
    #[default]
    NewCockpit,
    LegacyFallback,
}

/// Runtime configuration shared by both new and legacy dashboard executors.
#[derive(Debug, Clone)]
pub struct DashboardRuntimeConfig {
    pub state_file: PathBuf,
    pub refresh: Duration,
    pub monitor_paths: Vec<PathBuf>,
    pub mode: DashboardRuntimeMode,
    pub sqlite_db: Option<PathBuf>,
    pub jsonl_log: Option<PathBuf>,
    /// `--start-screen`: the screen to open on for this session, beating the
    /// persisted preference without touching it.
    pub start_screen: Option<StartScreen>,
    /// What a confirmed ballast action uses when no daemon holds the pool;
    /// `None` makes such an action a typed refusal.
    pub ballast: Option<BallastFallback>,
    /// `--replay`: drive the cockpit from a captured activity log instead
    /// of the state file and the live adapters (bd-rc-master-ajg1.4.13).
    pub replay: Option<super::replay::ReplayConfig>,
}

/// Configuration source for rebuilding the serving pool plan at confirmation.
#[derive(Debug, Clone)]
pub struct BallastFallback {
    /// An explicit `--config`, or normal configuration discovery when absent.
    pub config_path: Option<PathBuf>,
}

impl DashboardRuntimeConfig {
    /// Build the underlying legacy dashboard config.
    #[cfg(feature = "legacy-crossterm-dashboard")]
    #[must_use]
    pub fn as_legacy_config(&self) -> LegacyDashboardConfig {
        LegacyDashboardConfig {
            state_file: self.state_file.clone(),
            refresh: self.refresh,
            monitor_paths: self.monitor_paths.clone(),
        }
    }
}

/// Runtime-owned preference profile state.
struct PreferenceRuntimeState {
    path: Option<PathBuf>,
    prefs: UserPreferences,
    profile_mode: PreferenceProfileMode,
    env_accessibility: AccessibilityProfile,
    telemetry_hook: Box<dyn TelemetryHook + Send>,
}

impl PreferenceRuntimeState {
    fn load() -> (Self, Option<String>) {
        Self::load_with_hook(Box::<NullTelemetryHook>::default())
    }

    fn load_with_hook(telemetry_hook: Box<dyn TelemetryHook + Send>) -> (Self, Option<String>) {
        Self::load_from_path_with_hook(preferences::default_preferences_path(), telemetry_hook)
    }

    fn load_from_path_with_hook(
        path: Option<PathBuf>,
        telemetry_hook: Box<dyn TelemetryHook + Send>,
    ) -> (Self, Option<String>) {
        let env_accessibility = AccessibilityProfile::from_environment();
        let mut warning = None;
        let (prefs, profile_mode) = path.as_deref().map_or_else(
            || (UserPreferences::default(), PreferenceProfileMode::Defaults),
            |path| match preferences::load(path) {
                preferences::LoadOutcome::Loaded { prefs, report } => {
                    if !report.is_clean() {
                        warning = Some("preferences loaded with validation warnings".to_string());
                    }
                    (prefs, PreferenceProfileMode::Persisted)
                }
                preferences::LoadOutcome::Missing => {
                    (UserPreferences::default(), PreferenceProfileMode::Defaults)
                }
                preferences::LoadOutcome::Corrupt { details, .. } => {
                    warning = Some(format!("preferences corrupted; using defaults: {details}"));
                    (UserPreferences::default(), PreferenceProfileMode::Defaults)
                }
                preferences::LoadOutcome::IoError { details, .. } => {
                    warning = Some(format!(
                        "preferences read failed; using defaults: {details}"
                    ));
                    (UserPreferences::default(), PreferenceProfileMode::Defaults)
                }
            },
        );
        (
            Self {
                path,
                prefs,
                profile_mode,
                env_accessibility,
                telemetry_hook,
            },
            warning,
        )
    }

    fn resolved(&self, last_screen: Option<Screen>) -> ResolvedPreferences {
        ResolvedPreferences::resolve(
            &self.prefs,
            self.env_accessibility.contrast,
            self.env_accessibility.motion,
            last_screen,
        )
    }

    fn apply_to_model(
        &self,
        model: &mut DashboardModel,
        apply_start_screen: bool,
        apply_help_overlay: bool,
    ) {
        let resolved = self.resolved(Some(model.screen));
        model.set_preference_profile(
            self.prefs.start_screen,
            resolved.density,
            resolved.hint_verbosity,
            self.profile_mode,
        );
        if apply_start_screen {
            model.screen = resolved.start_screen;
            model.screen_history.clear();
        }
        if apply_help_overlay && resolved.show_help_on_start && model.active_overlay.is_none() {
            model.active_overlay = Some(Overlay::Help);
        }
    }

    fn persist(&self) -> io::Result<()> {
        self.path.as_deref().map_or(Ok(()), |path| {
            preferences::save(&self.prefs, path).map(|_| ())
        })
    }

    fn execute_action(
        &mut self,
        action: PreferenceAction,
        model: &mut DashboardModel,
    ) -> io::Result<String> {
        let message = match action {
            PreferenceAction::SetStartScreen(start_screen) => {
                self.prefs.start_screen = start_screen;
                self.profile_mode = PreferenceProfileMode::SessionOverride;
                self.persist()?;
                self.apply_to_model(model, true, false);
                format!(
                    "default start screen set to {}",
                    start_screen_label(start_screen)
                )
            }
            PreferenceAction::SetDensity(density) => {
                self.prefs.density = density;
                self.profile_mode = PreferenceProfileMode::SessionOverride;
                self.persist()?;
                self.apply_to_model(model, false, false);
                format!("density set to {density}")
            }
            PreferenceAction::SetHintVerbosity(hint_verbosity) => {
                self.prefs.hint_verbosity = hint_verbosity;
                self.profile_mode = PreferenceProfileMode::SessionOverride;
                self.persist()?;
                self.apply_to_model(model, false, false);
                format!("hint verbosity set to {hint_verbosity}")
            }
            PreferenceAction::ResetToPersisted => {
                if let Some(path) = self.path.as_deref() {
                    match preferences::load(path) {
                        preferences::LoadOutcome::Loaded { prefs, .. } => {
                            self.prefs = prefs;
                            self.profile_mode = PreferenceProfileMode::Persisted;
                            self.apply_to_model(model, true, false);
                            "reloaded persisted preferences".to_string()
                        }
                        preferences::LoadOutcome::Missing => {
                            self.prefs = UserPreferences::default();
                            self.profile_mode = PreferenceProfileMode::Defaults;
                            self.apply_to_model(model, true, false);
                            "no persisted preferences found; defaults applied".to_string()
                        }
                        preferences::LoadOutcome::Corrupt { details, .. } => {
                            self.prefs = UserPreferences::default();
                            self.profile_mode = PreferenceProfileMode::Defaults;
                            self.apply_to_model(model, true, false);
                            format!("persisted preferences corrupted; defaults applied: {details}")
                        }
                        preferences::LoadOutcome::IoError { details, .. } => {
                            self.prefs = UserPreferences::default();
                            self.profile_mode = PreferenceProfileMode::Defaults;
                            self.apply_to_model(model, true, false);
                            format!("preferences read failed; defaults applied: {details}")
                        }
                    }
                } else {
                    self.prefs = UserPreferences::default();
                    self.profile_mode = PreferenceProfileMode::Defaults;
                    self.apply_to_model(model, true, false);
                    "preferences path unavailable; defaults applied".to_string()
                }
            }
            PreferenceAction::RevertToDefaults => {
                self.prefs = UserPreferences::default();
                self.profile_mode = PreferenceProfileMode::Defaults;
                self.persist()?;
                self.apply_to_model(model, true, false);
                "reverted preferences to defaults".to_string()
            }
        };
        self.record_action_outcome(action, "ok", None);
        Ok(message)
    }

    fn record_action_failure(&mut self, action: PreferenceAction, err: &io::Error) {
        let error = err.to_string();
        self.record_action_outcome(action, "error", Some(error.as_str()));
    }

    fn record_action_outcome(
        &mut self,
        action: PreferenceAction,
        result: &str,
        error: Option<&str>,
    ) {
        let profile_hash =
            preference_profile_hash(&self.prefs).unwrap_or_else(|_| String::from("unavailable"));
        let detail = json!({
            "actor": "tui-dashboard",
            "action": preference_action_kind(action),
            "target": preference_action_target(action),
            "result": result,
            "profile_mode": preference_profile_mode_label(self.profile_mode),
            "schema_version": self.prefs.schema_version,
            "profile_hash": profile_hash,
            "error": error,
        })
        .to_string();
        self.telemetry_hook.record(TelemetrySample::new(
            "dashboard.preferences",
            preference_action_kind(action),
            detail,
        ));
    }
}

fn start_screen_label(start_screen: preferences::StartScreen) -> &'static str {
    match start_screen {
        preferences::StartScreen::Overview => "overview",
        preferences::StartScreen::Timeline => "timeline",
        preferences::StartScreen::Explainability => "explainability",
        preferences::StartScreen::Candidates => "candidates",
        preferences::StartScreen::Ballast => "ballast",
        preferences::StartScreen::LogSearch => "log_search",
        preferences::StartScreen::Diagnostics => "diagnostics",
        preferences::StartScreen::Remember => "remember",
    }
}

fn preference_profile_mode_label(mode: PreferenceProfileMode) -> &'static str {
    match mode {
        PreferenceProfileMode::Defaults => "defaults",
        PreferenceProfileMode::Persisted => "persisted",
        PreferenceProfileMode::SessionOverride => "session_override",
    }
}

fn preference_action_kind(action: PreferenceAction) -> &'static str {
    match action {
        PreferenceAction::SetStartScreen(_) => "set_start_screen",
        PreferenceAction::SetDensity(_) => "set_density",
        PreferenceAction::SetHintVerbosity(_) => "set_hint_verbosity",
        PreferenceAction::ResetToPersisted => "reset_to_persisted",
        PreferenceAction::RevertToDefaults => "revert_to_defaults",
    }
}

fn preference_action_target(action: PreferenceAction) -> String {
    match action {
        PreferenceAction::SetStartScreen(start_screen) => {
            format!("start_screen={}", start_screen_label(start_screen))
        }
        PreferenceAction::SetDensity(density) => format!("density={density}"),
        PreferenceAction::SetHintVerbosity(hint_verbosity) => {
            format!("hint_verbosity={hint_verbosity}")
        }
        PreferenceAction::ResetToPersisted => String::from("profile=persisted"),
        PreferenceAction::RevertToDefaults => String::from("profile=defaults"),
    }
}

fn preference_profile_hash(prefs: &UserPreferences) -> Result<String, serde_json::Error> {
    let encoded = serde_json::to_vec(prefs)?;
    let digest = Sha256::digest(encoded);
    Ok(hex_lower(digest))
}

/// Run dashboard runtime via one canonical entrypoint.
///
/// All `sbh dashboard` invocations should flow through this function while the
/// migration is in progress so runtime selection stays deterministic and testable.
///
/// # Errors
/// Returns I/O errors from terminal/event/renderer layers.
pub fn run_dashboard(config: &DashboardRuntimeConfig) -> io::Result<()> {
    match config.mode {
        DashboardRuntimeMode::NewCockpit => run_new_cockpit(config),
        DashboardRuntimeMode::LegacyFallback => run_legacy_fallback(config),
    }
}

#[allow(clippy::too_many_lines)] // TUI event loop is a natural single flow
fn run_new_cockpit(config: &DashboardRuntimeConfig) -> io::Result<()> {
    // The guard owns raw mode and the alternate screen: it restores them on
    // drop, before a panic message is printed, and stops the loop below on a
    // termination signal (see terminal_guard).
    let options = TtySessionOptions {
        alternate_screen: true,
        intercept_signals: true,
        features: BackendFeatures {
            mouse_capture: true,
            ..Default::default()
        },
    };
    let mut term = TerminalGuard::open(options)?;

    let (raw_cols, raw_rows) = term.backend().size()?;
    let (cols, rows) = (raw_cols.max(1), raw_rows.max(1));
    let mut model = DashboardModel::new(
        config.state_file.clone(),
        config.monitor_paths.clone(),
        config.refresh,
        (cols, rows),
    );
    let (mut preference_state, preference_warning) = PreferenceRuntimeState::load();
    preference_state.apply_to_model(&mut model, true, true);
    apply_start_screen_override(&mut model, config.start_screen);

    // Replay (bd-rc-master-ajg1.4.13): the captured log replaces the state
    // file and the live adapters; the driver owns the cursor.
    let mut replay_driver = match &config.replay {
        Some(replay) => {
            let timeline = super::replay::ReplayTimeline::load(&replay.path)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Some(super::replay::ReplayDriver::new(
                timeline,
                replay,
                Instant::now(),
            ))
        }
        None => None,
    };

    // Initialize telemetry adapter.
    let telemetry_adapter: Box<dyn TelemetryQueryAdapter> = match &replay_driver {
        Some(driver) => Box::new(driver.adapter()),
        None => Box::new(CompositeTelemetryAdapter::new(
            config.sqlite_db.as_deref(),
            config.jsonl_log.as_deref(),
        )),
    };
    let telemetry_adapter: &dyn TelemetryQueryAdapter = telemetry_adapter.as_ref();

    // Pending notification auto-dismiss timers: (notification_id, expires_at).
    let mut notification_timers: Vec<(u64, Instant)> = Vec::new();
    if let Some(warning) = preference_warning {
        let id = model.push_notification(NotificationLevel::Warning, warning);
        notification_timers.push((id, Instant::now() + Duration::from_secs(8)));
    }

    // Initial data fetch.
    if let Some(driver) = &replay_driver {
        model.replay = Some(driver.status());
        update::update(
            &mut model,
            DashboardMsg::DataUpdate(driver.state().map(Box::new)),
        );
        let status = driver.status();
        let id = model.push_notification(
            NotificationLevel::Info,
            format!(
                "Replay of {} ({} events{}): Space pause/resume, , . step, Home/End seek",
                status.file,
                status.total,
                if status.skipped_lines > 0 {
                    format!(", {} unparseable line(s) skipped", status.skipped_lines)
                } else {
                    String::new()
                }
            ),
        );
        notification_timers.push((id, Instant::now() + Duration::from_secs(12)));
    } else {
        let _ = fetch_state(&mut model, &config.state_file);
    }

    let mut pool = GraphemePool::new();
    let mut prev_buffer = Buffer::new(cols, rows);
    let mut first_frame = true;

    loop {
        // Replay: run a queued scrubber key, then let time move the cursor;
        // a moved cursor refeeds the reconstructed state and the screen's
        // telemetry.
        if let Some(driver) = replay_driver.as_mut() {
            let now = Instant::now();
            let mut moved = false;
            if let Some(command) = model.replay_pending.take() {
                moved |= driver.apply(command, now);
            }
            moved |= driver.advance(now);
            model.replay = Some(driver.status());
            if moved {
                update::update(
                    &mut model,
                    DashboardMsg::DataUpdate(driver.state().map(Box::new)),
                );
                execute_cmd(
                    &mut model,
                    &config.state_file,
                    DashboardCmd::FetchTelemetry,
                    &mut notification_timers,
                    &mut preference_state,
                    telemetry_adapter,
                    config.ballast.as_ref(),
                );
            }
        }

        // Render current frame via Frame-based widget pipeline.
        // Clamp to 1×1 minimum: Buffer/Frame panic on zero dimensions.
        let render_cols = model.terminal_size.0.max(1);
        let render_rows = model.terminal_size.1.max(1);
        let mut frame = Frame::new(render_cols, render_rows, &mut pool);
        render::render_frame(&model, &mut frame);

        // Compute diff and present. Force full repaint on size change or first frame.
        let size_changed =
            prev_buffer.width() != render_cols || prev_buffer.height() != render_rows;
        let full_repaint = first_frame || size_changed;
        let diff = if full_repaint {
            BufferDiff::full(render_cols, render_rows)
        } else {
            BufferDiff::compute(&prev_buffer, &frame.buffer)
        };
        term.backend()
            .presenter()
            .present_ui(&frame.buffer, Some(&diff), full_repaint)?;
        first_frame = false;
        prev_buffer = std::mem::replace(&mut frame.buffer, Buffer::new(1, 1));

        // Check for expired notification timers.
        let now = Instant::now();
        let expired: Vec<u64> = notification_timers
            .iter()
            .filter(|(_, deadline)| now >= *deadline)
            .map(|(id, _)| *id)
            .collect();
        notification_timers.retain(|(_, deadline)| now < *deadline);
        for id in expired {
            update::update(&mut model, DashboardMsg::NotificationExpired(id));
        }

        // Wait for terminal events (timeout = refresh interval).
        let wait = term.wait_for_event(model.refresh)?;
        if let Wait::Terminated(signal) = wait {
            // ftui-tty has restored the screen; drawing again would land on
            // the shell's.
            return Err(term.acknowledge_termination(signal));
        }
        if wait == Wait::Event {
            // Drain all available events.
            while let Some(event) = term.backend().read_event()? {
                let cmd = match event {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        update::update(&mut model, input::map_key_event(key))
                    }
                    Event::Mouse(mouse) => update::update(&mut model, DashboardMsg::Mouse(mouse)),
                    Event::Resize { width, height } => update::update(
                        &mut model,
                        DashboardMsg::Resize {
                            cols: width,
                            rows: height,
                        },
                    ),
                    _ => DashboardCmd::None,
                };
                execute_cmd(
                    &mut model,
                    &config.state_file,
                    cmd,
                    &mut notification_timers,
                    &mut preference_state,
                    telemetry_adapter,
                    config.ballast.as_ref(),
                );

                if model.quit {
                    break;
                }
            }
        } else {
            // Timeout = tick (periodic refresh).
            let cmd = update::update(&mut model, DashboardMsg::Tick);
            execute_cmd(
                &mut model,
                &config.state_file,
                cmd,
                &mut notification_timers,
                &mut preference_state,
                telemetry_adapter,
                config.ballast.as_ref(),
            );
        }

        if model.quit {
            break;
        }
    }

    // The guard's drop restores the terminal.
    Ok(())
}

/// Execute a command returned by the update function.
///
/// This is the bridge between the pure state machine and the I/O world.
fn execute_cmd(
    model: &mut DashboardModel,
    state_file: &Path,
    cmd: DashboardCmd,
    timers: &mut Vec<(u64, Instant)>,
    preference_state: &mut PreferenceRuntimeState,
    telemetry: &dyn TelemetryQueryAdapter,
    ballast: Option<&BallastFallback>,
) {
    match cmd {
        DashboardCmd::None | DashboardCmd::ScheduleTick(_) => {}
        DashboardCmd::FetchData => {
            let inner_cmd = fetch_state(model, state_file);
            execute_cmd(
                model,
                state_file,
                inner_cmd,
                timers,
                preference_state,
                telemetry,
                ballast,
            );
        }
        DashboardCmd::FetchTelemetry => {
            let inner_cmd = fetch_telemetry_for_screen(model, telemetry);
            execute_cmd(
                model,
                state_file,
                inner_cmd,
                timers,
                preference_state,
                telemetry,
                ballast,
            );
        }
        DashboardCmd::Quit => {
            model.quit = true;
        }
        DashboardCmd::Batch(cmds) => {
            for c in cmds {
                execute_cmd(
                    model,
                    state_file,
                    c,
                    timers,
                    preference_state,
                    telemetry,
                    ballast,
                );
            }
        }
        DashboardCmd::ScheduleNotificationExpiry { id, after } => {
            timers.push((id, Instant::now() + after));
        }
        DashboardCmd::ExecutePreferenceAction(action) => {
            match preference_state.execute_action(action, model) {
                Ok(message) => {
                    let id = model.push_notification(NotificationLevel::Info, message);
                    timers.push((id, Instant::now() + Duration::from_secs(8)));
                }
                Err(err) => {
                    preference_state.record_action_failure(action, &err);
                    let id = model.push_notification(
                        NotificationLevel::Error,
                        format!("preference update failed: {err}"),
                    );
                    timers.push((id, Instant::now() + Duration::from_secs(10)));
                }
            }
        }
        DashboardCmd::ReleaseBallast {
            mount,
            ballast_dir,
            count,
        } => {
            let outcome = unless_replay(model, || {
                release_ballast(state_file, ballast, &mount, &ballast_dir, count)
            });
            settle_ballast_outcome(
                model,
                state_file,
                timers,
                preference_state,
                telemetry,
                ballast,
                outcome,
            );
        }
        DashboardCmd::ReplenishBallast { mount, ballast_dir } => {
            let outcome = unless_replay(model, || {
                replenish_ballast(state_file, ballast, &mount, &ballast_dir)
            });
            settle_ballast_outcome(
                model,
                state_file,
                timers,
                preference_state,
                telemetry,
                ballast,
                outcome,
            );
        }
    }
}

/// The telemetry the current screen needs, delivered through `update` so
/// the follow-up command (if any) can be executed by the caller.
fn fetch_telemetry_for_screen(
    model: &mut DashboardModel,
    telemetry: &dyn TelemetryQueryAdapter,
) -> DashboardCmd {
    match model.screen {
        Screen::Overview => {
            let events =
                telemetry.recent_events(80, &crate::tui::telemetry::EventFilter::default());
            let decisions = telemetry.recent_decisions(40);
            let candidates = crate::tui::telemetry::TelemetryResult {
                data: decisions.data.clone(),
                source: decisions.source,
                partial: decisions.partial,
                diagnostics: decisions.diagnostics.clone(),
            };
            let cmds = vec![
                update::update(model, DashboardMsg::TelemetryTimeline(events)),
                update::update(model, DashboardMsg::TelemetryDecisions(decisions)),
                update::update(model, DashboardMsg::TelemetryCandidates(candidates)),
            ];
            DashboardCmd::Batch(cmds)
        }
        Screen::Timeline => {
            let result = telemetry.recent_events(50, &model.timeline_filter.to_event_filter());
            update::update(model, DashboardMsg::TelemetryTimeline(result))
        }
        Screen::Explainability => {
            let result = telemetry.recent_decisions(20);
            update::update(model, DashboardMsg::TelemetryDecisions(result))
        }
        Screen::Candidates => {
            // Candidate ranking derived from recent decision evidence.
            let result = telemetry.recent_decisions(40);
            update::update(model, DashboardMsg::TelemetryCandidates(result))
        }
        Screen::LogSearch => {
            let result = telemetry.search_events(&model.log_search.to_query());
            update::update(model, DashboardMsg::TelemetryLogSearch(result))
        }
        // Ballast inventory arrives with the daemon state (FetchData);
        // Diagnostics has no telemetry query of its own.
        Screen::Ballast | Screen::Diagnostics => DashboardCmd::None,
    }
}

/// After a confirmed ballast action: show the outcome and refetch the
/// state, because the pool changed (or the operator needs to see that it
/// did not).
fn settle_ballast_outcome(
    model: &mut DashboardModel,
    state_file: &Path,
    timers: &mut Vec<(u64, Instant)>,
    preference_state: &mut PreferenceRuntimeState,
    telemetry: &dyn TelemetryQueryAdapter,
    ballast: Option<&BallastFallback>,
    outcome: Result<String, String>,
) {
    notify_release_outcome(model, timers, outcome);
    execute_cmd(
        model,
        state_file,
        DashboardCmd::FetchData,
        timers,
        preference_state,
        telemetry,
        ballast,
    );
}

/// `--start-screen` for this session: `Remember` keeps whatever the
/// preferences chose, any other value replaces it and clears the back
/// history so Backspace does not lead to a screen the operator never saw.
fn apply_start_screen_override(model: &mut DashboardModel, start_screen: Option<StartScreen>) {
    if let Some(start) = start_screen
        && start != StartScreen::Remember
    {
        model.screen = start.resolve(Some(model.screen));
        model.screen_history.clear();
    }
}

/// The refusal a ballast action gets during replay.
const REPLAY_ACTION_REFUSED: &str =
    "replay: ballast actions are disabled; the log is history, not a running daemon";

/// Run a ballast action unless the cockpit is replaying a log.
fn unless_replay(
    model: &DashboardModel,
    action: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    if model.replay.is_some() {
        return Err(REPLAY_ACTION_REFUSED.to_string());
    }
    action()
}

/// `FetchData`: read the state file and deliver it, except in replay, where
/// the driver feeds the reconstructed state and the file beside a config is
/// not what is being shown.
fn fetch_state(model: &mut DashboardModel, state_file: &Path) -> DashboardCmd {
    if model.replay.is_some() {
        return DashboardCmd::None;
    }
    fetch_state_at(model, state_file, SystemTime::now())
}

fn fetch_state_at(model: &mut DashboardModel, state_file: &Path, now: SystemTime) -> DashboardCmd {
    let (state, quotas) = DashboardStateAdapter::read_live_observations_at(state_file, now);
    let command = update::update(model, DashboardMsg::DataUpdate(state.map(Box::new)));
    let _ = update::update(model, DashboardMsg::QuotaDataUpdate(quotas));
    command
}

/// Surface a release outcome as a notification: successes fade after 8 s,
/// refusals stay a little longer so the reason can be read.
fn notify_release_outcome(
    model: &mut DashboardModel,
    timers: &mut Vec<(u64, Instant)>,
    outcome: Result<String, String>,
) {
    let (level, message, hold) = match outcome {
        Ok(message) => (NotificationLevel::Info, message, 8),
        Err(message) => (NotificationLevel::Error, message, 12),
    };
    let id = model.push_notification(level, message);
    timers.push((id, Instant::now() + Duration::from_secs(hold)));
}

/// Who performs a confirmed ballast action.
enum BallastRoute {
    /// A daemon holds the pool: go through its control socket.
    Daemon(control::ControlEndpoint),
    /// No daemon: change the pool directly, as the CLI does.
    Direct,
}

/// A running daemon owns its pools, so the action must go through it; a
/// daemon without a control socket (a lock written by an older build) is
/// a refusal rather than a race; only a free or absent lock allows the
/// direct route.
fn ballast_route(state_file: &Path) -> Result<BallastRoute, String> {
    if let Some(endpoint) = control::read_endpoint(state_file) {
        return Ok(BallastRoute::Daemon(endpoint));
    }
    match probe_daemon_lock(state_file) {
        DaemonLockProbe::Free | DaemonLockProbe::Absent => Ok(BallastRoute::Direct),
        DaemonLockProbe::Held(_) => Err(
            "a daemon is running without a control socket; use `sbh ballast release` on the host"
                .to_string(),
        ),
        DaemonLockProbe::Unreadable(detail) => {
            Err(format!("cannot tell whether a daemon is running: {detail}"))
        }
    }
}

/// Rebuild the selected pool from live mount discovery and the current config.
/// A directory from the last daemon snapshot is only a confirmation witness.
fn direct_pool(
    state_file: &Path,
    fallback: Option<&BallastFallback>,
    mount: &str,
    ballast_dir: &str,
    platform: &Arc<dyn Platform>,
) -> Result<BallastPoolCoordinator, String> {
    let fallback = fallback.ok_or_else(|| {
        "no running daemon and no pool settings; start sbh or use `sbh ballast release`".to_string()
    })?;
    let config = Config::load(fallback.config_path.as_deref())
        .map_err(|err| format!("cannot read ballast configuration: {err}"))?;
    if config.paths.state_file != state_file {
        return Err("the configured daemon state file changed; reopen the dashboard".into());
    }
    let special = crate::monitor::special_locations::SpecialLocationRegistry::discover(
        platform.as_ref(),
        &[],
    )
    .map_err(|err| format!("cannot discover ballast locations: {err}"))?;
    let paths = ballast_discovery_paths(&config, &special);
    let mut coordinator = BallastPoolCoordinator::discover_confirmed_pool(
        &config.ballast,
        &paths,
        platform,
        &config.paths.ballast_dir,
        Path::new(mount),
        Path::new(ballast_dir),
    )
    .map_err(|err| format!("ballast discovery on {mount} failed: {err}"))?
    .ok_or_else(|| {
        format!("no current ballast pool on {mount} matches the displayed directory {ballast_dir}")
    })?;
    coordinator.set_provision_floor_rule(config.ballast_provision_floor());
    Ok(coordinator)
}

/// Mutations a stopped daemon normally performs for the selected reserve.
enum DirectBallastAction {
    Release(usize),
    Replenish,
}

impl DirectBallastAction {
    fn run(
        self,
        state_file: &Path,
        fallback: Option<&BallastFallback>,
        mount: &str,
        ballast_dir: &str,
    ) -> Result<String, String> {
        let platform = crate::platform::pal::detect_platform().map_err(|err| err.to_string())?;
        self.run_with_platform(state_file, fallback, mount, ballast_dir, &platform)
    }

    fn run_with_platform(
        self,
        state_file: &Path,
        fallback: Option<&BallastFallback>,
        mount: &str,
        ballast_dir: &str,
        platform: &Arc<dyn Platform>,
    ) -> Result<String, String> {
        let mut coordinator = direct_pool(state_file, fallback, mount, ballast_dir, platform)?;
        let still_offline = || matches!(ballast_route(state_file), Ok(BallastRoute::Direct));
        match self {
            Self::Release(count) => {
                let mut task = coordinator
                    .prepare_release(Path::new(mount))
                    .ok_or_else(|| format!("ballast release on {mount}: pool unavailable"))?;
                let report = task.run_manual(count, &still_offline);
                if !report.errors.is_empty() {
                    return Err(format!(
                        "ballast release on {mount}: released {} file(s), {} freed; {}",
                        report.files_released,
                        super::widgets::human_bytes(report.bytes_freed),
                        report.errors.join("; ")
                    ));
                }
                if report.files_released == 0 {
                    return Err(format!("ballast release on {mount}: no file available"));
                }
                Ok(format!(
                    "released {} ballast file(s) on {mount} directly (no daemon), {} freed",
                    report.files_released,
                    super::widgets::human_bytes(report.bytes_freed)
                ))
            }
            Self::Replenish => {
                let mut task = coordinator
                    .prepare_initial_provision(Path::new(mount))
                    .ok_or_else(|| format!("ballast replenish on {mount}: pool unavailable"))?;
                let report = task
                    .run(&still_offline)
                    .map_err(|err| format!("ballast replenish on {mount} failed: {err}"))?;
                if !report.errors.is_empty() {
                    return Err(format!(
                        "ballast replenish on {mount}: recreated {} file(s), {}; {}",
                        report.files_created,
                        super::widgets::human_bytes(report.total_bytes),
                        report.errors.join("; ")
                    ));
                }
                summarise_replenish(
                    mount,
                    report.files_created,
                    report.skipped_for_floor,
                    report.total_bytes,
                    " directly (no daemon)",
                )
            }
        }
    }
}

/// Release `count` ballast files on `mount`, through the daemon beside
/// `state_file` when one runs, else directly on `ballast_dir`. The Ok/Err
/// strings are the operator-facing notification.
fn release_ballast(
    state_file: &Path,
    fallback: Option<&BallastFallback>,
    mount: &str,
    ballast_dir: &str,
    count: usize,
) -> Result<String, String> {
    match ballast_route(state_file)? {
        BallastRoute::Daemon(endpoint) => release_ballast_at(&endpoint, mount, count),
        BallastRoute::Direct => {
            DirectBallastAction::Release(count).run(state_file, fallback, mount, ballast_dir)
        }
    }
}

/// Recreate the released ballast files on `mount`, through the daemon or
/// directly (see [`release_ballast`]).
fn replenish_ballast(
    state_file: &Path,
    fallback: Option<&BallastFallback>,
    mount: &str,
    ballast_dir: &str,
) -> Result<String, String> {
    match ballast_route(state_file)? {
        BallastRoute::Daemon(endpoint) => replenish_ballast_at(&endpoint, mount),
        BallastRoute::Direct => {
            DirectBallastAction::Replenish.run(state_file, fallback, mount, ballast_dir)
        }
    }
}

/// One `ballast` request with `replenish = true` scoped to `mount`.
fn replenish_ballast_at(
    endpoint: &control::ControlEndpoint,
    mount: &str,
) -> Result<String, String> {
    let args = serde_json::json!({ "replenish": true, "mount": mount });
    let response = control::request(&endpoint.socket, &endpoint.token, "ballast", &args)
        .map_err(|err| format!("ballast replenish failed: {err}"))?;
    let (pool, failure) = control_ballast_receipt(&response, mount, "replenish")?;
    let created = pool["created"].as_u64().ok_or_else(|| {
        format!("ballast replenish on {mount}: daemon did not report a file count")
    })?;
    let bytes = pool["bytes"].as_u64().unwrap_or(0);
    if let Some(failure) = failure {
        return Err(format!(
            "ballast replenish on {mount}: recreated {created} ballast file(s), {}; {failure}",
            super::widgets::human_bytes(bytes)
        ));
    }
    if created == 0
        && let Some(note) = pool["note"].as_str()
    {
        return Err(format!("ballast replenish on {mount}: {note}"));
    }
    let skipped_for_floor = pool["skipped_for_floor"].as_u64().unwrap_or(0);
    summarise_replenish(
        mount,
        usize::try_from(created).unwrap_or(usize::MAX),
        usize::try_from(skipped_for_floor).unwrap_or(usize::MAX),
        bytes,
        "",
    )
}

/// A scoped command has one receipt for its requested mount, including when
/// the daemon cancelled the remaining work after changing some files.
fn control_ballast_receipt<'a>(
    response: &'a control::ControlResponse,
    mount: &str,
    action: &str,
) -> Result<(&'a serde_json::Value, Option<String>), String> {
    let daemon_error = (!response.ok).then(|| {
        response
            .error
            .as_ref()
            .map_or("daemon refused", |err| err.message.as_str())
    });
    let mut matching = response.result["pools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|pool| pool["mount"].as_str() == Some(mount));
    let (Some(pool), None) = (matching.next(), matching.next()) else {
        return Err(format!(
            "ballast {action} on {mount}: {}",
            daemon_error.unwrap_or("daemon did not return one receipt for the selected mount")
        ));
    };
    let mut errors: Vec<&str> = pool["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    if let Some(error) = daemon_error
        && !errors.contains(&error)
    {
        errors.push(error);
    }
    Ok((pool, (!errors.is_empty()).then(|| errors.join("; "))))
}

/// The replenish notification: created files are a success, a floor-limited
/// pool says so, and nothing created with nothing skipped means it was full.
fn summarise_replenish(
    mount: &str,
    created: usize,
    skipped_for_floor: usize,
    bytes: u64,
    suffix: &str,
) -> Result<String, String> {
    if created > 0 {
        let floor = if skipped_for_floor > 0 {
            format!(", {skipped_for_floor} held back by the free-space floor")
        } else {
            String::new()
        };
        return Ok(format!(
            "recreated {created} ballast file(s) on {mount}{suffix} ({}{floor})",
            super::widgets::human_bytes(bytes)
        ));
    }
    if skipped_for_floor > 0 {
        return Err(format!(
            "ballast replenish on {mount}: {skipped_for_floor} file(s) held back by the free-space floor"
        ));
    }
    Err(format!("ballast replenish on {mount}: pool already full"))
}

/// The control-socket half of [`release_ballast`]: one `ballast` request
/// with `release = count` scoped to `mount`, summarised from the daemon's
/// per-pool report.
fn release_ballast_at(
    endpoint: &control::ControlEndpoint,
    mount: &str,
    count: usize,
) -> Result<String, String> {
    let args = serde_json::json!({ "release": count, "mount": mount });
    let response = control::request(&endpoint.socket, &endpoint.token, "ballast", &args)
        .map_err(|err| format!("ballast release failed: {err}"))?;
    let (pool, failure) = control_ballast_receipt(&response, mount, "release")?;
    let released = pool["released"]
        .as_u64()
        .ok_or_else(|| format!("ballast release on {mount}: daemon did not report a file count"))?;
    let bytes_freed = pool["bytes_freed"].as_u64().unwrap_or(0);
    if let Some(failure) = failure {
        return Err(format!(
            "ballast release on {mount}: released {released} ballast file(s), {} freed; {failure}",
            super::widgets::human_bytes(bytes_freed)
        ));
    }
    if released == 0 {
        let note = pool["note"]
            .as_str()
            .unwrap_or("no ballast file was available");
        return Err(format!(
            "ballast release on {mount}: nothing released ({note})"
        ));
    }
    Ok(format!(
        "released {released} ballast file(s) on {mount}, {} freed",
        super::widgets::human_bytes(bytes_freed)
    ))
}

/// Live state must pass the adapter's document and file freshness checks.
/// Replay bypasses this reader and preserves its historical observations.
#[cfg(test)]
fn read_state_file(path: &Path, now: SystemTime) -> Option<Box<DaemonState>> {
    DashboardStateAdapter::read_live_state_at(path, now).map(Box::new)
}

#[cfg(feature = "legacy-crossterm-dashboard")]
fn run_legacy_fallback(config: &DashboardRuntimeConfig) -> io::Result<()> {
    dashboard::run(&config.as_legacy_config())
}

/// Without the `legacy-crossterm-dashboard` feature the fallback mode is a
/// typed refusal: the CLI never selects it (its `--legacy-dashboard` is the
/// live status view), so reaching here means a caller asked for a renderer
/// this binary does not carry.
#[cfg(not(feature = "legacy-crossterm-dashboard"))]
fn run_legacy_fallback(_config: &DashboardRuntimeConfig) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the legacy crossterm dashboard is not compiled into this binary (feature \
         legacy-crossterm-dashboard); use `sbh dashboard --legacy-dashboard` for the live status view",
    ))
}

#[cfg(test)]
mod tests {
    use super::super::preferences::{DensityMode, HintVerbosity, StartScreen, UserPreferences};
    use super::super::telemetry::{DataSource, NullTelemetryHook, TelemetryHook, TelemetrySample};
    use super::*;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    fn test_model() -> DashboardModel {
        DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        )
    }

    #[derive(Debug)]
    struct CapturingTelemetryHook {
        samples: Arc<Mutex<Vec<TelemetrySample>>>,
    }

    impl TelemetryHook for CapturingTelemetryHook {
        fn record(&mut self, sample: TelemetrySample) {
            self.samples
                .lock()
                .expect("capture telemetry sample")
                .push(sample);
        }
    }

    fn capture_hook() -> (
        Box<dyn TelemetryHook + Send>,
        Arc<Mutex<Vec<TelemetrySample>>>,
    ) {
        let samples = Arc::new(Mutex::new(Vec::new()));
        let hook = CapturingTelemetryHook {
            samples: Arc::clone(&samples),
        };
        (Box::new(hook), samples)
    }

    #[test]
    fn runtime_mode_defaults_to_new_cockpit() {
        assert_eq!(
            DashboardRuntimeMode::default(),
            DashboardRuntimeMode::NewCockpit
        );
    }

    #[test]
    fn start_screen_override_replaces_the_preference_screen() {
        let mut model = test_model();
        model.screen = Screen::Timeline;
        model.screen_history.push(Screen::Overview);

        // Remember keeps what the preferences chose.
        apply_start_screen_override(&mut model, Some(StartScreen::Remember));
        assert_eq!(model.screen, Screen::Timeline);
        assert_eq!(model.screen_history, vec![Screen::Overview]);

        // None is the plain launch.
        apply_start_screen_override(&mut model, None);
        assert_eq!(model.screen, Screen::Timeline);

        // A concrete screen replaces it and clears the back history.
        apply_start_screen_override(&mut model, Some(StartScreen::Candidates));
        assert_eq!(model.screen, Screen::Candidates);
        assert!(model.screen_history.is_empty());
    }

    #[test]
    fn live_runtime_reader_refuses_stale_stopped_and_unverifiable_state() {
        use filetime::{FileTime, set_file_mtime};

        let temp = TempDir::new().unwrap();
        let path = temp.path().join("state.json");
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let timestamp = |time| chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339();
        assert!(read_state_file(&path, now).is_none());

        for (name, updated, mtime, stopped, accepted) in [
            ("fresh", timestamp(now), now, false, true),
            (
                "just inside boundary",
                timestamp(now - Duration::from_millis(89_999)),
                now,
                false,
                true,
            ),
            (
                "exact document boundary",
                timestamp(now - Duration::from_secs(90)),
                now,
                false,
                false,
            ),
            (
                "old copied document",
                timestamp(now - Duration::from_hours(12)),
                now,
                false,
                false,
            ),
            (
                "exact file boundary",
                timestamp(now),
                now - Duration::from_secs(90),
                false,
                false,
            ),
            (
                "future document",
                timestamp(now + Duration::from_millis(1)),
                now,
                false,
                false,
            ),
            (
                "future file",
                timestamp(now),
                now + Duration::from_secs(1),
                false,
                false,
            ),
            (
                "invalid timestamp",
                "invalid".to_string(),
                now,
                false,
                false,
            ),
            ("stopped", timestamp(now), now, true, false),
        ] {
            let state = DaemonState {
                pid: 42,
                last_updated: updated,
                stopped_at: stopped.then(|| timestamp(now)),
                ..Default::default()
            };
            std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
            set_file_mtime(&path, FileTime::from_system_time(mtime)).unwrap();
            let read = read_state_file(&path, now);
            assert_eq!(read.is_some(), accepted, "{name}");
            if let Some(read) = read {
                assert_eq!(*read, state, "{name}");
            }
        }

        for malformed in ["not json", "{}"] {
            std::fs::write(&path, malformed).unwrap();
            set_file_mtime(&path, FileTime::from_system_time(now)).unwrap();
            assert!(read_state_file(&path, now).is_none());
        }
    }

    #[test]
    fn stale_physical_state_keeps_independent_quota_evidence_without_restoring_health() {
        use crate::platform::quota::{
            TmpfsQuotaMount, TmpfsQuotaReport, TmpfsQuotaState, TmpfsQuotaStatus, UserQuotaUsage,
        };
        use filetime::{FileTime, set_file_mtime};

        let temp = TempDir::new().unwrap();
        let path = temp.path().join("state.json");
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let sampled_at = chrono::DateTime::<chrono::Utc>::from(now);
        let quotas = TmpfsQuotaState {
            status: TmpfsQuotaStatus::Known,
            sampled_at: Some(sampled_at),
            report: TmpfsQuotaReport {
                restricted_to_uid: None,
                mounts: vec![TmpfsQuotaMount {
                    mount_point: "/dev/shm".into(),
                    device_id: Some(7),
                    users: vec![UserQuotaUsage {
                        uid: 1000,
                        user: "dev".into(),
                        used_bytes: 970,
                        block_hard_limit_bytes: 1000,
                        ..UserQuotaUsage::default()
                    }],
                    issues: Vec::new(),
                }],
                issues: Vec::new(),
            },
            observation_issue: None,
        };
        let mut state = DaemonState {
            last_updated: (sampled_at - chrono::Duration::seconds(120)).to_rfc3339(),
            tmpfs_quotas: quotas.clone(),
            ..DaemonState::default()
        };
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        set_file_mtime(&path, FileTime::from_system_time(now)).unwrap();
        let mut model = test_model();
        assert!(matches!(
            fetch_state_at(&mut model, &path, now),
            DashboardCmd::None
        ));
        assert!(model.degraded);
        assert!(model.daemon_state.is_none());
        assert!(model.ballast_volumes.is_empty());
        assert!(model.rate_histories.is_empty());
        let detached = model.tmpfs_quotas.as_ref().unwrap();
        assert_eq!(detached, &quotas);
        assert_eq!(
            detached.fresh_report_at(sampled_at).unwrap().mounts[0].users[0].level(),
            "red"
        );

        // Rereading or touching a document cannot renew the quota timestamp.
        let expired = now + Duration::from_secs(30);
        set_file_mtime(&path, FileTime::from_system_time(expired)).unwrap();
        let _ = fetch_state_at(&mut model, &path, expired);
        let detached = model.tmpfs_quotas.as_ref().unwrap();
        assert_eq!(detached.sampled_at, Some(sampled_at));
        assert_eq!(
            detached.effective_status_at(expired.into()),
            TmpfsQuotaStatus::Stale
        );
        assert!(detached.fresh_report_at(expired.into()).is_none());
        assert!(model.degraded);

        // A fresh physical document carries the quota once, in daemon_state.
        state.last_updated = sampled_at.to_rfc3339();
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        set_file_mtime(&path, FileTime::from_system_time(now)).unwrap();
        let _ = fetch_state_at(&mut model, &path, now);
        assert!(!model.degraded);
        assert_eq!(model.daemon_state.as_ref(), Some(&state));
        assert!(model.tmpfs_quotas.is_none());

        // Even a newly sampled quota cannot make a stopped daemon current.
        state.stopped_at = Some(sampled_at.to_rfc3339());
        std::fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        set_file_mtime(&path, FileTime::from_system_time(now)).unwrap();
        let _ = fetch_state_at(&mut model, &path, now);
        assert!(model.degraded);
        assert!(model.daemon_state.is_none());
        assert!(model.tmpfs_quotas.is_none());
    }

    /// bd-rc-master-ajg1.4.13: in replay `FetchData` leaves the reconstructed
    /// state alone and ballast actions are refused before touching anything.
    #[test]
    fn replay_keeps_fetch_data_and_ballast_actions_off_the_host() {
        use super::super::replay::{ReplaySpeed, ReplayStatus};
        let mut model = test_model();
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let state = temp.path().join("state.json");
        let history = DaemonState {
            last_updated: "2000-01-01T00:00:00Z".into(),
            stopped_at: Some("2000-01-01T00:00:00Z".into()),
            ..Default::default()
        };
        std::fs::write(&state, serde_json::to_vec(&history).unwrap()).unwrap();
        model.daemon_state = Some(history.clone());
        model.replay = Some(ReplayStatus {
            file: "activity.jsonl".to_string(),
            cursor_ts: None,
            applied: 1,
            total: 1,
            paused: false,
            speed: ReplaySpeed::X1,
            skipped_lines: 0,
        });
        assert!(matches!(
            fetch_state(&mut model, &state),
            DashboardCmd::None
        ));
        assert_eq!(
            model.daemon_state,
            Some(history),
            "replay keeps old captured state"
        );

        let refused = unless_replay(&model, || Ok("would have released".to_string()));
        assert_eq!(refused.unwrap_err(), REPLAY_ACTION_REFUSED);
        model.replay = None;
        let allowed = unless_replay(&model, || Ok("released".to_string()));
        assert_eq!(allowed.unwrap(), "released");
        // The same captured record cannot pose as a current live daemon.
        let _ = fetch_state(&mut model, &state);
        assert!(model.daemon_state.is_none());
        // Outside replay the state file is read: an unparseable one clears
        // the state, which is what the daemon-unavailable path shows.
        std::fs::write(&state, "not json").unwrap();
        let _ = fetch_state(&mut model, &state);
        assert!(model.daemon_state.is_none());
    }

    #[test]
    fn release_without_a_daemon_or_pool_settings_is_a_typed_refusal() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let state = temp.path().join("state.json");
        let dir = temp.path().join("ballast").display().to_string();
        let err = release_ballast(&state, None, "/data", &dir, 1).unwrap_err();
        assert!(err.contains("no running daemon"), "{err}");
        let err = replenish_ballast(&state, None, "/data", &dir).unwrap_err();
        assert!(err.contains("no running daemon"), "{err}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn without_a_daemon_the_cockpit_confirms_the_pool_before_changing_it() {
        use crate::ballast::manager::BallastManager;
        use crate::core::config::BallastVolumeOverride;
        use crate::platform::pal::{FsStats, MemoryInfo, MockPlatform, MountPoint, PlatformPaths};
        use std::collections::HashMap;

        let temp = TempDir::new().unwrap();
        let mount = std::fs::canonicalize(temp.path()).unwrap_or_else(|_| temp.path().to_owned());
        let dir = mount.join("ballast");
        let state_file = mount.join("state.json");
        let config_path = mount.join("config.toml");
        let stats = FsStats {
            total_bytes: 100 << 30,
            free_bytes: 50 << 30,
            available_bytes: 50 << 30,
            fs_type: "ext4".into(),
            mount_point: mount.clone(),
            is_readonly: false,
        };
        let mut mock = MockPlatform::new(
            vec![MountPoint {
                path: mount.clone(),
                device: "/dev/cockpit-test".into(),
                fs_type: "ext4".into(),
                is_ram_backed: false,
            }],
            HashMap::from([(mount.clone(), stats)]),
            MemoryInfo {
                total_bytes: 1 << 30,
                available_bytes: 1 << 29,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        );
        // Mock block counts default to zero, which reserve verification reads
        // as an underallocated slot: the guarded refill would then stop after
        // its first file. Report both 1 MiB slots as fully allocated, under the
        // temp path and its canonical spelling (macOS /var -> /private/var).
        let slot_blocks = (1024 * 1024_u64).div_ceil(512);
        let canonical_dir = mount.canonicalize().unwrap().join("ballast");
        for index in 1..=2_u32 {
            let name = format!("SBH_BALLAST_FILE_{index:05}.dat");
            mock = mock
                .with_block_count(dir.join(&name), slot_blocks)
                .with_block_count(canonical_dir.join(&name), slot_blocks);
        }
        let platform: Arc<dyn Platform> = Arc::new(mock);
        let mount_text = mount.to_str().unwrap();
        let dir_text = dir.to_str().unwrap();
        let mut config = Config::default();
        config.scanner.root_paths = vec![mount.clone()];
        config.paths.state_file = state_file.clone();
        config.paths.ballast_dir = dir.clone();
        config.ballast.file_count = 1;
        config.ballast.file_size_bytes = 1024 * 1024;
        config.ballast.overrides.insert(
            mount_text.to_owned(),
            BallastVolumeOverride {
                file_count: Some(2),
                ..Default::default()
            },
        );
        std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
        let fallback = BallastFallback {
            config_path: Some(config_path.clone()),
        };
        let run = |action: DirectBallastAction, selected_mount: &str, displayed_dir: &str| {
            action.run_with_platform(
                &state_file,
                Some(&fallback),
                selected_mount,
                displayed_dir,
                &platform,
            )
        };

        let mut effective = config.ballast.clone();
        effective.file_count = 2;
        // The stale directory holds genuine reserve. Neither action may use it,
        // or initialize the new configured directory on the refused request.
        let stale = mount.join("previous");
        let mut old_pool = BallastManager::new_unfloored(stale.clone(), effective.clone()).unwrap();
        assert_eq!(old_pool.provision(None).unwrap().files_created, 2);
        drop(old_pool);
        for action in [
            DirectBallastAction::Release(1),
            DirectBallastAction::Replenish,
        ] {
            assert!(
                run(action, mount_text, stale.to_str().unwrap())
                    .unwrap_err()
                    .contains("no current ballast pool")
            );
        }
        assert_eq!(
            BallastManager::new(stale, effective.clone())
                .unwrap()
                .available_count(),
            2
        );
        assert!(!dir.exists());
        assert!(run(DirectBallastAction::Replenish, "/absent-mount", dir_text).is_err());
        assert!(!dir.exists());

        // Real slot creation and release use this mount's two-file override.
        let refill = run(DirectBallastAction::Replenish, mount_text, dir_text).unwrap();
        assert!(refill.contains("recreated 2 ballast file(s)"), "{refill}");
        let released = run(DirectBallastAction::Release(1), mount_text, dir_text).unwrap();
        assert!(
            released.contains("released 1 ballast file(s)"),
            "{released}"
        );
        assert_eq!(
            BallastManager::new(dir.clone(), effective.clone())
                .unwrap()
                .available_count(),
            1
        );
        let refill = run(DirectBallastAction::Replenish, mount_text, dir_text).unwrap();
        assert!(refill.contains("recreated 1 ballast file(s)"), "{refill}");
        assert!(
            run(DirectBallastAction::Replenish, mount_text, dir_text)
                .unwrap_err()
                .contains("already full")
        );
        run(DirectBallastAction::Release(2), mount_text, dir_text).unwrap();
        assert!(
            run(DirectBallastAction::Release(1), mount_text, dir_text)
                .unwrap_err()
                .contains("no file available")
        );

        config
            .ballast
            .overrides
            .get_mut(mount_text)
            .unwrap()
            .enabled = false;
        std::fs::write(&config_path, toml::to_string(&config).unwrap()).unwrap();
        assert!(
            run(DirectBallastAction::Replenish, mount_text, dir_text)
                .unwrap_err()
                .contains("no current ballast pool")
        );
        assert_eq!(
            BallastManager::new(dir, effective)
                .unwrap()
                .available_count(),
            0
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn release_over_the_control_socket_summarises_the_daemon_report() {
        use crate::daemon::control::{
            BallastAction, ControlBackend, ControlCommand, ControlEndpoint, ControlResponse,
            ControlServer, Peer, control_socket_path,
        };

        /// Answers a scoped release with the daemon's per-pool document
        /// shape and refuses everything else.
        struct PoolBackend;
        impl ControlBackend for PoolBackend {
            fn handle(&self, command: ControlCommand, _peer: Option<Peer>) -> ControlResponse {
                match command {
                    ControlCommand::Ballast(BallastAction::Release { count, mount }) => {
                        let mount = mount.map(|m| m.display().to_string()).unwrap_or_default();
                        if mount == "/partial" {
                            let mut response =
                                ControlResponse::failure("failed", "release interrupted");
                            response.result = serde_json::json!({ "pools": [
                                { "mount": "/sibling", "released": 99, "bytes_freed": 99999 },
                                { "mount": mount, "released": 1, "bytes_freed": 1_048_576,
                                  "errors": ["pool lock lost"] }
                            ] });
                            return response;
                        }
                        if mount == "/empty" {
                            return ControlResponse::success(serde_json::json!({
                                "pools": [{ "mount": mount, "released": 0, "bytes_freed": 0,
                                            "note": "no pool or no available file" }]
                            }));
                        }
                        ControlResponse::success(serde_json::json!({
                            "pools": [{ "mount": mount, "released": count,
                                        "bytes_freed": count as u64 * 1_073_741_824 }]
                        }))
                    }
                    ControlCommand::Ballast(BallastAction::Replenish { mount }) => {
                        let mount = mount.map(|m| m.display().to_string()).unwrap_or_default();
                        if mount == "/partial" {
                            let mut response =
                                ControlResponse::failure("failed", "refill interrupted");
                            response.result = serde_json::json!({ "pools": [
                                { "mount": mount, "created": 1, "bytes": 1_048_576,
                                  "errors": ["allocation failed"] }
                            ] });
                            return response;
                        }
                        let (created, floor) = if mount == "/floor" { (0, 2) } else { (2, 0) };
                        ControlResponse::success(serde_json::json!({
                            "pools": [{ "mount": mount, "created": created,
                                        "skipped_for_floor": floor,
                                        "bytes": created * 1_048_576 }]
                        }))
                    }
                    _ => ControlResponse::failure("bad_request", "not a ballast action"),
                }
            }
        }

        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let state = temp.path().join("state.json");
        let socket = control_socket_path(&state);
        let server = ControlServer::start(&socket, "secret", Arc::new(PoolBackend)).unwrap();
        let endpoint = ControlEndpoint {
            socket: socket.clone(),
            token: "secret".to_string(),
        };

        let ok = release_ballast_at(&endpoint, "/data", 2).unwrap();
        assert!(ok.contains("released 2 ballast file(s) on /data"), "{ok}");
        assert!(ok.contains("2.0 GB freed"), "{ok}");

        let partial = release_ballast_at(&endpoint, "/partial", 2).unwrap_err();
        assert!(
            partial.contains("released 1 ballast file(s), 1.0 MB freed"),
            "{partial}"
        );
        assert!(partial.contains("release interrupted"), "{partial}");
        assert!(partial.contains("pool lock lost"), "{partial}");
        let partial = replenish_ballast_at(&endpoint, "/partial").unwrap_err();
        assert!(
            partial.contains("recreated 1 ballast file(s), 1.0 MB"),
            "{partial}"
        );
        assert!(partial.contains("refill interrupted"), "{partial}");
        assert!(partial.contains("allocation failed"), "{partial}");

        let nothing = release_ballast_at(&endpoint, "/empty", 1).unwrap_err();
        assert!(nothing.contains("nothing released"), "{nothing}");
        assert!(
            nothing.contains("no pool or no available file"),
            "{nothing}"
        );

        let replenished = replenish_ballast_at(&endpoint, "/data").unwrap();
        assert!(
            replenished.contains("recreated 2 ballast file(s) on /data"),
            "{replenished}"
        );
        assert!(replenished.contains("2.0 MB"), "{replenished}");
        let floored = replenish_ballast_at(&endpoint, "/floor").unwrap_err();
        assert!(
            floored.contains("held back by the free-space floor"),
            "{floored}"
        );

        // No lock beside a state file means the direct route; a live daemon
        // (its lock carries the token) is always routed through the socket.
        let temp_state = temp.path().join("state.json");
        std::fs::write(&temp_state, "{}").unwrap();
        assert!(
            matches!(ballast_route(&temp_state), Ok(BallastRoute::Direct)),
            "no lock beside the state file means the direct route"
        );

        let wrong_token = ControlEndpoint {
            socket,
            token: "wrong".to_string(),
        };
        // The daemon's own refusal reason is surfaced (988df532), not a
        // generic "daemon refused".
        let refused = release_ballast_at(&wrong_token, "/data", 1).unwrap_err();
        assert!(
            refused.contains("token does not match the running daemon's lock file"),
            "{refused}"
        );
        server.stop();
    }

    #[cfg(feature = "legacy-crossterm-dashboard")]
    #[test]
    fn runtime_config_maps_to_legacy_config() {
        let cfg = DashboardRuntimeConfig {
            state_file: PathBuf::from("/tmp/state.json"),
            refresh: Duration::from_millis(750),
            monitor_paths: vec![PathBuf::from("/tmp"), PathBuf::from("/data/projects")],
            mode: DashboardRuntimeMode::LegacyFallback,
            sqlite_db: None,
            jsonl_log: None,
            start_screen: None,
            ballast: None,
            replay: None,
        };

        let legacy = cfg.as_legacy_config();
        assert_eq!(legacy.state_file, PathBuf::from("/tmp/state.json"));
        assert_eq!(legacy.refresh, Duration::from_millis(750));
        assert_eq!(legacy.monitor_paths.len(), 2);
    }

    #[test]
    fn preference_state_loads_persisted_profile_and_applies_startup_screen() {
        let dir = TempDir::new().expect("temp dir");
        let pref_path = dir.path().join("preferences.json");
        let persisted = UserPreferences {
            start_screen: StartScreen::Ballast,
            density: DensityMode::Compact,
            hint_verbosity: HintVerbosity::Off,
            ..UserPreferences::default()
        };
        preferences::save(&persisted, &pref_path).expect("save prefs");

        let (state, warning) = PreferenceRuntimeState::load_from_path_with_hook(
            Some(pref_path),
            Box::<NullTelemetryHook>::default(),
        );
        assert!(warning.is_none());
        assert_eq!(state.profile_mode, PreferenceProfileMode::Persisted);

        let mut model = test_model();
        assert_eq!(model.screen, Screen::Overview);
        state.apply_to_model(&mut model, true, false);
        assert_eq!(model.screen, Screen::Ballast);
        assert_eq!(model.density, DensityMode::Compact);
        assert_eq!(model.hint_verbosity, HintVerbosity::Off);
    }

    #[test]
    fn preference_action_revert_to_defaults_resets_model_profile() {
        let dir = TempDir::new().expect("temp dir");
        let pref_path = dir.path().join("preferences.json");
        let mut state = PreferenceRuntimeState {
            path: Some(pref_path),
            prefs: UserPreferences {
                start_screen: StartScreen::Diagnostics,
                density: DensityMode::Compact,
                hint_verbosity: HintVerbosity::Minimal,
                ..UserPreferences::default()
            },
            profile_mode: PreferenceProfileMode::SessionOverride,
            env_accessibility: AccessibilityProfile::default(),
            telemetry_hook: Box::<NullTelemetryHook>::default(),
        };
        let mut model = test_model();
        model.screen = Screen::Diagnostics;
        model.preference_profile_mode = PreferenceProfileMode::SessionOverride;
        model.candidates_source = DataSource::Sqlite;

        let msg = state
            .execute_action(PreferenceAction::RevertToDefaults, &mut model)
            .expect("revert defaults");
        assert!(msg.contains("defaults"));
        assert_eq!(model.preferred_start_screen, StartScreen::Overview);
        assert_eq!(model.density, DensityMode::Comfortable);
        assert_eq!(model.hint_verbosity, HintVerbosity::Full);
        assert_eq!(
            model.preference_profile_mode,
            PreferenceProfileMode::Defaults
        );
    }

    #[test]
    fn preference_action_emits_structured_telemetry() {
        let (telemetry_hook, samples) = capture_hook();
        let (mut state, warning) =
            PreferenceRuntimeState::load_from_path_with_hook(None, telemetry_hook);
        assert!(warning.is_none());
        let mut model = test_model();

        state
            .execute_action(
                PreferenceAction::SetDensity(DensityMode::Compact),
                &mut model,
            )
            .expect("set density");

        let captured = samples.lock().expect("read captured samples").clone();
        assert_eq!(captured.len(), 1);
        let sample = &captured[0];
        assert_eq!(sample.source, "dashboard.preferences");
        assert_eq!(sample.kind, "set_density");

        let detail_json = sample.detail.clone();
        let detail: serde_json::Value =
            serde_json::from_str(&detail_json).expect("detail json payload");
        assert_eq!(detail["actor"], "tui-dashboard");
        assert_eq!(detail["action"], "set_density");
        assert_eq!(detail["target"], "density=compact");
        assert_eq!(detail["result"], "ok");
        assert_eq!(detail["profile_mode"], "session_override");
        assert_eq!(detail["schema_version"], 1);
        assert!(
            detail["profile_hash"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(detail["error"].is_null());
    }
}
