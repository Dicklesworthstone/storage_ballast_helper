//! Render-surface scaffolding for the new dashboard runtime.
//!
//! Two entrypoints:
//! - `render_frame()` — Frame-based widget rendering (production path).
//! - `render_to_string()` — legacy String-returning path (used by tests and
//!   the headless harness that asserts on text content).

#![allow(missing_docs)]
#![allow(clippy::too_many_lines)]

use super::layout::{
    BallastPane, CandidatesPane, DiagnosticsPane, ExplainabilityPane, LogSearchPane,
    MIN_USABLE_COLS, MIN_USABLE_ROWS, OverviewPane, PanePriority, TimelinePane,
    build_ballast_layout, build_candidates_layout, build_diagnostics_layout,
    build_explainability_layout, build_log_search_layout, build_overview_layout,
    build_timeline_layout, is_terminal_too_small,
};
use super::model::{
    BallastVolume, DashboardModel, NotificationLevel, PreferenceProfileMode, Screen,
};
use super::preferences::{DensityMode, HintVerbosity, StartScreen};
use super::theme::{AccessibilityProfile, PaletteEntry, SpacingScale, Theme, ThemePalette};
use super::widgets::{
    colored_sparkline, extract_time, gauge, human_bytes, human_duration, human_freed, human_rate,
    key_hint, mini_bar_chart, progress_indicator, section_header, segmented_gauge, separator_line,
    sparkline, status_badge, styled_badge, styled_status_strip, trend_label,
};
use crate::daemon::mount_controller::unprotected_pressure;
use crate::daemon::self_monitor::DaemonState;
use crate::platform::quota::{TmpfsQuotaMount, TmpfsQuotaStatus, UserQuotaUsage};
use crate::tui::telemetry::{DataSource, DecisionEvidence, TimelineEvent};

use ftui::core::geometry::{Rect, Sides};
use ftui::layout::{Constraint, Flex};
use ftui::text::{Line, Span, Text};
use ftui::widgets::Widget;
use ftui::widgets::block::Block;
use ftui::widgets::borders::BorderType;
use ftui::widgets::paragraph::Paragraph;
use ftui::{Frame, PackedRgba, Style};

const FRAME_HEADER_ROWS: u16 = 4;
const FRAME_FOOTER_ROWS: u16 = 1;

/// Legacy string-returning render path for test compatibility.
///
/// Production code should use `render_frame()` instead.
#[must_use]
pub fn render(model: &DashboardModel) -> String {
    render_to_string(model)
}

/// Legacy string-returning render for the headless test harness.
#[must_use]
pub fn render_to_string(model: &DashboardModel) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let accessibility = AccessibilityProfile::from_environment();
    let mut theme = Theme::for_terminal(model.terminal_size.0, accessibility);
    theme.spacing = match model.density {
        DensityMode::Compact => SpacingScale::compact(),
        DensityMode::Comfortable => SpacingScale::comfortable(),
    };

    // Always-on header: mode indicator, active screen, overlay status.
    let mode = if model.degraded { "DEGRADED" } else { "NORMAL" };
    let label = screen_label(model.screen);
    let _ = writeln!(
        out,
        "SBH Dashboard ({mode})  [{label}]  tick={}  size={}x{}",
        model.tick, model.terminal_size.0, model.terminal_size.1
    );
    if let Some(replay) = &model.replay {
        let _ = writeln!(out, "{}", replay.badge());
    }
    let _ = writeln!(
        out,
        "theme={} spacing={}",
        color_mode_label(&theme),
        spacing_mode_label(&theme),
    );
    let _ = writeln!(
        out,
        "prefs mode={} start={} density={} hints={}",
        preference_profile_mode_label(model.preference_profile_mode),
        start_screen_label(model.preferred_start_screen),
        model.density,
        model.hint_verbosity,
    );

    if is_terminal_too_small(model.terminal_size.0, model.terminal_size.1) {
        let _ = writeln!(
            out,
            "terminal-too-small: need >= {}x{}, got {}x{}",
            MIN_USABLE_COLS, MIN_USABLE_ROWS, model.terminal_size.0, model.terminal_size.1
        );
        return out;
    }

    // Breadcrumb navigation trail.
    if !model.screen_history.is_empty() {
        let max_crumbs = 5;
        let history = &model.screen_history;
        let start = if history.len() > max_crumbs {
            history.len() - max_crumbs
        } else {
            0
        };
        let mut crumb = String::from("nav:");
        for s in &history[start..] {
            let _ = write!(crumb, " {} >", screen_label(*s));
        }
        let _ = write!(crumb, " {}", screen_label(model.screen));
        let _ = writeln!(out, "{crumb}");
    }

    // Overlay rendering.
    if let Some(ref overlay) = model.active_overlay {
        match overlay {
            super::model::Overlay::CommandPalette => {
                render_command_palette(model, &mut out);
            }
            other => {
                let _ = writeln!(out, "[overlay: {other:?}]");
            }
        }
    }

    // Screen-specific content.
    match model.screen {
        Screen::Overview => render_overview(model, &theme, &mut out),
        Screen::Timeline => render_timeline(model, &theme, &mut out),
        Screen::Explainability => render_explainability(model, &theme, &mut out),
        Screen::Candidates => render_candidates(model, &theme, &mut out),
        Screen::LogSearch => render_log_search(model, &theme, &mut out),
        Screen::Diagnostics => render_diagnostics(model, &theme, &mut out),
        Screen::Ballast => render_ballast(model, &theme, &mut out),
    }

    // Notification toasts (O4).
    for notif in &model.notifications {
        let badge = notification_badge(&theme.palette, theme.accessibility, notif.level);
        let _ = writeln!(out, "[toast#{}] {} {}", notif.id, badge, notif.message);
    }

    out
}

// ══════════════════════════════════════════════════════════════════════════════
// Frame-based widget rendering (production path)
// ══════════════════════════════════════════════════════════════════════════════

/// Render the dashboard into a Frame using proper ftui widgets.
///
/// This is the production rendering path that produces colored, bordered,
/// Flex-layout output through the ftui widget system.
pub fn render_frame(model: &DashboardModel, frame: &mut Frame) {
    let area = Rect::new(0, 0, model.terminal_size.0, model.terminal_size.1);
    let accessibility = AccessibilityProfile::from_environment();
    let mut theme = Theme::for_terminal(model.terminal_size.0, accessibility);
    theme.spacing = match model.density {
        DensityMode::Compact => SpacingScale::compact(),
        DensityMode::Comfortable => SpacingScale::comfortable(),
    };

    // Fill background.
    let bg_color = theme.palette.surface_bg();
    for y in area.y..area.y + area.height {
        for x in area.x..area.x + area.width {
            if let Some(cell) = frame.buffer.get_mut(x, y) {
                cell.bg = bg_color;
            }
        }
    }

    if is_terminal_too_small(model.terminal_size.0, model.terminal_size.1) {
        frame_render_too_small(model, &theme, area, frame);
        return;
    }

    // Split: header (persistent nav + status) | body | footer | notifications.
    let notif_rows = u16::try_from(model.notifications.len().min(3)).unwrap_or(3);
    let chunks = Flex::vertical()
        .constraints([
            Constraint::Fixed(FRAME_HEADER_ROWS),
            Constraint::Fill,
            Constraint::Fixed(FRAME_FOOTER_ROWS),
            Constraint::Fixed(notif_rows),
        ])
        .split(area);

    let header_area = chunks[0];
    let body_area = chunks[1];
    let footer_area = chunks[2];
    let notif_area = chunks[3];

    // ── Header ──
    frame_render_header(model, &theme, header_area, frame);

    // ── Body (screen-specific content) ──
    frame_render_screen(model, &theme, body_area, frame);
    if let Some(overlay) = model.active_overlay {
        frame_render_overlay(model, overlay, &theme, body_area, frame);
    }

    // ── Footer keybindings ──
    frame_render_footer(model, &theme, footer_area, frame);

    // ── Notification toasts ──
    frame_render_notifications(model, &theme, notif_area, frame);
}

fn frame_render_too_small(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .title("SBH Dashboard")
        .border_style(Style::default().fg(theme.palette.warning_color()))
        .style(Style::default().bg(theme.palette.panel_bg()));
    let inner = block.inner(area);
    block.render(area, frame);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    let msg = format!(
        "Terminal too small for dashboard layout.\nNeed >= {}x{}, got {}x{}.\nResize terminal to continue.",
        MIN_USABLE_COLS, MIN_USABLE_ROWS, model.terminal_size.0, model.terminal_size.1
    );
    Paragraph::new(msg)
        .style(Style::default().fg(theme.palette.warning_color()))
        .render(inner, frame);
}

fn frame_render_header(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    // Paint header background.
    for y in area.y..area.y.saturating_add(area.height) {
        for x in area.x..area.x.saturating_add(area.width) {
            if let Some(cell) = frame.buffer.get_mut(x, y) {
                cell.bg = theme.palette.panel_bg();
            }
        }
    }

    if area.height == 0 || area.width == 0 {
        return;
    }

    let mut lines = Vec::new();

    // ── Row 1: Title + mode pill + policy pill ──
    let mode_str = if model.degraded { "DEGRADED" } else { "NORMAL" };
    let mode_color = if model.degraded {
        theme.palette.warning_color()
    } else {
        theme.palette.success_color()
    };

    let mut title_spans = vec![
        Span::styled(
            " SBH Dashboard ",
            Style::default().fg(theme.palette.accent_color()).bold(),
        ),
        Span::styled(
            format!(" {mode_str} "),
            Style::default()
                .fg(PackedRgba::rgb(20, 20, 30))
                .bg(mode_color)
                .bold(),
        ),
    ];
    if let Some(replay) = &model.replay {
        title_spans.push(Span::raw(" "));
        title_spans.push(Span::styled(
            format!(" {} ", replay.badge()),
            Style::default()
                .fg(PackedRgba::rgb(20, 20, 30))
                .bg(theme.palette.accent_color())
                .bold(),
        ));
    }
    if let Some(ref state) = model.daemon_state
        && !state.policy_mode.is_empty()
    {
        let policy_color = policy_mode_color(&state.policy_mode, &theme.palette);
        title_spans.push(Span::raw(" "));
        title_spans.push(Span::styled(
            format!(" {} ", state.policy_mode.to_ascii_uppercase()),
            Style::default()
                .fg(PackedRgba::rgb(20, 20, 30))
                .bg(policy_color)
                .bold(),
        ));
    }
    lines.push(Line::from_spans(title_spans));

    // ── Row 1.5: Subtle separator between title and tabs ──
    lines.push(separator_line(
        usize::from(area.width),
        theme.palette.border_color(),
    ));

    // ── Row 2: Tab strip with per-screen accent on active tab ──
    let screens = [
        Screen::Overview,
        Screen::Timeline,
        Screen::Explainability,
        Screen::Candidates,
        Screen::Ballast,
        Screen::LogSearch,
        Screen::Diagnostics,
    ];
    let mut nav_spans = Vec::new();
    nav_spans.push(Span::raw(" "));
    for (idx, screen) in screens.iter().enumerate() {
        let active = *screen == model.screen;
        let tab_accent = theme.palette.tab_active_bg(screen.number());
        if active {
            // Active tab: key portion dim on accent bg, name bold on accent bg.
            nav_spans.push(Span::styled(
                format!(" {}:", screen.number()),
                Style::default()
                    .fg(PackedRgba::rgb(20, 20, 30))
                    .bg(tab_accent),
            ));
            nav_spans.push(Span::styled(
                format!("{} ", screen_tab_label(*screen)),
                Style::default()
                    .fg(PackedRgba::rgb(20, 20, 30))
                    .bg(tab_accent)
                    .bold(),
            ));
        } else {
            // Inactive tab: key portion in muted, name in secondary.
            nav_spans.push(Span::styled(
                format!(" {}:", screen.number()),
                Style::default().fg(theme.palette.muted_color()),
            ));
            nav_spans.push(Span::styled(
                format!("{} ", screen_tab_label(*screen)),
                Style::default().fg(theme.palette.text_secondary()),
            ));
        }
        // Dim separator between inactive tabs (skip before/after active).
        if idx + 1 < screens.len() {
            let next_active = screens[idx + 1] == model.screen;
            if !active && !next_active {
                nav_spans.push(Span::styled(
                    "\u{2502}",
                    Style::default().fg(theme.palette.border_color()),
                ));
            } else {
                nav_spans.push(Span::raw(" "));
            }
        }
    }
    lines.push(Line::from_spans(nav_spans));

    // ── Row 3: Breadcrumb trail (only when history exists) ──
    if model.screen_history.is_empty() {
        // Thin separator line when no breadcrumbs.
        lines.push(separator_line(
            usize::from(area.width),
            theme.palette.border_color(),
        ));
    } else {
        let max_crumbs = 6;
        let history = &model.screen_history;
        let start = history.len().saturating_sub(max_crumbs);
        let mut crumb_spans: Vec<Span> = vec![Span::styled(
            " \u{25B8} ",
            Style::default().fg(theme.palette.muted_color()),
        )];
        for s in &history[start..] {
            crumb_spans.push(Span::styled(
                screen_tab_label(*s),
                Style::default().fg(theme.palette.text_secondary()),
            ));
            crumb_spans.push(Span::styled(
                " \u{203A} ",
                Style::default().fg(theme.palette.muted_color()),
            ));
        }
        crumb_spans.push(Span::styled(
            screen_tab_label(model.screen),
            Style::default().fg(theme.palette.accent_color()).bold(),
        ));
        lines.push(Line::from_spans(crumb_spans));
    }

    let visible_lines = usize::from(area.height);
    let inner = Rect::new(area.x, area.y, area.width, area.height);
    Paragraph::new(Text::from_lines(lines.into_iter().take(visible_lines)))
        .style(Style::default().fg(theme.palette.text_primary()))
        .render(inner, frame);
}

fn screen_tab_label(screen: Screen) -> &'static str {
    match screen {
        Screen::Overview => "Overview",
        Screen::Timeline => "Timeline",
        Screen::Explainability => "Explain",
        Screen::Candidates => "Candidates",
        Screen::Ballast => "Ballast",
        Screen::LogSearch => "Logs",
        Screen::Diagnostics => "Diagnostics",
    }
}

fn frame_render_screen(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    match model.screen {
        Screen::Overview => frame_render_overview(model, theme, area, frame),
        Screen::Timeline => frame_render_timeline(model, theme, area, frame),
        Screen::Explainability => frame_render_explainability(model, theme, area, frame),
        Screen::Candidates => frame_render_candidates(model, theme, area, frame),
        Screen::Ballast => frame_render_ballast(model, theme, area, frame),
        Screen::LogSearch => frame_render_log_search(model, theme, area, frame),
        Screen::Diagnostics => frame_render_diagnostics(model, theme, area, frame),
    }
}

fn frame_render_overview(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let layout = build_overview_layout(area.width, area.height);
    for placement in layout.placements.iter().filter(|p| p.visible) {
        let pane_area = rect_in_body(area, placement.rect);
        if pane_area.width < 2 || pane_area.height < 2 {
            continue;
        }
        frame_render_overview_card(model, theme, placement.pane, pane_area, frame);
    }
}

fn rect_in_body(body: Rect, pane: crate::tui::layout::PaneRect) -> Rect {
    let x = body.x.saturating_add(pane.col);
    let y = body.y.saturating_add(pane.row);
    let body_right = body.x.saturating_add(body.width);
    let body_bottom = body.y.saturating_add(body.height);
    if x >= body_right || y >= body_bottom {
        return Rect::new(body.x, body.y, 0, 0);
    }
    let max_w = body_right.saturating_sub(x);
    let max_h = body_bottom.saturating_sub(y);
    Rect::new(x, y, pane.width.min(max_w), pane.height.min(max_h))
}

fn frame_render_overview_card(
    model: &DashboardModel,
    theme: &Theme,
    pane: OverviewPane,
    area: Rect,
    frame: &mut Frame,
) {
    let border_color = if model.overview_focus_pane == pane {
        theme.palette.accent_color()
    } else if model.overview_hover_pane == Some(pane) {
        theme.palette.warning_color()
    } else {
        theme.palette.border_color()
    };

    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .title(overview_pane_title(pane))
        // Compact overview cards are three rows high. Borders leave one
        // content row; the block's default vertical padding would erase it.
        .padding(Sides::horizontal(1))
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme.palette.panel_bg()));
    let inner = block.inner(area);
    block.render(area, frame);

    if inner.height == 0 || inner.width == 0 {
        return;
    }
    let show_target_hint = (model.overview_focus_pane == pane
        || model.overview_hover_pane == Some(pane))
        && model.hint_verbosity != HintVerbosity::Off;
    let content = overview_pane_styled(model, theme, pane, inner.width, show_target_hint);
    Paragraph::new(content)
        .style(Style::default().fg(theme.palette.text_secondary()))
        .render(inner, frame);
}

fn overview_pane_title(pane: OverviewPane) -> &'static str {
    match pane {
        OverviewPane::PressureSummary => "Pressure Matrix",
        OverviewPane::ForecastHorizon => "Forecast Horizon",
        OverviewPane::ActionLane => "Action Rail",
        OverviewPane::EwmaTrend => "Trend Lattice",
        OverviewPane::DecisionPulse => "Decision Pulse",
        OverviewPane::CandidateHotlist => "Candidate Hotlist",
        OverviewPane::BallastQuick => "Ballast Fleet",
        OverviewPane::SpecialLocations => "Special Locations",
        OverviewPane::ExtendedCounters => "Runtime Counters",
    }
}

#[allow(dead_code)]
fn overview_pane_text(
    model: &DashboardModel,
    theme: &Theme,
    pane: OverviewPane,
    pane_width: u16,
    show_target_hint: bool,
) -> String {
    let base = match pane {
        OverviewPane::PressureSummary => render_pressure_summary(model, theme, pane_width),
        OverviewPane::ForecastHorizon => render_forecast_horizon(model, theme),
        OverviewPane::ActionLane => render_action_lane(model),
        OverviewPane::EwmaTrend => render_ewma_trend(model),
        OverviewPane::DecisionPulse => render_decision_pulse(model, theme),
        OverviewPane::CandidateHotlist => render_candidate_hotlist(model, theme, pane_width),
        OverviewPane::BallastQuick => render_ballast_quick(model, theme),
        OverviewPane::SpecialLocations => render_special_locations(model, theme),
        OverviewPane::ExtendedCounters => render_extended_counters(model),
    };
    if show_target_hint {
        format!(
            "{base}\n  -> Enter/Space/click opens {}",
            overview_pane_target_label(pane)
        )
    } else {
        base
    }
}

/// Styled version of overview pane content, returning `Text` with colored spans.
fn overview_pane_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    pane: OverviewPane,
    pane_width: u16,
    show_target_hint: bool,
) -> Text<'a> {
    let mut lines = match pane {
        OverviewPane::PressureSummary => styled_pressure_summary(model, theme, pane_width),
        OverviewPane::ForecastHorizon => styled_forecast_horizon(model, theme),
        OverviewPane::EwmaTrend => styled_ewma_trend(model, theme),
        OverviewPane::DecisionPulse => styled_decision_pulse(model, theme),
        OverviewPane::CandidateHotlist => styled_candidate_hotlist(model, theme, pane_width),
        OverviewPane::BallastQuick => styled_ballast_quick(model, theme),
        OverviewPane::ActionLane => styled_action_lane(model, theme),
        OverviewPane::SpecialLocations => styled_special_locations(model, theme),
        OverviewPane::ExtendedCounters => styled_extended_counters(model, theme),
    };
    if show_target_hint {
        lines.push(Line::from_spans([
            Span::styled(
                "  \u{2192} ",
                Style::default().fg(theme.palette.muted_color()),
            ),
            Span::styled(
                format!("Enter/Space opens {}", overview_pane_target_label(pane)),
                Style::default().fg(theme.palette.text_secondary()),
            ),
        ]));
    }
    Text::from_lines(lines)
}

#[allow(clippy::option_if_let_else)]
fn styled_pressure_summary<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    pane_width: u16,
) -> Vec<Line<'a>> {
    styled_pressure_summary_at(model, theme, pane_width, chrono::Utc::now())
}

#[allow(clippy::option_if_let_else)]
fn styled_pressure_summary_at<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    pane_width: u16,
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<Line<'a>> {
    if let Some(ref state) = model.daemon_state {
        let mut lines = Vec::new();
        let level_color = theme.palette.pressure_color(&state.pressure.overall);
        let resources = independent_pressure_presentations(model, now);

        // Explain the strongest independent resource first: compact panes may
        // have only one visible row, and free bytes do not prove that new
        // files or a user's allocations can succeed.
        let mut header = Vec::new();
        for resource in &resources {
            header.push(styled_badge(
                &resource.label,
                theme.palette.pressure_color(resource.level),
            ));
            header.push(Span::raw(" "));
        }
        header.extend([
            Span::styled(
                "pressure ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(&state.pressure.overall.to_ascii_uppercase(), level_color),
        ]);
        if !state.policy_mode.is_empty() {
            let policy_color = policy_mode_color(&state.policy_mode, &theme.palette);
            header.push(Span::raw(" "));
            header.push(styled_badge(
                &state.policy_mode.to_ascii_uppercase(),
                policy_color,
            ));
        }
        if state.pressure.overall != "green" {
            header.push(Span::raw(" "));
            header.push(progress_indicator(model.tick, level_color));
        }
        lines.push(Line::from_spans(header));
        for resource in resources {
            let color = theme.palette.pressure_color(resource.level);
            lines.extend(resource.details.into_iter().map(|detail| {
                Line::from_spans([Span::styled(detail, Style::default().fg(color))])
            }));
        }

        // Mount rows with segmented gauges.
        let gauge_w = gauge_width_for(pane_width).max(8);
        for mount in &state.pressure.mounts {
            let used_pct = 100.0 - mount.free_pct;
            let mount_path = truncate_path(&mount.path, 16);
            let mut row = vec![Span::styled(
                format!("  {mount_path:<16} "),
                Style::default().fg(theme.palette.text_secondary()),
            )];
            row.extend(segmented_gauge(used_pct, gauge_w, &theme.palette));

            let rate_str = mount.rate_bps.map_or_else(String::new, |r| {
                let s = human_rate(r);
                if r > 0.0 {
                    format!(" {s} \u{26a0}")
                } else {
                    format!(" {s}")
                }
            });
            if !rate_str.is_empty() {
                let rate_color = if mount.rate_bps.is_some_and(|r| r > 0.0) {
                    theme.palette.warning_color()
                } else {
                    theme.palette.text_secondary()
                };
                row.push(Span::styled(rate_str, Style::default().fg(rate_color)));
            }
            // Pressure the daemon can do nothing about is the loudest thing
            // on the screen.
            if mount_is_unprotected(state, &mount.path) {
                row.push(Span::raw(" "));
                row.push(styled_badge("UNPROTECTED", theme.palette.danger_color()));
            }
            lines.push(Line::from_spans(row));
        }
        lines
    } else {
        let plain = render_pressure_summary_at(model, theme, pane_width, now);
        plain.lines().map(|l| Line::from(l.to_string())).collect()
    }
}

struct ResourcePressurePresentation {
    label: String,
    level: &'static str,
    details: Vec<String>,
}

fn pressure_level_rank(level: &str) -> u8 {
    match level {
        "critical" => 4,
        "red" => 3,
        "orange" => 2,
        "yellow" => 1,
        _ => 0,
    }
}

fn independent_pressure_presentations(
    model: &DashboardModel,
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<ResourcePressurePresentation> {
    let mut resources: Vec<_> = [
        quota_presentation(model, now),
        inode_presentation(model, now),
    ]
    .into_iter()
    .flatten()
    .collect();
    resources.sort_by_key(|resource| std::cmp::Reverse(pressure_level_rank(resource.level)));
    resources
}

/// Finite inode counters share the physical snapshot's lifetime, unlike the
/// independent quota worker. Never refresh them by rendering, by a quota-only
/// state write, or by replaying an old controller without its mount reading.
fn inode_presentation(
    model: &DashboardModel,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<ResourcePressurePresentation> {
    use crate::daemon::self_monitor::DAEMON_STATE_STALE_THRESHOLD_SECS;
    use crate::platform::pal::InodeStats;

    let state = model.daemon_state.as_ref()?;
    // Older daemons, disabled monitoring and non-finite filesystems have no
    // inode evidence. Absence must not create a healthy badge or a new alarm.
    if state
        .mount_controllers
        .iter()
        .all(|record| record.inode_pressure.is_none())
    {
        return None;
    }
    let sampled_at = chrono::DateTime::parse_from_rfc3339(&state.last_updated).ok();
    let observation_time = if model.replay.is_some() {
        sampled_at.map_or(chrono::DateTime::<chrono::Utc>::MAX_UTC, |time| {
            time.with_timezone(&chrono::Utc)
        })
    } else {
        now
    };
    let fresh = sampled_at
        .and_then(|time| observation_time.signed_duration_since(time).to_std().ok())
        .is_some_and(|age| age < std::time::Duration::from_secs(DAEMON_STATE_STALE_THRESHOLD_SECS));
    if !fresh || model.degraded || state.stopped_at.is_some() {
        return Some(ResourcePressurePresentation {
            label: "INODES STALE".into(),
            level: "yellow",
            details: vec!["  inode counters are historical; current pressure unknown".into()],
        });
    }

    let mut rows = Vec::new();
    let mut unknown = state
        .pressure
        .mounts
        .iter()
        .filter(|mount| {
            !state
                .mount_controllers
                .iter()
                .any(|record| record.mount == mount.path)
        })
        .count();
    for record in &state.mount_controllers {
        let observed = state
            .pressure
            .mounts
            .iter()
            .any(|mount| mount.path == record.mount)
            && !state
                .pressure_observation_gaps
                .iter()
                .any(|gap| gap.mount == record.mount);
        // A current filesystem observation may legitimately have no finite inode counters.
        if observed && record.inode_pressure.is_none() {
            continue;
        }
        let evidence = record.inode_pressure.as_ref().filter(|evidence| {
            observed
                && matches!(
                    evidence.level.as_str(),
                    "green" | "yellow" | "orange" | "red" | "critical"
                )
                && evidence.target_available <= evidence.total
        });
        let valid = evidence.and_then(|evidence| {
            InodeStats::new(evidence.total, evidence.free, evidence.available)
                .and_then(|stats| stats.available_pct())
                .map(|free_pct| (record, evidence, free_pct))
        });
        if let Some(row) = valid {
            rows.push(row);
        } else {
            unknown += 1;
        }
    }
    rows.sort_by_key(|(record, evidence, _)| {
        (
            std::cmp::Reverse(pressure_level_rank(&evidence.level)),
            record.mount.as_str(),
        )
    });
    let level = rows
        .first()
        .map_or("yellow", |(_, evidence, _)| match evidence.level.as_str() {
            "critical" => "critical",
            "red" => "red",
            "orange" => "orange",
            "yellow" => "yellow",
            _ if unknown > 0 => "yellow",
            _ => "green",
        });
    let label = if rows.is_empty() {
        "INODES UNKNOWN".into()
    } else if unknown > 0
        && rows
            .iter()
            .all(|(_, evidence, _)| evidence.level == "green")
    {
        "INODES PARTIAL".into()
    } else {
        format!(
            "INODES {}{}",
            level.to_ascii_uppercase(),
            if unknown > 0 { " PARTIAL" } else { "" },
        )
    };
    let mut details: Vec<_> = rows
        .iter()
        .take(3)
        .map(|(record, evidence, free_pct)| {
            let mount = record.mount.escape_debug().to_string();
            format!(
                "  inodes {} available={}/{} ({free_pct:.1}% free) [{}]",
                truncate_path(&mount, 20),
                evidence.available,
                evidence.total,
                evidence.level.to_ascii_uppercase(),
            )
        })
        .collect();
    let omitted = rows.len().saturating_sub(details.len());
    if omitted > 0 {
        details.push(format!(
            "  inodes: {omitted} more observed filesystems; inspect sbh status --json"
        ));
    }
    if unknown > 0 {
        details.push(format!(
            "  inodes: {unknown} filesystem(s) unavailable, unreported or invalid"
        ));
    }
    Some(ResourcePressurePresentation {
        label,
        level,
        details,
    })
}

/// Quota evidence has its own clock. In particular, degraded physical state
/// does not hide a fresh quota result delivered during a long monitor sleep.
fn quota_presentation(
    model: &DashboardModel,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<ResourcePressurePresentation> {
    let quota = model
        .tmpfs_quotas
        .as_ref()
        .or_else(|| model.daemon_state.as_ref().map(|state| &state.tmpfs_quotas))?;
    let now = if model.replay.is_some() {
        model
            .daemon_state
            .as_ref()
            .and_then(|state| chrono::DateTime::parse_from_rfc3339(&state.last_updated).ok())
            .map_or(chrono::DateTime::<chrono::Utc>::MAX_UTC, |time| {
                time.with_timezone(&chrono::Utc)
            })
    } else {
        now
    };
    // An older daemon has no quota observation at all. Avoid inventing a
    // healthy quota badge or an alarm for an unsupported reporting surface.
    if quota.sampled_at.is_none()
        && quota.observation_issue.is_none()
        && quota.report.mounts.is_empty()
        && quota.report.issues.is_empty()
    {
        return None;
    }
    let stopped = model.tmpfs_quotas.is_none()
        && model
            .daemon_state
            .as_ref()
            .is_some_and(|state| state.stopped_at.is_some());
    let status = if stopped {
        TmpfsQuotaStatus::Stale
    } else {
        quota.effective_status_at(now)
    };
    let report = if stopped {
        None
    } else {
        quota.fresh_report_at(now)
    };
    let mut level = "green";
    let mut pressured = 0_usize;
    let mut has_finite_limit = false;
    if let Some(report) = report {
        for user in report.mounts.iter().flat_map(|mount| &mount.users) {
            has_finite_limit |= user.block_limit_bytes().is_some() || user.inode_limit().is_some();
            match user.level() {
                "critical" => {
                    level = "critical";
                    pressured += 1;
                }
                "red" => {
                    if level != "critical" {
                        level = "red";
                    }
                    pressured += 1;
                }
                _ => {}
            }
        }
    }
    if status == TmpfsQuotaStatus::Known && !has_finite_limit {
        return None;
    }
    let label = match status {
        TmpfsQuotaStatus::Known => format!("QUOTA {}", level.to_ascii_uppercase()),
        TmpfsQuotaStatus::Partial if pressured > 0 => {
            format!("QUOTA {} PARTIAL", level.to_ascii_uppercase())
        }
        TmpfsQuotaStatus::Partial => "QUOTA PARTIAL".into(),
        TmpfsQuotaStatus::Pending => "QUOTA PENDING".into(),
        TmpfsQuotaStatus::Unavailable => "QUOTA UNKNOWN".into(),
        TmpfsQuotaStatus::Stale => "QUOTA STALE".into(),
    };
    if status != TmpfsQuotaStatus::Known && pressured == 0 {
        level = "yellow";
    }
    let mut details = Vec::new();
    if let Some(report) = report {
        // Show the worst users first without sorting or cloning the potentially
        // large report. Bound the rendered rows, not the underlying evidence.
        for severity in ["critical", "red"] {
            for mount in &report.mounts {
                for user in &mount.users {
                    if details.len() < 3 && user.level() == severity {
                        details.push(quota_usage_line(mount, user));
                    }
                }
            }
        }
    }
    let omitted = pressured.saturating_sub(details.len());
    if omitted > 0 {
        details.push(format!(
            "  quota: {omitted} more pressured users; inspect sbh status --json"
        ));
    }
    if status != TmpfsQuotaStatus::Known {
        let issue = quota
            .observation_issue
            .as_deref()
            .or_else(|| quota.report.issues.first().map(String::as_str))
            .or_else(|| {
                quota
                    .report
                    .mounts
                    .iter()
                    .find_map(|mount| mount.issues.first().map(String::as_str))
            })
            .unwrap_or(match status {
                TmpfsQuotaStatus::Pending => "waiting for quota observation",
                TmpfsQuotaStatus::Stale => {
                    "quota counters are historical; current pressure unknown"
                }
                TmpfsQuotaStatus::Partial => "some mounts or users could not be observed",
                _ => "quota observation unavailable",
            });
        let escaped = issue.escape_debug().to_string();
        details.push(format!("  quota: {}", truncate_path(&escaped, 96)));
    }
    Some(ResourcePressurePresentation {
        label,
        level,
        details,
    })
}

fn quota_usage_line(mount: &TmpfsQuotaMount, user: &UserQuotaUsage) -> String {
    use std::fmt::Write as _;

    let mount_name = mount
        .mount_point
        .to_string_lossy()
        .escape_debug()
        .to_string();
    let user_name = user.user.escape_debug().to_string();
    let mut row = format!(
        "  quota {} uid={} ({})",
        truncate_path(&mount_name, 20),
        user.uid,
        truncate_path(&user_name, 12),
    );
    if let Some(limit) = user.block_limit_bytes() {
        let _ = write!(
            row,
            " bytes={}/{}",
            human_bytes(user.used_bytes),
            human_bytes(limit)
        );
    }
    if let Some(limit) = user.inode_limit() {
        let _ = write!(row, " inodes={}/{limit}", user.used_inodes);
    }
    row
}

/// Whether the daemon reports `mount` as pressured with nothing to reclaim.
fn mount_is_unprotected(state: &DaemonState, mount: &str) -> bool {
    state
        .mount_controllers
        .iter()
        .any(|record| record.mount == mount && unprotected_pressure(record))
}

/// Present this mount's published time to Red. Free percentages and rates
/// alone cannot establish a horizon without the actual filesystem capacity.
fn mount_red_horizon(model: &DashboardModel, mount: &str) -> String {
    if model.degraded {
        return "red runway unknown (stale state)".into();
    }
    let Some(state) = &model.daemon_state else {
        return "red runway unknown (no daemon state)".into();
    };
    if state.stopped_at.is_some() {
        return "red runway unknown (daemon stopped)".into();
    }
    let Some(rate) = state.rates.get(mount) else {
        return "red runway unknown (no forecast)".to_string();
    };
    let valid_seconds = |seconds: &f64| seconds.is_finite() && *seconds >= 0.0;
    let forecast = rate.forecast.as_ref();
    let point = forecast
        .and_then(|forecast| forecast.tte_point_s)
        .or(rate.seconds_to_red)
        .filter(valid_seconds);
    let lower = forecast
        .and_then(|forecast| forecast.tte_lo_s)
        .filter(valid_seconds);
    // A reached boundary is an observation, independent of whether the
    // current fill trend can support a prediction of a future crossing.
    if point == Some(0.0) {
        return "red in 0s".into();
    }
    let projection_rate = rate
        .forecast_rate_bytes_per_sec
        .unwrap_or(rate.bytes_per_sec);
    if !rate.bytes_per_sec.is_finite()
        || !projection_rate.is_finite()
        || !rate.confidence.is_finite()
        || !(0.0..=1.0).contains(&rate.confidence)
    {
        return "red runway unknown (invalid forecast)".into();
    }
    if rate.confidence == 0.0 {
        return "red runway unknown (warming)".into();
    }
    if projection_rate <= 0.0 {
        return "not filling".into();
    }
    match (lower, point) {
        (Some(lower), Some(point))
            if crate::monitor::conformal::runway_is_unknown(point, lower) =>
        {
            format!("red runway unknown (point {})", eta_label(point))
        }
        (Some(lower), Some(point)) if lower < point => {
            format!("red in >={} (point {})", eta_label(lower), eta_label(point))
        }
        (_, Some(point)) => format!("red in {}", eta_label(point)),
        _ => "red runway unknown (no forecast)".to_string(),
    }
}

fn styled_forecast_horizon<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    if let Some(ref state) = model.daemon_state {
        let worst = state
            .pressure
            .mounts
            .iter()
            .min_by(|a, b| a.free_pct.total_cmp(&b.free_pct));
        if let Some(worst) = worst {
            let level_color = theme.palette.pressure_color(&worst.level);
            let horizon = mount_red_horizon(model, &worst.path);
            let urgency_color = if worst.free_pct < 10.0 {
                theme.palette.danger_color()
            } else if worst.free_pct < 25.0 {
                theme.palette.warning_color()
            } else {
                theme.palette.success_color()
            };

            return vec![
                Line::from_spans([
                    Span::styled(
                        "forecast ",
                        Style::default().fg(theme.palette.text_secondary()),
                    ),
                    styled_badge(&worst.level.to_ascii_uppercase(), level_color),
                    // Compact cards have one inner row. Keep the actionable
                    // horizon on that row instead of clipping it below detail.
                    Span::styled(
                        format!("  {horizon}"),
                        Style::default().fg(urgency_color).bold(),
                    ),
                ]),
                Line::from_spans([
                    Span::styled(
                        "  worst=",
                        Style::default().fg(theme.palette.text_secondary()),
                    ),
                    Span::styled(
                        &*worst.path,
                        Style::default().fg(theme.palette.text_primary()),
                    ),
                ]),
                Line::from(Span::styled(
                    format!("  free={:.1}%", worst.free_pct),
                    Style::default().fg(urgency_color),
                )),
            ];
        }
    }
    vec![Line::from(Span::styled(
        "forecast awaiting daemon trend inputs",
        Style::default().fg(theme.palette.muted_color()),
    ))]
}

fn styled_ewma_trend<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    if model.rate_histories.is_empty() {
        return vec![Line::from(Span::styled(
            "ewma no rate data",
            Style::default().fg(theme.palette.muted_color()),
        ))];
    }

    let mut sorted: Vec<_> = model.rate_histories.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let mut lines = vec![Line::from(Span::styled(
        format!("ewma {} mounts", sorted.len()),
        Style::default().fg(theme.palette.text_secondary()),
    ))];

    for (path, history) in &sorted {
        let normalized = history.normalized();
        let latest = history.latest().unwrap_or(0.0);
        let rate_str = human_rate(latest);
        let trend = trend_label(latest);

        let mut row: Vec<Span> = vec![Span::styled(
            format!("  {path:<14} "),
            Style::default().fg(theme.palette.text_secondary()),
        )];
        // Colored sparkline instead of monochrome.
        row.extend(colored_sparkline(&normalized, &theme.palette));
        let rate_color = if latest > 1_000_000.0 {
            theme.palette.danger_color()
        } else if latest > 0.0 {
            theme.palette.warning_color()
        } else {
            theme.palette.success_color()
        };
        row.push(Span::styled(
            format!(" {rate_str} {trend}"),
            Style::default().fg(rate_color),
        ));
        if latest > 1_000_000.0 {
            row.push(Span::styled(
                " \u{26a0}",
                Style::default().fg(theme.palette.danger_color()),
            ));
        }
        lines.push(Line::from_spans(row));
    }
    lines
}

fn styled_decision_pulse<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    if model.explainability_decisions.is_empty() {
        return vec![Line::from(Span::styled(
            "decision-pulse no evidence loaded yet",
            Style::default().fg(theme.palette.muted_color()),
        ))];
    }
    let total = model.explainability_decisions.len();
    let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
    let vetoed = model
        .explainability_decisions
        .iter()
        .filter(|d| d.vetoed)
        .count();
    let avg = model
        .explainability_decisions
        .iter()
        .map(|d| d.total_score)
        .sum::<f64>()
        / f64::from(total_u32.max(1));

    let (badge_label, badge_color) = if vetoed > 0 {
        ("VETOES", theme.palette.warning_color())
    } else {
        ("CLEAR", theme.palette.success_color())
    };

    vec![
        Line::from_spans([
            Span::styled(
                "decision-pulse ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(badge_label, badge_color),
        ]),
        Line::from_spans([
            Span::styled(
                "  decisions=",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(&total.to_string(), theme.palette.accent_color()),
            Span::styled(
                "  vetoed=",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(
                &vetoed.to_string(),
                if vetoed > 0 {
                    theme.palette.warning_color()
                } else {
                    theme.palette.success_color()
                },
            ),
            Span::styled(
                format!("  avg={avg:.2}"),
                Style::default().fg(theme.palette.text_secondary()),
            ),
        ]),
    ]
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn styled_candidate_hotlist<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    pane_width: u16,
) -> Vec<Line<'a>> {
    if model.candidates_list.is_empty() {
        return vec![Line::from(Span::styled(
            "hotlist no candidate ranking loaded yet",
            Style::default().fg(theme.palette.muted_color()),
        ))];
    }
    let pane_w = usize::from(pane_width);
    let path_w = pane_w.saturating_sub(36).clamp(12, 46);
    let mut lines = vec![Line::from(Span::styled(
        format!("hotlist total={}", model.candidates_list.len()),
        Style::default().fg(theme.palette.text_secondary()),
    ))];

    for (idx, candidate) in model.candidates_list.iter().take(5).enumerate() {
        let (badge_label, badge_color) = if candidate.total_score >= 0.8 {
            ("HOT", theme.palette.critical_color())
        } else if candidate.total_score >= 0.6 {
            ("WARM", theme.palette.warning_color())
        } else {
            ("MILD", theme.palette.accent_color())
        };
        let cursor_char = if idx == model.candidates_selected {
            "\u{25B8}"
        } else {
            " "
        };
        let cursor_color = if idx == model.candidates_selected {
            theme.palette.accent_color()
        } else {
            theme.palette.muted_color()
        };
        let score_color = theme.palette.gauge_gradient(candidate.total_score);
        let mut row = vec![
            Span::styled(
                format!("{cursor_char} {:>2}.", idx + 1),
                Style::default().fg(cursor_color),
            ),
            Span::raw(" "),
            mini_bar_chart(candidate.total_score, score_color),
            Span::styled(
                format!(" {:.2}", candidate.total_score),
                Style::default().fg(score_color),
            ),
            Span::raw(" "),
            styled_badge(badge_label, badge_color),
            Span::styled(
                format!(" {:>8} ", human_bytes(candidate.size_bytes)),
                Style::default().fg(theme.palette.text_secondary()),
            ),
            Span::styled(
                truncate_path(&candidate.path, path_w),
                Style::default().fg(theme.palette.text_primary()),
            ),
        ];
        if candidate.vetoed {
            row.push(Span::styled(
                " VETO",
                Style::default().fg(theme.palette.danger_color()).bold(),
            ));
        }
        lines.push(Line::from_spans(row));
    }
    lines
}

#[allow(clippy::option_if_let_else)]
fn styled_ballast_quick<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    if let Some(ref state) = model.daemon_state {
        let summary = model.ballast_summary();
        let badge_label = summary.status_level();
        let badge_color = ballast_status_color(badge_label, &theme.palette);
        // Compact overview cards may have only one content row. Keep the
        // observed count beside the condition so it cannot be clipped away.
        let mut lines = vec![Line::from_spans([
            Span::styled(
                "ballast ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(badge_label, badge_color),
            Span::styled(
                format!(
                    " available={} released={}",
                    summary.files_label(),
                    state.ballast.released,
                ),
                Style::default().fg(theme.palette.text_secondary()),
            ),
        ])];
        if let Some((available, total)) = summary
            .available
            .zip(summary.total)
            .filter(|(_, total)| *total > 0)
        {
            #[allow(clippy::cast_precision_loss)]
            let ratio = available as f64 / total as f64 * 100.0;
            let mut row = vec![Span::raw("  ")];
            row.extend(segmented_gauge(100.0 - ratio, 20, &theme.palette));
            lines.push(Line::from_spans(row));
        }
        lines
    } else {
        vec![Line::from_spans([
            Span::styled(
                "ballast ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge("UNKNOWN", theme.palette.muted_color()),
            Span::styled(
                " unavailable",
                Style::default().fg(theme.palette.muted_color()),
            ),
        ])]
    }
}

#[allow(clippy::option_if_let_else)]
fn styled_action_lane<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    if let Some(ref state) = model.daemon_state {
        let at_str = state.last_scan.at.as_deref().map_or("never", extract_time);
        vec![
            Line::from_spans([
                Span::styled(
                    "actions ",
                    Style::default().fg(theme.palette.text_secondary()),
                ),
                Span::styled(
                    format!(
                        "scans={} deleted={} freed={}",
                        state.counters.scans,
                        state.counters.deletions,
                        human_freed(state.counters.bytes_freed, state.counters.freed_basis)
                    ),
                    Style::default().fg(theme.palette.text_secondary()),
                ),
            ]),
            Line::from_spans([
                Span::styled(
                    "  last-scan ",
                    Style::default().fg(theme.palette.muted_color()),
                ),
                Span::styled(at_str, Style::default().fg(theme.palette.text_primary())),
                Span::styled(
                    format!(
                        "  candidates={} deleted={}",
                        state.last_scan.candidates, state.last_scan.deleted
                    ),
                    Style::default().fg(theme.palette.text_secondary()),
                ),
            ]),
        ]
    } else {
        vec![Line::from(Span::styled(
            "actions awaiting daemon connection",
            Style::default().fg(theme.palette.muted_color()),
        ))]
    }
}

fn styled_special_locations<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    if model.timeline_events.is_empty() {
        return vec![Line::from(Span::styled(
            "special-locations no timeline data yet",
            Style::default().fg(theme.palette.muted_color()),
        ))];
    }
    let mut tmp_hits = 0usize;
    let mut data_tmp_hits = 0usize;
    let mut critical = 0usize;
    for event in &model.timeline_events {
        if let Some(path) = event.path.as_deref() {
            if path.contains("/tmp") {
                tmp_hits += 1;
            }
            if path.contains("/data/tmp") {
                data_tmp_hits += 1;
            }
        }
        if event.severity == "critical" {
            critical += 1;
        }
    }
    let (badge_label, badge_color) = if critical > 0 {
        ("WATCH", theme.palette.warning_color())
    } else {
        ("STABLE", theme.palette.success_color())
    };
    vec![
        Line::from_spans([
            Span::styled(
                "special-locations ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(badge_label, badge_color),
        ]),
        Line::from_spans([Span::styled(
            format!("  /tmp={tmp_hits}  /data/tmp={data_tmp_hits}  critical={critical}"),
            Style::default().fg(theme.palette.text_secondary()),
        )]),
    ]
}

#[allow(clippy::option_if_let_else)]
fn styled_extended_counters<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    if let Some(ref state) = model.daemon_state {
        let policy = if state.policy_mode.is_empty() {
            "unknown"
        } else {
            &state.policy_mode
        };
        let mut lines = Vec::new();
        let mut row1 = vec![Span::styled(
            "runtime ",
            Style::default().fg(theme.palette.text_secondary()),
        )];
        if state.counters.dropped_log_events > 0 {
            row1.push(styled_badge("DROPPED", theme.palette.warning_color()));
            row1.push(Span::styled(
                format!("={} ", state.counters.dropped_log_events),
                Style::default().fg(theme.palette.warning_color()),
            ));
        }
        row1.push(Span::styled(
            format!(
                "scans={} del={} err={}",
                state.counters.scans, state.counters.deletions, state.counters.errors,
            ),
            Style::default().fg(theme.palette.text_secondary()),
        ));
        lines.push(Line::from_spans(row1));
        lines.push(Line::from_spans([Span::styled(
            format!(
                "  freed={} rss={} up={}",
                human_freed(state.counters.bytes_freed, state.counters.freed_basis),
                human_bytes(state.memory_rss_bytes),
                human_duration(state.uptime_seconds),
            ),
            Style::default().fg(theme.palette.muted_color()),
        )]));
        lines.push(Line::from_spans([Span::styled(
            format!(
                "  pid={} policy={policy} adapter(r/e)={}/{}",
                state.pid, model.adapter_reads, model.adapter_errors
            ),
            Style::default().fg(theme.palette.muted_color()),
        )]));
        lines
    } else {
        vec![
            Line::from(Span::styled(
                "counters unavailable",
                Style::default().fg(theme.palette.muted_color()),
            )),
            Line::from_spans([Span::styled(
                format!(
                    "  adapters(r/e)={}/{}",
                    model.adapter_reads, model.adapter_errors
                ),
                Style::default().fg(theme.palette.muted_color()),
            )]),
        ]
    }
}

fn overview_pane_target_label(pane: OverviewPane) -> &'static str {
    match pane {
        OverviewPane::ActionLane | OverviewPane::DecisionPulse => "Explainability",
        OverviewPane::CandidateHotlist => "Candidates",
        OverviewPane::BallastQuick => "Ballast",
        OverviewPane::ExtendedCounters => "Diagnostics",
        OverviewPane::PressureSummary
        | OverviewPane::ForecastHorizon
        | OverviewPane::EwmaTrend
        | OverviewPane::SpecialLocations => "Timeline",
    }
}

#[allow(dead_code)]
fn frame_render_text_pane(
    theme: &Theme,
    area: Rect,
    title: &str,
    content: String,
    emphasis: bool,
    frame: &mut Frame,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    if area.height < 3 || area.width < 6 {
        Paragraph::new(content)
            .style(Style::default().fg(theme.palette.text_primary()))
            .render(area, frame);
        return;
    }

    let border_color = if emphasis {
        theme.palette.accent_color()
    } else {
        theme.palette.border_color()
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .title(title)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme.palette.panel_bg()));
    let inner = block.inner(area);
    block.render(area, frame);
    Paragraph::new(content)
        .style(Style::default().fg(theme.palette.text_secondary()))
        .render(inner, frame);
}

fn frame_render_styled_pane(
    theme: &Theme,
    area: Rect,
    title: &str,
    content: Text,
    accent: Option<PackedRgba>,
    frame: &mut Frame,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    if area.height < 3 || area.width < 6 {
        Paragraph::new(content)
            .style(Style::default().fg(theme.palette.text_primary()))
            .render(area, frame);
        return;
    }

    let border_color = accent.unwrap_or_else(|| theme.palette.border_color());
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .title(title)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(theme.palette.panel_bg()));
    let inner = block.inner(area);
    block.render(area, frame);
    Paragraph::new(content)
        .style(Style::default().fg(theme.palette.text_secondary()))
        .render(inner, frame);
}

#[allow(dead_code)]
fn frame_render_status_strip(theme: &Theme, area: Rect, content: String, frame: &mut Frame) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    Paragraph::new(content)
        .style(
            Style::default()
                .fg(theme.palette.muted_color())
                .bg(theme.palette.panel_bg()),
        )
        .render(area, frame);
}

fn frame_render_styled_status_strip(
    theme: &Theme,
    area: Rect,
    hints: &[(&str, &str)],
    accent: PackedRgba,
    frame: &mut Frame,
) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    Paragraph::new(styled_status_strip(hints, accent))
        .style(
            Style::default()
                .fg(theme.palette.muted_color())
                .bg(theme.palette.panel_bg()),
        )
        .render(area, frame);
}

fn pane_body_rows(area: Rect) -> usize {
    usize::from(area.height.saturating_sub(2).max(1))
}

fn centered_window(selected: usize, total: usize, rows: usize) -> (usize, usize) {
    if total == 0 {
        return (0, 0);
    }
    let rows = rows.max(1).min(total);
    let start = selected
        .saturating_sub(rows / 2)
        .min(total.saturating_sub(rows));
    let end = (start + rows).min(total);
    (start, end)
}

const fn data_source_label(source: DataSource) -> &'static str {
    match source {
        DataSource::Sqlite => "SQLite",
        DataSource::Jsonl => "JSONL",
        DataSource::None => "none",
    }
}

fn frame_render_timeline(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let layout = build_timeline_layout(area.width, area.height);
    let accent = theme.palette.tab_active_bg(Screen::Timeline.number());
    for placement in layout.placements.iter().filter(|p| p.visible) {
        let pane_area = rect_in_body(area, placement.rect);
        if pane_area.width == 0 || pane_area.height == 0 {
            continue;
        }
        match placement.pane {
            TimelinePane::FilterBar => frame_render_styled_pane(
                theme,
                pane_area,
                "Filters",
                frame_timeline_filter_styled(model, theme),
                None,
                frame,
            ),
            TimelinePane::EventList => frame_render_styled_pane(
                theme,
                pane_area,
                "Events",
                frame_timeline_list_styled(model, theme, pane_body_rows(pane_area)),
                Some(accent),
                frame,
            ),
            TimelinePane::EventDetail => frame_render_styled_pane(
                theme,
                pane_area,
                "Detail",
                frame_timeline_detail_styled(model, theme),
                Some(accent),
                frame,
            ),
            TimelinePane::StatusFooter => frame_render_styled_status_strip(
                theme,
                pane_area,
                &[
                    ("j/k", "scroll"),
                    ("f", "filter"),
                    ("F", "follow"),
                    ("r", "refresh"),
                    ("Esc", "back"),
                ],
                accent,
                frame,
            ),
        }
    }
}

#[allow(dead_code)]
fn frame_timeline_filter_text(model: &DashboardModel) -> String {
    let follow = if model.timeline_follow { "on" } else { "off" };
    format!(
        "severity={}  follow={}  source={}  partial={}",
        model.timeline_filter.label(),
        follow,
        data_source_label(model.timeline_source),
        model.timeline_partial,
    )
}

fn frame_timeline_filter_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let sev_label = model.timeline_filter.label();
    let sev_color = match sev_label {
        "critical" => theme.palette.critical_color(),
        "warning+" => theme.palette.warning_color(),
        _ => theme.palette.accent_color(),
    };
    let follow_color = if model.timeline_follow {
        theme.palette.success_color()
    } else {
        theme.palette.muted_color()
    };
    let follow_label = if model.timeline_follow { "ON" } else { "OFF" };
    let mut spans = vec![
        Span::styled(
            "severity ",
            Style::default().fg(theme.palette.text_secondary()),
        ),
        styled_badge(sev_label, sev_color),
        Span::raw("  "),
        Span::styled(
            "follow ",
            Style::default().fg(theme.palette.text_secondary()),
        ),
        styled_badge(follow_label, follow_color),
        Span::raw("  "),
        Span::styled(
            "source ",
            Style::default().fg(theme.palette.text_secondary()),
        ),
        styled_badge(
            data_source_label(model.timeline_source),
            theme.palette.accent_color(),
        ),
    ];
    if model.timeline_partial {
        spans.push(Span::raw(" "));
        spans.push(styled_badge("PARTIAL", theme.palette.warning_color()));
    }
    Text::from_lines(vec![Line::from_spans(spans)])
}

#[allow(dead_code)]
fn frame_timeline_list_text(model: &DashboardModel, theme: &Theme, rows: usize) -> String {
    use std::fmt::Write as _;
    let filtered = model.timeline_filtered_events();
    let total = model.timeline_events.len();
    if filtered.is_empty() {
        return format!(
            "No events available for filter={}.\nPress f to cycle severity filters.",
            model.timeline_filter.label()
        );
    }

    let mut out = String::new();
    let (start, end) = centered_window(model.timeline_selected, filtered.len(), rows);
    let _ = writeln!(
        out,
        "events={} of {} (rows {}..{})",
        filtered.len(),
        total,
        start + 1,
        end
    );
    for (offset, event) in filtered[start..end].iter().enumerate() {
        let idx = start + offset;
        let cursor = if idx == model.timeline_selected {
            "\u{25B8}"
        } else {
            " "
        };
        render_event_row(cursor, event, theme, &mut out);
    }
    out
}

fn frame_timeline_list_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    rows: usize,
) -> Text<'a> {
    let accent = theme.palette.tab_active_bg(Screen::Timeline.number());
    let filtered = model.timeline_filtered_events();
    let total = model.timeline_events.len();
    if filtered.is_empty() {
        return Text::from_lines(vec![Line::from(Span::styled(
            format!(
                "No events available for filter={}. Press f to cycle.",
                model.timeline_filter.label()
            ),
            Style::default().fg(theme.palette.muted_color()),
        ))]);
    }

    let mut lines = Vec::new();
    let (start, end) = centered_window(model.timeline_selected, filtered.len(), rows);
    lines.push(Line::from_spans([
        Span::styled(
            format!("events={} of {} ", filtered.len(), total),
            Style::default().fg(theme.palette.text_secondary()),
        ),
        Span::styled(
            format!("(rows {}..{})", start + 1, end),
            Style::default().fg(theme.palette.muted_color()),
        ),
    ]));
    for (offset, event) in filtered[start..end].iter().enumerate() {
        let idx = start + offset;
        let selected = idx == model.timeline_selected;
        let bg = if selected {
            theme.palette.highlight_bg()
        } else {
            theme.palette.panel_bg()
        };
        let cursor_span = if selected {
            Span::styled("\u{25B8} ", Style::default().fg(accent).bg(bg).bold())
        } else {
            Span::styled("  ", Style::default().bg(bg))
        };
        let time = extract_time(&event.timestamp);
        let sev_color = severity_styled_color(&event.severity, theme);
        let path_str = event.path.as_deref().map_or("-", |p| truncate_path(p, 24));
        let mut row = vec![
            cursor_span,
            Span::styled(
                format!("{time} "),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
            styled_badge_with_bg(&event.severity.to_ascii_uppercase(), sev_color, bg),
            Span::styled(
                format!(" {:<18} ", event.event_type),
                Style::default().fg(theme.palette.text_primary()).bg(bg),
            ),
            Span::styled(
                path_str.to_string(),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
        ];
        if let Some(size) = event.size_bytes {
            row.push(Span::styled(
                format!(" {}", human_bytes(size)),
                Style::default().fg(theme.palette.text_secondary()).bg(bg),
            ));
        }
        if let Some(decision_id) = &event.decision_id {
            row.push(Span::styled(
                format!(" \u{2192} decision {decision_id}"),
                Style::default().fg(theme.palette.accent_color()).bg(bg),
            ));
        }
        lines.push(Line::from_spans(row));
    }
    Text::from_lines(lines)
}

#[allow(dead_code)]
fn frame_timeline_detail_text(model: &DashboardModel, theme: &Theme) -> String {
    let mut out = String::new();
    if let Some(event) = model.timeline_selected_event() {
        render_event_detail(event, theme, &mut out);
    } else {
        out.push_str("No selected event.");
    }
    out
}

#[allow(clippy::option_if_let_else)]
fn frame_timeline_detail_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    if let Some(event) = model.timeline_selected_event() {
        styled_event_detail(event, theme)
    } else {
        Text::from_lines(vec![Line::from(Span::styled(
            "No selected event.",
            Style::default().fg(theme.palette.muted_color()),
        ))])
    }
}

fn styled_event_detail<'a>(event: &'a TimelineEvent, theme: &'a Theme) -> Text<'a> {
    let sev_color = severity_styled_color(&event.severity, theme);
    let muted = theme.palette.muted_color();
    let primary = theme.palette.text_primary();
    let secondary = theme.palette.text_secondary();
    let mut lines = vec![
        Line::from_spans([
            Span::styled("  timestamp  ", Style::default().fg(muted)),
            Span::styled(&*event.timestamp, Style::default().fg(primary)),
        ]),
        Line::from_spans([
            Span::styled("  event      ", Style::default().fg(muted)),
            Span::styled(&*event.event_type, Style::default().fg(primary)),
        ]),
        Line::from_spans([
            Span::styled("  severity   ", Style::default().fg(muted)),
            styled_badge(&event.severity.to_ascii_uppercase(), sev_color),
        ]),
    ];
    if let Some(ref path) = event.path {
        let (dir, file) = split_path_dir_file(path);
        lines.push(Line::from_spans([
            Span::styled("  path       ", Style::default().fg(muted)),
            Span::styled(dir, Style::default().fg(muted)),
            Span::styled(file, Style::default().fg(theme.palette.accent_color())),
        ]));
    }
    if let Some(size) = event.size_bytes {
        lines.push(Line::from_spans([
            Span::styled("  size       ", Style::default().fg(muted)),
            Span::styled(
                format!("{} ({size} bytes)", human_bytes(size)),
                Style::default().fg(primary),
            ),
        ]));
    }
    if let Some(score) = event.score {
        let score_color = theme.palette.gauge_gradient(score);
        lines.push(Line::from_spans([
            Span::styled("  score      ", Style::default().fg(muted)),
            Span::styled(format!("{score:.4}"), Style::default().fg(score_color)),
        ]));
    }
    if let Some(ref level) = event.pressure_level {
        let level_color = theme.palette.pressure_color(level);
        lines.push(Line::from_spans([
            Span::styled("  pressure   ", Style::default().fg(muted)),
            styled_badge(&level.to_ascii_uppercase(), level_color),
        ]));
    }
    if let Some(pct) = event.free_pct {
        lines.push(Line::from_spans([
            Span::styled("  free       ", Style::default().fg(muted)),
            Span::styled(format!("{pct:.1}%"), Style::default().fg(secondary)),
        ]));
    }
    if let Some(success) = event.success {
        let (label, color) = if success {
            ("yes", theme.palette.success_color())
        } else {
            ("no", theme.palette.danger_color())
        };
        lines.push(Line::from_spans([
            Span::styled("  success    ", Style::default().fg(muted)),
            Span::styled(label, Style::default().fg(color)),
        ]));
    }
    if let Some(ref code) = event.error_code {
        lines.push(Line::from_spans([
            Span::styled("  error-code ", Style::default().fg(muted)),
            Span::styled(&**code, Style::default().fg(theme.palette.danger_color())),
        ]));
    }
    if let Some(ref msg) = event.error_message {
        lines.push(Line::from_spans([
            Span::styled("  error      ", Style::default().fg(muted)),
            Span::styled(&**msg, Style::default().fg(theme.palette.danger_color())),
        ]));
    }
    if let Some(ms) = event.duration_ms {
        lines.push(Line::from_spans([
            Span::styled("  duration   ", Style::default().fg(muted)),
            Span::styled(format!("{ms}ms"), Style::default().fg(secondary)),
        ]));
    }
    if let Some(ref details) = event.details {
        lines.push(Line::from_spans([
            Span::styled("  details    ", Style::default().fg(muted)),
            Span::styled(&**details, Style::default().fg(secondary)),
        ]));
    }
    Text::from_lines(lines)
}

/// Helper: get severity color for styled badge.
fn severity_styled_color(severity: &str, theme: &Theme) -> PackedRgba {
    match severity {
        "critical" => theme.palette.critical_color(),
        "warning" => theme.palette.warning_color(),
        "info" => theme.palette.accent_color(),
        _ => theme.palette.muted_color(),
    }
}

/// Helper: styled badge that respects a pre-set background (for selected rows).
fn styled_badge_with_bg<'a>(label: &str, bg_color: PackedRgba, _row_bg: PackedRgba) -> Span<'a> {
    Span::styled(
        format!(" {label} "),
        Style::default()
            .fg(PackedRgba::rgb(20, 20, 30))
            .bg(bg_color)
            .bold(),
    )
}

/// Helper: styled action badge returning a Span.
fn action_styled_badge<'a>(action: &str, theme: &Theme) -> Span<'a> {
    let (label, color) = match action {
        "delete" => ("DELETE", theme.palette.danger_color()),
        "keep" => ("KEEP", theme.palette.success_color()),
        "review" => ("REVIEW", theme.palette.warning_color()),
        "skip" => ("SKIP", theme.palette.muted_color()),
        _ => (action, theme.palette.muted_color()),
    };
    styled_badge(label, color)
}

/// Split a path into (directory_part, file_part) for color-split rendering.
#[allow(clippy::option_if_let_else)]
fn split_path_dir_file(path: &str) -> (String, String) {
    if let Some(idx) = path.rfind('/') {
        (path[..=idx].to_string(), path[idx + 1..].to_string())
    } else {
        (String::new(), path.to_string())
    }
}

fn frame_render_explainability(
    model: &DashboardModel,
    theme: &Theme,
    area: Rect,
    frame: &mut Frame,
) {
    let layout = build_explainability_layout(area.width, area.height);
    let accent = theme.palette.tab_active_bg(Screen::Explainability.number());
    for placement in layout.placements.iter().filter(|p| p.visible) {
        let pane_area = rect_in_body(area, placement.rect);
        if pane_area.width == 0 || pane_area.height == 0 {
            continue;
        }
        match placement.pane {
            ExplainabilityPane::DecisionHeader => frame_render_styled_pane(
                theme,
                pane_area,
                "Overview",
                frame_explainability_header_styled(model, theme),
                None,
                frame,
            ),
            ExplainabilityPane::FactorBreakdown => frame_render_styled_pane(
                theme,
                pane_area,
                "Decisions",
                frame_explainability_list_styled(model, theme, pane_body_rows(pane_area)),
                Some(accent),
                frame,
            ),
            ExplainabilityPane::VetoDetail => frame_render_styled_pane(
                theme,
                pane_area,
                "Evidence",
                frame_explainability_detail_styled(model, theme, pane_area.width),
                Some(accent),
                frame,
            ),
            ExplainabilityPane::StatusFooter => frame_render_styled_status_strip(
                theme,
                pane_area,
                &[
                    ("j/k", "scroll"),
                    ("\u{23CE}", "detail"),
                    ("d", "close"),
                    ("r", "refresh"),
                    ("Esc", "back"),
                ],
                accent,
                frame,
            ),
        }
    }
}

#[allow(dead_code)]
fn frame_explainability_header_text(model: &DashboardModel) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "source={} partial={} decisions={} selected={}",
        data_source_label(model.explainability_source),
        model.explainability_partial,
        model.explainability_decisions.len(),
        model.explainability_selected.saturating_add(1),
    );
    if let Some(state) = &model.daemon_state {
        let _ = write!(
            out,
            "\npressure={} policy={} scans={} deletions={}",
            state.pressure.overall,
            state.policy_mode,
            state.counters.scans,
            state.counters.deletions
        );
    }
    if !model.explainability_diagnostics.is_empty() {
        let _ = write!(out, "\ndiag={}", model.explainability_diagnostics);
    }
    out
}

#[allow(dead_code)]
fn frame_explainability_list_text(model: &DashboardModel, theme: &Theme, rows: usize) -> String {
    use std::fmt::Write as _;
    if model.explainability_decisions.is_empty() {
        return String::from("No decision evidence loaded.");
    }
    let mut out = String::new();
    let total = model.explainability_decisions.len();
    let (start, end) = centered_window(model.explainability_selected, total, rows);
    for idx in start..end {
        let decision = &model.explainability_decisions[idx];
        let cursor = if idx == model.explainability_selected {
            "\u{25B8}"
        } else {
            " "
        };
        let veto_marker = if decision.vetoed { " VETO" } else { "" };
        let _ = writeln!(
            out,
            "{cursor} #{:<4} {} {} score={:.2} P(abn)={:.2}{}",
            decision.decision_id,
            extract_time(&decision.timestamp),
            action_badge(&decision.action, theme),
            decision.total_score,
            decision.posterior_abandoned,
            veto_marker,
        );
    }
    out
}

#[allow(dead_code)]
fn frame_explainability_detail_text(
    model: &DashboardModel,
    theme: &Theme,
    pane_width: u16,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if let Some(decision) = model.explainability_selected_decision() {
        if model.explainability_detail {
            render_decision_detail(decision, theme, usize::from(pane_width).max(40), &mut out);
        } else {
            let _ = writeln!(out, "path={}", decision.path);
            let _ = writeln!(out, "action={}", decision.action);
            let _ = writeln!(out, "score={:.3}", decision.total_score);
            let _ = writeln!(out, "posterior={:.3}", decision.posterior_abandoned);
            let _ = writeln!(out, "calibration={:.3}", decision.calibration_score);
            if decision.vetoed
                && let Some(reason) = &decision.veto_reason
            {
                let _ = writeln!(out, "veto={reason}");
            }
            let _ = writeln!(out, "Enter/Space for full detail");
        }
    } else {
        out.push_str("No selected decision.");
    }
    out
}

fn frame_explainability_header_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let mut lines = Vec::new();
    let mut row1 = vec![
        Span::styled(
            "source ",
            Style::default().fg(theme.palette.text_secondary()),
        ),
        styled_badge(
            data_source_label(model.explainability_source),
            theme.palette.accent_color(),
        ),
        Span::raw("  "),
    ];
    if model.explainability_partial {
        row1.push(styled_badge("PARTIAL", theme.palette.warning_color()));
        row1.push(Span::raw("  "));
    }
    row1.push(Span::styled(
        format!("decisions={} ", model.explainability_decisions.len()),
        Style::default().fg(theme.palette.text_secondary()),
    ));
    lines.push(Line::from_spans(row1));

    if let Some(state) = &model.daemon_state {
        let level_color = theme.palette.pressure_color(&state.pressure.overall);
        let policy_color = policy_mode_color(&state.policy_mode, &theme.palette);
        lines.push(Line::from_spans([
            Span::styled(
                "pressure ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(&state.pressure.overall.to_ascii_uppercase(), level_color),
            Span::raw("  "),
            Span::styled(
                "policy ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            styled_badge(&state.policy_mode.to_ascii_uppercase(), policy_color),
            Span::styled(
                format!(
                    "  scans={} deletions={}",
                    state.counters.scans, state.counters.deletions
                ),
                Style::default().fg(theme.palette.text_secondary()),
            ),
        ]));
    }
    Text::from_lines(lines)
}

fn frame_explainability_list_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    rows: usize,
) -> Text<'a> {
    let accent = theme.palette.tab_active_bg(Screen::Explainability.number());
    if model.explainability_decisions.is_empty() {
        return Text::from_lines(vec![Line::from(Span::styled(
            "No decision evidence loaded.",
            Style::default().fg(theme.palette.muted_color()),
        ))]);
    }
    let mut lines = Vec::new();
    let total = model.explainability_decisions.len();
    let (start, end) = centered_window(model.explainability_selected, total, rows);
    for idx in start..end {
        let decision = &model.explainability_decisions[idx];
        let selected = idx == model.explainability_selected;
        let bg = if selected {
            theme.palette.highlight_bg()
        } else {
            theme.palette.panel_bg()
        };
        let cursor_span = if selected {
            Span::styled("\u{25B8} ", Style::default().fg(accent).bg(bg).bold())
        } else {
            Span::styled("  ", Style::default().bg(bg))
        };
        let score_color = theme.palette.gauge_gradient(decision.total_score);
        let post_color = theme.palette.gauge_gradient(decision.posterior_abandoned);
        let mut row = vec![
            cursor_span,
            Span::styled(
                format!("#{:<4} ", decision.decision_id),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
            Span::styled(
                format!("{} ", extract_time(&decision.timestamp)),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
            action_styled_badge(&decision.action, theme),
            Span::styled(
                format!(" {:.2}", decision.total_score),
                Style::default().fg(score_color).bg(bg),
            ),
            Span::styled(
                format!(" P={:.2}", decision.posterior_abandoned),
                Style::default().fg(post_color).bg(bg),
            ),
        ];
        if decision.vetoed {
            row.push(Span::raw(" "));
            row.push(styled_badge("VETO", theme.palette.danger_color()));
        }
        lines.push(Line::from_spans(row));
    }
    Text::from_lines(lines)
}

#[allow(clippy::too_many_lines, clippy::option_if_let_else)]
fn frame_explainability_detail_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    pane_width: u16,
) -> Text<'a> {
    let muted = theme.palette.muted_color();
    let secondary = theme.palette.text_secondary();
    if let Some(decision) = model.explainability_selected_decision() {
        if model.explainability_detail {
            styled_decision_detail(decision, theme, usize::from(pane_width).max(40))
        } else {
            let (dir, file) = split_path_dir_file(&decision.path);
            let score_color = theme.palette.gauge_gradient(decision.total_score);
            let mut lines = vec![
                Line::from_spans([
                    Span::styled("  path       ", Style::default().fg(muted)),
                    Span::styled(dir, Style::default().fg(muted)),
                    Span::styled(file, Style::default().fg(theme.palette.accent_color())),
                ]),
                Line::from_spans([
                    Span::styled("  action     ", Style::default().fg(muted)),
                    action_styled_badge(&decision.action, theme),
                ]),
                Line::from_spans([
                    Span::styled("  score      ", Style::default().fg(muted)),
                    Span::styled(
                        format!("{:.3}", decision.total_score),
                        Style::default().fg(score_color),
                    ),
                ]),
                Line::from_spans([
                    Span::styled("  posterior  ", Style::default().fg(muted)),
                    Span::styled(
                        format!("{:.3}", decision.posterior_abandoned),
                        Style::default()
                            .fg(theme.palette.gauge_gradient(decision.posterior_abandoned)),
                    ),
                ]),
                Line::from_spans([
                    Span::styled("  calibrate  ", Style::default().fg(muted)),
                    Span::styled(
                        format!("{:.3}", decision.calibration_score),
                        Style::default().fg(secondary),
                    ),
                ]),
            ];
            if decision.vetoed
                && let Some(reason) = &decision.veto_reason
            {
                lines.push(Line::from_spans([
                    Span::styled("  veto       ", Style::default().fg(muted)),
                    styled_badge("VETO", theme.palette.danger_color()),
                    Span::styled(
                        format!(" {reason}"),
                        Style::default().fg(theme.palette.danger_color()),
                    ),
                ]));
            }
            if let Some(id) = decision.stable_id() {
                lines.push(Line::from_spans([
                    Span::styled("  ledger id  ", Style::default().fg(muted)),
                    Span::styled(id, Style::default().fg(theme.palette.accent_color())),
                    Span::styled("  (sbh explain --id)", Style::default().fg(muted)),
                ]));
            }
            lines.push(Line::from(Span::styled(
                "  Enter/Space for full detail",
                Style::default().fg(muted),
            )));
            Text::from_lines(lines)
        }
    } else {
        Text::from_lines(vec![Line::from(Span::styled(
            "No selected decision.",
            Style::default().fg(muted),
        ))])
    }
}

fn styled_decision_detail<'a>(
    decision: &'a DecisionEvidence,
    theme: &'a Theme,
    width: usize,
) -> Text<'a> {
    let muted = theme.palette.muted_color();
    let primary = theme.palette.text_primary();
    let secondary = theme.palette.text_secondary();
    let (dir, file) = split_path_dir_file(&decision.path);
    let mut lines = vec![
        Line::from_spans([
            Span::styled("  decision-id ", Style::default().fg(muted)),
            Span::styled(
                format!("#{}", decision.decision_id),
                Style::default().fg(primary),
            ),
        ]),
        Line::from_spans([
            Span::styled("  timestamp   ", Style::default().fg(muted)),
            Span::styled(&*decision.timestamp, Style::default().fg(primary)),
        ]),
        Line::from_spans([
            Span::styled("  path        ", Style::default().fg(muted)),
            Span::styled(dir, Style::default().fg(muted)),
            Span::styled(file, Style::default().fg(theme.palette.accent_color())),
        ]),
        Line::from_spans([
            Span::styled("  size        ", Style::default().fg(muted)),
            Span::styled(
                format!(
                    "{} ({} bytes)",
                    human_bytes(decision.size_bytes),
                    decision.size_bytes
                ),
                Style::default().fg(primary),
            ),
        ]),
        Line::from_spans([
            Span::styled("  age         ", Style::default().fg(muted)),
            Span::styled(
                human_duration(decision.age_secs),
                Style::default().fg(secondary),
            ),
        ]),
        Line::from_spans([
            Span::styled("  action      ", Style::default().fg(muted)),
            action_styled_badge(&decision.action, theme),
        ]),
    ];
    if let Some(ref effective) = decision.effective_action {
        lines.push(Line::from_spans([
            Span::styled("  effective   ", Style::default().fg(muted)),
            action_styled_badge(effective, theme),
        ]));
    }
    lines.push(Line::from_spans([
        Span::styled("  policy      ", Style::default().fg(muted)),
        Span::styled(&*decision.policy_mode, Style::default().fg(secondary)),
    ]));
    if decision.vetoed {
        lines.push(Line::from_spans([
            Span::styled("  veto        ", Style::default().fg(muted)),
            styled_badge("VETOED", theme.palette.danger_color()),
        ]));
        if let Some(ref reason) = decision.veto_reason {
            lines.push(Line::from_spans([
                Span::styled("  veto-reason ", Style::default().fg(muted)),
                Span::styled(&**reason, Style::default().fg(theme.palette.danger_color())),
            ]));
        }
    }
    if let Some(ref guard) = decision.guard_status {
        lines.push(Line::from_spans([
            Span::styled("  guard       ", Style::default().fg(muted)),
            Span::styled(&**guard, Style::default().fg(secondary)),
        ]));
    }

    // Factor breakdown with mini bar charts.
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Factor Breakdown",
        Style::default().fg(primary).bold(),
    )));
    let factors = [
        ("location ", decision.factors.location),
        ("name     ", decision.factors.name),
        ("age      ", decision.factors.age),
        ("size     ", decision.factors.size),
        ("structure", decision.factors.structure),
    ];
    for (label, value) in &factors {
        let color = theme.palette.gauge_gradient(*value);
        let bar_w = (width / 3).clamp(10, 30);
        let mut row = vec![
            Span::styled(format!("  {label} "), Style::default().fg(muted)),
            mini_bar_chart(*value, color),
            Span::raw(" "),
        ];
        row.extend(segmented_gauge(*value * 100.0, bar_w, &theme.palette));
        row.push(Span::styled(
            format!(" {value:.2}"),
            Style::default().fg(color),
        ));
        lines.push(Line::from_spans(row));
    }
    lines.push(Line::from_spans([
        Span::styled("  pressure-x  ", Style::default().fg(muted)),
        Span::styled(
            format!("{:.2}x", decision.factors.pressure_multiplier),
            Style::default().fg(secondary),
        ),
    ]));
    let total_color = theme.palette.gauge_gradient(decision.total_score);
    lines.push(Line::from_spans([
        Span::styled("  total-score ", Style::default().fg(muted)),
        Span::styled(
            format!("{:.4}", decision.total_score),
            Style::default().fg(total_color).bold(),
        ),
    ]));

    // Bayesian stats.
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Bayesian Decision",
        Style::default().fg(primary).bold(),
    )));
    let post_color = theme.palette.gauge_gradient(decision.posterior_abandoned);
    lines.push(Line::from_spans([
        Span::styled("  P(abandoned)  ", Style::default().fg(muted)),
        Span::styled(
            format!("{:.4}", decision.posterior_abandoned),
            Style::default().fg(post_color),
        ),
    ]));
    lines.push(Line::from_spans([
        Span::styled("  E[loss|keep]  ", Style::default().fg(muted)),
        Span::styled(
            format!("{:.2}", decision.expected_loss_keep),
            Style::default().fg(secondary),
        ),
    ]));
    lines.push(Line::from_spans([
        Span::styled("  E[loss|del]   ", Style::default().fg(muted)),
        Span::styled(
            format!("{:.2}", decision.expected_loss_delete),
            Style::default().fg(secondary),
        ),
    ]));
    lines.push(Line::from_spans([
        Span::styled("  calibration   ", Style::default().fg(muted)),
        Span::styled(
            format!("{:.4}", decision.calibration_score),
            Style::default().fg(secondary),
        ),
    ]));

    // Confidence.
    let (conf_label, conf_color) = if decision.calibration_score >= 0.85 {
        ("HIGH", theme.palette.success_color())
    } else if decision.calibration_score >= 0.60 {
        ("MODERATE", theme.palette.warning_color())
    } else {
        ("LOW", theme.palette.danger_color())
    };
    lines.push(Line::from_spans([
        Span::styled("  confidence    ", Style::default().fg(muted)),
        styled_badge(conf_label, conf_color),
    ]));

    if !decision.summary.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from_spans([
            Span::styled("  summary ", Style::default().fg(muted)),
            Span::styled(&*decision.summary, Style::default().fg(primary)),
        ]));
    }
    Text::from_lines(lines)
}

fn frame_render_candidates(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let layout = build_candidates_layout(area.width, area.height);
    let accent = theme.palette.tab_active_bg(Screen::Candidates.number());
    for placement in layout.placements.iter().filter(|p| p.visible) {
        let pane_area = rect_in_body(area, placement.rect);
        if pane_area.width == 0 || pane_area.height == 0 {
            continue;
        }
        match placement.pane {
            CandidatesPane::SummaryBar => frame_render_styled_pane(
                theme,
                pane_area,
                "Summary",
                frame_candidates_summary_styled(model, theme),
                None,
                frame,
            ),
            CandidatesPane::CandidateList => frame_render_styled_pane(
                theme,
                pane_area,
                "Candidates",
                frame_candidates_list_styled(model, theme, pane_body_rows(pane_area)),
                Some(accent),
                frame,
            ),
            CandidatesPane::ScoreDetail => frame_render_styled_pane(
                theme,
                pane_area,
                "Score Breakdown",
                frame_candidates_detail_styled(model, theme, pane_area.width),
                Some(accent),
                frame,
            ),
            CandidatesPane::StatusFooter => frame_render_styled_status_strip(
                theme,
                pane_area,
                &[
                    ("j/k", "scroll"),
                    ("\u{23CE}", "detail"),
                    ("s", "sort"),
                    ("d", "close"),
                    ("Esc", "back"),
                ],
                accent,
                frame,
            ),
        }
    }
}

#[allow(dead_code)]
fn frame_candidates_summary_text(model: &DashboardModel) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "source={} partial={} candidates={} sort={}",
        data_source_label(model.candidates_source),
        model.candidates_partial,
        model.candidates_list.len(),
        model.candidates_sort.label(),
    );
    let reclaimable: u64 = model
        .candidates_list
        .iter()
        .filter(|c| !c.vetoed && c.action == "delete")
        .map(|c| c.size_bytes)
        .sum();
    let _ = write!(out, "\nreclaimable={}", human_bytes(reclaimable));
    if !model.candidates_diagnostics.is_empty() {
        let _ = write!(out, "\ndiag={}", model.candidates_diagnostics);
    }
    out
}

#[allow(dead_code)]
fn frame_candidates_list_text(model: &DashboardModel, theme: &Theme, rows: usize) -> String {
    use std::fmt::Write as _;
    if model.candidates_list.is_empty() {
        return String::from("No candidates loaded.");
    }
    let mut out = String::new();
    let total = model.candidates_list.len();
    let (start, end) = centered_window(model.candidates_selected, total, rows);
    for idx in start..end {
        let candidate = &model.candidates_list[idx];
        let cursor = if idx == model.candidates_selected {
            "\u{25B8}"
        } else {
            " "
        };
        let veto = if candidate.vetoed { "VETO" } else { "-" };
        let _ = writeln!(
            out,
            "{cursor} #{:<4} {} score={:.2} size={} age={} {}",
            candidate.decision_id,
            action_badge(&candidate.action, theme),
            candidate.total_score,
            human_bytes(candidate.size_bytes),
            human_duration(candidate.age_secs),
            veto,
        );
    }
    out
}

#[allow(dead_code)]
fn frame_candidates_detail_text(model: &DashboardModel, theme: &Theme, pane_width: u16) -> String {
    let mut out = String::new();
    if let Some(candidate) = model.candidates_selected_item() {
        if model.candidates_detail {
            render_candidate_detail(candidate, theme, usize::from(pane_width).max(40), &mut out);
        } else {
            out = format!(
                "path={}\naction={}\nscore={:.3}\nsize={}\nage={}\nEnter/Space for full detail",
                candidate.path,
                candidate.action,
                candidate.total_score,
                human_bytes(candidate.size_bytes),
                human_duration(candidate.age_secs),
            );
        }
    } else {
        out.push_str("No selected candidate.");
    }
    out
}

fn frame_candidates_summary_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let reclaimable: u64 = model
        .candidates_list
        .iter()
        .filter(|c| !c.vetoed && c.action == "delete")
        .map(|c| c.size_bytes)
        .sum();
    let mut row = vec![
        Span::styled(
            "source ",
            Style::default().fg(theme.palette.text_secondary()),
        ),
        styled_badge(
            data_source_label(model.candidates_source),
            theme.palette.accent_color(),
        ),
        Span::raw("  "),
    ];
    if model.candidates_partial {
        row.push(styled_badge("PARTIAL", theme.palette.warning_color()));
        row.push(Span::raw("  "));
    }
    row.push(Span::styled(
        format!("candidates={} ", model.candidates_list.len()),
        Style::default().fg(theme.palette.text_secondary()),
    ));
    row.push(Span::styled(
        "sort ",
        Style::default().fg(theme.palette.text_secondary()),
    ));
    row.push(styled_badge(
        model.candidates_sort.label(),
        theme.palette.accent_color(),
    ));
    row.push(Span::raw("  "));
    row.push(Span::styled(
        "reclaimable ",
        Style::default().fg(theme.palette.text_secondary()),
    ));
    row.push(Span::styled(
        human_bytes(reclaimable),
        Style::default().fg(theme.palette.accent_color()).bold(),
    ));
    Text::from_lines(vec![Line::from_spans(row)])
}

fn frame_candidates_list_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    rows: usize,
) -> Text<'a> {
    let accent = theme.palette.tab_active_bg(Screen::Candidates.number());
    if model.candidates_list.is_empty() {
        return Text::from_lines(vec![Line::from(Span::styled(
            "No candidates loaded.",
            Style::default().fg(theme.palette.muted_color()),
        ))]);
    }
    let mut lines = Vec::new();
    let total = model.candidates_list.len();
    let (start, end) = centered_window(model.candidates_selected, total, rows);
    for idx in start..end {
        let candidate = &model.candidates_list[idx];
        let selected = idx == model.candidates_selected;
        let bg = if selected {
            theme.palette.highlight_bg()
        } else {
            theme.palette.panel_bg()
        };
        let cursor_span = if selected {
            Span::styled("\u{25B8} ", Style::default().fg(accent).bg(bg).bold())
        } else {
            Span::styled("  ", Style::default().bg(bg))
        };
        let score_color = theme.palette.gauge_gradient(candidate.total_score);
        let mut row = vec![
            cursor_span,
            Span::styled(
                format!("#{:<4} ", candidate.decision_id),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
            action_styled_badge(&candidate.action, theme),
            Span::styled(
                format!(" {:.2}", candidate.total_score),
                Style::default().fg(score_color).bg(bg),
            ),
            Span::styled(
                format!(" {:>8}", human_bytes(candidate.size_bytes)),
                Style::default().fg(theme.palette.text_primary()).bg(bg),
            ),
            Span::styled(
                format!(" {:>6}", human_duration(candidate.age_secs)),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
        ];
        if candidate.vetoed {
            row.push(Span::raw(" "));
            row.push(styled_badge("VETO", theme.palette.danger_color()));
        }
        lines.push(Line::from_spans(row));
    }
    Text::from_lines(lines)
}

#[allow(clippy::too_many_lines, clippy::option_if_let_else)]
fn frame_candidates_detail_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    pane_width: u16,
) -> Text<'a> {
    let muted = theme.palette.muted_color();
    let primary = theme.palette.text_primary();
    let secondary = theme.palette.text_secondary();
    if let Some(candidate) = model.candidates_selected_item() {
        if model.candidates_detail {
            // Full detail reuses the decision detail renderer.
            styled_decision_detail(candidate, theme, usize::from(pane_width).max(40))
        } else {
            let (dir, file) = split_path_dir_file(&candidate.path);
            let score_color = theme.palette.gauge_gradient(candidate.total_score);
            let lines = vec![
                Line::from_spans([
                    Span::styled("  path    ", Style::default().fg(muted)),
                    Span::styled(dir, Style::default().fg(muted)),
                    Span::styled(file, Style::default().fg(theme.palette.accent_color())),
                ]),
                Line::from_spans([
                    Span::styled("  action  ", Style::default().fg(muted)),
                    action_styled_badge(&candidate.action, theme),
                ]),
                Line::from_spans([
                    Span::styled("  score   ", Style::default().fg(muted)),
                    Span::styled(
                        format!("{:.3}", candidate.total_score),
                        Style::default().fg(score_color),
                    ),
                ]),
                Line::from_spans([
                    Span::styled("  size    ", Style::default().fg(muted)),
                    Span::styled(
                        human_bytes(candidate.size_bytes),
                        Style::default().fg(primary),
                    ),
                ]),
                Line::from_spans([
                    Span::styled("  age     ", Style::default().fg(muted)),
                    Span::styled(
                        human_duration(candidate.age_secs),
                        Style::default().fg(secondary),
                    ),
                ]),
                Line::from(Span::styled(
                    "  Enter/Space for full detail",
                    Style::default().fg(muted),
                )),
            ];
            Text::from_lines(lines)
        }
    } else {
        Text::from_lines(vec![Line::from(Span::styled(
            "No selected candidate.",
            Style::default().fg(muted),
        ))])
    }
}

fn frame_render_ballast(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let layout = build_ballast_layout(area.width, area.height);
    let accent = theme.palette.tab_active_bg(Screen::Ballast.number());
    for placement in layout.placements.iter().filter(|p| p.visible) {
        let pane_area = rect_in_body(area, placement.rect);
        if pane_area.width == 0 || pane_area.height == 0 {
            continue;
        }
        match placement.pane {
            BallastPane::VolumeList => frame_render_styled_pane(
                theme,
                pane_area,
                "Volumes",
                frame_ballast_list_styled(model, theme, pane_body_rows(pane_area)),
                Some(accent),
                frame,
            ),
            BallastPane::VolumeDetail => frame_render_styled_pane(
                theme,
                pane_area,
                "Volume Detail",
                frame_ballast_detail_styled(model, theme),
                Some(accent),
                frame,
            ),
            BallastPane::StatusFooter => frame_render_styled_status_strip(
                theme,
                pane_area,
                &[
                    ("j/k", "scroll"),
                    ("\u{23CE}", "detail"),
                    ("d", "close"),
                    ("r", "refresh"),
                    ("Esc", "back"),
                ],
                accent,
                frame,
            ),
        }
    }
}

#[allow(dead_code)]
fn frame_ballast_list_text(model: &DashboardModel, theme: &Theme, rows: usize) -> String {
    use std::fmt::Write as _;
    if model.ballast_volumes.is_empty() {
        return String::from("No ballast inventory loaded.");
    }
    let mut out = String::new();
    let total = model.ballast_volumes.len();
    let (start, end) = centered_window(model.ballast_selected, total, rows);
    for idx in start..end {
        let vol = &model.ballast_volumes[idx];
        let cursor = if idx == model.ballast_selected {
            "\u{25B8}"
        } else {
            " "
        };
        let status = vol.status_level();
        let status_color = ballast_status_palette(status, &theme.palette);
        let _ = writeln!(
            out,
            "{cursor} {} {:<18} files={} releasable={}",
            status_badge(status, status_color, theme.accessibility),
            truncate_path(&vol.mount_point, 18),
            vol.files_label(),
            vol.bytes_label(),
        );
    }
    out
}

#[allow(dead_code)]
fn frame_ballast_detail_text(model: &DashboardModel, theme: &Theme) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    if let Some(vol) = model.ballast_selected_volume() {
        let quarantine = quarantine_inventory_label(model, &vol.mount_point);
        if model.ballast_detail {
            render_volume_detail(vol, theme, quarantine.as_deref(), &mut out);
        } else {
            out = format!(
                "mount={}\nstatus={}\nfiles={}\nreleasable={}\nEnter/Space for full detail",
                vol.mount_point,
                vol.status_level(),
                vol.files_label(),
                vol.bytes_label(),
            );
            if let Some(quarantine) = quarantine {
                let _ = writeln!(out, "\nquarantine={quarantine}");
            }
        }
    } else {
        out.push_str("No selected volume.");
    }
    out
}

/// Quarantine and ballast have independent inventories. Read this mount's
/// complete quarantine total from the same live publication as its controller;
/// an unreadable store or old document must not look empty or reclaimable.
fn quarantine_inventory_label(model: &DashboardModel, mount: &str) -> Option<String> {
    let state = model.daemon_state.as_ref()?;
    let mut matches = state
        .mount_controllers
        .iter()
        .filter(|record| record.mount == mount);
    let reserve = matches.next()?.reserve_state?;
    let bytes = matches
        .next()
        .is_none()
        .then_some(reserve.quarantined_bytes)
        .flatten();
    let now = if model.replay.is_some() {
        chrono::DateTime::parse_from_rfc3339(&state.last_updated)
            .map_or(chrono::DateTime::<chrono::Utc>::MAX_UTC, |time| {
                time.with_timezone(&chrono::Utc)
            })
    } else {
        chrono::Utc::now()
    };
    Some(
        match crate::daemon::self_monitor::published_quarantine_bytes(
            bytes,
            &state.last_updated,
            state.stopped_at.is_some() || model.degraded,
            now,
        ) {
            Some(0) => "empty (0 B)".into(),
            Some(bytes) => format!("{} held", human_bytes(bytes)),
            None => "unknown (not observed or incomplete)".into(),
        },
    )
}

fn frame_ballast_list_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    rows: usize,
) -> Text<'a> {
    let accent = theme.palette.tab_active_bg(Screen::Ballast.number());
    if model.ballast_volumes.is_empty() {
        return Text::from_lines(vec![Line::from(Span::styled(
            "No ballast inventory loaded.",
            Style::default().fg(theme.palette.muted_color()),
        ))]);
    }
    let mut lines = Vec::new();
    let total = model.ballast_volumes.len();
    let (start, end) = centered_window(model.ballast_selected, total, rows);
    for idx in start..end {
        let vol = &model.ballast_volumes[idx];
        let selected = idx == model.ballast_selected;
        let bg = if selected {
            theme.palette.highlight_bg()
        } else {
            theme.palette.panel_bg()
        };
        let cursor_span = if selected {
            Span::styled("\u{25B8} ", Style::default().fg(accent).bg(bg).bold())
        } else {
            Span::styled("  ", Style::default().bg(bg))
        };
        let status = vol.status_level();
        let status_color = ballast_status_color(status, &theme.palette);
        let row = vec![
            cursor_span,
            styled_badge(status, status_color),
            Span::styled(
                format!(" {:<18}", truncate_path(&vol.mount_point, 18)),
                Style::default().fg(theme.palette.text_secondary()).bg(bg),
            ),
            Span::styled(
                format!(" {}", vol.files_label()),
                Style::default().fg(status_color).bg(bg),
            ),
            Span::styled(
                format!(" {}", vol.bytes_label()),
                Style::default().fg(accent).bg(bg),
            ),
        ];
        lines.push(Line::from_spans(row));
    }
    Text::from_lines(lines)
}

#[allow(clippy::option_if_let_else)]
fn frame_ballast_detail_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let muted = theme.palette.muted_color();
    let primary = theme.palette.text_primary();
    let secondary = theme.palette.text_secondary();
    if let Some(vol) = model.ballast_selected_volume() {
        let quarantine = quarantine_inventory_label(model, &vol.mount_point);
        if model.ballast_detail {
            styled_volume_detail(vol, theme, quarantine)
        } else {
            let status = vol.status_level();
            let status_color = ballast_status_color(status, &theme.palette);
            let mut lines = vec![
                Line::from_spans([
                    Span::styled("  mount       ", Style::default().fg(muted)),
                    Span::styled(&*vol.mount_point, Style::default().fg(primary)),
                ]),
                Line::from_spans([
                    Span::styled("  status      ", Style::default().fg(muted)),
                    styled_badge(status, status_color),
                ]),
                Line::from_spans([
                    Span::styled("  files       ", Style::default().fg(muted)),
                    Span::styled(vol.files_label(), Style::default().fg(secondary)),
                ]),
                Line::from_spans([
                    Span::styled("  releasable  ", Style::default().fg(muted)),
                    Span::styled(
                        vol.bytes_label(),
                        Style::default().fg(theme.palette.accent_color()),
                    ),
                ]),
                Line::from(Span::styled(
                    "  Enter/Space for full detail",
                    Style::default().fg(muted),
                )),
            ];
            if let Some(quarantine) = quarantine {
                lines.push(Line::from_spans([
                    Span::styled("  quarantine  ", Style::default().fg(muted)),
                    Span::styled(quarantine, Style::default().fg(secondary)),
                ]));
            }
            Text::from_lines(lines)
        }
    } else {
        Text::from_lines(vec![Line::from(Span::styled(
            "No selected volume.",
            Style::default().fg(muted),
        ))])
    }
}

fn styled_volume_detail<'a>(
    vol: &'a BallastVolume,
    theme: &'a Theme,
    quarantine: Option<String>,
) -> Text<'a> {
    let muted = theme.palette.muted_color();
    let primary = theme.palette.text_primary();
    let secondary = theme.palette.text_secondary();
    let status = vol.status_level();
    let status_color = ballast_status_color(status, &theme.palette);

    let mut lines = vec![
        Line::from_spans([
            Span::styled("  mount       ", Style::default().fg(muted)),
            Span::styled(&*vol.mount_point, Style::default().fg(primary)),
        ]),
        Line::from_spans([
            Span::styled("  ballast     ", Style::default().fg(muted)),
            Span::styled(&*vol.ballast_dir, Style::default().fg(primary)),
        ]),
        Line::from_spans([
            Span::styled("  fs-type     ", Style::default().fg(muted)),
            Span::styled(&*vol.fs_type, Style::default().fg(secondary)),
        ]),
        Line::from_spans([
            Span::styled("  strategy    ", Style::default().fg(muted)),
            Span::styled(&*vol.strategy, Style::default().fg(secondary)),
        ]),
        Line::from_spans([
            Span::styled("  files       ", Style::default().fg(muted)),
            Span::styled(vol.files_label(), Style::default().fg(secondary)),
        ]),
        Line::from_spans([
            Span::styled("  releasable  ", Style::default().fg(muted)),
            Span::styled(
                vol.bytes_label(),
                Style::default().fg(theme.palette.accent_color()),
            ),
        ]),
        Line::from_spans([
            Span::styled("  configured  ", Style::default().fg(muted)),
            Span::styled(vol.configured_bytes_label(), Style::default().fg(secondary)),
        ]),
        Line::from_spans([
            Span::styled("  status      ", Style::default().fg(muted)),
            styled_badge(status, status_color),
        ]),
    ];
    if let Some(quarantine) = quarantine {
        lines.push(Line::from_spans([
            Span::styled("  quarantine  ", Style::default().fg(muted)),
            Span::styled(quarantine, Style::default().fg(secondary)),
        ]));
    }
    if vol.skipped
        && let Some(ref reason) = vol.skip_reason
    {
        lines.push(Line::from_spans([
            Span::styled("  skip-reason ", Style::default().fg(muted)),
            Span::styled(
                &**reason,
                Style::default().fg(theme.palette.warning_color()),
            ),
        ]));
    }
    for reason in &vol.refill_blockers {
        lines.push(Line::from_spans([
            Span::styled("  refill      ", Style::default().fg(muted)),
            Span::styled(
                reason.explanation(),
                Style::default().fg(theme.palette.warning_color()),
            ),
        ]));
    }
    // Byte coverage stays accurate for mixed-size and adopted reserve files.
    if let Some(fill_pct) = vol.reserve_fill_percent() {
        let mut row = vec![Span::styled("  fill        ", Style::default().fg(muted))];
        row.extend(segmented_gauge(fill_pct, 20, &theme.palette));
        lines.push(Line::from_spans(row));
    }
    Text::from_lines(lines)
}

fn frame_render_log_search(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let layout = build_log_search_layout(area.width, area.height);
    let accent = theme.palette.tab_active_bg(Screen::LogSearch.number());
    for placement in layout.placements.iter().filter(|p| p.visible) {
        let pane_area = rect_in_body(area, placement.rect);
        if pane_area.width == 0 || pane_area.height == 0 {
            continue;
        }
        match placement.pane {
            LogSearchPane::SearchBar => frame_render_styled_pane(
                theme,
                pane_area,
                "Search",
                frame_log_search_header_styled(model, theme),
                None,
                frame,
            ),
            LogSearchPane::LogList => frame_render_styled_pane(
                theme,
                pane_area,
                "Log Entries",
                frame_log_search_list_styled(model, theme, pane_body_rows(pane_area)),
                Some(accent),
                frame,
            ),
            LogSearchPane::EntryDetail => frame_render_styled_pane(
                theme,
                pane_area,
                "Entry Detail",
                frame_log_search_detail_styled(model, theme),
                Some(accent),
                frame,
            ),
            LogSearchPane::StatusFooter => frame_render_styled_status_strip(
                theme,
                pane_area,
                &[("j/k", "scroll"), ("r", "refresh"), ("Esc", "back")],
                accent,
                frame,
            ),
        }
    }
}

/// The query line as shown: the draft with a cursor while editing, else the
/// query that produced the results (or the newest-entries default).
fn log_search_query_text(model: &DashboardModel) -> String {
    let search = &model.log_search;
    if search.editing {
        format!("{}\u{258F}", search.draft)
    } else if search.query.is_empty() {
        "(newest entries)".to_string()
    } else {
        search.query.clone()
    }
}

/// `page N` plus what the active filters are, for the header.
fn log_search_status_text(model: &DashboardModel) -> String {
    let search = &model.log_search;
    let query = search.to_query();
    let mut parts = Vec::new();
    let filters = query.describe_filters();
    if !filters.is_empty() {
        parts.push(filters);
    }
    if !query.unknown_tokens.is_empty() {
        parts.push(format!("unknown: {}", query.unknown_tokens.join(" ")));
    }
    let more = if search.has_more { "+" } else { "" };
    parts.push(format!(
        "page {}{more} ({} entries)",
        search.page + 1,
        search.results.len()
    ));
    parts.join("  ")
}

/// What the list says when it has nothing to show.
fn log_search_empty_text(model: &DashboardModel) -> &'static str {
    let search = &model.log_search;
    if search.editing {
        "Type a query, then Enter (Esc cancels)."
    } else if !search.ran {
        "Loading log entries… press / to search."
    } else if search.query.is_empty() {
        "No log entries yet. Press / to search once the daemon has logged activity."
    } else {
        "No entries match. Press / to edit the query, c to clear it."
    }
}

#[allow(dead_code)]
fn frame_log_search_header_text(model: &DashboardModel) -> String {
    format!(
        "query={}  source={}  {}",
        log_search_query_text(model),
        data_source_label(model.log_search.source),
        log_search_status_text(model),
    )
}

fn frame_log_entries(model: &DashboardModel) -> Vec<&TimelineEvent> {
    model.log_search.results.iter().collect()
}

#[allow(dead_code)]
fn frame_log_search_list_text(model: &DashboardModel, theme: &Theme, rows: usize) -> String {
    use std::fmt::Write as _;
    let entries = frame_log_entries(model);
    if entries.is_empty() {
        return log_search_empty_text(model).to_string();
    }
    let mut out = String::new();
    let selected = model
        .log_search
        .selected
        .min(entries.len().saturating_sub(1));
    let (start, end) = centered_window(selected, entries.len(), rows);
    for (idx, event) in entries.iter().enumerate().take(end).skip(start) {
        let event = *event;
        let cursor = if idx == selected { "\u{25B8}" } else { " " };
        let _ = writeln!(
            out,
            "{cursor} {} {} {:<18} {}",
            extract_time(&event.timestamp),
            severity_badge(&event.severity, theme),
            event.event_type,
            event.path.as_deref().map_or("-", |p| truncate_path(p, 24)),
        );
    }
    out
}

#[allow(dead_code)]
fn frame_log_search_detail_text(model: &DashboardModel, theme: &Theme) -> String {
    let entries = frame_log_entries(model);
    let mut out = String::new();
    if entries.is_empty() {
        out.push_str("No selected entry.");
        return out;
    }
    let selected = model.timeline_selected.min(entries.len().saturating_sub(1));
    render_event_detail(entries[selected], theme, &mut out);
    out
}

fn frame_log_search_header_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let search = &model.log_search;
    let query_color = if search.editing {
        theme.palette.accent_color()
    } else if search.query.is_empty() {
        theme.palette.muted_color()
    } else {
        theme.palette.text_primary()
    };
    let row = vec![
        Span::styled(
            "query ",
            Style::default().fg(theme.palette.text_secondary()),
        ),
        Span::styled(
            log_search_query_text(model),
            Style::default().fg(query_color).bold(),
        ),
        Span::raw("  "),
        Span::styled(
            "source ",
            Style::default().fg(theme.palette.text_secondary()),
        ),
        styled_badge(
            data_source_label(search.source),
            theme.palette.accent_color(),
        ),
        Span::raw("  "),
        Span::styled(
            log_search_status_text(model),
            Style::default().fg(theme.palette.text_secondary()),
        ),
    ];
    let mut lines = vec![Line::from_spans(row)];
    if search.partial && !search.diagnostics.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("  degraded: {}", search.diagnostics),
            Style::default().fg(theme.palette.warning_color()),
        )));
    }
    Text::from_lines(lines)
}

fn frame_log_search_list_styled<'a>(
    model: &'a DashboardModel,
    theme: &'a Theme,
    rows: usize,
) -> Text<'a> {
    let accent = theme.palette.tab_active_bg(Screen::LogSearch.number());
    let entries = frame_log_entries(model);
    if entries.is_empty() {
        return Text::from_lines(vec![Line::from(Span::styled(
            log_search_empty_text(model),
            Style::default().fg(theme.palette.muted_color()),
        ))]);
    }
    let mut lines = Vec::new();
    let selected = model
        .log_search
        .selected
        .min(entries.len().saturating_sub(1));
    let (start, end) = centered_window(selected, entries.len(), rows);
    for (idx, event) in entries.iter().enumerate().take(end).skip(start) {
        let is_selected = idx == selected;
        let bg = if is_selected {
            theme.palette.highlight_bg()
        } else {
            theme.palette.panel_bg()
        };
        let cursor_span = if is_selected {
            Span::styled("\u{25B8} ", Style::default().fg(accent).bg(bg).bold())
        } else {
            Span::styled("  ", Style::default().bg(bg))
        };
        let time = extract_time(&event.timestamp);
        let sev_color = severity_styled_color(&event.severity, theme);
        let path_str = event.path.as_deref().map_or("-", |p| truncate_path(p, 24));
        let row = vec![
            cursor_span,
            Span::styled(
                format!("{time} "),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
            styled_badge_with_bg(&event.severity.to_ascii_uppercase(), sev_color, bg),
            Span::styled(
                format!(" {:<18} ", event.event_type),
                Style::default().fg(theme.palette.text_primary()).bg(bg),
            ),
            Span::styled(
                path_str.to_string(),
                Style::default().fg(theme.palette.muted_color()).bg(bg),
            ),
        ];
        lines.push(Line::from_spans(row));
    }
    Text::from_lines(lines)
}

fn frame_log_search_detail_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let entries = frame_log_entries(model);
    if entries.is_empty() {
        return Text::from_lines(vec![Line::from(Span::styled(
            "No selected entry.",
            Style::default().fg(theme.palette.muted_color()),
        ))]);
    }
    let selected = model
        .log_search
        .selected
        .min(entries.len().saturating_sub(1));
    styled_event_detail(entries[selected], theme)
}

fn frame_render_diagnostics(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let layout = build_diagnostics_layout(area.width, area.height);
    let accent = theme.palette.tab_active_bg(Screen::Diagnostics.number());
    for placement in layout.placements.iter().filter(|p| p.visible) {
        let pane_area = rect_in_body(area, placement.rect);
        if pane_area.width == 0 || pane_area.height == 0 {
            continue;
        }
        match placement.pane {
            DiagnosticsPane::HealthHeader => frame_render_styled_pane(
                theme,
                pane_area,
                "System Health",
                frame_diagnostics_health_styled(model, theme),
                None,
                frame,
            ),
            DiagnosticsPane::ThreadTable => frame_render_styled_pane(
                theme,
                pane_area,
                "Runtime",
                frame_diagnostics_runtime_styled(model, theme),
                Some(accent),
                frame,
            ),
            DiagnosticsPane::PerfPanel => frame_render_styled_pane(
                theme,
                pane_area,
                "Performance",
                frame_diagnostics_perf_styled(model, theme),
                Some(accent),
                frame,
            ),
            DiagnosticsPane::StatusFooter => frame_render_styled_status_strip(
                theme,
                pane_area,
                &[("V", "verbose"), ("r", "refresh"), ("Esc", "back")],
                accent,
                frame,
            ),
        }
    }
}

#[allow(dead_code)]
fn frame_diagnostics_health_text(model: &DashboardModel) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "mode={} tick={} refresh={}ms missed={}",
        if model.degraded { "degraded" } else { "normal" },
        model.tick,
        model.refresh.as_millis(),
        model.missed_ticks,
    );
    let fetch_age = model.last_fetch.map_or_else(
        || String::from("never"),
        |t| format!("{}ms", t.elapsed().as_millis()),
    );
    let _ = write!(
        out,
        "\nlast-fetch={} notifications={}",
        fetch_age,
        model.notifications.len()
    );
    if let Some(state) = &model.daemon_state {
        let _ = write!(
            out,
            "\npolicy={} pressure={} pid={} rss={}",
            state.policy_mode,
            state.pressure.overall,
            state.pid,
            human_bytes(state.memory_rss_bytes),
        );
    }
    out
}

#[allow(dead_code)]
fn frame_diagnostics_runtime_text(model: &DashboardModel) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "adapter reads={} errors={}",
        model.adapter_reads, model.adapter_errors
    );
    if let Some(state) = &model.daemon_state {
        let _ = write!(
            out,
            "\nscans={} deletions={} errors={} dropped={}",
            state.counters.scans,
            state.counters.deletions,
            state.counters.errors,
            state.counters.dropped_log_events,
        );
    }
    let _ = write!(
        out,
        "\ntimeline={} explain={} candidates={} ballast={}",
        data_source_label(model.timeline_source),
        data_source_label(model.explainability_source),
        data_source_label(model.candidates_source),
        data_source_label(model.ballast_source),
    );
    if model.diagnostics_verbose {
        let _ = write!(
            out,
            "\nscreen={} history={} events={} decisions={} candidates={}",
            screen_label(model.screen),
            model.screen_history.len(),
            model.timeline_events.len(),
            model.explainability_decisions.len(),
            model.candidates_list.len(),
        );
    }
    out
}

fn frame_diagnostics_health_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let muted = theme.palette.muted_color();
    let secondary = theme.palette.text_secondary();
    let (mode_label, mode_color) = if model.degraded {
        ("DEGRADED", theme.palette.warning_color())
    } else {
        ("NORMAL", theme.palette.success_color())
    };
    let mut header_spans = vec![
        Span::styled("mode ", Style::default().fg(secondary)),
        styled_badge(mode_label, mode_color),
    ];
    if model.degraded {
        header_spans.push(Span::raw(" "));
        header_spans.push(progress_indicator(model.tick, mode_color));
    }
    header_spans.push(Span::styled(
        format!(
            "  tick={} refresh={}ms",
            model.tick,
            model.refresh.as_millis()
        ),
        Style::default().fg(secondary),
    ));
    let mut lines = vec![Line::from_spans(header_spans)];
    let fetch_age = model.last_fetch.map_or_else(
        || String::from("never"),
        |t| format!("{}ms", t.elapsed().as_millis()),
    );
    lines.push(Line::from_spans([Span::styled(
        format!(
            "last-fetch={fetch_age}  notifications={}  missed={}",
            model.notifications.len(),
            model.missed_ticks
        ),
        Style::default().fg(secondary),
    )]));
    if let Some(state) = &model.daemon_state {
        let level_color = theme.palette.pressure_color(&state.pressure.overall);
        let policy_color = policy_mode_color(&state.policy_mode, &theme.palette);
        lines.push(Line::from_spans([
            Span::styled("pressure ", Style::default().fg(secondary)),
            styled_badge(&state.pressure.overall.to_ascii_uppercase(), level_color),
            Span::raw("  "),
            Span::styled("policy ", Style::default().fg(secondary)),
            styled_badge(&state.policy_mode.to_ascii_uppercase(), policy_color),
            Span::styled(
                format!(
                    "  pid={} rss={}",
                    state.pid,
                    human_bytes(state.memory_rss_bytes)
                ),
                Style::default().fg(muted),
            ),
        ]));
    }
    Text::from_lines(lines)
}

/// The live part of the VOI overlay (bd-rc-master-ajg1.4.11): the budget,
/// split, mode, calibration and last plan the daemon wrote into
/// `state.json`'s `voi` block, or why there is none.
fn voi_live_lines<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    let accent = theme.palette.accent_color();
    let muted = theme.palette.muted_color();
    let secondary = theme.palette.text_secondary();
    let heading = |text: &'static str| {
        Line::from_spans([Span::styled(
            text,
            Style::default().fg(theme.palette.text_primary()).bold(),
        )])
    };
    let Some(voi) = model.daemon_state.as_ref().map(|s| &s.voi) else {
        return vec![
            heading("Live"),
            Line::from_spans([
                Span::styled("  ", Style::default()),
                styled_badge("NO DAEMON STATE", muted),
                Span::styled(
                    " no state.json loaded; the numbers appear once the daemon runs",
                    Style::default().fg(secondary),
                ),
            ]),
        ];
    };
    if !voi.reported {
        return vec![
            heading("Live"),
            Line::from_spans([
                Span::styled("  ", Style::default()),
                styled_badge("NOT REPORTED", theme.palette.warning_color()),
                Span::styled(
                    " this daemon predates the voi block in state.json; restart it on the current build",
                    Style::default().fg(secondary),
                ),
            ]),
        ];
    }
    let mut lines = vec![heading("Live")];
    if model.degraded {
        lines.push(Line::from_spans([
            Span::styled("  ", Style::default()),
            styled_badge("STALE", theme.palette.warning_color()),
            Span::styled(
                " the state file is older than the stale threshold",
                Style::default().fg(secondary),
            ),
        ]));
    }
    let (mode_label, mode_color) = if !voi.enabled {
        ("DISABLED", muted)
    } else if voi.fallback_active {
        ("FALLBACK round-robin", theme.palette.warning_color())
    } else {
        ("VOI ranking", theme.palette.success_color())
    };
    lines.push(Line::from_spans([
        Span::styled("  mode         ", Style::default().fg(muted)),
        styled_badge(mode_label, mode_color),
    ]));
    let budget_text = voi.budget_total.to_string();
    lines.push(Line::from_spans([
        Span::styled("  paths/cycle  ", Style::default().fg(muted)),
        styled_badge(&budget_text, accent),
        Span::styled(
            format!(" ({} used by the last plan)", voi.budget_used),
            Style::default().fg(secondary),
        ),
    ]));
    let mape = voi
        .recent_mapes
        .last()
        .map_or_else(|| "n/a".to_string(), |m| format!("{:.0}%", m * 100.0));
    lines.push(Line::from_spans([Span::styled(
        format!(
            "  calibration  last MAPE {mape}, bad windows {}, good windows {}, {} paths tracked",
            voi.consecutive_bad_windows, voi.consecutive_good_windows, voi.paths_tracked
        ),
        Style::default().fg(secondary),
    )]));
    match voi.last_plan_at.as_deref() {
        None => lines.push(Line::from_spans([Span::styled(
            "  last plan    none yet (the first maintenance pass makes one)",
            Style::default().fg(secondary),
        )])),
        Some(at) => {
            lines.push(Line::from_spans([Span::styled(
                format!("  last plan    {at}"),
                Style::default().fg(secondary),
            )]));
            for entry in &voi.top_paths {
                let tag = if entry.is_exploration {
                    "explore"
                } else {
                    "exploit"
                };
                // A forecast is a byte count in f64 clothing; whole bytes suffice.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let forecast = entry.forecast_reclaim_bytes.max(0.0).round() as u64;
                lines.push(Line::from_spans([Span::styled(
                    format!(
                        "    {tag} {:<40} utility {:.2}  forecast {}",
                        truncate_path(&entry.path, 40),
                        entry.utility,
                        human_bytes(forecast),
                    ),
                    Style::default().fg(secondary),
                )]));
            }
        }
    }
    lines
}

/// One line per daemon thread from `state.json`'s `threads` block, or why
/// there are none (bd-rc-master-ajg1.4.11).
fn diagnostics_thread_lines<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Vec<Line<'a>> {
    let muted = theme.palette.muted_color();
    let secondary = theme.palette.text_secondary();
    let Some(state) = &model.daemon_state else {
        return Vec::new();
    };
    let threads = [
        ("monitor ", &state.threads.monitor),
        ("scanner ", &state.threads.scanner),
        ("executor", &state.threads.executor),
        ("logger  ", &state.threads.logger),
    ];
    if threads.iter().all(|(_, t)| t.status.is_empty()) {
        return vec![Line::from_spans([Span::styled(
            "threads  not reported by this daemon (state schema without thread health)",
            Style::default().fg(muted),
        )])];
    }
    threads
        .into_iter()
        .map(|(name, thread)| {
            let (label, color) = match thread.status.as_str() {
                "running" => ("RUNNING", theme.palette.success_color()),
                "stalled" => ("STALLED", theme.palette.warning_color()),
                "dead" => ("DEAD", theme.palette.danger_color()),
                "" => ("N/A", muted),
                _ => ("UNKNOWN", muted),
            };
            let heartbeat = thread.seconds_since_heartbeat.map_or_else(
                || "heartbeat n/a".to_string(),
                |s| format!("heartbeat {s}s ago"),
            );
            Line::from_spans([
                Span::styled(format!("{name} "), Style::default().fg(muted)),
                styled_badge(label, color),
                Span::styled(format!(" {heartbeat}"), Style::default().fg(secondary)),
            ])
        })
        .collect()
}

fn frame_diagnostics_runtime_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let muted = theme.palette.muted_color();
    let secondary = theme.palette.text_secondary();
    let mut lines = Vec::new();

    // Adapter health.
    let adapter_total = model.adapter_reads + model.adapter_errors;
    #[allow(clippy::cast_precision_loss)]
    let error_rate = if adapter_total > 0 {
        (model.adapter_errors as f64 / adapter_total as f64) * 100.0
    } else {
        0.0
    };
    let (adapter_label, adapter_color) = if model.adapter_errors == 0 {
        ("OK", theme.palette.success_color())
    } else if error_rate < 10.0 {
        ("DEGRADED", theme.palette.warning_color())
    } else {
        ("FAILING", theme.palette.danger_color())
    };
    lines.push(Line::from_spans([
        Span::styled("adapter ", Style::default().fg(secondary)),
        styled_badge(adapter_label, adapter_color),
        Span::styled(
            format!(
                " reads={} errors={}",
                model.adapter_reads, model.adapter_errors
            ),
            Style::default().fg(secondary),
        ),
    ]));

    // Daemon counters.
    if let Some(state) = &model.daemon_state {
        lines.push(Line::from_spans([Span::styled(
            format!(
                "scans={} deletions={} errors={} dropped={}",
                state.counters.scans,
                state.counters.deletions,
                state.counters.errors,
                state.counters.dropped_log_events,
            ),
            Style::default().fg(secondary),
        )]));
    }

    // Thread health (bd-rc-master-ajg1.4.11).
    lines.extend(diagnostics_thread_lines(model, theme));

    // Data sources.
    let sources = [
        ("timeline", model.timeline_source, model.timeline_partial),
        (
            "explain ",
            model.explainability_source,
            model.explainability_partial,
        ),
        (
            "candidat",
            model.candidates_source,
            model.candidates_partial,
        ),
    ];
    for (name, source, partial) in &sources {
        let src_label = data_source_label(*source);
        let (badge_label, badge_color) = if matches!(source, DataSource::None) {
            ("INACTIVE", muted)
        } else if *partial {
            ("PARTIAL", theme.palette.warning_color())
        } else {
            ("OK", theme.palette.success_color())
        };
        lines.push(Line::from_spans([
            Span::styled(format!("{name} "), Style::default().fg(muted)),
            styled_badge(badge_label, badge_color),
            Span::styled(format!(" {src_label}"), Style::default().fg(secondary)),
        ]));
    }

    if model.diagnostics_verbose {
        lines.push(Line::from_spans([Span::styled(
            format!(
                "screen={} history={} events={} decisions={} candidates={}",
                screen_label(model.screen),
                model.screen_history.len(),
                model.timeline_events.len(),
                model.explainability_decisions.len(),
                model.candidates_list.len(),
            ),
            Style::default().fg(muted),
        )]));
    }
    Text::from_lines(lines)
}

fn frame_diagnostics_perf_styled<'a>(model: &'a DashboardModel, theme: &'a Theme) -> Text<'a> {
    let mut lines = Vec::new();
    if let Some((current, avg, min, max)) = model.frame_time_stats() {
        let current_color = if current > 16.0 {
            theme.palette.danger_color()
        } else if current > 8.0 {
            theme.palette.warning_color()
        } else {
            theme.palette.success_color()
        };
        lines.push(Line::from_spans([
            Span::styled(
                "frame ",
                Style::default().fg(theme.palette.text_secondary()),
            ),
            Span::styled(
                format!("{current:.1}ms"),
                Style::default().fg(current_color).bold(),
            ),
            Span::styled(
                format!("  avg={avg:.1}ms  min={min:.1}ms  max={max:.1}ms"),
                Style::default().fg(theme.palette.text_secondary()),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "frame no data yet",
            Style::default().fg(theme.palette.muted_color()),
        )));
    }
    let normalized = model.frame_times.normalized();
    if !normalized.is_empty() {
        let mut trace_spans = vec![Span::styled(
            "trace ",
            Style::default().fg(theme.palette.text_secondary()),
        )];
        trace_spans.extend(colored_sparkline(&normalized, &theme.palette));
        lines.push(Line::from_spans(trace_spans));
    }
    lines.push(Line::from(Span::styled(
        format!(
            "terminal={}x{}",
            model.terminal_size.0, model.terminal_size.1
        ),
        Style::default().fg(theme.palette.text_secondary()),
    )));
    Text::from_lines(lines)
}

fn frame_render_footer(model: &DashboardModel, theme: &Theme, area: Rect, frame: &mut Frame) {
    let accent = theme.palette.tab_active_bg(model.screen.number());

    let mut spans: Vec<Span> = Vec::new();

    // Screen-specific key hints (most important bindings only).
    let bindings: &[(&str, &str)] = match model.screen {
        Screen::Overview => &[
            ("Tab", "focus"),
            ("\u{23CE}", "open"),
            ("1-7", "screen"),
            ("?", "help"),
            (":", "cmd"),
            ("Esc", "back"),
        ],
        Screen::Timeline => &[
            ("j/k", "nav"),
            ("f", "filter"),
            ("F", "follow"),
            ("r", "refresh"),
            ("?", "help"),
            ("Esc", "back"),
        ],
        Screen::Explainability | Screen::Ballast => &[
            ("j/k", "nav"),
            ("\u{23CE}", "detail"),
            ("d", "close"),
            ("r", "refresh"),
            ("?", "help"),
            ("Esc", "back"),
        ],
        Screen::Candidates => &[
            ("j/k", "nav"),
            ("\u{23CE}", "detail"),
            ("s", "sort"),
            ("d", "close"),
            ("?", "help"),
            ("Esc", "back"),
        ],
        Screen::LogSearch => &[
            ("j/k", "nav"),
            ("1-7", "screen"),
            ("r", "refresh"),
            ("?", "help"),
            ("Esc", "back"),
        ],
        Screen::Diagnostics => &[
            ("V", "verbose"),
            ("r", "refresh"),
            ("1-7", "screen"),
            ("?", "help"),
            ("Esc", "back"),
        ],
    };

    for (key, label) in bindings {
        spans.extend(key_hint(key, label, accent));
    }

    // Right-align contextual screen info.
    let mut right_spans: Vec<Span> = Vec::new();
    match model.screen {
        Screen::Overview => {
            let mount_count = model
                .daemon_state
                .as_ref()
                .map_or(0, |s| s.pressure.mounts.len());
            right_spans.push(Span::styled(
                format!("{mount_count} mounts "),
                Style::default().fg(theme.palette.text_secondary()),
            ));
            if let Some(ref state) = model.daemon_state {
                let level_color = theme.palette.pressure_color(&state.pressure.overall);
                right_spans.push(styled_badge(
                    &state.pressure.overall.to_ascii_uppercase(),
                    level_color,
                ));
            }
        }
        Screen::Timeline => {
            let total = model.timeline_events.len();
            let filtered = model
                .timeline_events
                .iter()
                .filter(|e| model.timeline_filter.matches(&e.severity))
                .count();
            right_spans.push(Span::styled(
                format!("{filtered}/{total} events "),
                Style::default().fg(theme.palette.text_secondary()),
            ));
            right_spans.push(styled_badge(
                &model.timeline_filter.label().to_ascii_uppercase(),
                accent,
            ));
        }
        Screen::Explainability => {
            let count = model.explainability_decisions.len();
            right_spans.push(Span::styled(
                format!("{count} decisions "),
                Style::default().fg(theme.palette.text_secondary()),
            ));
            right_spans.push(styled_badge(
                &data_source_label(model.timeline_source).to_ascii_uppercase(),
                accent,
            ));
        }
        Screen::Candidates => {
            let count = model.candidates_list.len();
            right_spans.push(Span::styled(
                format!("{count} candidates "),
                Style::default().fg(theme.palette.text_secondary()),
            ));
            right_spans.push(styled_badge(
                &model.candidates_sort.label().to_ascii_uppercase(),
                accent,
            ));
        }
        Screen::Ballast => {
            let count = model.ballast_volumes.len();
            right_spans.push(Span::styled(
                format!("{count} volumes "),
                Style::default().fg(theme.palette.text_secondary()),
            ));
        }
        Screen::LogSearch => {
            let count = model.timeline_events.len();
            right_spans.push(Span::styled(
                format!("{count} entries "),
                Style::default().fg(theme.palette.text_secondary()),
            ));
        }
        Screen::Diagnostics => {
            right_spans.push(Span::styled(
                format!("tick {} ", model.tick),
                Style::default().fg(theme.palette.text_secondary()),
            ));
            let mode_label = if model.degraded { "DEGRADED" } else { "NORMAL" };
            let mode_color = if model.degraded {
                theme.palette.warning_color()
            } else {
                theme.palette.success_color()
            };
            right_spans.push(styled_badge(mode_label, mode_color));
        }
    }
    right_spans.push(Span::styled(
        format!(" {}/7 ", model.screen.number()),
        Style::default()
            .fg(theme.palette.text_secondary())
            .bg(theme.palette.panel_bg()),
    ));
    let right_width: usize = right_spans.iter().map(|s| s.content.len()).sum();
    let used_width: usize = spans.iter().map(|s| s.content.len()).sum();
    let pad = usize::from(area.width).saturating_sub(used_width + right_width);
    if pad > 0 {
        spans.push(Span::raw(" ".repeat(pad)));
    }
    spans.extend(right_spans);

    Paragraph::new(Line::from_spans(spans))
        .style(
            Style::default()
                .fg(theme.palette.muted_color())
                .bg(theme.palette.surface_bg()),
        )
        .render(area, frame);
}

fn frame_render_notifications(
    model: &DashboardModel,
    theme: &Theme,
    area: Rect,
    frame: &mut Frame,
) {
    let mut lines = Vec::new();
    for notif in model.notifications.iter().take(3) {
        let (badge, color) = match notif.level {
            NotificationLevel::Info => ("INFO", theme.palette.accent_color()),
            NotificationLevel::Warning => ("WARN", theme.palette.warning_color()),
            NotificationLevel::Error => ("ERROR", theme.palette.critical_color()),
        };
        lines.push(Line::from_spans([
            Span::styled("\u{2502}", Style::default().fg(color)),
            Span::styled(
                format!(" {badge} "),
                Style::default()
                    .fg(PackedRgba::rgb(20, 20, 30))
                    .bg(color)
                    .bold(),
            ),
            Span::raw("  "),
            Span::styled(
                &*notif.message,
                Style::default().fg(theme.palette.text_primary()),
            ),
        ]));
    }
    if !lines.is_empty() {
        Paragraph::new(Text::from_lines(lines))
            .style(Style::default().fg(theme.palette.text_primary()))
            .render(area, frame);
    }
}

fn frame_render_overlay(
    model: &DashboardModel,
    overlay: super::model::Overlay,
    theme: &Theme,
    body_area: Rect,
    frame: &mut Frame,
) {
    // Soft scrim behind overlays so context remains visible but de-emphasized.
    let scrim = theme.palette.scrim_bg();
    for y in body_area.y..body_area.y.saturating_add(body_area.height) {
        for x in body_area.x..body_area.x.saturating_add(body_area.width) {
            if let Some(cell) = frame.buffer.get_mut(x, y) {
                cell.bg = scrim;
                cell.fg = theme.palette.muted_color();
            }
        }
    }

    let overlay_area = overlay_panel_rect(body_area, overlay);

    let title = match overlay {
        super::model::Overlay::CommandPalette => "Command Palette",
        super::model::Overlay::Help => "Help",
        super::model::Overlay::Voi => "VOI Scheduler",
        super::model::Overlay::Confirmation(..) => "Confirm",
        super::model::Overlay::IncidentPlaybook => "Incident Playbook",
    };

    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .title(title)
        .border_style(Style::default().fg(theme.palette.accent_color()))
        .style(Style::default().bg(theme.palette.panel_bg()));
    let inner = block.inner(overlay_area);
    block.render(overlay_area, frame);

    match overlay {
        super::model::Overlay::CommandPalette => {
            let mut lines = Vec::new();
            // Search input with styled prompt.
            lines.push(Line::from_spans([
                Span::styled(
                    " \u{25B8} ",
                    Style::default()
                        .fg(PackedRgba::rgb(20, 20, 30))
                        .bg(theme.palette.accent_color())
                        .bold(),
                ),
                Span::raw(" "),
                Span::styled(
                    &*model.palette_query,
                    Style::default().fg(theme.palette.text_primary()),
                ),
            ]));
            let results = super::input::search_palette_actions(&model.palette_query, 50);
            let shown = results.len().min(PALETTE_DISPLAY_LIMIT);
            lines.push(Line::from_spans([
                Span::styled(
                    format!("  {shown}/{}", results.len()),
                    Style::default().fg(theme.palette.muted_color()),
                ),
                Span::styled(" matches", Style::default().fg(theme.palette.muted_color())),
            ]));
            lines.push(separator_line(
                usize::from(inner.width).min(60),
                theme.palette.border_color(),
            ));
            for (i, action) in results.iter().take(PALETTE_DISPLAY_LIMIT).enumerate() {
                let selected = i == model.palette_selected;
                let cursor_span = if selected {
                    Span::styled(
                        " \u{25B8} ",
                        Style::default().fg(theme.palette.accent_color()).bold(),
                    )
                } else {
                    Span::raw("   ")
                };
                let (id_style, title_style) = if selected {
                    (
                        Style::default()
                            .fg(theme.palette.accent_color())
                            .bg(theme.palette.highlight_bg())
                            .bold(),
                        Style::default()
                            .fg(theme.palette.text_primary())
                            .bg(theme.palette.highlight_bg()),
                    )
                } else {
                    (
                        Style::default().fg(theme.palette.text_secondary()),
                        Style::default().fg(theme.palette.text_secondary()),
                    )
                };
                lines.push(Line::from_spans([
                    cursor_span,
                    Span::styled(format!("{:<12}", action.id), id_style),
                    Span::styled(action.title, title_style),
                ]));
            }
            Paragraph::new(Text::from_lines(lines)).render(inner, frame);
        }
        super::model::Overlay::Help => {
            let accent = theme.palette.accent_color();
            let help_bindings: &[(&str, &str, &str)] = &[
                // (category, key, description)
                ("Navigation", "?", "toggle help"),
                ("Navigation", ":", "command palette"),
                ("Navigation", "1-7", "jump to screen"),
                ("Navigation", "[/]", "prev/next screen"),
                ("Screen", "Tab", "next overview pane"),
                ("Screen", "S-Tab", "prev overview pane"),
                ("Screen", "\u{23CE}", "open focused pane"),
                ("Screen", "j/k", "navigate list items"),
                ("Overlay", "Esc", "close \u{2192} back \u{2192} quit"),
                ("Overlay", "click", "close overlay"),
                ("General", "r", "refresh data"),
                ("General", "q", "quit dashboard"),
            ];
            let mut lines = Vec::new();
            let mut last_category = "";
            for (category, key, desc) in help_bindings {
                if *category != last_category {
                    if !last_category.is_empty() {
                        lines.push(Line::from(""));
                    }
                    lines.push(Line::from(Span::styled(
                        format!(" {category}"),
                        Style::default().fg(theme.palette.text_primary()).bold(),
                    )));
                    last_category = category;
                }
                let mut row = vec![Span::raw("  ")];
                row.extend(key_hint(key, desc, accent));
                lines.push(Line::from_spans(row));
            }
            Paragraph::new(Text::from_lines(lines)).render(inner, frame);
        }
        super::model::Overlay::Voi => {
            let voi_accent = theme.palette.accent_color();
            let muted = theme.palette.muted_color();
            let secondary = theme.palette.text_secondary();
            let mut lines = vec![
                Line::from_spans([Span::styled(
                    "VOI (Value-of-Information) Scan Scheduler",
                    Style::default().fg(voi_accent).bold(),
                )]),
                Line::from(""),
                Line::from_spans([Span::styled(
                    "Allocates a limited scan budget to paths most likely",
                    Style::default().fg(secondary),
                )]),
                Line::from_spans([Span::styled(
                    "to yield reclaimable space.",
                    Style::default().fg(secondary),
                )]),
                Line::from(""),
            ];
            lines.extend(voi_live_lines(model, theme));
            lines.extend([
                Line::from(""),
                // Exploitation section.
                Line::from_spans([Span::styled(
                    "Exploitation",
                    Style::default().fg(theme.palette.text_primary()).bold(),
                )]),
                Line::from_spans([Span::styled(
                    "  Selects paths with highest expected reclaim",
                    Style::default().fg(secondary),
                )]),
                Line::from_spans([Span::styled(
                    "  weighted by IO cost and false-positive risk.",
                    Style::default().fg(secondary),
                )]),
                Line::from(""),
                // Exploration section.
                Line::from_spans([Span::styled(
                    "Exploration",
                    Style::default().fg(theme.palette.text_primary()).bold(),
                )]),
                Line::from_spans([Span::styled(
                    "  Re-scans least-recently-visited paths to",
                    Style::default().fg(secondary),
                )]),
                Line::from_spans([Span::styled(
                    "  discover changed workloads.",
                    Style::default().fg(secondary),
                )]),
                Line::from(""),
                // Fallback section.
                Line::from_spans([Span::styled(
                    "Fallback",
                    Style::default().fg(theme.palette.text_primary()).bold(),
                )]),
                Line::from_spans([Span::styled(
                    "  MAPE > 50% for 3 windows \u{2192} round-robin.",
                    Style::default().fg(secondary),
                )]),
                Line::from_spans([Span::styled(
                    "  Recovers after 5 clean windows.",
                    Style::default().fg(secondary),
                )]),
                Line::from(""),
                Line::from_spans([Span::styled(
                    "Config: [scheduler] section in config.toml",
                    Style::default().fg(muted),
                )]),
            ]);
            Paragraph::new(Text::from_lines(lines)).render(inner, frame);
        }
        super::model::Overlay::Confirmation(action) => {
            let (action_desc, action_color) = match action {
                super::model::ConfirmAction::BallastRelease => (
                    "Release selected ballast file",
                    theme.palette.warning_color(),
                ),
                super::model::ConfirmAction::BallastReleaseAll => (
                    "Release ALL ballast files on this mount",
                    theme.palette.danger_color(),
                ),
                super::model::ConfirmAction::BallastReplenish => (
                    "Replenish the released ballast files on this mount",
                    theme.palette.success_color(),
                ),
            };
            let mut lines = vec![
                Line::from_spans([Span::styled(
                    "\u{26A0}  Confirmation Required",
                    Style::default().fg(action_color).bold(),
                )]),
                Line::from(""),
                Line::from_spans([Span::styled(
                    format!("  {action_desc}"),
                    Style::default().fg(action_color).bold(),
                )]),
                Line::from(""),
                Line::from_spans([Span::styled(
                    "  Are you sure?",
                    Style::default().fg(theme.palette.text_primary()),
                )]),
                Line::from(""),
                separator_line(
                    usize::from(inner.width).min(40),
                    theme.palette.border_color(),
                ),
            ];
            let mut hint_row = vec![Span::raw("  ")];
            hint_row.extend(key_hint("Enter", "Confirm", action_color));
            hint_row.push(Span::raw("  "));
            hint_row.extend(key_hint("Esc", "Cancel", theme.palette.muted_color()));
            lines.push(Line::from_spans(hint_row));
            Paragraph::new(Text::from_lines(lines)).render(inner, frame);
        }
        super::model::Overlay::IncidentPlaybook => {
            let severity =
                super::incident::IncidentSeverity::from_daemon_state(model.daemon_state.as_ref());
            let entries = super::incident::playbook_for_severity(severity);
            let severity_color = match severity {
                super::incident::IncidentSeverity::Critical => theme.palette.danger_color(),
                super::incident::IncidentSeverity::High
                | super::incident::IncidentSeverity::Elevated => theme.palette.warning_color(),
                super::incident::IncidentSeverity::Normal => theme.palette.success_color(),
            };

            let mut lines = vec![
                Line::from_spans([
                    Span::styled(
                        "severity ",
                        Style::default().fg(theme.palette.text_secondary()),
                    ),
                    styled_badge(severity.label(), severity_color),
                    Span::styled(
                        format!("  {} steps", entries.len()),
                        Style::default().fg(theme.palette.muted_color()),
                    ),
                ]),
                separator_line(
                    usize::from(inner.width).min(50),
                    theme.palette.border_color(),
                ),
            ];

            for (i, entry) in entries.iter().enumerate() {
                let selected = i == model.incident_playbook_selected;
                let cursor = if selected { "\u{25B8} " } else { "  " };
                let cursor_style = if selected {
                    Style::default().fg(severity_color).bold()
                } else {
                    Style::default().fg(theme.palette.muted_color())
                };
                let label_style = if selected {
                    Style::default()
                        .fg(severity_color)
                        .bg(theme.palette.highlight_bg())
                        .bold()
                } else {
                    Style::default().fg(theme.palette.text_primary())
                };
                let target_color = theme.palette.tab_active_bg(entry.target.number());
                lines.push(Line::from_spans([
                    Span::styled(cursor, cursor_style),
                    Span::styled(
                        format!("{}. ", i + 1),
                        Style::default().fg(theme.palette.muted_color()),
                    ),
                    Span::styled(entry.label, label_style),
                    Span::raw(" "),
                    styled_badge(screen_tab_label(entry.target), target_color),
                ]));
                lines.push(Line::from_spans([
                    Span::raw("     "),
                    Span::styled(
                        entry.description,
                        Style::default().fg(theme.palette.text_secondary()),
                    ),
                ]));
            }

            lines.push(Line::from(""));
            let mut hint_row = vec![Span::raw("  ")];
            hint_row.extend(key_hint("Enter", "navigate to step", severity_color));
            lines.push(Line::from_spans(hint_row));
            Paragraph::new(Text::from_lines(lines)).render(inner, frame);
        }
    }
}

fn overlay_panel_rect(body_area: Rect, overlay: super::model::Overlay) -> Rect {
    // Scale overlays with terminal size while preserving minimum readable bounds.
    let (width_pct, height_pct, min_w, min_h) = match overlay {
        super::model::Overlay::CommandPalette => (78u16, 80u16, 52u16, 12u16),
        super::model::Overlay::Help => (86u16, 84u16, 58u16, 14u16),
        super::model::Overlay::Voi => (88u16, 88u16, 62u16, 16u16),
        super::model::Overlay::Confirmation(..) => (56u16, 42u16, 44u16, 10u16),
        super::model::Overlay::IncidentPlaybook => (78u16, 76u16, 56u16, 14u16),
    };
    let desired_w =
        u16::try_from((u32::from(body_area.width) * u32::from(width_pct)) / 100).unwrap_or(0);
    let desired_h =
        u16::try_from((u32::from(body_area.height) * u32::from(height_pct)) / 100).unwrap_or(0);
    let max_w = body_area.width.saturating_sub(2).max(1);
    let max_h = body_area.height.saturating_sub(2).max(1);
    let overlay_w = clamp_overlay_dimension(desired_w, min_w, max_w);
    let overlay_h = clamp_overlay_dimension(desired_h, min_h, max_h);
    let x = body_area.x + (body_area.width.saturating_sub(overlay_w)) / 2;
    let y = body_area.y + (body_area.height.saturating_sub(overlay_h)) / 2;
    Rect::new(x, y, overlay_w, overlay_h)
}

fn clamp_overlay_dimension(desired: u16, min: u16, max: u16) -> u16 {
    if max == 0 {
        return 0;
    }
    let lower = min.min(max);
    desired.max(lower).min(max)
}

const PALETTE_DISPLAY_LIMIT: usize = 10;

fn render_command_palette(model: &DashboardModel, out: &mut String) {
    use std::fmt::Write as _;

    let _ = writeln!(out, "Command Palette");
    let _ = writeln!(out, "> {}", model.palette_query);

    let all_results = super::input::search_palette_actions(&model.palette_query, 50);
    let total = all_results.len();
    let shown = total.min(PALETTE_DISPLAY_LIMIT);
    let _ = writeln!(out, "matches: {shown} / {total}");

    for (i, action) in all_results.iter().take(PALETTE_DISPLAY_LIMIT).enumerate() {
        let cursor = if i == model.palette_selected {
            ">"
        } else {
            " "
        };
        let _ = writeln!(out, "{cursor} {}: {}", action.id, action.title);
    }

    let _ = writeln!(out, "Enter execute  Esc close");
}

fn screen_label(screen: Screen) -> &'static str {
    match screen {
        Screen::Overview => "S1 Overview",
        Screen::Timeline => "S2 Timeline",
        Screen::Explainability => "S3 Explain",
        Screen::Candidates => "S4 Candidates",
        Screen::Ballast => "S5 Ballast",
        Screen::LogSearch => "S6 Logs",
        Screen::Diagnostics => "S7 Diagnostics",
    }
}

fn color_mode_label(theme: &Theme) -> &'static str {
    if theme.accessibility.no_color() {
        "mono"
    } else {
        "color"
    }
}

fn spacing_mode_label(theme: &Theme) -> &'static str {
    if theme.spacing.outer_padding == 0 {
        "compact"
    } else {
        "comfortable"
    }
}

fn preference_profile_mode_label(mode: PreferenceProfileMode) -> &'static str {
    match mode {
        PreferenceProfileMode::Defaults => "defaults",
        PreferenceProfileMode::Persisted => "persisted",
        PreferenceProfileMode::SessionOverride => "session",
    }
}

fn start_screen_label(start_screen: StartScreen) -> &'static str {
    match start_screen {
        StartScreen::Overview => "overview",
        StartScreen::Timeline => "timeline",
        StartScreen::Explainability => "explainability",
        StartScreen::Candidates => "candidates",
        StartScreen::Ballast => "ballast",
        StartScreen::LogSearch => "log_search",
        StartScreen::Diagnostics => "diagnostics",
        StartScreen::Remember => "remember",
    }
}

fn write_navigation_hint(model: &DashboardModel, out: &mut String, full: &str, minimal: &str) {
    use std::fmt::Write as _;
    // Safety floor: only optional navigation/help hints are hidden.
    // Pressure/veto/safety indicators remain always visible in all modes.
    let line = match model.hint_verbosity {
        HintVerbosity::Full => Some(full),
        HintVerbosity::Minimal => Some(minimal),
        HintVerbosity::Off => None,
    };
    if let Some(line) = line {
        let _ = writeln!(out);
        let _ = writeln!(out, "{line}");
    }
}

fn render_overview(model: &DashboardModel, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let layout = build_overview_layout(model.terminal_size.0, model.terminal_size.1);
    let visible = layout.placements.iter().filter(|pane| pane.visible).count();
    let _ = writeln!(
        out,
        "overview-layout={:?}/{:?} visible-panes={visible} focus={} hover={}",
        layout.class,
        layout.density,
        model.overview_focus_pane.id(),
        model.overview_hover_pane.map_or("-", OverviewPane::id),
    );

    for placement in layout.placements.iter().filter(|pane| pane.visible) {
        let content = match placement.pane {
            OverviewPane::PressureSummary => {
                render_pressure_summary(model, theme, placement.rect.width)
            }
            OverviewPane::ForecastHorizon => render_forecast_horizon(model, theme),
            OverviewPane::ActionLane => render_action_lane(model),
            OverviewPane::EwmaTrend => render_ewma_trend(model),
            OverviewPane::DecisionPulse => render_decision_pulse(model, theme),
            OverviewPane::CandidateHotlist => {
                render_candidate_hotlist(model, theme, placement.rect.width)
            }
            OverviewPane::BallastQuick => render_ballast_quick(model, theme),
            OverviewPane::SpecialLocations => render_special_locations(model, theme),
            OverviewPane::ExtendedCounters => render_extended_counters(model),
        };
        // First line shares the pane header; continuation lines are indented.
        let mut lines = content.lines();
        if let Some(first) = lines.next() {
            let _ = writeln!(
                out,
                "[{} {} @{},{} {}x{}] {}",
                placement.pane.id(),
                pane_priority_label(placement.priority),
                placement.rect.col,
                placement.rect.row,
                placement.rect.width,
                placement.rect.height,
                first,
            );
            for line in lines {
                let _ = writeln!(out, "  {line}");
            }
        }
    }

    write_navigation_hint(
        model,
        out,
        "Tab/Shift-Tab pane focus  Enter/Space open pane  mouse move/click drill-in  1-7 screens  [/] prev/next  b ballast  r refresh  ? help  : palette",
        "Tab focus  Enter/Space open pane  mouse click  1-7 screens  [/] prev/next",
    );
}

fn pane_priority_label(priority: PanePriority) -> &'static str {
    match priority {
        PanePriority::P0 => "p0",
        PanePriority::P1 => "p1",
        PanePriority::P2 => "p2",
    }
}

fn render_pressure_summary(model: &DashboardModel, theme: &Theme, pane_width: u16) -> String {
    render_pressure_summary_at(model, theme, pane_width, chrono::Utc::now())
}

fn render_pressure_summary_at(
    model: &DashboardModel,
    theme: &Theme,
    pane_width: u16,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    use std::fmt::Write as _;

    let physical = render_physical_pressure_summary(model, theme, pane_width);
    let resources = independent_pressure_presentations(model, now);
    if resources.is_empty() {
        return physical;
    }
    // The label already names severity. A redundant palette prefix would
    // clip CRITICAL in the compact pane and the degraded-state native path.
    let badges = resources
        .iter()
        .map(|resource| format!("[{}]", resource.label))
        .collect::<Vec<_>>()
        .join(" ");
    let (header, mounts) = physical.split_once('\n').unwrap_or((&physical, ""));
    let mut out = format!("{badges} {header}");
    for detail in resources.into_iter().flat_map(|resource| resource.details) {
        let _ = write!(out, "\n{detail}");
    }
    if !mounts.is_empty() {
        let _ = write!(out, "\n{mounts}");
    }
    out
}

#[allow(clippy::option_if_let_else)]
fn render_physical_pressure_summary(
    model: &DashboardModel,
    theme: &Theme,
    pane_width: u16,
) -> String {
    use std::fmt::Write as _;

    if let Some(ref state) = model.daemon_state {
        let worst_free_pct = state
            .pressure
            .mounts
            .iter()
            .map(|mount| mount.free_pct)
            .reduce(f64::min)
            .unwrap_or(100.0);
        let badge = status_badge(
            &state.pressure.overall.to_ascii_uppercase(),
            theme.palette.for_pressure_level(&state.pressure.overall),
            theme.accessibility,
        );
        let gauge_w = gauge_width_for(pane_width).max(8);
        let policy_label = if state.policy_mode.is_empty() {
            String::new()
        } else {
            let policy_badge = status_badge(
                &state.policy_mode.to_ascii_uppercase(),
                policy_mode_palette(&state.policy_mode, &theme.palette),
                theme.accessibility,
            );
            format!(" policy={policy_badge}")
        };
        let mut out = format!(
            "pressure {badge} worst-free={worst_free_pct:.1}% mounts={}{policy_label}",
            state.pressure.mounts.len(),
        );

        let pane_w = usize::from(pane_width);
        let path_w = pane_w.saturating_sub(40).clamp(8, 26);
        let _ = write!(
            out,
            "\n  {mount:<path_w$} {free:>11} {rate:>11} {level:>10} used",
            mount = "mount",
            free = "free",
            rate = "rate",
            level = "level",
            path_w = path_w,
        );

        for mount in &state.pressure.mounts {
            let used_pct = 100.0 - mount.free_pct;
            let g = gauge(used_pct, gauge_w);
            let level_core = mount
                .level
                .to_ascii_uppercase()
                .chars()
                .take(8)
                .collect::<String>();
            let level = format!("[{level_core}]");
            let rate = mount.rate_bps.map_or_else(|| "-".to_string(), human_rate);
            let rate_warn = match mount.rate_bps {
                Some(r) if r > 0.0 && mount.free_pct > 0.0 => " \u{26a0}",
                _ => "",
            };
            let mount_path = truncate_path(&mount.path, path_w);
            let unprotected = if mount_is_unprotected(state, &mount.path) {
                " UNPROTECTED"
            } else {
                ""
            };
            let _ = write!(
                out,
                "\n  {mount_path:<path_w$} {free:>5.1}% free {rate:>11} {level:>10} {g}{rate_warn}{unprotected}",
                free = mount.free_pct,
                rate = rate,
                level = level,
                g = g,
                path_w = path_w,
            );
        }
        out
    } else if model.degraded && !model.monitor_paths.is_empty() {
        let badge = status_badge("DEGRADED", theme.palette.warning, theme.accessibility);
        let mut out = format!(
            "pressure {badge} live-fs-stats paths={}",
            model.monitor_paths.len(),
        );
        for path in &model.monitor_paths {
            let _ = write!(out, "\n  {}", path.display());
        }
        out
    } else {
        let badge = status_badge("UNKNOWN", theme.palette.muted, theme.accessibility);
        format!("pressure {badge} daemon-state-unavailable")
    }
}

fn gauge_width_for(pane_width: u16) -> usize {
    usize::from(pane_width).clamp(28, 64) / 3
}

#[allow(clippy::option_if_let_else)]
fn render_action_lane(model: &DashboardModel) -> String {
    if let Some(ref state) = model.daemon_state {
        format!(
            "actions scans={} deleted={} freed={}",
            state.counters.scans,
            state.counters.deletions,
            human_freed(state.counters.bytes_freed, state.counters.freed_basis),
        )
    } else {
        String::from("actions awaiting daemon connection")
    }
}

#[allow(clippy::option_if_let_else)]
fn render_forecast_horizon(model: &DashboardModel, theme: &Theme) -> String {
    if let Some(ref state) = model.daemon_state {
        let worst = state
            .pressure
            .mounts
            .iter()
            .min_by(|a, b| a.free_pct.total_cmp(&b.free_pct));
        if let Some(worst) = worst {
            let horizon = mount_red_horizon(model, &worst.path);
            let badge = status_badge(
                &worst.level.to_ascii_uppercase(),
                theme.palette.for_pressure_level(&worst.level),
                theme.accessibility,
            );
            return format!(
                "forecast {badge} worst={} free={:.1}% {horizon}",
                worst.path, worst.free_pct
            );
        }
    }
    String::from("forecast awaiting daemon trend inputs")
}

fn render_ewma_trend(model: &DashboardModel) -> String {
    use std::fmt::Write as _;

    if model.rate_histories.is_empty() {
        return String::from("ewma no-rate-data");
    }

    let mut sorted: Vec<_> = model.rate_histories.iter().collect();
    sorted.sort_unstable_by(|a, b| a.0.cmp(b.0));

    let mut out = format!("ewma {} mounts", sorted.len());
    for (path, history) in &sorted {
        let normalized = history.normalized();
        let trace = sparkline(&normalized);
        let latest = history.latest().unwrap_or(0.0);
        let rate_str = human_rate(latest);
        let trend = trend_label(latest);
        let alert = if latest > 1_000_000.0 {
            " \u{26a0}"
        } else {
            ""
        };
        let _ = write!(out, "\n  {path:<14} {trace} {rate_str} {trend}{alert}");
    }
    out
}

#[allow(clippy::option_if_let_else)]
fn render_decision_pulse(model: &DashboardModel, theme: &Theme) -> String {
    let activity_line = render_recent_activity(model);
    if model.explainability_decisions.is_empty() {
        return format!("decision-pulse no evidence loaded yet\n  {activity_line}");
    }
    let total = model.explainability_decisions.len();
    let total_u32 = u32::try_from(total).unwrap_or(u32::MAX);
    let vetoed = model
        .explainability_decisions
        .iter()
        .filter(|d| d.vetoed)
        .count();
    let avg = model
        .explainability_decisions
        .iter()
        .map(|d| d.total_score)
        .sum::<f64>()
        / f64::from(total_u32.max(1));
    let badge = if vetoed > 0 {
        status_badge("VETOES", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("CLEAR", theme.palette.success, theme.accessibility)
    };
    format!(
        "decision-pulse {badge} decisions={total} vetoed={vetoed} avg-score={avg:.2}\n  {activity_line}"
    )
}

#[allow(clippy::option_if_let_else)]
fn render_candidate_hotlist(model: &DashboardModel, theme: &Theme, pane_width: u16) -> String {
    use std::fmt::Write as _;

    if model.candidates_list.is_empty() {
        return String::from("hotlist no candidate ranking loaded yet");
    }
    let pane_w = usize::from(pane_width);
    let path_w = pane_w.saturating_sub(36).clamp(12, 46);
    let mut out = format!(
        "hotlist total={} source={:?}",
        model.candidates_list.len(),
        model.candidates_source
    );
    let _ = write!(out, "\n  rank score   size        age      path");
    for (idx, candidate) in model.candidates_list.iter().take(5).enumerate() {
        let badge = if candidate.total_score >= 0.8 {
            status_badge("HOT", theme.palette.critical, theme.accessibility)
        } else if candidate.total_score >= 0.6 {
            status_badge("WARM", theme.palette.warning, theme.accessibility)
        } else {
            status_badge("MILD", theme.palette.accent, theme.accessibility)
        };
        let cursor = if idx == model.candidates_selected {
            ">"
        } else {
            " "
        };
        let veto = if candidate.vetoed { " VETO" } else { "" };
        let _ = write!(
            out,
            "\n{cursor} {:>2}. {:>5.2} {:>10} {:>8} {} {:<path_w$}{veto}",
            idx + 1,
            candidate.total_score,
            human_bytes(candidate.size_bytes),
            human_duration(candidate.age_secs),
            badge,
            truncate_path(&candidate.path, path_w),
            path_w = path_w,
        );
    }
    out
}

#[allow(clippy::option_if_let_else)]
fn render_special_locations(model: &DashboardModel, theme: &Theme) -> String {
    if model.timeline_events.is_empty() {
        return String::from("special-locations no timeline telemetry loaded yet");
    }
    let mut tmp_hits = 0usize;
    let mut data_tmp_hits = 0usize;
    let mut critical = 0usize;
    for event in &model.timeline_events {
        if let Some(path) = event.path.as_deref() {
            if path.contains("/tmp") {
                tmp_hits += 1;
            }
            if path.contains("/data/tmp") {
                data_tmp_hits += 1;
            }
        }
        if event.severity == "critical" {
            critical += 1;
        }
    }
    let badge = if critical > 0 {
        status_badge("WATCH", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("STABLE", theme.palette.success, theme.accessibility)
    };
    format!(
        "special-locations {badge} /tmp-events={tmp_hits} /data/tmp-events={data_tmp_hits} critical-events={critical}"
    )
}

fn eta_label(secs: f64) -> String {
    if !secs.is_finite() {
        return "unknown".to_string();
    }
    if secs >= 86_400.0 {
        return format!("{:.1}d", secs / 86_400.0);
    }
    if secs >= 3_600.0 {
        return format!("{:.1}h", secs / 3_600.0);
    }
    if secs >= 60.0 {
        return format!("{:.1}m", secs / 60.0);
    }
    format!("{secs:.0}s")
}

#[allow(clippy::option_if_let_else)]
fn render_recent_activity(model: &DashboardModel) -> String {
    if let Some(ref state) = model.daemon_state {
        let at_str = state.last_scan.at.as_deref().map_or("never", extract_time);
        format!(
            "activity last-scan={at_str} candidates={} deleted={} errors={}",
            state.last_scan.candidates, state.last_scan.deleted, state.counters.errors,
        )
    } else {
        String::from("activity unavailable while degraded")
    }
}

#[allow(clippy::option_if_let_else)]
fn render_ballast_quick(model: &DashboardModel, theme: &Theme) -> String {
    if let Some(ref state) = model.daemon_state {
        let summary = model.ballast_summary();
        let label = summary.status_level();
        let palette = ballast_status_palette(label, &theme.palette);
        let badge = status_badge(label, palette, theme.accessibility);
        format!(
            "ballast {badge} available={} released={}",
            summary.files_label(),
            state.ballast.released,
        )
    } else {
        let badge = status_badge("UNKNOWN", theme.palette.muted, theme.accessibility);
        format!("ballast {badge} unavailable")
    }
}

#[allow(clippy::option_if_let_else)]
fn render_extended_counters(model: &DashboardModel) -> String {
    use std::fmt::Write as _;

    if let Some(ref state) = model.daemon_state {
        let policy = if state.policy_mode.is_empty() {
            "unknown"
        } else {
            &state.policy_mode
        };
        let dropped_warn = if state.counters.dropped_log_events > 0 {
            " \u{26a0}"
        } else {
            ""
        };
        let mut out = format!(
            "runtime scans={} deletions={} errors={} dropped={}{dropped_warn}",
            state.counters.scans,
            state.counters.deletions,
            state.counters.errors,
            state.counters.dropped_log_events,
        );
        let _ = write!(
            out,
            "\n  freed={} rss={} uptime={}",
            human_freed(state.counters.bytes_freed, state.counters.freed_basis),
            human_bytes(state.memory_rss_bytes),
            human_duration(state.uptime_seconds),
        );
        let _ = write!(
            out,
            "\n  pid={} policy={} adapters(r/e)={}/{}",
            state.pid, policy, model.adapter_reads, model.adapter_errors
        );
        out
    } else {
        format!(
            "counters unavailable\n  adapters(r/e)={}/{}",
            model.adapter_reads, model.adapter_errors
        )
    }
}

// ──────────────────── S2: Timeline ────────────────────

fn render_timeline(model: &DashboardModel, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let layout = build_timeline_layout(model.terminal_size.0, model.terminal_size.1);

    // ── Filter bar ──
    let filter_bar = layout
        .placements
        .iter()
        .find(|p| p.pane == TimelinePane::FilterBar && p.visible);
    if filter_bar.is_some() {
        let follow_indicator = if model.timeline_follow {
            " [FOLLOW]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "filter={}{follow_indicator}",
            model.timeline_filter.label(),
        );
    }

    // ── Data-source header ──
    let source_label = match model.timeline_source {
        DataSource::Sqlite => "SQLite",
        DataSource::Jsonl => "JSONL",
        DataSource::None => "none",
    };
    let health_badge = if model.timeline_source == DataSource::None {
        status_badge("NO DATA", theme.palette.muted, theme.accessibility)
    } else if model.timeline_partial {
        status_badge("PARTIAL", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("OK", theme.palette.success, theme.accessibility)
    };
    let _ = writeln!(out, "data-source={source_label} {health_badge}");

    if !model.timeline_diagnostics.is_empty() {
        let _ = writeln!(out, "  diag: {}", model.timeline_diagnostics);
    }

    // ── Filtered event list ──
    let filtered = model.timeline_filtered_events();
    let total = model.timeline_events.len();
    let shown = filtered.len();
    let _ = writeln!(out, "events={shown}/{total}");

    let _ = writeln!(out);
    if filtered.is_empty() {
        if total == 0 {
            let _ = writeln!(
                out,
                "No timeline events available. The daemon must be running with"
            );
            let _ = writeln!(out, "telemetry enabled to populate this screen.");
        } else {
            let _ = writeln!(
                out,
                "No events match the current filter ({}).",
                model.timeline_filter.label()
            );
            let _ = writeln!(out, "Press f to cycle the severity filter.");
        }
    } else {
        let list_visible = layout
            .placements
            .iter()
            .find(|p| p.pane == TimelinePane::EventList && p.visible);
        let max_rows = list_visible.map_or(shown, |p| usize::from(p.rect.height));

        // Compute visible window around selected item.
        let window_start = model
            .timeline_selected
            .saturating_sub(max_rows / 2)
            .min(shown.saturating_sub(max_rows));
        let window_end = (window_start + max_rows).min(shown);

        for (idx, event) in filtered[window_start..window_end].iter().enumerate() {
            let abs_idx = window_start + idx;
            let cursor = if abs_idx == model.timeline_selected {
                ">"
            } else {
                " "
            };
            render_event_row(cursor, event, theme, out);
        }
    }

    // ── Detail pane (wide layout only) ──
    let detail_visible = layout
        .placements
        .iter()
        .any(|p| p.pane == TimelinePane::EventDetail && p.visible);
    if detail_visible && let Some(event) = model.timeline_selected_event() {
        let _ = writeln!(out);
        let width = usize::from(model.terminal_size.0).max(40);
        let _ = writeln!(out, "{}", section_header("Event Detail", width));
        render_event_detail(event, theme, out);
    }

    // ── Status footer ──
    let footer_visible = layout
        .placements
        .iter()
        .any(|p| p.pane == TimelinePane::StatusFooter && p.visible);
    if footer_visible {
        write_navigation_hint(
            model,
            out,
            "j/k or \u{2191}/\u{2193} navigate  f filter  F follow  r refresh  ? help  : palette",
            "j/k navigate  f filter  F follow  r refresh",
        );
    }
}

fn render_event_row(cursor: &str, event: &TimelineEvent, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let time = extract_time(&event.timestamp);
    let sev_badge = severity_badge(&event.severity, theme);
    let path_short = event.path.as_deref().map_or("-", |p| truncate_path(p, 30));
    let size_str = event.size_bytes.map(human_bytes).unwrap_or_default();
    let success_marker = match event.success {
        Some(true) => " \u{2713}",
        Some(false) => " \u{2717}",
        None => "",
    };
    let decision_link = event
        .decision_id
        .as_deref()
        .map_or_else(String::new, |id| format!(" \u{2192} decision {id}"));
    let _ = writeln!(
        out,
        "{cursor} {time} {sev_badge} {:<20} {path_short} {size_str}{success_marker}{decision_link}",
        event.event_type,
    );
}

fn render_event_detail(event: &TimelineEvent, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "  timestamp:  {}", event.timestamp);
    let _ = writeln!(out, "  event-type: {}", event.event_type);
    let sev_badge = severity_badge(&event.severity, theme);
    let _ = writeln!(out, "  severity:   {sev_badge}");

    if let Some(ref path) = event.path {
        let _ = writeln!(out, "  path:       {path}");
    }
    if let Some(size) = event.size_bytes {
        let _ = writeln!(out, "  size:       {} ({size} bytes)", human_bytes(size));
    }
    if let Some(score) = event.score {
        let _ = writeln!(out, "  score:      {score:.4}");
    }
    if let Some(ref level) = event.pressure_level {
        let _ = writeln!(out, "  pressure:   {level}");
    }
    if let Some(pct) = event.free_pct {
        let _ = writeln!(out, "  free:       {pct:.1}%");
    }
    if let Some(success) = event.success {
        let marker = if success { "yes" } else { "no" };
        let _ = writeln!(out, "  success:    {marker}");
    }
    if let Some(ref code) = event.error_code {
        let _ = writeln!(out, "  error-code: {code}");
    }
    if let Some(ref msg) = event.error_message {
        let _ = writeln!(out, "  error:      {msg}");
    }
    if let Some(ms) = event.duration_ms {
        let _ = writeln!(out, "  duration:   {ms}ms");
    }
    if let Some(ref details) = event.details {
        let _ = writeln!(out, "  details:    {details}");
    }
}

fn severity_badge(severity: &str, theme: &Theme) -> String {
    let (palette, label) = match severity {
        "critical" => (theme.palette.critical, "CRITICAL"),
        "warning" => (theme.palette.warning, "WARNING"),
        "info" => (theme.palette.accent, "INFO"),
        _ => (theme.palette.muted, severity),
    };
    status_badge(label, palette, theme.accessibility)
}

// ──────────────────── S6: Log Search ────────────────────

fn render_log_search(model: &DashboardModel, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;

    let layout = build_log_search_layout(model.terminal_size.0, model.terminal_size.1);
    let source_label = match model.log_search.source {
        DataSource::Sqlite => "SQLite",
        DataSource::Jsonl => "JSONL",
        DataSource::None => "none",
    };
    let _ = writeln!(
        out,
        "query={} source={source_label} {}",
        log_search_query_text(model),
        log_search_status_text(model),
    );
    if !model.log_search.diagnostics.is_empty() {
        let _ = writeln!(out, "  diag: {}", model.log_search.diagnostics);
    }

    let entries = &model.log_search.results;
    let _ = writeln!(out);
    if entries.is_empty() {
        let _ = writeln!(out, "{}", log_search_empty_text(model));
    } else {
        let selected = model
            .log_search
            .selected
            .min(entries.len().saturating_sub(1));
        let list_visible = layout
            .placements
            .iter()
            .find(|p| p.pane == LogSearchPane::LogList && p.visible);
        let max_rows = list_visible.map_or(entries.len(), |p| usize::from(p.rect.height));
        let window_start = selected
            .saturating_sub(max_rows / 2)
            .min(entries.len().saturating_sub(max_rows));
        let window_end = (window_start + max_rows).min(entries.len());
        for (idx, event) in entries
            .iter()
            .enumerate()
            .take(window_end)
            .skip(window_start)
        {
            let cursor = if idx == selected { ">" } else { " " };
            render_event_row(cursor, event, theme, out);
        }
    }

    let detail_visible = layout
        .placements
        .iter()
        .any(|p| p.pane == LogSearchPane::EntryDetail && p.visible);
    if detail_visible && !entries.is_empty() {
        let selected = model
            .log_search
            .selected
            .min(entries.len().saturating_sub(1));
        let _ = writeln!(out);
        let width = usize::from(model.terminal_size.0).max(40);
        let _ = writeln!(out, "{}", section_header("Entry Detail", width));
        render_event_detail(&entries[selected], theme, out);
    }

    write_navigation_hint(
        model,
        out,
        "/ search  n/p page  c clear  j/k navigate  Enter open on Timeline  r refresh  ? help  : palette",
        "/ search  n/p page  c clear  j/k navigate  Enter open on Timeline",
    );
}

// ──────────────────── S3: Explainability ────────────────────

fn render_explainability(model: &DashboardModel, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let width = usize::from(model.terminal_size.0).max(40);

    // ── Data-source header ──
    let source_label = match model.explainability_source {
        DataSource::Sqlite => "SQLite",
        DataSource::Jsonl => "JSONL",
        DataSource::None => "none",
    };
    let health_badge = if model.explainability_source == DataSource::None {
        status_badge("NO DATA", theme.palette.muted, theme.accessibility)
    } else if model.explainability_partial {
        status_badge("PARTIAL", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("OK", theme.palette.success, theme.accessibility)
    };

    let _ = writeln!(
        out,
        "data-source={source_label} {health_badge} decisions={}",
        model.explainability_decisions.len(),
    );

    if !model.explainability_diagnostics.is_empty() {
        let _ = writeln!(out, "  diag: {}", model.explainability_diagnostics);
    }

    // ── Policy mode indicator ──
    if let Some(ref state) = model.daemon_state {
        let pressure_badge = status_badge(
            &state.pressure.overall.to_ascii_uppercase(),
            theme.palette.for_pressure_level(&state.pressure.overall),
            theme.accessibility,
        );
        let _ = writeln!(
            out,
            "pressure={pressure_badge} scans={} deletions={} errors={}",
            state.counters.scans, state.counters.deletions, state.counters.errors,
        );
    }

    // ── Empty state ──
    if model.explainability_decisions.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "No decision evidence available. The daemon must be running with"
        );
        let _ = writeln!(out, "telemetry enabled to populate this screen.");
        let _ = writeln!(
            out,
            "Press r to force refresh, or check daemon status with key 1."
        );
        write_navigation_hint(
            model,
            out,
            "j/k or \u{2191}/\u{2193} navigate  Enter/Space expand  d close detail  r refresh  ? help  : palette",
            "j/k navigate  Enter/Space detail  d close  r refresh",
        );
        return;
    }

    // ── Decisions list ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Recent Decisions", width));

    for (i, decision) in model.explainability_decisions.iter().enumerate() {
        let cursor = if i == model.explainability_selected {
            ">"
        } else {
            " "
        };
        let action_badge = action_badge(&decision.action, theme);
        let veto_marker = if decision.vetoed { " VETOED" } else { "" };
        let path_short = truncate_path(&decision.path, 40);
        let time = extract_time(&decision.timestamp);
        let _ = writeln!(
            out,
            "{cursor} #{:<4} {time} {action_badge}{veto_marker}  score={:.2}  P(abn)={:.2}  {}  {}",
            decision.decision_id,
            decision.total_score,
            decision.posterior_abandoned,
            human_bytes(decision.size_bytes),
            path_short,
        );
    }

    // ── Detail pane (expanded for selected decision) ──
    if model.explainability_detail {
        if let Some(decision) = model.explainability_selected_decision() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", section_header("Decision Detail", width));
            render_decision_detail(decision, theme, width, out);
        }
    } else {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Press Enter/Space to expand detail for selected decision"
        );
    }

    write_navigation_hint(
        model,
        out,
        "j/k or \u{2191}/\u{2193} navigate  Enter/Space expand  d close detail  r refresh  ? help  : palette",
        "j/k navigate  Enter/Space detail  d close  r refresh",
    );
}

fn render_decision_detail(
    decision: &DecisionEvidence,
    theme: &Theme,
    width: usize,
    out: &mut String,
) {
    use std::fmt::Write as _;

    // ── Identity ──
    let _ = writeln!(out, "  decision-id: #{}", decision.decision_id);
    let _ = writeln!(out, "  timestamp:   {}", decision.timestamp);
    let _ = writeln!(out, "  path:        {}", decision.path);
    let _ = writeln!(
        out,
        "  size:        {} ({} bytes)",
        human_bytes(decision.size_bytes),
        decision.size_bytes
    );
    let _ = writeln!(out, "  age:         {}", human_duration(decision.age_secs));

    // ── Action & Policy ──
    let act_badge = action_badge(&decision.action, theme);
    let _ = writeln!(out, "  action:      {act_badge}");
    if let Some(ref effective) = decision.effective_action {
        let eff_badge = action_badge(effective, theme);
        let _ = writeln!(out, "  effective:   {eff_badge}");
    }
    let _ = writeln!(out, "  policy-mode: {}", decision.policy_mode);

    // ── Veto ──
    if decision.vetoed {
        let veto_badge = status_badge("VETOED", theme.palette.danger, theme.accessibility);
        let _ = writeln!(out, "  veto:        {veto_badge}");
        if let Some(ref reason) = decision.veto_reason {
            let _ = writeln!(out, "  veto-reason: {reason}");
        }
    }

    // ── Guard status ──
    if let Some(ref guard) = decision.guard_status {
        let _ = writeln!(out, "  guard:       {guard}");
    }

    // ── Factor breakdown ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Factor Breakdown", width));
    let bar_width = (width / 3).clamp(10, 30);
    render_factor_bar(
        out,
        "location ",
        decision.factors.location,
        bar_width,
        theme,
    );
    render_factor_bar(out, "name     ", decision.factors.name, bar_width, theme);
    render_factor_bar(out, "age      ", decision.factors.age, bar_width, theme);
    render_factor_bar(out, "size     ", decision.factors.size, bar_width, theme);
    render_factor_bar(
        out,
        "structure",
        decision.factors.structure,
        bar_width,
        theme,
    );
    let _ = writeln!(
        out,
        "  pressure-multiplier: {:.2}x",
        decision.factors.pressure_multiplier
    );
    let _ = writeln!(out, "  total-score: {:.4}", decision.total_score);

    // ── Bayesian decision ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Bayesian Decision", width));
    let _ = writeln!(
        out,
        "  P(abandoned):     {:.4}",
        decision.posterior_abandoned
    );
    let _ = writeln!(
        out,
        "  E[loss|keep]:     {:.2}",
        decision.expected_loss_keep
    );
    let _ = writeln!(
        out,
        "  E[loss|delete]:   {:.2}",
        decision.expected_loss_delete
    );
    let _ = writeln!(out, "  calibration:      {:.4}", decision.calibration_score);

    // ── Uncertainty indicator ──
    let confidence_level = if decision.calibration_score >= 0.85 {
        "HIGH"
    } else if decision.calibration_score >= 0.60 {
        "MODERATE"
    } else {
        "LOW"
    };
    let confidence_palette = if decision.calibration_score >= 0.85 {
        theme.palette.success
    } else if decision.calibration_score >= 0.60 {
        theme.palette.warning
    } else {
        theme.palette.danger
    };
    let confidence_badge = status_badge(confidence_level, confidence_palette, theme.accessibility);
    let _ = writeln!(out, "  confidence:       {confidence_badge}");

    // ── Summary ──
    if !decision.summary.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "  summary: {}", decision.summary);
    }
}

/// Render a horizontal bar for a single scoring factor (0.0..=1.0).
fn render_factor_bar(out: &mut String, label: &str, value: f64, width: usize, _theme: &Theme) {
    use std::fmt::Write as _;
    let clamped = value.clamp(0.0, 1.0);
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let filled = (clamped * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    let _ = writeln!(
        out,
        "  {label} [{}{} ] {:.2}",
        "█".repeat(filled),
        "░".repeat(empty),
        value,
    );
}

fn action_badge(action: &str, theme: &Theme) -> String {
    let (palette, label) = match action {
        "delete" => (theme.palette.danger, "DELETE"),
        "keep" => (theme.palette.success, "KEEP"),
        "review" => (theme.palette.warning, "REVIEW"),
        _ => (theme.palette.muted, action),
    };
    status_badge(label, palette, theme.accessibility)
}

/// Truncate a path string for display, keeping the tail end (shared,
/// char-boundary-safe implementation in `core::paths`).
fn truncate_path(path: &str, max_len: usize) -> &str {
    crate::core::paths::truncate_display_tail(path, max_len)
}

// ──────────────────── S4: Candidates ────────────────────

#[allow(clippy::too_many_lines)]
fn render_candidates(model: &DashboardModel, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let width = usize::from(model.terminal_size.0).max(40);

    // ── Data-source header ──
    let source_label = match model.candidates_source {
        DataSource::Sqlite => "SQLite",
        DataSource::Jsonl => "JSONL",
        DataSource::None => "none",
    };
    let health_badge = if model.candidates_source == DataSource::None {
        status_badge("NO DATA", theme.palette.muted, theme.accessibility)
    } else if model.candidates_partial {
        status_badge("PARTIAL", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("OK", theme.palette.success, theme.accessibility)
    };

    let _ = writeln!(
        out,
        "data-source={source_label} {health_badge} candidates={}",
        model.candidates_list.len(),
    );

    if !model.candidates_diagnostics.is_empty() {
        let _ = writeln!(out, "  diag: {}", model.candidates_diagnostics);
    }

    // ── Sort indicator ──
    let _ = writeln!(out, "sort={}", model.candidates_sort.label());

    // ── Policy context ──
    if let Some(ref state) = model.daemon_state {
        let pressure_badge = status_badge(
            &state.pressure.overall.to_ascii_uppercase(),
            theme.palette.for_pressure_level(&state.pressure.overall),
            theme.accessibility,
        );
        let _ = writeln!(
            out,
            "pressure={pressure_badge} scans={} deletions={} errors={}",
            state.counters.scans, state.counters.deletions, state.counters.errors,
        );
    }

    // ── Empty state ──
    if model.candidates_list.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "No scan candidates available. The daemon must be running with"
        );
        let _ = writeln!(out, "telemetry enabled to populate this screen.");
        let _ = writeln!(
            out,
            "Press r to force refresh, or check daemon status with key 1."
        );
        write_navigation_hint(
            model,
            out,
            "j/k or \u{2191}/\u{2193} navigate  Enter/Space expand  d close  s sort  r refresh  ? help  : palette",
            "j/k navigate  Enter/Space detail  s sort  r refresh",
        );
        return;
    }

    // ── Candidate ranking list ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Scan Candidates", width));

    // Column headers.
    let _ = writeln!(
        out,
        "  {:<4} {:<8} {:<6} {:<10} {:<8} {:<6} PATH",
        "#", "ACTION", "SCORE", "SIZE", "AGE", "VETO"
    );

    for (i, candidate) in model.candidates_list.iter().enumerate() {
        let cursor = if i == model.candidates_selected {
            ">"
        } else {
            " "
        };
        let action_badge = action_badge(&candidate.action, theme);
        let veto_col = if candidate.vetoed { "YES" } else { "-" };
        let age_str = human_duration(candidate.age_secs);
        let size_str = human_bytes(candidate.size_bytes);
        let path_short = truncate_path(&candidate.path, 40);
        let _ = writeln!(
            out,
            "{cursor} {:<4} {action_badge} {:.2}  {:<10} {:<8} {:<6} {}",
            candidate.decision_id, candidate.total_score, size_str, age_str, veto_col, path_short,
        );
    }

    // ── Vetoed summary ──
    let vetoed_count = model.candidates_list.iter().filter(|c| c.vetoed).count();
    if vetoed_count > 0 {
        let _ = writeln!(out);
        let veto_badge = status_badge("VETOED", theme.palette.danger, theme.accessibility);
        let _ = writeln!(
            out,
            "{vetoed_count} candidate(s) {veto_badge} — protected from deletion"
        );
    }

    // ── Reclaim estimate ──
    let total_reclaimable: u64 = model
        .candidates_list
        .iter()
        .filter(|c| !c.vetoed && c.action == "delete")
        .map(|c| c.size_bytes)
        .sum();
    if total_reclaimable > 0 {
        let _ = writeln!(
            out,
            "estimated reclaimable: {}",
            human_bytes(total_reclaimable)
        );
    }

    // ── Detail pane (expanded for selected candidate) ──
    if model.candidates_detail {
        if let Some(candidate) = model.candidates_selected_item() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", section_header("Candidate Detail", width));
            render_candidate_detail(candidate, theme, width, out);
        }
    } else {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Press Enter/Space to expand detail for selected candidate"
        );
    }

    write_navigation_hint(
        model,
        out,
        "j/k or \u{2191}/\u{2193} navigate  Enter/Space expand  d close  s sort  r refresh  ? help  : palette",
        "j/k navigate  Enter/Space detail  s sort  r refresh",
    );
}

fn render_candidate_detail(
    candidate: &DecisionEvidence,
    theme: &Theme,
    width: usize,
    out: &mut String,
) {
    use std::fmt::Write as _;

    // ── Identity ──
    let _ = writeln!(out, "  decision-id: #{}", candidate.decision_id);
    let _ = writeln!(out, "  timestamp:   {}", candidate.timestamp);
    let _ = writeln!(out, "  path:        {}", candidate.path);
    let _ = writeln!(
        out,
        "  size:        {} ({} bytes)",
        human_bytes(candidate.size_bytes),
        candidate.size_bytes
    );
    let _ = writeln!(out, "  age:         {}", human_duration(candidate.age_secs));

    // ── Action & Policy ──
    let ab = action_badge(&candidate.action, theme);
    let _ = writeln!(out, "  action:      {ab}");
    if let Some(ref effective) = candidate.effective_action {
        let eff_badge = action_badge(effective, theme);
        let _ = writeln!(out, "  effective:   {eff_badge}");
    }
    let _ = writeln!(out, "  policy-mode: {}", candidate.policy_mode);

    // ── Safety / Veto ──
    if candidate.vetoed {
        let veto_badge = status_badge("VETOED", theme.palette.danger, theme.accessibility);
        let _ = writeln!(out, "  veto:        {veto_badge}");
        if let Some(ref reason) = candidate.veto_reason {
            let _ = writeln!(out, "  veto-reason: {reason}");
        }
    } else {
        let safe_badge = status_badge("CLEAR", theme.palette.success, theme.accessibility);
        let _ = writeln!(out, "  safety:      {safe_badge}");
    }

    // ── Guard status ──
    if let Some(ref guard) = candidate.guard_status {
        let _ = writeln!(out, "  guard:       {guard}");
    }

    // ── Score breakdown ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Score Breakdown", width));
    let bar_width = (width / 3).clamp(10, 30);
    render_factor_bar(
        out,
        "location ",
        candidate.factors.location,
        bar_width,
        theme,
    );
    render_factor_bar(out, "name     ", candidate.factors.name, bar_width, theme);
    render_factor_bar(out, "age      ", candidate.factors.age, bar_width, theme);
    render_factor_bar(out, "size     ", candidate.factors.size, bar_width, theme);
    render_factor_bar(
        out,
        "structure",
        candidate.factors.structure,
        bar_width,
        theme,
    );
    let _ = writeln!(
        out,
        "  pressure-multiplier: {:.2}x",
        candidate.factors.pressure_multiplier
    );
    let _ = writeln!(out, "  total-score: {:.4}", candidate.total_score);

    // ── Decision statistics ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Decision Statistics", width));
    let _ = writeln!(
        out,
        "  P(abandoned):     {:.4}",
        candidate.posterior_abandoned
    );
    let _ = writeln!(
        out,
        "  E[loss|keep]:     {:.2}",
        candidate.expected_loss_keep
    );
    let _ = writeln!(
        out,
        "  E[loss|delete]:   {:.2}",
        candidate.expected_loss_delete
    );
    let _ = writeln!(
        out,
        "  calibration:      {:.4}",
        candidate.calibration_score
    );

    // ── Confidence badge ──
    let confidence_level = if candidate.calibration_score >= 0.85 {
        "HIGH"
    } else if candidate.calibration_score >= 0.60 {
        "MODERATE"
    } else {
        "LOW"
    };
    let confidence_palette = if candidate.calibration_score >= 0.85 {
        theme.palette.success
    } else if candidate.calibration_score >= 0.60 {
        theme.palette.warning
    } else {
        theme.palette.danger
    };
    let confidence_badge = status_badge(confidence_level, confidence_palette, theme.accessibility);
    let _ = writeln!(out, "  confidence:       {confidence_badge}");

    // ── Summary ──
    if !candidate.summary.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "  summary: {}", candidate.summary);
    }
}

// ──────────────────── S7: Diagnostics ────────────────────

#[allow(clippy::too_many_lines)]
fn render_diagnostics(model: &DashboardModel, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let width = usize::from(model.terminal_size.0).max(40);

    // ── Dashboard health ──
    let mode_badge = if model.degraded {
        status_badge("DEGRADED", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("NORMAL", theme.palette.success, theme.accessibility)
    };
    let _ = writeln!(out, "{}", section_header("Dashboard Health", width));
    let _ = writeln!(out, "  mode:          {mode_badge}");
    let _ = writeln!(
        out,
        "  tick:          {} (refresh={}ms)",
        model.tick,
        model.refresh.as_millis(),
    );
    let _ = writeln!(out, "  missed-ticks:  {}", model.missed_ticks);

    // ── Policy mode ──
    if let Some(ref state) = model.daemon_state
        && !state.policy_mode.is_empty()
    {
        let policy_badge = status_badge(
            &state.policy_mode.to_ascii_uppercase(),
            policy_mode_palette(&state.policy_mode, &theme.palette),
            theme.accessibility,
        );
        let _ = writeln!(out, "  policy:        {policy_badge}");
    }

    // ── Last fetch staleness ──
    let fetch_label = model.last_fetch.map_or_else(
        || String::from("never"),
        |t| format!("{}ms ago", t.elapsed().as_millis()),
    );
    let _ = writeln!(out, "  last-fetch:    {fetch_label}");
    let _ = writeln!(out, "  notifications: {} active", model.notifications.len());

    // ── Dropped log events ──
    if let Some(ref state) = model.daemon_state {
        let dropped = state.counters.dropped_log_events;
        if dropped > 0 {
            let warn_badge = status_badge("WARN", theme.palette.warning, theme.accessibility);
            let _ = writeln!(out, "  dropped-logs:  {dropped} {warn_badge}");
        } else {
            let _ = writeln!(out, "  dropped-logs:  0");
        }
    }

    // ── Frame timing ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Frame Timing", width));

    if let Some((current, avg, min, max)) = model.frame_time_stats() {
        let _ = writeln!(
            out,
            "  current: {current:.1}ms  avg: {avg:.1}ms  min: {min:.1}ms  max: {max:.1}ms",
        );

        #[allow(clippy::cast_precision_loss)]
        let budget_ms = model.refresh.as_millis() as f64;
        let budget_pct = if budget_ms > 0.0 {
            (avg / budget_ms) * 100.0
        } else {
            0.0
        };
        let budget_badge = if budget_pct > 80.0 {
            status_badge("OVER", theme.palette.danger, theme.accessibility)
        } else if budget_pct > 50.0 {
            status_badge("HIGH", theme.palette.warning, theme.accessibility)
        } else {
            status_badge("OK", theme.palette.success, theme.accessibility)
        };
        let _ = writeln!(
            out,
            "  budget:  {budget_pct:.0}% of {budget_ms:.0}ms {budget_badge}",
        );

        // Sparkline of recent frame times.
        let normalized = model.frame_times.normalized();
        if !normalized.is_empty() {
            let trace = sparkline(&normalized);
            let _ = writeln!(
                out,
                "  history: {trace} ({} samples)",
                model.frame_times.len(),
            );
        }
    } else {
        let _ = writeln!(out, "  no frame data yet");
    }

    // ── Data adapters ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Data Adapters", width));

    let adapter_total = model.adapter_reads + model.adapter_errors;
    #[allow(clippy::cast_precision_loss)]
    let error_rate = if adapter_total > 0 {
        (model.adapter_errors as f64 / adapter_total as f64) * 100.0
    } else {
        0.0
    };
    let adapter_badge = if model.adapter_errors == 0 {
        status_badge("OK", theme.palette.success, theme.accessibility)
    } else if error_rate < 10.0 {
        status_badge("DEGRADED", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("FAILING", theme.palette.danger, theme.accessibility)
    };
    let _ = writeln!(
        out,
        "  state-adapter: {adapter_badge} reads={} errors={} ({error_rate:.0}%)",
        model.adapter_reads, model.adapter_errors,
    );

    // ── Telemetry backends ──
    let sources = [
        ("timeline", model.timeline_source, model.timeline_partial),
        (
            "explainability",
            model.explainability_source,
            model.explainability_partial,
        ),
        (
            "candidates",
            model.candidates_source,
            model.candidates_partial,
        ),
    ];
    for (name, source, partial) in &sources {
        let src_label = match source {
            DataSource::Sqlite => "SQLite",
            DataSource::Jsonl => "JSONL",
            DataSource::None => "none",
        };
        let src_badge = if matches!(source, DataSource::None) {
            status_badge("INACTIVE", theme.palette.muted, theme.accessibility)
        } else if *partial {
            status_badge("PARTIAL", theme.palette.warning, theme.accessibility)
        } else {
            status_badge("OK", theme.palette.success, theme.accessibility)
        };
        let _ = writeln!(out, "  {name:<16} {src_badge} source={src_label}");
    }

    // ── Terminal ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Terminal", width));
    let _ = writeln!(
        out,
        "  size:    {}x{}",
        model.terminal_size.0, model.terminal_size.1,
    );
    let _ = writeln!(
        out,
        "  theme:   {} spacing={}",
        color_mode_label(theme),
        spacing_mode_label(theme),
    );

    // ── Daemon process (verbose) ──
    if model.diagnostics_verbose {
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", section_header("Daemon Process", width));
        if let Some(ref state) = model.daemon_state {
            let _ = writeln!(out, "  version: {}", state.version);
            let _ = writeln!(out, "  pid:     {}", state.pid);
            let _ = writeln!(out, "  uptime:  {}", human_duration(state.uptime_seconds));
            let _ = writeln!(out, "  rss:     {}", human_bytes(state.memory_rss_bytes));
            let _ = writeln!(
                out,
                "  scans={} deletions={} errors={} dropped={}",
                state.counters.scans,
                state.counters.deletions,
                state.counters.errors,
                state.counters.dropped_log_events,
            );
            // Thread health (bd-rc-master-ajg1.4.11).
            let threads = [
                ("monitor", &state.threads.monitor),
                ("scanner", &state.threads.scanner),
                ("executor", &state.threads.executor),
                ("logger", &state.threads.logger),
            ];
            if threads.iter().all(|(_, t)| t.status.is_empty()) {
                let _ = writeln!(out, "  threads: not reported by this daemon");
            } else {
                for (name, thread) in threads {
                    let status = if thread.status.is_empty() {
                        "n/a".to_string()
                    } else {
                        thread.status.to_ascii_uppercase()
                    };
                    let heartbeat = thread.seconds_since_heartbeat.map_or_else(
                        || "heartbeat n/a".to_string(),
                        |s| format!("heartbeat {s}s ago"),
                    );
                    let _ = writeln!(out, "  thread {name:<8} {status:<8} {heartbeat}");
                }
            }
        } else {
            let _ = writeln!(out, "  daemon not connected");
        }

        // ── Screen state summary ──
        let _ = writeln!(out);
        let _ = writeln!(out, "{}", section_header("Screen State", width));
        let _ = writeln!(out, "  active:      {}", screen_label(model.screen));
        let _ = writeln!(out, "  history:     {} entries", model.screen_history.len());
        let _ = writeln!(out, "  rate-mounts: {} tracked", model.rate_histories.len());
        let _ = writeln!(
            out,
            "  timeline:    {} events (filter={})",
            model.timeline_events.len(),
            model.timeline_filter.label(),
        );
        let _ = writeln!(
            out,
            "  decisions:   {}",
            model.explainability_decisions.len(),
        );
        let _ = writeln!(
            out,
            "  candidates:  {} (sort={})",
            model.candidates_list.len(),
            model.candidates_sort.label(),
        );
    }

    // ── Navigation hint ──
    let verbose_label = if model.diagnostics_verbose {
        "on"
    } else {
        "off"
    };
    write_navigation_hint(
        model,
        out,
        &format!("V verbose ({verbose_label})  r refresh  ? help  : palette  q quit"),
        "V verbose  r refresh  q quit",
    );
}

// ──────────────────── S5: Ballast Operations ────────────────────

fn render_ballast(model: &DashboardModel, theme: &Theme, out: &mut String) {
    use std::fmt::Write as _;
    let width = usize::from(model.terminal_size.0).max(40);

    // ── Data-source header ──
    let source_label = match model.ballast_source {
        DataSource::Sqlite => "SQLite",
        DataSource::Jsonl => "JSONL",
        DataSource::None => "none",
    };
    let health_badge = if model.ballast_source == DataSource::None {
        status_badge("NO DATA", theme.palette.muted, theme.accessibility)
    } else if model.ballast_partial {
        status_badge("PARTIAL", theme.palette.warning, theme.accessibility)
    } else {
        status_badge("OK", theme.palette.success, theme.accessibility)
    };

    let _ = writeln!(
        out,
        "data-source={source_label} {health_badge} volumes={}",
        model.ballast_volumes.len(),
    );

    if !model.ballast_diagnostics.is_empty() {
        let _ = writeln!(out, "  diag: {}", model.ballast_diagnostics);
    }

    // ── Aggregate ballast state from daemon ──
    if let Some(ref state) = model.daemon_state {
        let summary = model.ballast_summary();
        let released = state.ballast.released;
        let label = summary.status_level();
        let aggregate_badge = status_badge(
            label,
            ballast_status_palette(label, &theme.palette),
            theme.accessibility,
        );
        let _ = writeln!(
            out,
            "ballast: {} available, {released} released {aggregate_badge}",
            summary.files_label(),
        );
    }

    // ── Empty state ──
    if model.ballast_volumes.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "No ballast volume data available. The daemon must be running with"
        );
        let _ = writeln!(out, "ballast pools configured to populate this screen.");
        let _ = writeln!(
            out,
            "Press r to force refresh, or check daemon status with key 1."
        );
        write_navigation_hint(
            model,
            out,
            "j/k or \u{2191}/\u{2193} navigate  Enter/Space expand  d close  r refresh  ? help  : palette",
            "j/k navigate  Enter/Space detail  d close  r refresh",
        );
        return;
    }

    // ── Volume inventory table ──
    let _ = writeln!(out);
    let _ = writeln!(out, "{}", section_header("Ballast Volumes", width));

    // Column headers.
    let _ = writeln!(
        out,
        "  {:<4} {:<12} {:<20} {:<8} {:<8} {:<10} RELEASABLE",
        "#", "STATUS", "MOUNT", "FILES", "FS", "STRATEGY"
    );

    for (i, vol) in model.ballast_volumes.iter().enumerate() {
        let cursor = if i == model.ballast_selected {
            ">"
        } else {
            " "
        };
        let status = vol.status_level();
        let status_color = ballast_status_palette(status, &theme.palette);
        let badge = status_badge(status, status_color, theme.accessibility);
        let files = vol.files_label();
        let mount_short = truncate_path(&vol.mount_point, 20);
        let releasable = vol.bytes_label();
        let _ = writeln!(
            out,
            "{cursor} {:<4} {badge} {:<20} {:<8} {:<8} {:<10} {}",
            i + 1,
            mount_short,
            files,
            vol.fs_type,
            vol.strategy,
            releasable,
        );
    }

    // ── Total releasable ──
    if let Some(total_releasable) = model.ballast_summary().releasable_bytes {
        let _ = writeln!(out, "total releasable: {}", human_bytes(total_releasable));
    } else {
        let _ = writeln!(out, "total releasable: unknown");
    }

    // ── Skipped summary ──
    let skipped_count = model.ballast_volumes.iter().filter(|v| v.skipped).count();
    if skipped_count > 0 {
        let skip_badge = status_badge("SKIPPED", theme.palette.muted, theme.accessibility);
        let _ = writeln!(out, "{skipped_count} volume(s) {skip_badge}");
    }

    // ── Detail pane ──
    if model.ballast_detail {
        if let Some(vol) = model.ballast_selected_volume() {
            let _ = writeln!(out);
            let _ = writeln!(out, "{}", section_header("Volume Detail", width));
            let quarantine = quarantine_inventory_label(model, &vol.mount_point);
            render_volume_detail(vol, theme, quarantine.as_deref(), out);
        }
    } else {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Press Enter/Space to expand detail for selected volume"
        );
    }

    write_navigation_hint(
        model,
        out,
        "j/k or \u{2191}/\u{2193} navigate  Enter/Space expand  d close  r refresh  ? help  : palette",
        "j/k navigate  Enter/Space detail  d close  r refresh",
    );
}

fn render_volume_detail(
    vol: &BallastVolume,
    theme: &Theme,
    quarantine: Option<&str>,
    out: &mut String,
) {
    use std::fmt::Write as _;

    let _ = writeln!(out, "  mount:      {}", vol.mount_point);
    let _ = writeln!(out, "  ballast:    {}", vol.ballast_dir);
    let _ = writeln!(out, "  fs-type:    {}", vol.fs_type);
    let _ = writeln!(out, "  strategy:   {}", vol.strategy);
    let _ = writeln!(out, "  files:      {}", vol.files_label());
    let _ = writeln!(out, "  releasable: {}", vol.bytes_label());
    let _ = writeln!(out, "  configured: {}", vol.configured_bytes_label());
    if let Some(quarantine) = quarantine {
        let _ = writeln!(out, "  quarantine: {quarantine}");
    }

    // Status badge.
    let status = vol.status_level();
    let status_color = ballast_status_palette(status, &theme.palette);
    let badge = status_badge(status, status_color, theme.accessibility);
    let _ = writeln!(out, "  status:     {badge}");

    if vol.skipped
        && let Some(ref reason) = vol.skip_reason
    {
        let _ = writeln!(out, "  skip-reason: {reason}");
    }

    for reason in &vol.refill_blockers {
        let _ = writeln!(out, "  refill:     {}", reason.explanation());
    }

    // Byte coverage stays accurate for mixed-size and adopted reserve files.
    if let Some(fill_pct) = vol.reserve_fill_percent() {
        let bar = gauge(fill_pct, 20);
        let _ = writeln!(out, "  fill: {bar}");
    }
}

fn ballast_status_palette(status: &str, palette: &ThemePalette) -> PaletteEntry {
    match status {
        "OK" => palette.success,
        "LOW" | "UNKNOWN" => palette.warning,
        "CRITICAL" | "EXHAUSTED" => palette.critical,
        _ => palette.muted,
    }
}

fn ballast_status_color(status: &str, palette: &ThemePalette) -> PackedRgba {
    match status {
        "OK" => palette.success_color(),
        "LOW" | "UNKNOWN" => palette.warning_color(),
        "CRITICAL" | "EXHAUSTED" => palette.critical_color(),
        _ => palette.muted_color(),
    }
}

/// Map policy mode string to a `PaletteEntry` for `status_badge`.
fn policy_mode_palette(mode: &str, palette: &ThemePalette) -> PaletteEntry {
    match mode {
        "enforce" => palette.success,
        "canary" => palette.warning,
        "observe" => palette.accent,
        "fallback_safe" => palette.critical,
        _ => palette.muted,
    }
}

/// Map policy mode string to a display color for frame-based rendering.
fn policy_mode_color(mode: &str, palette: &ThemePalette) -> PackedRgba {
    match mode {
        "enforce" => palette.success_color(),
        "canary" => palette.warning_color(),
        "observe" => palette.accent_color(),
        "fallback_safe" => palette.critical_color(),
        _ => palette.muted_color(),
    }
}

fn notification_badge(
    palette: &ThemePalette,
    accessibility: AccessibilityProfile,
    level: NotificationLevel,
) -> String {
    match level {
        NotificationLevel::Info => status_badge("INFO", palette.accent, accessibility),
        NotificationLevel::Warning => status_badge("WARN", palette.warning, accessibility),
        NotificationLevel::Error => status_badge("ERROR", palette.critical, accessibility),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;
    use crate::daemon::self_monitor::{
        BallastState, Counters, DaemonState, LastScanState, MountPressure, PressureState,
    };
    use crate::tui::model::{Overlay, SeverityFilter};

    fn sample_state(level: &str, free_pct: f64) -> DaemonState {
        DaemonState {
            version: String::from("0.1.0"),
            pid: 1234,
            started_at: String::from("2026-02-16T00:00:00Z"),
            uptime_seconds: 1_337,
            last_updated: String::from("2026-02-16T01:00:00Z"),
            pressure: PressureState {
                overall: level.to_string(),
                mounts: vec![MountPressure {
                    path: String::from("/"),
                    free_pct,
                    level: level.to_string(),
                    rate_bps: Some(-4096.0),
                }],
            },
            ballast: BallastState {
                available: 2,
                total: 4,
                released: 2,
            },
            last_scan: LastScanState {
                at: Some(String::from("2026-02-16T00:59:00Z")),
                candidates: 12,
                deleted: 3,
            },
            counters: Counters {
                scans: 100,
                deletions: 5,
                bytes_freed: 1_024_000,
                errors: 1,
                dropped_log_events: 0,
                freed_basis: crate::scanner::deletion::FreedBasis::Observed,
                bytes_freed_observed: None,
            },
            policy_mode: "enforce".into(),
            mount_controllers: Vec::new(),
            schema_version: 2,
            run_id: String::new(),
            rates: std::collections::BTreeMap::default(),
            threads: crate::daemon::self_monitor::ThreadsState::default(),
            cpu_secs_total: 0.0,
            cpu_budget: crate::daemon::cpu_budget::CpuBudgetState::default(),
            idle_reason: None,
            policy: crate::daemon::self_monitor::PolicyStateRecord::default(),
            stopped_at: None,
            exit_reason: None,
            memory_rss_bytes: 52_428_800,
            ..Default::default()
        }
    }

    #[test]
    fn render_includes_mode_and_dimensions() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![PathBuf::from("/tmp")],
            Duration::from_secs(1),
            (120, 42),
        );
        model.tick = 9;
        model.degraded = false;

        let frame = render(&model);
        assert!(frame.contains("NORMAL"));
        assert!(frame.contains("tick=9"));
        assert!(frame.contains("120x42"));
        assert!(frame.contains("[S1 Overview]"));
        assert!(frame.contains("theme="));
    }

    #[test]
    fn render_header_includes_active_preference_profile() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 42),
        );
        model.set_preference_profile(
            StartScreen::Timeline,
            DensityMode::Compact,
            HintVerbosity::Off,
            PreferenceProfileMode::SessionOverride,
        );
        let frame = render(&model);
        assert!(frame.contains("prefs mode=session"));
        assert!(frame.contains("start=timeline"));
        assert!(frame.contains("density=compact"));
        assert!(frame.contains("hints=off"));
    }

    #[test]
    fn render_reports_terminal_too_small() {
        let model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (30, 7),
        );

        let frame = render(&model);
        assert!(frame.contains("terminal-too-small"));
        assert!(frame.contains("need >= 40x8"));
    }

    #[test]
    fn hint_verbosity_off_hides_navigation_hints_but_keeps_safety_signal() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.degraded = false;
        model.daemon_state = Some(sample_state("red", 4.2));
        model.hint_verbosity = HintVerbosity::Off;
        model.screen = Screen::Overview;

        let frame = render(&model);
        assert!(!frame.contains("? help"));
        assert!(frame.contains("pressure"));
        assert!(frame.contains("RED"));
    }

    #[test]
    fn render_log_search_screen_shows_real_content() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.screen = Screen::LogSearch;
        let frame = render(&model);
        assert!(frame.contains("[S6 Logs]"));
        assert!(frame.contains("query=(newest entries)"), "{frame}");
        assert!(!frame.contains("implementation pending"));
    }

    #[test]
    fn render_shows_overlay_indicator() {
        use super::super::model::Overlay;
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.active_overlay = Some(Overlay::Help);
        let frame = render(&model);
        assert!(frame.contains("overlay"));
        assert!(frame.contains("Help"));
    }

    #[test]
    fn render_shows_notifications() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.push_notification(NotificationLevel::Error, "disk full".into());
        let frame = render(&model);
        assert!(frame.contains("disk full"));
        assert!(frame.contains("ERROR"));
        assert!(frame.contains("toast#"));
    }

    fn multi_mount_state() -> DaemonState {
        DaemonState {
            version: String::from("0.1.0"),
            pid: 4567,
            started_at: String::from("2026-02-16T00:00:00Z"),
            uptime_seconds: 7200,
            last_updated: String::from("2026-02-16T02:00:00Z"),
            pressure: PressureState {
                overall: String::from("yellow"),
                mounts: vec![
                    MountPressure {
                        path: String::from("/"),
                        free_pct: 22.5,
                        level: String::from("green"),
                        rate_bps: Some(-500.0),
                    },
                    MountPressure {
                        path: String::from("/data"),
                        free_pct: 8.3,
                        level: String::from("yellow"),
                        rate_bps: Some(2_000_000.0),
                    },
                ],
            },
            ballast: BallastState {
                available: 1,
                total: 4,
                released: 3,
            },
            last_scan: LastScanState {
                at: Some(String::from("2026-02-16T01:45:30.123Z")),
                candidates: 42,
                deleted: 7,
            },
            counters: Counters {
                scans: 200,
                deletions: 15,
                bytes_freed: 2_147_483_648,
                errors: 3,
                dropped_log_events: 1,
                freed_basis: crate::scanner::deletion::FreedBasis::Observed,
                bytes_freed_observed: None,
            },
            policy_mode: "enforce".into(),
            mount_controllers: Vec::new(),
            schema_version: 2,
            run_id: String::new(),
            rates: std::collections::BTreeMap::default(),
            threads: crate::daemon::self_monitor::ThreadsState::default(),
            cpu_secs_total: 0.0,
            cpu_budget: crate::daemon::cpu_budget::CpuBudgetState::default(),
            idle_reason: None,
            policy: crate::daemon::self_monitor::PolicyStateRecord::default(),
            stopped_at: None,
            exit_reason: None,
            memory_rss_bytes: 104_857_600,
            ..Default::default()
        }
    }

    #[test]
    fn overview_uses_layout_and_pressure_priority() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.degraded = false;
        model.daemon_state = Some(sample_state("red", 4.2));
        model
            .rate_histories
            .entry(String::from("/"))
            .or_insert_with(|| super::super::model::RateHistory::new(30))
            .push(-4096.0);

        let frame = render(&model);
        assert!(frame.contains("overview-layout=Wide"));
        assert!(frame.contains("[pressure-summary p0"));
        assert!(frame.contains("RED"));
        assert!(frame.contains("ballast"));
    }

    #[test]
    fn pressure_shows_per_mount_detail() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.daemon_state = Some(multi_mount_state());

        let frame = render(&model);
        // Both mounts appear with their paths.
        assert!(frame.contains("/data"));
        assert!(frame.contains("[GREEN]"));
        assert!(frame.contains("[YELLOW]"));
        // Mount with positive rate + free > 0 shows warning.
        assert!(frame.contains("\u{26a0}"));
        // Per-mount gauge present.
        assert!(frame.contains("22.5% free"));
        assert!(frame.contains("8.3% free"));
    }

    fn quota_model(now: chrono::DateTime<chrono::Utc>) -> DashboardModel {
        use crate::platform::quota::{TmpfsQuotaReport, TmpfsQuotaState};

        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![PathBuf::from("/")],
            Duration::from_secs(1),
            (80, 24),
        );
        model.degraded = false;
        let mut state = sample_state("green", 96.0);
        state.last_updated = now.to_rfc3339();
        state.tmpfs_quotas = TmpfsQuotaState {
            status: TmpfsQuotaStatus::Known,
            sampled_at: Some(now),
            report: TmpfsQuotaReport {
                restricted_to_uid: None,
                mounts: vec![TmpfsQuotaMount {
                    mount_point: PathBuf::from("/dev/shm"),
                    device_id: Some(7),
                    users: vec![UserQuotaUsage {
                        uid: 1000,
                        user: "builder".into(),
                        used_bytes: 970,
                        block_hard_limit_bytes: 1000,
                        used_inodes: 1,
                        inode_hard_limit: 100,
                        ..UserQuotaUsage::default()
                    }],
                    issues: Vec::new(),
                }],
                issues: Vec::new(),
            },
            observation_issue: None,
        };
        model.daemon_state = Some(state);
        model
    }

    fn quota_time() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339("2026-12-02T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    fn add_inode_mount(model: &mut DashboardModel, mount: &str, available: u64) {
        use crate::core::config::InodePressureConfig;
        use crate::daemon::mount_controller::MountController;
        use crate::monitor::inode_pressure::classify_inode_pressure;
        use crate::monitor::pid::PressureLevel;
        use crate::platform::pal::InodeStats;

        let state = model.daemon_state.as_mut().unwrap();
        let mut controller = MountController::new(
            PathBuf::from(mount),
            crate::daemon::mount_controller::MountControllerConfig::default(),
        )
        .record(std::time::Instant::now());
        controller.inode_pressure = classify_inode_pressure(
            InodeStats::new(10_000, 9_000, available).unwrap(),
            &InodePressureConfig::default(),
            PressureLevel::Green,
        );
        state.mount_controllers.push(controller);
        if !state.pressure.mounts.iter().any(|row| row.path == mount) {
            state.pressure.mounts.push(MountPressure {
                path: mount.into(),
                free_pct: 96.0,
                level: "green".into(),
                rate_bps: None,
            });
        }
    }

    fn inode_model(now: chrono::DateTime<chrono::Utc>) -> DashboardModel {
        let mut model = quota_model(now);
        model.daemon_state.as_mut().unwrap().tmpfs_quotas =
            crate::platform::quota::TmpfsQuotaState::default();
        add_inode_mount(&mut model, "/", 0);
        model
    }

    #[test]
    fn inode_pressure_explains_failed_allocations_beside_free_byte_capacity() {
        let now = quota_time();
        let theme = Theme::for_terminal(80, AccessibilityProfile::default());
        for (available, expected) in [
            (0, "CRITICAL"),
            (100, "RED"),
            (200, "ORANGE"),
            (500, "YELLOW"),
            (1_000, "GREEN"),
        ] {
            let mut model = quota_model(now);
            model.daemon_state.as_mut().unwrap().tmpfs_quotas =
                crate::platform::quota::TmpfsQuotaState::default();
            add_inode_mount(&mut model, "/", available);
            // Render from exact validated counters, not a rounded or damaged
            // serialized percentage, and do not confuse reserved free inodes
            // with the caller's available count.
            model.daemon_state.as_mut().unwrap().mount_controllers[0]
                .inode_pressure
                .as_mut()
                .unwrap()
                .free_pct = 99.9;
            let plain = render_pressure_summary_at(&model, &theme, 30, now);
            let styled = Text::from_lines(styled_pressure_summary_at(&model, &theme, 30, now))
                .to_plain_text();
            for text in [&plain, &styled] {
                let header = text.lines().next().unwrap();
                assert!(
                    header
                        .chars()
                        .take(20)
                        .collect::<String>()
                        .contains(&format!("INODES {expected}")),
                    "{text}"
                );
                assert!(
                    header.contains("GREEN"),
                    "byte pressure is unchanged: {text}"
                );
                assert!(
                    text.contains(&format!("available={available}/10000")),
                    "{text}"
                );
                assert!(!text.contains("99.9% free"), "{text}");
            }
            assert!(plain.contains("96.0%"), "{plain}");
        }
    }

    #[test]
    fn inode_pressure_needs_fresh_complete_mount_evidence() {
        let now = quota_time();
        let theme = Theme::for_terminal(80, AccessibilityProfile::default());
        for case in ["expired", "future", "stopped", "degraded", "missing_clock"] {
            let mut model = inode_model(now);
            let state = model.daemon_state.as_mut().unwrap();
            match case {
                "expired" => {
                    state.last_updated = (now - chrono::Duration::seconds(90)).to_rfc3339();
                }
                "future" => state.last_updated = (now + chrono::Duration::seconds(1)).to_rfc3339(),
                "stopped" => state.stopped_at = Some(now.to_rfc3339()),
                "degraded" => model.degraded = true,
                _ => state.last_updated.clear(),
            }
            for text in [
                render_pressure_summary_at(&model, &theme, 80, now),
                Text::from_lines(styled_pressure_summary_at(&model, &theme, 80, now))
                    .to_plain_text(),
            ] {
                assert!(text.contains("INODES STALE"), "{case}: {text}");
                assert!(!text.contains("available="), "{case}: {text}");
                assert!(!text.contains("INODES CRITICAL"), "{case}: {text}");
            }
        }

        for case in [
            "gap",
            "missing_mount",
            "invalid_counts",
            "invalid_level",
            "invalid_goal",
        ] {
            let mut model = inode_model(now);
            let state = model.daemon_state.as_mut().unwrap();
            match case {
                "gap" => state.pressure_observation_gaps.push(
                    crate::daemon::self_monitor::PressureObservationGap {
                        mount: "/".into(),
                        last_known_level: "critical".into(),
                        observation_age_secs: 30,
                        query_failures: vec!["pending".into()],
                    },
                ),
                "missing_mount" => state.pressure.mounts.clear(),
                _ => {
                    let evidence = state.mount_controllers[0].inode_pressure.as_mut().unwrap();
                    match case {
                        "invalid_counts" => evidence.free = evidence.total + 1,
                        "invalid_level" => evidence.level = "unrecognized".into(),
                        _ => evidence.target_available = evidence.total + 1,
                    }
                }
            }
            let presented = inode_presentation(&model, now).unwrap();
            assert_eq!(presented.label, "INODES UNKNOWN", "{case}");
            assert!(
                presented
                    .details
                    .iter()
                    .all(|line| !line.contains("available=")),
                "{case}"
            );
        }
    }

    #[test]
    fn inode_pressure_omits_current_mounts_without_finite_counters() {
        let now = quota_time();
        let mut model = inode_model(now);
        {
            let state = model.daemon_state.as_mut().unwrap();
            state.mount_controllers.clear();
            state.pressure.mounts.clear();
        }
        add_inode_mount(&mut model, "/", 1_000);
        add_inode_mount(&mut model, "/unsupported", 1_000);
        model
            .daemon_state
            .as_mut()
            .unwrap()
            .mount_controllers
            .last_mut()
            .unwrap()
            .inode_pressure = None;

        let presented = inode_presentation(&model, now).unwrap();
        assert_eq!(presented.label, "INODES GREEN");
        assert_eq!(presented.level, "green");
        assert_eq!(presented.details.len(), 1);

        // Missing current observations must still reduce coverage.
        model
            .daemon_state
            .as_mut()
            .unwrap()
            .pressure
            .mounts
            .retain(|mount| mount.path != "/unsupported");
        let presented = inode_presentation(&model, now).unwrap();
        assert_eq!(presented.label, "INODES PARTIAL");
        assert_eq!(presented.level, "yellow");
        assert!(
            presented
                .details
                .iter()
                .any(|line| line.contains("1 filesystem(s) unavailable"))
        );
    }

    #[test]
    fn inode_pressure_orders_severities_bounds_details_and_preserves_partial_coverage() {
        let now = quota_time();
        let mut model = inode_model(now);
        let state = model.daemon_state.as_mut().unwrap();
        state.mount_controllers.clear();
        state.pressure.mounts.clear();
        for index in 0..6 {
            add_inode_mount(
                &mut model,
                &format!("/inode-{index}\ncache"),
                if index == 5 { 0 } else { 100 },
            );
        }
        add_inode_mount(&mut model, "/unreported", 0);
        model.daemon_state.as_mut().unwrap().mount_controllers[6].inode_pressure = None;
        model
            .daemon_state
            .as_mut()
            .unwrap()
            .pressure
            .mounts
            .retain(|mount| mount.path != "/unreported");
        let presented = inode_presentation(&model, now).unwrap();
        assert_eq!(presented.label, "INODES CRITICAL PARTIAL");
        assert!(presented.details[0].contains("/inode-5\\ncache"));
        assert_eq!(
            presented
                .details
                .iter()
                .filter(|line| line.contains("available="))
                .count(),
            3
        );
        assert!(
            presented
                .details
                .iter()
                .any(|line| line.contains("3 more observed filesystems"))
        );
        assert!(
            presented
                .details
                .iter()
                .any(|line| line.contains("1 filesystem(s) unavailable"))
        );
        assert!(presented.details.iter().all(|line| !line.contains('\n')));
    }

    #[test]
    fn strongest_inode_or_quota_alarm_leads_the_compact_header() {
        let now = quota_time();
        let theme = Theme::for_terminal(80, AccessibilityProfile::default());
        let mut model = quota_model(now);
        add_inode_mount(&mut model, "/", 0);
        for text in [
            render_pressure_summary_at(&model, &theme, 30, now),
            Text::from_lines(styled_pressure_summary_at(&model, &theme, 30, now)).to_plain_text(),
        ] {
            let header = text.lines().next().unwrap();
            assert!(
                header
                    .chars()
                    .take(20)
                    .collect::<String>()
                    .contains("INODES CRITICAL"),
                "{text}"
            );
            assert!(text.contains("QUOTA RED"), "{text}");
            assert!(text.contains("available=0/10000"), "{text}");
            assert!(text.contains("uid=1000"), "{text}");
        }
        model
            .daemon_state
            .as_mut()
            .unwrap()
            .mount_controllers
            .clear();
        add_inode_mount(&mut model, "/", 1_000);
        let resources = independent_pressure_presentations(&model, now);
        assert_eq!(resources[0].label, "QUOTA RED");
        assert_eq!(resources[1].label, "INODES GREEN");
    }

    #[test]
    fn inode_replay_uses_recorded_time_and_absent_counters_do_not_claim_health() {
        use crate::tui::replay::{ReplaySpeed, ReplayStatus};

        let now = quota_time();
        let mut model = inode_model(now);
        model.replay = Some(ReplayStatus {
            file: "activity.jsonl".into(),
            cursor_ts: Some(now.to_rfc3339()),
            applied: 1,
            total: 1,
            paused: true,
            speed: ReplaySpeed::Max,
            skipped_lines: 0,
        });
        assert_eq!(
            inode_presentation(&model, now + chrono::Duration::days(1))
                .unwrap()
                .label,
            "INODES CRITICAL"
        );
        model.daemon_state.as_mut().unwrap().last_updated.clear();
        assert_eq!(
            inode_presentation(&model, now).unwrap().label,
            "INODES STALE"
        );
        model.daemon_state.as_mut().unwrap().mount_controllers[0].inode_pressure = None;
        assert!(inode_presentation(&model, now).is_none());
        model.daemon_state = None;
        assert!(inode_presentation(&model, now).is_none());
    }

    #[test]
    fn quota_pressure_leads_compact_header_without_changing_physical_pressure() {
        let now = quota_time();
        let mut model = quota_model(now);
        let theme = Theme::for_terminal(80, AccessibilityProfile::default());
        for (used_bytes, used_inodes, expected) in [(970, 1, "RED"), (0, 100, "CRITICAL")] {
            let state = model.daemon_state.as_mut().unwrap();
            let user = &mut state.tmpfs_quotas.report.mounts[0].users[0];
            user.used_bytes = used_bytes;
            user.used_inodes = used_inodes;
            let physical = serde_json::to_value(&state.pressure).unwrap();
            let plain = render_pressure_summary_at(&model, &theme, 30, now);
            let styled = Text::from_lines(styled_pressure_summary_at(&model, &theme, 30, now))
                .to_plain_text();
            for text in [&plain, &styled] {
                let first_row = text.lines().next().unwrap();
                assert!(
                    first_row
                        .chars()
                        .take(20)
                        .collect::<String>()
                        .contains(&format!("QUOTA {expected}")),
                    "{text}"
                );
                assert!(first_row.contains("GREEN"), "{text}");
                assert!(text.contains("uid=1000"), "{text}");
                assert!(
                    text.contains(&format!("inodes={used_inodes}/100")),
                    "{text}"
                );
            }
            assert!(plain.contains("96.0%"));
            assert_eq!(
                serde_json::to_value(&model.daemon_state.as_ref().unwrap().pressure).unwrap(),
                physical
            );
        }
    }

    #[test]
    fn quota_clock_survives_stale_physical_state_but_expires_original_counters() {
        let now = quota_time();
        let mut model = quota_model(now);
        let theme = Theme::for_terminal(80, AccessibilityProfile::default());
        model.tmpfs_quotas = Some(model.daemon_state.take().unwrap().tmpfs_quotas);
        model.degraded = true;
        let live = render_pressure_summary_at(&model, &theme, 80, now);
        assert!(live.contains("QUOTA RED"), "{live}");
        assert!(live.contains("DEGRADED"), "{live}");
        for at in [
            now + chrono::Duration::seconds(30),
            now - chrono::Duration::seconds(1),
        ] {
            let stale = render_pressure_summary_at(&model, &theme, 80, at);
            assert!(stale.contains("QUOTA STALE"), "{stale}");
            assert!(!stale.contains("uid=1000"), "{stale}");
            assert!(!stale.contains("QUOTA RED"), "{stale}");
        }
        model = quota_model(now);
        model.daemon_state.as_mut().unwrap().stopped_at = Some(now.to_rfc3339());
        let stopped = render_pressure_summary_at(&model, &theme, 80, now);
        assert!(stopped.contains("QUOTA STALE"), "{stopped}");
        assert!(!stopped.contains("uid=1000"), "{stopped}");
    }

    #[test]
    fn quota_partial_coverage_stays_explicit_and_details_are_bounded() {
        let now = quota_time();
        let mut model = quota_model(now);
        let quota = &mut model.daemon_state.as_mut().unwrap().tmpfs_quotas;
        quota
            .report
            .issues
            .push("user inventory incomplete\nretry needed".into());
        quota.report.mounts[0].users[0].used_bytes = 0;
        let partial = quota_presentation(&model, now).unwrap();
        assert_eq!(partial.label, "QUOTA PARTIAL");
        assert_eq!(partial.level, "yellow");
        assert!(partial.details[0].contains("inventory incomplete\\nretry"));

        let mount = &mut model
            .daemon_state
            .as_mut()
            .unwrap()
            .tmpfs_quotas
            .report
            .mounts[0];
        mount.mount_point = PathBuf::from("/tmp/build\nroot");
        mount.users = (0..6)
            .map(|uid| UserQuotaUsage {
                uid,
                user: "dev\nname".into(),
                used_bytes: if uid == 5 { 1000 } else { 970 },
                block_hard_limit_bytes: 1000,
                ..UserQuotaUsage::default()
            })
            .collect();
        let partial = quota_presentation(&model, now).unwrap();
        assert_eq!(partial.label, "QUOTA CRITICAL PARTIAL");
        assert!(partial.details[0].contains("uid=5"));
        assert_eq!(
            partial
                .details
                .iter()
                .filter(|line| line.contains("uid="))
                .count(),
            3
        );
        assert!(
            partial
                .details
                .iter()
                .any(|line| line.contains("3 more pressured users"))
        );
        assert!(partial.details.iter().all(|line| !line.contains('\n')));
    }

    #[test]
    fn quota_replay_uses_recorded_clock_and_legacy_states_have_no_invented_badge() {
        use crate::tui::replay::{ReplaySpeed, ReplayStatus};

        let now = quota_time();
        let mut model = quota_model(now);
        model.replay = Some(ReplayStatus {
            file: "activity.jsonl".into(),
            cursor_ts: Some(now.to_rfc3339()),
            applied: 1,
            total: 1,
            paused: true,
            speed: ReplaySpeed::Max,
            skipped_lines: 0,
        });
        assert_eq!(
            quota_presentation(&model, now + chrono::Duration::days(1))
                .unwrap()
                .label,
            "QUOTA RED"
        );
        model.daemon_state.as_mut().unwrap().last_updated = "invalid".into();
        assert_eq!(
            quota_presentation(&model, now).unwrap().label,
            "QUOTA STALE"
        );
        model.replay = None;
        model
            .daemon_state
            .as_mut()
            .unwrap()
            .tmpfs_quotas
            .report
            .mounts
            .clear();
        assert!(quota_presentation(&model, now).is_none());
        model.daemon_state.as_mut().unwrap().tmpfs_quotas =
            crate::platform::quota::TmpfsQuotaState::default();
        assert!(quota_presentation(&model, now).is_none());
    }

    #[test]
    fn forecast_horizon_uses_observed_capacity_and_matches_the_selected_mount() {
        use crate::daemon::self_monitor::MountRateState;
        use crate::monitor::ewma::DiskRateEstimator;

        const GIB: u64 = 1 << 30;
        const MIB: u64 = 1 << 20;
        let start = std::time::Instant::now();
        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        for (mount, total, expected) in [
            ("/small", 10 * GIB, "red in 17.1m"),
            ("/large", 1000 * GIB, "red in 1.2d"),
        ] {
            // Equal free percentages and fill rates on differently sized
            // filesystems must not produce the same invented 100 GiB ETA.
            let available = total / 5;
            let threshold = total / 10;
            let mut estimator = DiskRateEstimator::new(1.0, 1.0, 1.0, 1);
            let _ = estimator.update(available + 60 * MIB, start, threshold);
            let estimate = estimator.update(available, start + Duration::from_secs(60), threshold);
            let mut state = sample_state("green", 20.0);
            state.pressure.mounts[0].path = mount.into();
            state.pressure.mounts[0].rate_bps = Some(estimate.bytes_per_second);
            state.rates.insert(
                "/decoy".into(),
                MountRateState {
                    seconds_to_red: Some(1.0),
                    ..Default::default()
                },
            );
            state.rates.insert(
                mount.into(),
                MountRateState {
                    observation: None,
                    bytes_per_sec: estimate.bytes_per_second,
                    forecast_rate_bytes_per_sec: estimate.forecast_rate_bytes_per_second,
                    accel: estimate.acceleration,
                    confidence: estimate.confidence,
                    seconds_to_red: Some(estimate.seconds_to_threshold),
                    seconds_to_full: Some(estimate.seconds_to_exhaustion),
                    forecast: None,
                    scorecard: None,
                },
            );
            let mut model = DashboardModel::new(
                PathBuf::from("/tmp/state.json"),
                vec![],
                Duration::from_secs(1),
                (160, 45),
            );
            model.degraded = false;
            model.daemon_state = Some(state);
            for text in [
                render_forecast_horizon(&model, &theme),
                Text::from_lines(styled_forecast_horizon(&model, &theme)).to_plain_text(),
            ] {
                assert!(text.contains(expected), "{mount}: {text}");
                assert!(!text.contains("red in 1s"), "{text}");
                assert!(!text.contains("eta≈"), "{text}");
            }
        }
    }

    #[test]
    fn forecast_horizon_distinguishes_collapsed_reached_and_missing_runway() {
        use crate::daemon::self_monitor::MountRateState;
        use crate::monitor::conformal::{CoverageState, TteInterval};
        use crate::monitor::guardrails::ForecastSnapshot;

        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        for (point, lower, expected) in [
            (Some(5182.0), Some(0.0), "red runway unknown (point 1.4h)"),
            (Some(5182.0), Some(1.0), "red runway unknown (point 1.4h)"),
            (Some(5182.0), Some(60.0), "red in >=1.0m (point 1.4h)"),
            (Some(30.0), Some(30.0), "red in 30s"),
            (Some(0.0), Some(0.0), "red in 0s"),
            (None, None, "red runway unknown (no forecast)"),
        ] {
            let mut state = sample_state("yellow", 15.0);
            state.pressure.mounts[0].rate_bps = Some(1_538_757.0);
            state.rates.insert(
                "/".into(),
                MountRateState {
                    bytes_per_sec: 1_538_757.0,
                    confidence: 0.71,
                    seconds_to_red: lower,
                    forecast: point.zip(lower).map(|(point, lower)| {
                        ForecastSnapshot::from_interval(
                            &TteInterval {
                                point_secs: point,
                                lo_secs: lower,
                                alpha: -0.417,
                                coverage_state: CoverageState::Calibrated,
                                samples: 83,
                                coverage_empirical: Some(0.277),
                            },
                            0.9,
                        )
                    }),
                    ..Default::default()
                },
            );
            let mut model = DashboardModel::new(
                PathBuf::from("/tmp/state.json"),
                vec![],
                Duration::from_secs(1),
                (80, 24),
            );
            model.degraded = false;
            model.daemon_state = Some(state);
            for text in [
                render_forecast_horizon(&model, &theme),
                Text::from_lines(styled_forecast_horizon(&model, &theme)).to_plain_text(),
            ] {
                assert!(text.contains(expected), "{text}");
                if expected.contains("unknown") {
                    assert!(!text.contains("red in 0s"), "{text}");
                }
            }
            // Exercise the production widgets and actual cell clipping. At
            // 80x24 the forecast card has only one inner row, so checking the
            // unbounded styled text alone would miss a hidden runway message.
            let mut pool = ftui::GraphemePool::new();
            let mut frame = Frame::new(80, 24, &mut pool);
            render_frame(&model, &mut frame);
            let visible = (0..24)
                .map(|y| {
                    (0..80)
                        .map(|x| {
                            frame
                                .buffer
                                .get(x, y)
                                .and_then(|cell| cell.content.as_char())
                                .unwrap_or(' ')
                        })
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n");
            assert!(visible.contains(expected), "{visible}");
            // A current trend alone, or another mount's complete forecast,
            // must not replace the missing forecast for this mount.
            let state = model.daemon_state.as_mut().unwrap();
            let rate = state.rates.remove("/").unwrap();
            state.rates.insert("/peer".into(), rate);
            for text in [
                render_forecast_horizon(&model, &theme),
                Text::from_lines(styled_forecast_horizon(&model, &theme)).to_plain_text(),
            ] {
                assert!(text.contains("red runway unknown (no forecast)"), "{text}");
            }
        }
    }

    #[test]
    fn forecast_horizon_keeps_net_drain_during_a_brief_freeing_sample() {
        use crate::daemon::self_monitor::MountRateState;

        let mut state = sample_state("yellow", 15.0);
        state.rates.insert(
            "/".into(),
            MountRateState {
                bytes_per_sec: -1_048_576.0,
                forecast_rate_bytes_per_sec: Some(2_097_152.0),
                confidence: 0.9,
                seconds_to_red: Some(600.0),
                ..Default::default()
            },
        );
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.degraded = false;
        model.daemon_state = Some(state);
        assert_eq!(mount_red_horizon(&model, "/"), "red in 10.0m");
    }

    #[test]
    fn forecast_horizon_refuses_stale_stopped_and_unusable_trends() {
        use crate::daemon::self_monitor::MountRateState;

        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        for (case, expected) in [
            ("stale", "red runway unknown (stale state)"),
            ("stopped", "red runway unknown (daemon stopped)"),
            ("invalid_rate", "red runway unknown (invalid forecast)"),
            (
                "invalid_confidence",
                "red runway unknown (invalid forecast)",
            ),
            ("out_of_range", "red runway unknown (invalid forecast)"),
            ("warming", "red runway unknown (warming)"),
            ("recovering", "not filling"),
            ("steady", "not filling"),
        ] {
            let mut model = DashboardModel::new(
                PathBuf::from("/tmp/state.json"),
                vec![],
                Duration::from_secs(1),
                (160, 45),
            );
            model.degraded = case == "stale";
            let mut state = sample_state("yellow", 15.0);
            let mut rate = MountRateState {
                bytes_per_sec: 1_538_757.0,
                confidence: 0.71,
                seconds_to_red: Some(3600.0),
                ..Default::default()
            };
            match case {
                "stopped" => state.stopped_at = Some(state.last_updated.clone()),
                "invalid_rate" => rate.bytes_per_sec = f64::NAN,
                "invalid_confidence" => rate.confidence = f64::NAN,
                "out_of_range" => rate.confidence = 1.1,
                "warming" => rate.confidence = 0.0,
                "recovering" => rate.bytes_per_sec = -1.0,
                "steady" => rate.bytes_per_sec = 0.0,
                _ => {}
            }
            state.rates.insert("/".into(), rate);
            model.daemon_state = Some(state);
            for text in [
                render_forecast_horizon(&model, &theme),
                Text::from_lines(styled_forecast_horizon(&model, &theme)).to_plain_text(),
            ] {
                assert!(text.contains(expected), "{case}: {text}");
                assert!(!text.contains("red in "), "{case}: {text}");
            }
        }
    }

    #[test]
    fn forecast_horizon_keeps_a_reached_boundary_without_a_filling_trend() {
        use crate::daemon::self_monitor::MountRateState;

        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (160, 45),
        );
        model.degraded = false;
        let mut state = sample_state("red", 5.0);
        state.rates.insert(
            "/".into(),
            MountRateState {
                bytes_per_sec: -1.0,
                confidence: 0.0,
                seconds_to_red: Some(0.0),
                ..Default::default()
            },
        );
        model.daemon_state = Some(state);
        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        for text in [
            render_forecast_horizon(&model, &theme),
            Text::from_lines(styled_forecast_horizon(&model, &theme)).to_plain_text(),
        ] {
            assert!(text.contains("red in 0s"), "{text}");
        }
    }

    #[test]
    fn ewma_shows_all_mounts_with_trend_labels() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        for mount in ["/", "/data", "/home", "/var"] {
            let h = model
                .rate_histories
                .entry(mount.to_string())
                .or_insert_with(|| super::super::model::RateHistory::new(30));
            h.push(500.0);
        }

        let frame = render(&model);
        // All 4 mounts visible (no longer capped at 3).
        assert!(frame.contains("ewma 4 mounts"));
        assert!(frame.contains("/home"));
        assert!(frame.contains("/var"));
        // Smart rate formatting present.
        assert!(frame.contains("B/s"));
        // Trend label present.
        assert!(frame.contains("(stable)"));
    }

    #[test]
    fn action_lane_formats_freed_bytes() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.daemon_state = Some(multi_mount_state());

        let frame = render(&model);
        // 2_147_483_648 bytes = 2.0 GB
        assert!(frame.contains("freed=2.0 GB"));
    }

    #[test]
    fn recent_activity_extracts_time() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.daemon_state = Some(multi_mount_state());

        let frame = render(&model);
        // Time portion extracted from "2026-02-16T01:45:30.123Z".
        assert!(frame.contains("last-scan=01:45:30"));
        assert!(!frame.contains("2026-02-16T01:45:30"));
    }

    #[test]
    fn counters_show_human_rss_and_uptime() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.daemon_state = Some(multi_mount_state());

        let frame = render(&model);
        // 104_857_600 bytes = 100.0 MB
        assert!(frame.contains("rss=100.0 MB"));
        // PID visible.
        assert!(frame.contains("pid=4567"));
        // 7200 seconds = 2h 00m
        assert!(frame.contains("uptime=2h 00m"));
    }

    #[test]
    fn degraded_pressure_lists_monitor_paths() {
        let model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![PathBuf::from("/"), PathBuf::from("/data")],
            Duration::from_secs(1),
            (120, 30),
        );
        assert!(model.degraded);
        assert!(model.daemon_state.is_none());

        let frame = render(&model);
        assert!(frame.contains("DEGRADED"));
        assert!(frame.contains("paths=2"));
    }

    // ── S3 Explainability screen tests ──

    use crate::tui::telemetry::FactorBreakdown;

    fn sample_decision(
        id: u64,
        action: &str,
        vetoed: bool,
    ) -> crate::tui::telemetry::DecisionEvidence {
        crate::tui::telemetry::DecisionEvidence {
            decision_id: id,
            timestamp: String::from("2026-02-16T03:15:42Z"),
            path: String::from("/data/projects/test-proj/target/debug"),
            size_bytes: 524_288_000,
            age_secs: 7200,
            action: action.to_string(),
            effective_action: Some(action.to_string()),
            policy_mode: String::from("live"),
            factors: FactorBreakdown {
                location: 0.80,
                name: 0.75,
                age: 0.90,
                size: 0.60,
                structure: 0.85,
                pressure_multiplier: 1.3,
            },
            total_score: 2.15,
            posterior_abandoned: 0.87,
            expected_loss_keep: 26.1,
            expected_loss_delete: 13.0,
            calibration_score: 0.82,
            vetoed,
            veto_reason: if vetoed {
                Some(String::from("contains .git"))
            } else {
                None
            },
            guard_status: Some(String::from("Pass")),
            summary: String::from("High-confidence build artifact, scored above threshold"),
            raw_json: None,
        }
    }

    #[test]
    fn explainability_empty_shows_no_data_message() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Explainability;

        let frame = render(&model);
        assert!(frame.contains("[S3 Explain]"));
        assert!(frame.contains("NO DATA") || frame.contains("no data"));
        assert!(frame.contains("No decision evidence available"));
    }

    #[test]
    fn explainability_shows_decisions_list() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Explainability;
        model.explainability_decisions = vec![
            sample_decision(42, "delete", false),
            sample_decision(43, "keep", false),
        ];
        model.explainability_source = crate::tui::telemetry::DataSource::Sqlite;

        let frame = render(&model);
        assert!(frame.contains("[S3 Explain]"));
        assert!(frame.contains("data-source=SQLite"));
        assert!(frame.contains("decisions=2"));
        assert!(frame.contains("#42"));
        assert!(frame.contains("#43"));
        assert!(frame.contains("DELETE"));
        assert!(frame.contains("KEEP"));
        assert!(frame.contains("Recent Decisions"));
    }

    #[test]
    fn explainability_shows_veto_marker() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Explainability;
        model.explainability_decisions = vec![sample_decision(99, "delete", true)];

        let frame = render(&model);
        assert!(frame.contains("VETOED"));
    }

    #[test]
    fn explainability_detail_shows_factor_breakdown() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Explainability;
        model.explainability_decisions = vec![sample_decision(42, "delete", false)];
        model.explainability_detail = true;

        let frame = render(&model);
        assert!(frame.contains("Decision Detail"));
        assert!(frame.contains("Factor Breakdown"));
        assert!(frame.contains("location"));
        assert!(frame.contains("0.80"));
        assert!(frame.contains("Bayesian Decision"));
        assert!(frame.contains("P(abandoned)"));
        assert!(frame.contains("0.8700"));
        assert!(frame.contains("calibration"));
    }

    #[test]
    fn explainability_detail_shows_veto_reason() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Explainability;
        model.explainability_decisions = vec![sample_decision(99, "delete", true)];
        model.explainability_detail = true;

        let frame = render(&model);
        assert!(frame.contains("VETOED"));
        assert!(frame.contains("contains .git"));
    }

    #[test]
    fn explainability_shows_confidence_badge() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Explainability;
        model.explainability_decisions = vec![sample_decision(42, "delete", false)];
        model.explainability_detail = true;

        let frame = render(&model);
        // calibration_score = 0.82 => MODERATE confidence
        assert!(frame.contains("MODERATE"));
    }

    #[test]
    fn explainability_partial_data_shows_warning() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Explainability;
        model.explainability_decisions = vec![sample_decision(1, "keep", false)];
        model.explainability_source = crate::tui::telemetry::DataSource::Jsonl;
        model.explainability_partial = true;
        model.explainability_diagnostics = "SQLite unavailable, using JSONL fallback".into();

        let frame = render(&model);
        assert!(frame.contains("PARTIAL"));
        assert!(frame.contains("JSONL"));
        assert!(frame.contains("SQLite unavailable"));
    }

    #[test]
    fn explainability_cursor_indicator() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Explainability;
        model.explainability_decisions = vec![
            sample_decision(1, "delete", false),
            sample_decision(2, "keep", false),
        ];
        model.explainability_selected = 1;

        let frame = render(&model);
        // Second decision should have the cursor marker
        let lines: Vec<&str> = frame.lines().collect();
        let cursor_line = lines.iter().find(|l| l.contains("#2") && l.contains('>'));
        assert!(cursor_line.is_some(), "cursor should be on decision #2");
    }

    #[test]
    fn truncate_path_preserves_short_paths() {
        assert_eq!(truncate_path("/short/path", 40), "/short/path");
    }

    #[test]
    fn truncate_path_truncates_long_paths_at_boundary() {
        let long = "/very/long/deeply/nested/project/target/debug/build/artifact";
        let truncated = truncate_path(long, 30);
        assert!(truncated.len() <= 35); // might be slightly longer due to boundary
        assert!(truncated.starts_with('/'));
    }

    // ── S2 Timeline screen tests ──

    use crate::tui::telemetry::TimelineEvent as TlEvent;

    fn sample_timeline_event(severity: &str, event_type: &str) -> TlEvent {
        TlEvent {
            decision_id: None,
            timestamp: String::from("2026-02-16T03:15:42Z"),
            event_type: event_type.to_owned(),
            severity: severity.to_owned(),
            path: Some(String::from("/data/projects/test/target/debug")),
            size_bytes: Some(524_288_000),
            score: Some(2.15),
            pressure_level: Some(String::from("yellow")),
            free_pct: Some(12.5),
            success: Some(true),
            error_code: None,
            error_message: None,
            duration_ms: Some(150),
            details: Some(String::from("artifact cleanup")),
        }
    }

    #[test]
    fn timeline_empty_shows_no_events_message() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;

        let frame = render(&model);
        assert!(frame.contains("[S2 Timeline]"));
        assert!(frame.contains("events=0/0"));
        assert!(frame.contains("No timeline events available"));
    }

    #[test]
    fn timeline_shows_event_list() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_events = vec![
            sample_timeline_event("info", "scan_complete"),
            sample_timeline_event("warning", "pressure_change"),
        ];
        model.timeline_source = DataSource::Sqlite;

        let frame = render(&model);
        assert!(frame.contains("events=2/2"));
        assert!(frame.contains("data-source=SQLite"));
        assert!(frame.contains("scan_complete"));
        assert!(frame.contains("pressure_change"));
    }

    #[test]
    fn timeline_filter_shows_subset_count() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_events = vec![
            sample_timeline_event("info", "scan"),
            sample_timeline_event("warning", "pressure_change"),
            sample_timeline_event("critical", "artifact_delete"),
        ];
        model.timeline_filter = SeverityFilter::Warning;

        let frame = render(&model);
        assert!(frame.contains("filter=warning"));
        assert!(frame.contains("events=1/3"));
    }

    #[test]
    fn timeline_follow_mode_shows_indicator() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_follow = true;

        let frame = render(&model);
        assert!(frame.contains("[FOLLOW]"));
    }

    #[test]
    fn timeline_cursor_shows_marker() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_events = vec![
            sample_timeline_event("info", "first"),
            sample_timeline_event("info", "second"),
        ];
        model.timeline_selected = 1;

        let frame = render(&model);
        let lines: Vec<&str> = frame.lines().collect();
        let cursor_line = lines
            .iter()
            .find(|l| l.contains("second") && l.starts_with('>'));
        assert!(cursor_line.is_some(), "cursor should be on second event");
    }

    #[test]
    fn timeline_wide_shows_event_detail() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (140, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_events = vec![sample_timeline_event("info", "scan_complete")];

        let frame = render(&model);
        assert!(frame.contains("Event Detail"));
        assert!(frame.contains("timestamp:"));
        assert!(frame.contains("artifact cleanup"));
    }

    #[test]
    fn timeline_empty_filter_shows_hint() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_events = vec![sample_timeline_event("info", "scan")];
        model.timeline_filter = SeverityFilter::Critical;

        let frame = render(&model);
        assert!(frame.contains("events=0/1"));
        assert!(frame.contains("No events match"));
    }

    #[test]
    fn timeline_partial_data_shows_warning() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_source = DataSource::Jsonl;
        model.timeline_partial = true;
        model.timeline_diagnostics = "SQLite unavailable".into();

        let frame = render(&model);
        assert!(frame.contains("PARTIAL"));
        assert!(frame.contains("SQLite unavailable"));
    }

    #[test]
    fn timeline_severity_badges() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Timeline;
        model.timeline_events = vec![
            sample_timeline_event("info", "a"),
            sample_timeline_event("warning", "b"),
            sample_timeline_event("critical", "c"),
        ];

        let frame = render(&model);
        assert!(frame.contains("INFO"));
        assert!(frame.contains("WARNING"));
        assert!(frame.contains("CRITICAL"));
    }

    // ── S4 Candidates screen tests ──

    fn sample_candidate(
        id: u64,
        action: &str,
        vetoed: bool,
        score: f64,
        size: u64,
    ) -> crate::tui::telemetry::DecisionEvidence {
        crate::tui::telemetry::DecisionEvidence {
            decision_id: id,
            timestamp: String::from("2026-02-16T04:30:00Z"),
            path: String::from("/data/projects/myapp/target/debug"),
            size_bytes: size,
            age_secs: 3600,
            action: action.to_string(),
            effective_action: Some(action.to_string()),
            policy_mode: String::from("live"),
            factors: FactorBreakdown {
                location: 0.80,
                name: 0.75,
                age: 0.90,
                size: 0.60,
                structure: 0.85,
                pressure_multiplier: 1.3,
            },
            total_score: score,
            posterior_abandoned: 0.87,
            expected_loss_keep: 26.1,
            expected_loss_delete: 13.0,
            calibration_score: 0.82,
            vetoed,
            veto_reason: if vetoed {
                Some(String::from("path contains .git"))
            } else {
                None
            },
            guard_status: Some(String::from("Pass")),
            summary: String::from("Build artifact candidate"),
            raw_json: None,
        }
    }

    #[test]
    fn candidates_empty_shows_no_data_message() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Candidates;

        let frame = render(&model);
        assert!(frame.contains("[S4 Candidates]"));
        assert!(frame.contains("NO DATA") || frame.contains("no data"));
        assert!(frame.contains("No scan candidates available"));
    }

    #[test]
    fn candidates_shows_ranking_list() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![
            sample_candidate(10, "delete", false, 2.15, 524_288_000),
            sample_candidate(11, "keep", false, 0.45, 1_048_576),
        ];
        model.candidates_source = crate::tui::telemetry::DataSource::Sqlite;

        let frame = render(&model);
        assert!(frame.contains("[S4 Candidates]"));
        assert!(frame.contains("data-source=SQLite"));
        assert!(frame.contains("candidates=2"));
        assert!(frame.contains("Scan Candidates"));
        assert!(frame.contains("DELETE"));
        assert!(frame.contains("KEEP"));
    }

    #[test]
    fn candidates_shows_veto_markers() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![
            sample_candidate(10, "delete", true, 2.15, 100_000),
            sample_candidate(11, "delete", false, 1.50, 200_000),
        ];

        let frame = render(&model);
        assert!(frame.contains("VETOED"));
        assert!(frame.contains("1 candidate(s)"));
        assert!(frame.contains("protected from deletion"));
    }

    #[test]
    fn candidates_shows_sort_indicator() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![sample_candidate(1, "delete", false, 2.0, 1000)];

        let frame = render(&model);
        assert!(frame.contains("sort=score"));
    }

    #[test]
    fn candidates_cursor_indicator() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![
            sample_candidate(1, "delete", false, 2.0, 1000),
            sample_candidate(2, "keep", false, 0.5, 2000),
        ];
        model.candidates_selected = 1;

        let frame = render(&model);
        let lines: Vec<&str> = frame.lines().collect();
        let cursor_line = lines.iter().find(|l| l.contains('2') && l.starts_with('>'));
        assert!(cursor_line.is_some(), "cursor should be on candidate #2");
    }

    #[test]
    fn candidates_detail_shows_score_breakdown() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![sample_candidate(42, "delete", false, 2.15, 524_288_000)];
        model.candidates_detail = true;

        let frame = render(&model);
        assert!(frame.contains("Candidate Detail"));
        assert!(frame.contains("Score Breakdown"));
        assert!(frame.contains("location"));
        assert!(frame.contains("0.80"));
        assert!(frame.contains("Decision Statistics"));
        assert!(frame.contains("P(abandoned)"));
    }

    #[test]
    fn candidates_detail_shows_veto_reason() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![sample_candidate(99, "delete", true, 2.0, 1000)];
        model.candidates_detail = true;

        let frame = render(&model);
        assert!(frame.contains("VETOED"));
        assert!(frame.contains("path contains .git"));
    }

    #[test]
    fn candidates_shows_reclaim_estimate() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![
            sample_candidate(1, "delete", false, 2.0, 1_073_741_824),
            sample_candidate(2, "delete", false, 1.5, 524_288_000),
            sample_candidate(3, "keep", false, 0.3, 100_000_000),
        ];

        let frame = render(&model);
        // Only delete (non-vetoed) candidates counted: 1GB + 500MB = 1.5GB
        assert!(frame.contains("estimated reclaimable: 1.5 GB"));
    }

    #[test]
    fn candidates_partial_data_shows_warning() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![sample_candidate(1, "keep", false, 0.5, 1000)];
        model.candidates_source = crate::tui::telemetry::DataSource::Jsonl;
        model.candidates_partial = true;
        model.candidates_diagnostics = "SQLite unavailable, using JSONL fallback".into();

        let frame = render(&model);
        assert!(frame.contains("PARTIAL"));
        assert!(frame.contains("JSONL"));
        assert!(frame.contains("SQLite unavailable"));
    }

    #[test]
    fn candidates_confidence_badge_in_detail() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Candidates;
        model.candidates_list = vec![sample_candidate(42, "delete", false, 2.15, 1000)];
        model.candidates_detail = true;

        let frame = render(&model);
        // calibration_score = 0.82 => MODERATE confidence
        assert!(frame.contains("MODERATE"));
    }

    // ── S7 Diagnostics screen tests ──

    #[test]
    fn diagnostics_shows_health_section() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        model.tick = 42;

        let frame = render(&model);
        assert!(frame.contains("[S7 Diagnostics]"));
        assert!(frame.contains("Dashboard Health"));
        assert!(frame.contains("DEGRADED")); // starts degraded
        assert!(frame.contains("tick:"));
        assert!(frame.contains("42"));
        assert!(frame.contains("refresh=1000ms"));
        assert!(frame.contains("missed-ticks:"));
    }

    #[test]
    fn diagnostics_shows_normal_mode_when_not_degraded() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        model.degraded = false;

        let frame = render(&model);
        assert!(frame.contains("NORMAL"));
    }

    #[test]
    fn diagnostics_shows_frame_timing_with_data() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        for ms in [2.0, 3.0, 1.5, 4.0, 2.5] {
            model.frame_times.push(ms);
        }

        let frame = render(&model);
        assert!(frame.contains("Frame Timing"));
        assert!(frame.contains("current: 2.5ms"));
        assert!(frame.contains("avg:"));
        assert!(frame.contains("budget:"));
        assert!(frame.contains("5 samples"));
    }

    #[test]
    fn diagnostics_no_frame_data_message() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;

        let frame = render(&model);
        assert!(frame.contains("no frame data yet"));
    }

    #[test]
    fn diagnostics_shows_adapter_health() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        model.adapter_reads = 95;
        model.adapter_errors = 5;

        let frame = render(&model);
        assert!(frame.contains("Data Adapters"));
        assert!(frame.contains("reads=95"));
        assert!(frame.contains("errors=5"));
        assert!(frame.contains("DEGRADED")); // 5% error rate < 10%
    }

    /// bd-rc-master-ajg1.4.10: the Log Search header shows the query (or the
    /// draft with a cursor), the page, and the results.
    #[test]
    fn log_search_renders_query_page_and_entries() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::LogSearch;
        let frame = render(&model);
        assert!(frame.contains("Loading log entries"), "{frame}");

        model.log_search.query = "type:ballast_release since:1h".to_string();
        model.log_search.ran = true;
        model.log_search.has_more = true;
        model.log_search.source = DataSource::Sqlite;
        model.log_search.results = vec![crate::tui::telemetry::TimelineEvent {
            timestamp: "2026-09-03T08:00:00Z".to_string(),
            event_type: "ballast_release".to_string(),
            severity: "info".to_string(),
            path: Some("/data/.sbh/ballast/SBH_BALLAST_FILE_0001".to_string()),
            size_bytes: Some(1_048_576),
            score: None,
            pressure_level: Some("control".to_string()),
            free_pct: Some(40.0),
            success: Some(true),
            error_code: None,
            error_message: None,
            duration_ms: None,
            details: None,
            decision_id: None,
        }];
        let frame = render(&model);
        assert!(frame.contains("type:ballast_release since:1h"), "{frame}");
        assert!(frame.contains("page 1+"), "{frame}");
        assert!(frame.contains("ballast_release"), "{frame}");
        assert!(frame.contains("type=ballast_release"), "{frame}");

        model.log_search.editing = true;
        model.log_search.draft = "path:/work".to_string();
        let frame = render(&model);
        assert!(frame.contains("path:/work\u{258F}"), "{frame}");

        model.log_search.editing = false;
        model.log_search.results.clear();
        let frame = render(&model);
        assert!(frame.contains("No entries match"), "{frame}");
    }

    /// bd-rc-master-ajg1.4.11: Diagnostics lists the daemon's threads with
    /// their status, or says the daemon did not report them; the VOI overlay
    /// shows the scheduler block, or why there is none.
    #[test]
    fn diagnostics_threads_and_voi_overlay_come_from_the_state_file() {
        use crate::daemon::self_monitor::{ThreadState, VoiPathState, VoiState};

        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Diagnostics;
        // The text renderer's Daemon Process section is behind the verbose
        // toggle (V); the frame renderer's Runtime pane always shows it.
        model.diagnostics_verbose = true;
        let mut state = sample_state("green", 40.0);
        model.daemon_state = Some(state.clone());
        let frame = render(&model);
        assert!(frame.contains("not reported by this daemon"), "{frame}");

        state.threads.monitor = ThreadState {
            status: "running".to_string(),
            seconds_since_heartbeat: Some(1),
        };
        state.threads.scanner = ThreadState {
            status: "stalled".to_string(),
            seconds_since_heartbeat: Some(95),
        };
        state.threads.executor = ThreadState {
            status: "dead".to_string(),
            seconds_since_heartbeat: None,
        };
        state.threads.logger = ThreadState {
            status: "running".to_string(),
            seconds_since_heartbeat: Some(2),
        };
        model.daemon_state = Some(state.clone());
        let frame = render(&model);
        assert!(frame.contains("STALLED"), "{frame}");
        assert!(frame.contains("DEAD"), "{frame}");
        assert!(frame.contains("heartbeat 95s ago"), "{frame}");
        assert!(frame.contains("heartbeat n/a"), "{frame}");

        // VOI overlay (frame pipeline): its live lines as plain text.
        let theme = Theme::for_terminal(120, AccessibilityProfile::default());
        let voi_text = |model: &DashboardModel| -> String {
            voi_live_lines(model, &theme)
                .iter()
                .map(|line| line.spans().iter().map(Span::as_str).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n")
        };
        // An old daemon (block absent) says so ...
        let frame = voi_text(&model);
        assert!(frame.contains("NOT REPORTED"), "{frame}");

        // ... a current one shows the live numbers and the last plan.
        state.voi = VoiState {
            reported: true,
            enabled: true,
            budget_total: 5,
            budget_used: 3,
            fallback_active: false,
            consecutive_bad_windows: 1,
            consecutive_good_windows: 4,
            recent_mapes: vec![0.4, 0.12],
            paths_tracked: 9,
            last_plan_at: Some("2026-09-03T08:00:00Z".to_string()),
            top_paths: vec![VoiPathState {
                path: "/work/alpha".to_string(),
                utility: 1.5,
                is_exploration: true,
                forecast_reclaim_bytes: 3_221_225_472.0,
            }],
        };
        model.daemon_state = Some(state.clone());
        let frame = voi_text(&model);
        assert!(frame.contains("VOI ranking"), "{frame}");
        assert!(frame.contains("3 used by the last plan"), "{frame}");
        assert!(
            !frame.contains("split"),
            "no exploit/explore quota exists: {frame}"
        );
        assert!(frame.contains("last MAPE 12%"), "{frame}");
        assert!(frame.contains("explore /work/alpha"), "{frame}");
        assert!(frame.contains("2026-09-03T08:00:00Z"), "{frame}");

        state.voi.fallback_active = true;
        model.daemon_state = Some(state);
        let frame = voi_text(&model);
        assert!(frame.contains("FALLBACK round-robin"), "{frame}");

        model.daemon_state = None;
        let frame = voi_text(&model);
        assert!(frame.contains("NO DAEMON STATE"), "{frame}");
    }

    /// bd-rc-master-ajg1.4.13: the header carries the replay badge.
    #[test]
    fn header_shows_the_replay_badge() {
        use crate::tui::replay::{ReplaySpeed, ReplayStatus};
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        let frame = render(&model);
        assert!(!frame.contains("REPLAY"), "{frame}");
        model.replay = Some(ReplayStatus {
            file: "activity.jsonl".to_string(),
            cursor_ts: Some("2026-08-30T10:00:02Z".to_string()),
            applied: 2,
            total: 4,
            paused: true,
            speed: ReplaySpeed::Max,
            skipped_lines: 1,
        });
        let frame = render(&model);
        assert!(
            frame.contains("REPLAY activity.jsonl t=2026-08-30T10:00:02Z 2/4 max paused"),
            "{frame}"
        );
    }

    #[test]
    fn diagnostics_adapter_ok_with_zero_errors() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        model.degraded = false;
        model.adapter_reads = 100;
        model.adapter_errors = 0;

        let frame = render(&model);
        // Should show "OK" for adapter health (not DEGRADED from dashboard mode)
        let adapter_line = frame
            .lines()
            .find(|l| l.contains("state-adapter:"))
            .expect("adapter line");
        assert!(adapter_line.contains("OK") || adapter_line.contains("ok"));
    }

    #[test]
    fn diagnostics_shows_telemetry_sources() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        model.timeline_source = DataSource::Sqlite;
        model.explainability_source = DataSource::Jsonl;
        model.explainability_partial = true;

        let frame = render(&model);
        assert!(frame.contains("timeline"));
        assert!(frame.contains("SQLite"));
        assert!(frame.contains("explainability"));
        assert!(frame.contains("JSONL"));
        assert!(frame.contains("PARTIAL"));
        assert!(frame.contains("candidates"));
        assert!(frame.contains("INACTIVE")); // candidates still DataSource::None
    }

    #[test]
    fn diagnostics_shows_terminal_info() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;

        let frame = render(&model);
        assert!(frame.contains("Terminal"));
        assert!(frame.contains("120x30"));
    }

    #[test]
    fn diagnostics_verbose_shows_daemon_and_screen_state() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Diagnostics;
        model.diagnostics_verbose = true;
        model.daemon_state = Some(sample_state("green", 80.0));

        let frame = render(&model);
        assert!(frame.contains("Daemon Process"));
        assert!(frame.contains("pid:"));
        assert!(frame.contains("1234"));
        assert!(frame.contains("rss:"));
        assert!(frame.contains("Screen State"));
        assert!(frame.contains("active:"));
        assert!(frame.contains("S7 Diagnostics"));
    }

    #[test]
    fn diagnostics_verbose_off_hides_daemon_section() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        model.diagnostics_verbose = false;
        model.daemon_state = Some(sample_state("green", 80.0));

        let frame = render(&model);
        assert!(!frame.contains("Daemon Process"));
        assert!(!frame.contains("Screen State"));
    }

    #[test]
    fn diagnostics_navigation_hint() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;

        let frame = render(&model);
        assert!(frame.contains("V verbose"));
        assert!(frame.contains("(off)"));

        model.diagnostics_verbose = true;
        let frame = render(&model);
        assert!(frame.contains("(on)"));
    }

    #[test]
    fn diagnostics_budget_badge_reflects_load() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        // avg = 900ms, budget = 1000ms → 90% → OVER badge
        for _ in 0..10 {
            model.frame_times.push(900.0);
        }

        let frame = render(&model);
        assert!(frame.contains("OVER"));
    }

    #[test]
    fn diagnostics_adapter_failing_at_high_error_rate() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Diagnostics;
        model.adapter_reads = 5;
        model.adapter_errors = 15; // 75% error rate

        let frame = render(&model);
        let adapter_line = frame
            .lines()
            .find(|l| l.contains("state-adapter:"))
            .expect("adapter line");
        assert!(adapter_line.contains("FAILING"));
    }

    // ── S5 Ballast screen tests ──

    use crate::tui::model::BallastVolume;

    fn sample_ballast_volume(
        mount: &str,
        available: usize,
        total: usize,
        releasable: u64,
        skipped: bool,
    ) -> BallastVolume {
        BallastVolume {
            mount_point: mount.to_string(),
            ballast_dir: format!("{mount}/.sbh/ballast"),
            fs_type: String::from("ext4"),
            strategy: String::from("fallocate"),
            files_available: available,
            files_total: total,
            releasable_bytes: releasable,
            configured_bytes: Some(total as u64 * 1_073_741_824),
            reserve_state: crate::ballast::coordinator::BallastReserveState::classify(
                total as u64 * 1_073_741_824,
                releasable,
                !skipped,
            ),
            inventory_authoritative: !skipped,
            refill_blockers: vec![],
            skipped,
            skip_reason: if skipped {
                Some(String::from("unsupported filesystem"))
            } else {
                None
            },
        }
    }

    #[test]
    fn ballast_empty_shows_no_data_message() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;

        let frame = render(&model);
        assert!(frame.contains("[S5 Ballast]"));
        assert!(frame.contains("NO DATA") || frame.contains("no data"));
        assert!(frame.contains("No ballast volume data available"));
    }

    #[test]
    fn ballast_shows_volume_list() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![
            sample_ballast_volume("/", 3, 5, 3_221_225_472, false),
            sample_ballast_volume("/data", 2, 5, 2_147_483_648, false),
        ];
        model.ballast_source = DataSource::Sqlite;

        let frame = render(&model);
        assert!(frame.contains("[S5 Ballast]"));
        assert!(frame.contains("data-source=SQLite"));
        assert!(frame.contains("volumes=2"));
        assert!(frame.contains("Ballast Volumes"));
        assert!(frame.contains("ext4"));
        assert!(frame.contains("fallocate"));
    }

    #[test]
    fn ballast_shows_status_badges() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![
            sample_ballast_volume("/", 5, 5, 5_368_709_120, false),
            sample_ballast_volume("/data", 2, 5, 2_147_483_648, false),
            sample_ballast_volume("/mnt/nfs", 0, 0, 0, true),
        ];

        let frame = render(&model);
        assert!(frame.contains("OK"));
        assert!(frame.contains("LOW"));
        assert!(frame.contains("SKIPPED"));
    }

    #[test]
    fn ballast_renderers_do_not_present_unknown_inventory_as_available() {
        use crate::ballast::coordinator::{BallastRefillBlocker, BallastReserveState};

        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (160, 45),
        );
        let mut state = sample_state("yellow", 15.1);
        state.ballast.available = 10;
        state.ballast.total = 10;
        model.daemon_state = Some(state);
        let mut volume = sample_ballast_volume("/data", 10, 10, 10_737_418_240, false);
        volume.reserve_state = BallastReserveState::Unknown;
        volume.inventory_authoritative = false;
        volume.refill_blockers = vec![BallastRefillBlocker::ObservationStale];
        model.ballast_volumes = vec![volume];
        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        let overview = render_ballast_quick(&model, &theme);
        let styled_overview =
            Text::from_lines(styled_ballast_quick(&model, &theme)).to_plain_text();
        for text in [overview, styled_overview] {
            assert!(text.contains("UNKNOWN"), "{text}");
            assert!(text.contains("unknown/10"), "{text}");
            assert!(!text.contains("available=10/10"), "{text}");
        }
        model.screen = Screen::Ballast;
        model.ballast_detail = true;
        let headless = render(&model);
        let styled_list = frame_ballast_list_styled(&model, &theme, 10).to_plain_text();
        let styled_detail = frame_ballast_detail_styled(&model, &theme).to_plain_text();
        for text in [headless, styled_list, styled_detail] {
            assert!(text.contains("UNKNOWN"), "{text}");
            assert!(text.contains("unknown/10"), "{text}");
            assert!(
                text.lines()
                    .filter(|line| !line.contains("configured"))
                    .all(|line| !line.contains("10.0 GB")),
                "only the explicit target may retain known bytes: {text}"
            );
        }
        assert!(
            styled_volume_detail(&model.ballast_volumes[0], &theme, None)
                .to_plain_text()
                .contains("observation is stale")
        );
    }

    #[test]
    fn ballast_detail_gauges_follow_byte_targets_for_mixed_size_files() {
        const GIB: u64 = 1_073_741_824;
        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        for (available, releasable, target, percent) in [
            (20, 20 * 8 * 1_048_576, 2 * GIB, "8%"),
            (1, 3 * GIB, 2 * GIB, "100%"),
            (1, 3 * GIB, 4 * GIB, "75%"),
        ] {
            let mut volume = sample_ballast_volume("/data", available, 2, releasable, false);
            volume.configured_bytes = Some(target);
            let mut plain = String::new();
            render_volume_detail(&volume, &theme, None, &mut plain);
            let styled = styled_volume_detail(&volume, &theme, None).to_plain_text();
            for text in [plain, styled] {
                let fill = text.lines().find(|line| line.contains("fill")).unwrap();
                assert!(fill.ends_with(percent), "{text}");
                let configured = text
                    .lines()
                    .find(|line| line.contains("configured"))
                    .unwrap();
                assert!(configured.contains(&human_bytes(target)), "{text}");
            }
        }

        let mut legacy = sample_ballast_volume("/data", 5, 5, 5 * GIB, false);
        legacy.configured_bytes = None;
        let mut plain = String::new();
        render_volume_detail(&legacy, &theme, None, &mut plain);
        let styled = styled_volume_detail(&legacy, &theme, None).to_plain_text();
        for text in [plain, styled] {
            assert!(!text.lines().any(|line| line.contains("fill")), "{text}");
            let configured = text
                .lines()
                .find(|line| line.contains("configured"))
                .unwrap();
            assert!(configured.contains("unknown"), "{text}");
        }
    }

    #[test]
    fn quarantine_detail_renderers_distinguish_unknown_empty_and_held() {
        use crate::daemon::mount_controller::MountStateRecord;

        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (160, 45),
        );
        model.screen = Screen::Ballast;
        model.ballast_detail = true;
        model.degraded = false;
        model.ballast_volumes = vec![
            sample_ballast_volume("/data", 0, 0, 0, false),
            sample_ballast_volume("/healthy", 0, 0, 0, false),
        ];
        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        let mut state = sample_state("yellow", 15.1);
        state.last_updated = chrono::Utc::now().to_rfc3339();
        let record: MountStateRecord = serde_json::from_value(serde_json::json!({
            "mount": "/data", "state": "reclaim", "surface": "configured",
            "level": "yellow", "urgency": 0.3,
            "reserve_state": {
                "present_bytes": 0, "target_bytes": 0, "horizon_minutes": null,
                "floor_limited": false, "quarantined_bytes": 123,
            },
        }))
        .unwrap();
        let mut healthy = record.clone();
        healthy.mount = "/healthy".into();
        healthy.reserve_state.as_mut().unwrap().quarantined_bytes = Some(789);
        state.mount_controllers = vec![record, healthy];
        for (held, expected) in [
            (None, "unknown (not observed or incomplete)"),
            (Some(0), "empty (0 B)"),
            (Some(123), "123 B held"),
        ] {
            state.mount_controllers[0]
                .reserve_state
                .as_mut()
                .unwrap()
                .quarantined_bytes = held;
            model.daemon_state = Some(state.clone());
            for text in [
                render(&model),
                frame_ballast_detail_text(&model, &theme),
                frame_ballast_detail_styled(&model, &theme).to_plain_text(),
            ] {
                assert!(text.contains(expected), "{text}");
                assert!(
                    !text.contains("789 B held"),
                    "another mount's retained bytes leaked: {text}"
                );
            }
            model.ballast_selected = 1;
            assert!(
                frame_ballast_detail_styled(&model, &theme)
                    .to_plain_text()
                    .contains("789 B held")
            );
            model.ballast_selected = 0;
        }
        for invalid in ["stale", "stopped", "future", "degraded", "duplicate"] {
            let mut state = state.clone();
            match invalid {
                "stale" => {
                    state.last_updated =
                        (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339();
                }
                "stopped" => state.stopped_at = Some(chrono::Utc::now().to_rfc3339()),
                "future" => {
                    state.last_updated =
                        (chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
                }
                "degraded" => model.degraded = true,
                "duplicate" => state
                    .mount_controllers
                    .push(state.mount_controllers[0].clone()),
                _ => unreachable!(),
            }
            model.daemon_state = Some(state);
            for text in [
                render(&model),
                frame_ballast_detail_styled(&model, &theme).to_plain_text(),
            ] {
                assert!(
                    text.contains("unknown (not observed or incomplete)"),
                    "{invalid}: {text}"
                );
                assert!(!text.contains("123 B held"), "{invalid}: {text}");
            }
            model.degraded = false;
        }
        // Legacy/no-controller documents have no quarantine observation;
        // preserve their layout instead of inventing an empty inventory.
        model.daemon_state = Some(sample_state("green", 80.0));
        assert!(quarantine_inventory_label(&model, "/data").is_none());
    }

    #[test]
    fn ballast_renderers_show_exhaustion_and_actual_refill_blockers() {
        use crate::ballast::coordinator::BallastRefillBlocker;

        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (160, 45),
        );
        model.daemon_state = Some(sample_state("yellow", 15.1));
        let mut volume = sample_ballast_volume("/data", 0, 10, 0, false);
        volume.refill_blockers = vec![
            BallastRefillBlocker::PressurePolicy,
            BallastRefillBlocker::SafetyFloor,
        ];
        model.ballast_volumes = vec![volume];
        model.screen = Screen::Ballast;
        model.ballast_detail = true;
        let theme = Theme::for_terminal(160, AccessibilityProfile::default());
        for text in [
            render(&model),
            frame_ballast_detail_styled(&model, &theme).to_plain_text(),
        ] {
            assert!(text.contains("EXHAUSTED"), "{text}");
            assert!(text.contains("0/10"), "{text}");
            assert!(text.contains("pressure policy suppresses refill"), "{text}");
            assert!(
                text.contains("another configured file would cross the safety floor"),
                "{text}"
            );
        }
        assert_eq!(model.ballast_summary().available, Some(0));
    }

    #[test]
    fn ballast_shows_total_releasable() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![
            sample_ballast_volume("/", 3, 5, 1_073_741_824, false),
            sample_ballast_volume("/data", 2, 5, 2_147_483_648, false),
        ];

        let frame = render(&model);
        assert!(frame.contains("total releasable: 3.0 GB"));
    }

    #[test]
    fn ballast_shows_skipped_summary() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![
            sample_ballast_volume("/", 3, 5, 3_221_225_472, false),
            sample_ballast_volume("/mnt/nfs", 0, 0, 0, true),
        ];

        let frame = render(&model);
        assert!(frame.contains("1 volume(s)"));
        assert!(frame.contains("SKIPPED"));
    }

    #[test]
    fn ballast_cursor_indicator() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![
            sample_ballast_volume("/", 3, 5, 3_221_225_472, false),
            sample_ballast_volume("/data", 2, 5, 2_147_483_648, false),
        ];
        model.ballast_selected = 1;

        let frame = render(&model);
        let lines: Vec<&str> = frame.lines().collect();
        let cursor_line = lines
            .iter()
            .find(|l| l.contains("/data") && l.starts_with('>'));
        assert!(cursor_line.is_some(), "cursor should be on /data volume");
    }

    #[test]
    fn ballast_detail_shows_volume_info() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![sample_ballast_volume("/", 3, 5, 3_221_225_472, false)];
        model.ballast_detail = true;

        let frame = render(&model);
        assert!(frame.contains("Volume Detail"));
        assert!(frame.contains("mount:"));
        assert!(frame.contains("ballast:"));
        assert!(frame.contains("/.sbh/ballast"));
        assert!(frame.contains("fs-type:"));
        assert!(frame.contains("strategy:"));
        assert!(frame.contains("files:"));
        assert!(frame.contains("3/5"));
        assert!(frame.contains("fill:"));
    }

    #[test]
    fn ballast_detail_shows_skip_reason() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 40),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![sample_ballast_volume("/mnt/nfs", 0, 0, 0, true)];
        model.ballast_detail = true;

        let frame = render(&model);
        assert!(frame.contains("SKIPPED"));
        assert!(frame.contains("unsupported filesystem"));
    }

    #[test]
    fn ballast_partial_data_shows_warning() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![sample_ballast_volume("/", 3, 5, 3_221_225_472, false)];
        model.ballast_source = DataSource::Jsonl;
        model.ballast_partial = true;
        model.ballast_diagnostics = "SQLite unavailable, using JSONL fallback".into();

        let frame = render(&model);
        assert!(frame.contains("PARTIAL"));
        assert!(frame.contains("JSONL"));
        assert!(frame.contains("SQLite unavailable"));
    }

    #[test]
    fn ballast_aggregate_from_daemon_state() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        model.screen = Screen::Ballast;
        model.ballast_volumes = vec![sample_ballast_volume("/", 3, 5, 3_221_225_472, false)];
        model.daemon_state = Some(sample_state("green", 80.0));

        let frame = render(&model);
        assert!(frame.contains("ballast:"));
        assert!(frame.contains("available"));
        assert!(frame.contains("released"));
    }

    // ── bd-xzt.3.7: Navigation & Command Palette ──

    #[test]
    fn breadcrumb_not_shown_with_empty_history() {
        let model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        let frame = render(&model);
        assert!(!frame.contains("nav:"));
    }

    #[test]
    fn breadcrumb_shown_after_navigation() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.navigate_to(Screen::Timeline);
        model.navigate_to(Screen::Candidates);

        let frame = render(&model);
        assert!(frame.contains("nav:"));
        assert!(frame.contains("S1 Overview"));
        assert!(frame.contains("S2 Timeline"));
        assert!(frame.contains("S4 Candidates"));
    }

    #[test]
    fn breadcrumb_limited_to_five_entries() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (120, 30),
        );
        // Navigate through 7 screens to build long history.
        model.navigate_to(Screen::Timeline);
        model.navigate_to(Screen::Explainability);
        model.navigate_to(Screen::Candidates);
        model.navigate_to(Screen::Ballast);
        model.navigate_to(Screen::Diagnostics);
        model.navigate_to(Screen::Overview);

        let frame = render(&model);
        // Breadcrumb shows last 5 + current, so first entry (Overview) is trimmed.
        let nav_line = frame.lines().find(|l| l.starts_with("nav:")).unwrap();
        // Count "> " separators: 5 entries + current = 5 " > " separators.
        let separator_count = nav_line.matches(" > ").count();
        assert!(separator_count <= 5, "breadcrumb too long: {nav_line}");
    }

    #[test]
    fn palette_overlay_renders_search_box() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.active_overlay = Some(Overlay::CommandPalette);
        model.palette_query = String::from("ballast");

        let frame = render(&model);
        assert!(frame.contains("Command Palette"));
        assert!(frame.contains("> ballast"));
        assert!(frame.contains("matches:"));
    }

    #[test]
    fn palette_overlay_shows_matching_actions() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.active_overlay = Some(Overlay::CommandPalette);

        let frame = render(&model);
        // Empty query shows all actions (up to 10 displayed).
        let total = super::super::input::command_palette_actions().len();
        assert!(
            frame.contains(&format!("matches: 10 / {total}")),
            "expected 'matches: 10 / {total}' in frame"
        );
        assert!(frame.contains("nav.overview"));
        assert!(frame.contains("Enter execute"));
        assert!(frame.contains("Esc close"));
    }

    #[test]
    fn palette_overlay_shows_cursor() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.active_overlay = Some(Overlay::CommandPalette);
        model.palette_selected = 2;

        let frame = render(&model);
        // Third action should have cursor ">"
        let has_palette_lines = frame
            .lines()
            .filter(|l| l.starts_with("> ") || l.starts_with("  "))
            .any(|l| l.contains("nav.") || l.contains("overlay.") || l.contains("action."));
        assert!(has_palette_lines);
    }

    #[test]
    fn palette_overlay_suppresses_debug_line() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.active_overlay = Some(Overlay::CommandPalette);

        let frame = render(&model);
        // Should NOT show debug "[overlay: CommandPalette]"
        assert!(!frame.contains("[overlay: CommandPalette]"));
        // But should show the actual palette UI
        assert!(frame.contains("Command Palette"));
    }

    #[test]
    fn help_overlay_still_shows_debug_line() {
        let mut model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        model.active_overlay = Some(Overlay::Help);

        let frame = render(&model);
        assert!(frame.contains("[overlay: Help]"));
    }

    #[test]
    fn overview_has_navigation_footer() {
        let model = DashboardModel::new(
            PathBuf::from("/tmp/state.json"),
            vec![],
            Duration::from_secs(1),
            (80, 24),
        );
        let frame = render(&model);
        assert!(frame.contains("? help"));
        assert!(frame.contains(": palette"));
    }

    #[test]
    fn all_screens_mention_palette_in_footer() {
        let screens = [
            Screen::Overview,
            Screen::Timeline,
            Screen::Explainability,
            Screen::Candidates,
            Screen::Diagnostics,
            Screen::Ballast,
            Screen::LogSearch,
        ];
        for screen in screens {
            let mut model = DashboardModel::new(
                PathBuf::from("/tmp/state.json"),
                vec![],
                Duration::from_secs(1),
                (80, 24),
            );
            model.screen = screen;
            let frame = render(&model);
            assert!(
                frame.contains("palette"),
                "screen {screen:?} missing palette hint"
            );
        }
    }

    #[test]
    fn all_screens_mention_help_in_footer() {
        let screens = [
            Screen::Overview,
            Screen::Timeline,
            Screen::Explainability,
            Screen::Candidates,
            Screen::Diagnostics,
            Screen::Ballast,
            Screen::LogSearch,
        ];
        for screen in screens {
            let mut model = DashboardModel::new(
                PathBuf::from("/tmp/state.json"),
                vec![],
                Duration::from_secs(1),
                (80, 24),
            );
            model.screen = screen;
            let frame = render(&model);
            assert!(
                frame.contains("help"),
                "screen {screen:?} missing help hint"
            );
        }
    }
}
