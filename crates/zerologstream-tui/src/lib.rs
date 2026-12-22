#![forbid(unsafe_code)]

//! Cockpit 30 FPS TUI for ZeroLogStream (by VALDOOS).

mod db_modal;
mod infra_modal;
mod mqtt_modal;

use std::collections::HashSet;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use db_modal::{DbModalState, handle_db_modal_key, render_db_modal, write_db_secrets_env};
use infra_modal::{
    DockerModalState, MikrotikConnSpec, MikrotikModalState, handle_docker_modal_key,
    handle_mikrotik_modal_key, render_docker_modal, render_mikrotik_modal,
    write_mikrotik_secrets_env,
};
use mqtt_modal::{
    MqttModalState, handle_mqtt_modal_key, render_mqtt_modal, write_mqtt_secrets_env,
};
use parking_lot::RwLock;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, ListState, Paragraph, Sparkline, Wrap,
};
use zerologstream_core::audit::format_utc_day;
use zerologstream_core::config::{ZeroLogConfig, resolve_env_secret};
use zerologstream_core::{
    BoundedRingBuffer, ErrorKind, LogEntry, LogFormat, LogLevel, SourceId, SourceMeta,
};
use zerologstream_ingest::database::{DbConnSpec, DbProvider, DbSslMode};
use zerologstream_ingest::mqtt::{MqttConnSpec, MqttQos};
use zerologstream_metrics::{MetricsEngine, MetricsSnapshot};
use zerologstream_query::{ErrorGroup, QueryFilter, aggregate_error_groups};
use zerologstream_remediate::{PlaybookEngine, RemediationEvent, smart_diagnose};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Stream,
    Errors,
    Playbooks,
    Metrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusPane {
    Main,
    Sidebar,
}

/// Shared state read by the 30 FPS TUI thread without ever blocking ingestion.
pub struct CockpitState {
    pub store: Arc<RwLock<BoundedRingBuffer>>,
    pub metrics: Arc<RwLock<MetricsEngine>>,
    pub playbooks: Arc<RwLock<PlaybookEngine>>,
    pub reload_tx: Option<crossbeam_channel::Sender<()>>,
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

struct AppState {
    active_tab: ActiveTab,
    focus: FocusPane,
    follow: bool,
    today_only: bool,
    show_sidebar: bool,
    show_inspector: bool,
    show_settings: bool,
    editing_filter: bool,
    filter_input: String,
    min_level: Option<LogLevel>,
    trace_filter: Option<u64>,
    disabled_sources: HashSet<SourceId>,
    selected_idx: usize,
    sidebar_idx: usize,
    error_idx: usize,
    playbook_idx: usize,
    settings_idx: usize,
    settings_toggles: [bool; 6],
    db_modal: DbModalState,
    mqtt_modal: MqttModalState,
    mikrotik_modal: MikrotikModalState,
    docker_modal: DockerModalState,
    status_notice: Option<String>,
    reload_tx: Option<crossbeam_channel::Sender<()>>,
    compiled_filter: QueryFilter,
}

impl AppState {
    fn new(reload_tx: Option<crossbeam_channel::Sender<()>>) -> Self {
        let mut s = Self {
            active_tab: ActiveTab::Stream,
            focus: FocusPane::Main,
            follow: true,
            today_only: false,
            show_sidebar: true,
            show_inspector: false,
            show_settings: false,
            editing_filter: false,
            filter_input: String::new(),
            min_level: None,
            trace_filter: None,
            disabled_sources: HashSet::new(),
            selected_idx: 0,
            sidebar_idx: 0,
            error_idx: 0,
            playbook_idx: 0,
            settings_idx: 0,
            settings_toggles: [true, false, false, false, false, true],
            db_modal: DbModalState::new(),
            mqtt_modal: MqttModalState::new(),
            mikrotik_modal: MikrotikModalState::new(),
            docker_modal: DockerModalState::new(),
            status_notice: None,
            reload_tx,
            compiled_filter: QueryFilter::parse("", None),
        };
        if let Ok(cfg) = ZeroLogConfig::from_file(std::path::Path::new("zerologstream.toml")) {
            hydrate_settings_from_config(&mut s, &cfg);
        }
        s
    }

    fn rebuild_filter(&mut self, total_sources: usize) {
        let mut q = QueryFilter::parse(&self.filter_input, self.min_level);
        q.trace_hash = self.trace_filter;
        if self.today_only {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let day_start_secs = (now_secs / 86_400) * 86_400;
            q.since_ts_ns = i64::try_from(day_start_secs * 1_000_000_000).ok();
        }
        if !self.disabled_sources.is_empty() {
            let mut enabled = HashSet::new();
            for id in 0..total_sources {
                if let Ok(sid) = u16::try_from(id)
                    && !self.disabled_sources.contains(&sid)
                {
                    enabled.insert(sid);
                }
            }
            q.enabled_sources = Some(enabled);
        }
        self.compiled_filter = q;
    }
}

/// Runs the 30 FPS Ratatui Cockpit loop until the user quits (`q` / `Ctrl+C`).
///
/// # Errors
/// Returns an error if terminal raw-mode initialization or drawing fails.
pub fn run_tui(cockpit: CockpitState) -> Result<()> {
    let _guard = TerminalGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut state = AppState::new(cockpit.reload_tx);
    let frame_budget = Duration::from_millis(33); // ~30 FPS

    loop {
        let frame_start = Instant::now();

        let (stats, sources, matched_entries, error_groups) = {
            let guard = cockpit.store.read();
            let stats = guard.stats();
            let sources = guard.sources().to_vec();
            let all_entries: Vec<LogEntry> = guard.entries().iter().cloned().collect();
            let matched: Vec<LogEntry> = all_entries
                .iter()
                .filter(|e| state.compiled_filter.matches(e, &sources))
                .cloned()
                .collect();
            let groups = aggregate_error_groups(&all_entries);
            (stats, sources, matched, groups)
        };

        let metrics_snap = cockpit.metrics.read().snapshot();
        let pb_events: Vec<RemediationEvent> =
            cockpit.playbooks.read().history().iter().cloned().collect();

        if !matched_entries.is_empty()
            && (state.follow || state.selected_idx >= matched_entries.len())
        {
            state.selected_idx = matched_entries.len() - 1;
        }
        if !error_groups.is_empty() && state.error_idx >= error_groups.len() {
            state.error_idx = error_groups.len() - 1;
        }
        if !pb_events.is_empty() && state.playbook_idx >= pb_events.len() {
            state.playbook_idx = pb_events.len() - 1;
        }
        if !sources.is_empty() && state.sidebar_idx >= sources.len() {
            state.sidebar_idx = sources.len() - 1;
        }

        state.db_modal.poll_test_result();
        state.mqtt_modal.poll_test_result();
        state.mikrotik_modal.poll_test_result();
        state.docker_modal.poll_test_result();
        terminal.draw(|f| {
            render_ui(
                f,
                &mut state,
                stats,
                &metrics_snap,
                &sources,
                &matched_entries,
                &error_groups,
                &pb_events,
            );
        })?;

        let elapsed = frame_start.elapsed();
        let poll_timeout = frame_budget.saturating_sub(elapsed);
        if event::poll(poll_timeout)?
            && let Event::Key(key) = event::read()?
            && handle_key(
                key,
                &mut state,
                &sources,
                &matched_entries,
                &error_groups,
                &pb_events,
                &metrics_snap,
            )
        {
            break;
        }
    }

    Ok(())
}

fn handle_key(
    key: KeyEvent,
    state: &mut AppState,
    sources: &[SourceMeta],
    entries: &[LogEntry],
    error_groups: &[ErrorGroup],
    pb_events: &[RemediationEvent],
    metrics: &MetricsSnapshot,
) -> bool {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return true;
    }

    if state.editing_filter {
        match key.code {
            KeyCode::Enter | KeyCode::Esc => {
                state.editing_filter = false;
                state.rebuild_filter(sources.len());
            }
            KeyCode::Backspace => {
                state.filter_input.pop();
                state.rebuild_filter(sources.len());
            }
            KeyCode::Char(c) => {
                state.filter_input.push(c);
                state.rebuild_filter(sources.len());
            }
            _ => {}
        }
        return false;
    }

    if state.show_settings {
        if state.docker_modal.open {
            handle_docker_modal_key(&mut state.docker_modal, key, &mut state.settings_toggles[1]);
            return false;
        }
        if state.mikrotik_modal.open {
            handle_mikrotik_modal_key(
                &mut state.mikrotik_modal,
                key,
                &mut state.settings_toggles[2],
            );
            return false;
        }
        if state.db_modal.open {
            handle_db_modal_key(&mut state.db_modal, key, &mut state.settings_toggles[4]);
            return false;
        }
        if state.mqtt_modal.open {
            handle_mqtt_modal_key(&mut state.mqtt_modal, key, &mut state.settings_toggles[3]);
            return false;
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('c') | KeyCode::Char('q') => {
                state.show_settings = false;
            }
            KeyCode::Char('j') | KeyCode::Down if state.settings_idx + 1 < 6 => {
                state.settings_idx += 1;
            }
            KeyCode::Char('k') | KeyCode::Up => {
                state.settings_idx = state.settings_idx.saturating_sub(1);
            }
            KeyCode::Char(' ') => {
                if state.settings_idx == 1 {
                    state.docker_modal.enabled = state.settings_toggles[1];
                    state.docker_modal.open = true;
                } else if state.settings_idx == 2 {
                    state.mikrotik_modal.open = true;
                } else if state.settings_idx == 3 {
                    state.mqtt_modal.open = true;
                } else if state.settings_idx == 4 {
                    state.db_modal.open = true;
                } else {
                    state.settings_toggles[state.settings_idx] =
                        !state.settings_toggles[state.settings_idx];
                }
            }
            KeyCode::Char('r') if state.settings_idx == 2 => {
                state.mikrotik_modal.open = true;
            }
            KeyCode::Char('m') if state.settings_idx == 3 => {
                state.mqtt_modal.open = true;
            }
            KeyCode::Char('d') if state.settings_idx == 4 => {
                state.db_modal.open = true;
            }
            KeyCode::Enter => {
                match save_settings_toml(
                    &state.settings_toggles,
                    &state.docker_modal.filter,
                    &state.mikrotik_modal.connections,
                    &state.db_modal.connections,
                    &state.mqtt_modal.connections,
                ) {
                    Ok(()) => {
                        if let Some(ref rtx) = state.reload_tx {
                            let _ = rtx.try_send(());
                            state.status_notice = Some(
                                "Saved & hot-reloaded! Existing logs & log_backup/ preserved."
                                    .to_string(),
                            );
                        } else {
                            state.status_notice = Some(
                                "Saved zerologstream.toml (log_backup/ 7-day enabled)!".to_string(),
                            );
                        }
                    }
                    Err(e) => {
                        state.status_notice = Some(format!("Failed saving config: {e}"));
                    }
                }
                state.show_settings = false;
            }
            _ => {}
        }
        return false;
    }

    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('c') => {
            state.show_settings = true;
            return false;
        }
        KeyCode::F(1) => state.active_tab = ActiveTab::Stream,
        KeyCode::F(2) | KeyCode::Char('e') => {
            state.active_tab = if state.active_tab == ActiveTab::Errors {
                ActiveTab::Stream
            } else {
                ActiveTab::Errors
            };
        }
        KeyCode::F(3) => state.active_tab = ActiveTab::Playbooks,
        KeyCode::F(4) => state.active_tab = ActiveTab::Metrics,
        KeyCode::Tab => {
            if state.show_sidebar {
                state.focus = if state.focus == FocusPane::Main {
                    FocusPane::Sidebar
                } else {
                    FocusPane::Main
                };
            }
        }
        KeyCode::Char('d') => {
            state.today_only = !state.today_only;
            state.rebuild_filter(sources.len());
        }
        KeyCode::Char('/') => state.editing_filter = true,
        KeyCode::Char('s') => {
            state.show_sidebar = !state.show_sidebar;
            if !state.show_sidebar {
                state.focus = FocusPane::Main;
            }
        }
        KeyCode::Enter => state.show_inspector = !state.show_inspector,
        KeyCode::Char(' ') => {
            if state.focus == FocusPane::Sidebar {
                if let Some(src) = sources.get(state.sidebar_idx) {
                    if !state.disabled_sources.remove(&src.id) {
                        state.disabled_sources.insert(src.id);
                    }
                    state.rebuild_filter(sources.len());
                }
            } else {
                state.follow = !state.follow;
            }
        }
        KeyCode::Char('f') => state.follow = !state.follow,
        KeyCode::Char('t') => {
            if state.trace_filter.is_some() {
                state.trace_filter = None;
            } else if let Some(entry) = entries.get(state.selected_idx)
                && entry.trace_hash != 0
            {
                state.trace_filter = Some(entry.trace_hash);
            }
            state.rebuild_filter(sources.len());
        }
        KeyCode::Esc => {
            state.show_inspector = false;
            state.trace_filter = None;
            state.filter_input.clear();
            state.min_level = None;
            state.today_only = false;
            state.disabled_sources.clear();
            state.focus = FocusPane::Main;
            state.active_tab = ActiveTab::Stream;
            state.rebuild_filter(sources.len());
        }
        KeyCode::Char('j') | KeyCode::Down => {
            if state.focus == FocusPane::Sidebar {
                if state.sidebar_idx + 1 < sources.len() {
                    state.sidebar_idx += 1;
                }
            } else if state.active_tab == ActiveTab::Errors {
                if state.error_idx + 1 < error_groups.len() {
                    state.error_idx += 1;
                }
            } else if state.active_tab == ActiveTab::Playbooks {
                if state.playbook_idx + 1 < pb_events.len() {
                    state.playbook_idx += 1;
                }
            } else {
                state.follow = false;
                if state.selected_idx + 1 < entries.len() {
                    state.selected_idx += 1;
                }
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            if state.focus == FocusPane::Sidebar {
                state.sidebar_idx = state.sidebar_idx.saturating_sub(1);
            } else if state.active_tab == ActiveTab::Errors {
                state.error_idx = state.error_idx.saturating_sub(1);
            } else if state.active_tab == ActiveTab::Playbooks {
                state.playbook_idx = state.playbook_idx.saturating_sub(1);
            } else {
                state.follow = false;
                state.selected_idx = state.selected_idx.saturating_sub(1);
            }
        }
        KeyCode::Char('g') => {
            state.follow = false;
            state.selected_idx = 0;
        }
        KeyCode::Char('G') => {
            state.follow = true;
            if !entries.is_empty() {
                state.selected_idx = entries.len() - 1;
            }
        }
        KeyCode::Char('x') => match export_incident_report(entries, error_groups, metrics) {
            Ok(path) => state.status_notice = Some(format!("Exported report: {path}")),
            Err(e) => state.status_notice = Some(format!("Export failed: {e}")),
        },
        KeyCode::Char('1') => set_min_level(state, Some(LogLevel::Trace), sources.len()),
        KeyCode::Char('2') => set_min_level(state, Some(LogLevel::Debug), sources.len()),
        KeyCode::Char('3') => set_min_level(state, Some(LogLevel::Info), sources.len()),
        KeyCode::Char('4') => set_min_level(state, Some(LogLevel::Warn), sources.len()),
        KeyCode::Char('5') => set_min_level(state, Some(LogLevel::Error), sources.len()),
        _ => {}
    }
    false
}

fn set_min_level(state: &mut AppState, level: Option<LogLevel>, total_sources: usize) {
    state.min_level = if state.min_level == level {
        None
    } else {
        level
    };
    state.rebuild_filter(total_sources);
}

#[allow(clippy::too_many_arguments)]
fn render_ui(
    f: &mut ratatui::Frame<'_>,
    state: &mut AppState,
    stats: zerologstream_core::BufferStats,
    metrics: &MetricsSnapshot,
    sources: &[SourceMeta],
    entries: &[LogEntry],
    error_groups: &[ErrorGroup],
    pb_events: &[RemediationEvent],
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(if state.show_inspector { 9 } else { 0 }),
            Constraint::Length(1),
        ])
        .split(f.area());

    render_header(
        f,
        chunks[0],
        state,
        stats,
        metrics,
        error_groups.len(),
        pb_events.len(),
    );

    if state.show_sidebar {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(36), Constraint::Min(24)])
            .split(chunks[1]);
        render_sidebar(f, body[0], state, sources);
        render_main_tab(
            f,
            body[1],
            state,
            sources,
            entries,
            error_groups,
            pb_events,
            metrics,
        );
    } else {
        render_main_tab(
            f,
            chunks[1],
            state,
            sources,
            entries,
            error_groups,
            pb_events,
            metrics,
        );
    }

    if state.show_inspector {
        render_inspector(f, chunks[2], entries.get(state.selected_idx));
    }

    if state.show_settings {
        render_settings_modal(f, state);
    }

    let footer_text = state.status_notice.as_deref().unwrap_or(
        " [/] Filter  [c] Settings  [Tab] Sidebar  [Space] Select/Follow  [F1-F4] Tabs  [x] Export  [Enter] Inspect  [q] Quit ",
    );
    let footer =
        Paragraph::new(footer_text).style(Style::default().fg(if state.status_notice.is_some() {
            Color::Green
        } else {
            Color::DarkGray
        }));
    f.render_widget(footer, chunks[3]);
}

#[allow(clippy::too_many_arguments)]
fn render_main_tab(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    state: &mut AppState,
    sources: &[SourceMeta],
    entries: &[LogEntry],
    error_groups: &[ErrorGroup],
    pb_events: &[RemediationEvent],
    metrics: &MetricsSnapshot,
) {
    match state.active_tab {
        ActiveTab::Stream => render_stream(f, area, state, sources, entries),
        ActiveTab::Errors => render_error_groups(f, area, state, error_groups),
        ActiveTab::Playbooks => render_playbooks(f, area, state, pb_events),
        ActiveTab::Metrics => render_metrics_tab(f, area, metrics, sources, entries),
    }
}

fn render_header(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    state: &AppState,
    stats: zerologstream_core::BufferStats,
    metrics: &MetricsSnapshot,
    error_group_count: usize,
    pb_count: usize,
) {
    let scope = if state.today_only { "Today" } else { "All" };
    let follow_badge = if state.follow { "FOLLOW" } else { "PAUSED" };

    let spark = format_sparkline(&metrics.sparkline);
    let mut spans = vec![
        Span::styled(
            " [ZeroLogStream • VALDOOS] ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        tab_span(
            " [F1] Stream ",
            state.active_tab == ActiveTab::Stream,
            Color::Cyan,
        ),
        Span::raw(" "),
        tab_span(
            &format!(" [F2] Errors({error_group_count}) "),
            state.active_tab == ActiveTab::Errors,
            Color::Red,
        ),
        Span::raw(" "),
        tab_span(
            &format!(" [F3] Playbooks({pb_count}) "),
            state.active_tab == ActiveTab::Playbooks,
            Color::Magenta,
        ),
        Span::raw(" "),
        tab_span(
            " [F4] Metrics ",
            state.active_tab == ActiveTab::Metrics,
            Color::Green,
        ),
        Span::raw(format!(" | {:.0}/s ", metrics.lines_per_sec)),
        Span::styled(spark, Style::default().fg(Color::Green)),
        Span::raw(format!(
            " | p95:{}ms | Err:{:.1}% | {} | {} | RAM:{:.1}MB",
            metrics.p95_ms,
            metrics.error_rate_pct,
            scope,
            follow_badge,
            stats.current_bytes as f64 / (1024.0 * 1024.0),
        )),
    ];

    if metrics.anomaly_active {
        spans.push(Span::styled(
            format!(" [ANOMALY Z={:.1}] ", metrics.anomaly_z_score),
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ));
    }

    if state.editing_filter {
        spans.push(Span::styled(
            format!(" /{}_", state.filter_input),
            Style::default().fg(Color::Yellow),
        ));
    } else if !state.filter_input.is_empty() {
        spans.push(Span::styled(
            format!(" [{}]", state.filter_input),
            Style::default().fg(Color::Yellow),
        ));
    }

    let header = Paragraph::new(Line::from(spans)).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(if state.editing_filter {
                Color::Yellow
            } else {
                Color::DarkGray
            })),
    );
    f.render_widget(header, area);
}

fn format_sparkline(buckets: &[u64]) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if buckets.is_empty() {
        return "▁▁▁▁".to_string();
    }
    let max_val = buckets.iter().copied().max().unwrap_or(1).max(1);
    buckets
        .iter()
        .map(|&v| {
            let idx = ((v * 7) / max_val).min(7) as usize;
            BARS[idx]
        })
        .collect()
}

fn export_incident_report(
    entries: &[LogEntry],
    error_groups: &[ErrorGroup],
    metrics: &MetricsSnapshot,
) -> std::io::Result<String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let filename = format!("zerologstream-report-{ts}.md");
    let mut md = format!(
        "# ZeroLogStream Incident Report (by VALDOOS)\n\n\
         - **Throughput:** {:.1} lines/sec\n\
         - **Latency (p50/p95/p99):** {}ms / {}ms / {}ms\n\
         - **Error Rate:** {:.2}% (Daily Errors: {})\n\n\
         ## Error Groups ({})\n",
        metrics.lines_per_sec,
        metrics.p50_ms,
        metrics.p95_ms,
        metrics.p99_ms,
        metrics.error_rate_pct,
        metrics.daily_errors,
        error_groups.len()
    );
    for g in error_groups.iter().take(15) {
        let hint = smart_diagnose(g.kind, &g.sample);
        md.push_str(&format!(
            "- **[{}] x{} ({} sources):** `{}`\n  - *Hint:* {}\n",
            g.kind.as_str(),
            g.count,
            g.affected_sources,
            g.sample,
            hint
        ));
    }
    md.push_str("\n## Recent Matched Logs (Last 50)\n```text\n");
    for e in entries.iter().rev().take(50).rev() {
        md.push_str(&format!(
            "{} {}\n",
            e.level.as_str(),
            String::from_utf8_lossy(&e.raw)
        ));
    }
    md.push_str("```\n");
    std::fs::write(&filename, md)?;
    Ok(filename)
}

fn render_settings_modal(f: &mut ratatui::Frame<'_>, state: &AppState) {
    let area = centered_rect(74, 62, f.area());
    if state.docker_modal.open {
        render_docker_modal(f, area, &state.docker_modal);
        return;
    }
    if state.mikrotik_modal.open {
        render_mikrotik_modal(f, area, &state.mikrotik_modal);
        return;
    }
    if state.db_modal.open {
        render_db_modal(f, area, &state.db_modal);
        return;
    }
    if state.mqtt_modal.open {
        render_mqtt_modal(f, area, &state.mqtt_modal);
        return;
    }
    f.render_widget(Clear, area);

    const LABELS: [(&str, &str); 6] = [
        (
            "Local Network & journald",
            "RX/TX Mbps, live app flows, & NetworkManager/SSH",
        ),
        (
            "Docker Containers",
            "Container filter & live Discover [Space: Open Sub-Menu]",
        ),
        (
            "Enterprise MikroTik",
            "Multi-router REST API v7 + Syslog UDP [Space: Open Sub-Menu]",
        ),
        (
            "MQTT Broker & PLC Audit",
            "Sensors, E-Stop/Fault, Thresholds & Watchdog [Space: Sub-Menu]",
        ),
        (
            "Database Audit & Monitor (DBeaver-Style)",
            "PostgreSQL, MySQL, SQL Server, SQLite [Space: Open Sub-Menu]",
        ),
        (
            "7-Day Zstd Backup (log_backup/)",
            "Compress & encrypt daily logs, auto-prune after 7 days",
        ),
    ];

    let items: Vec<ListItem<'_>> = LABELS
        .iter()
        .enumerate()
        .map(|(i, (title, desc))| {
            let on = state.settings_toggles[i];
            let check = if on { "[x]" } else { "[ ]" };
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("{check} "),
                        Style::default().fg(if on { Color::Green } else { Color::DarkGray }),
                    ),
                    Span::styled(*title, Style::default().add_modifier(Modifier::BOLD)),
                ]),
                Line::from(Span::styled(
                    format!("    {desc}"),
                    Style::default().fg(Color::Gray),
                )),
            ])
        })
        .collect();

    let mut st = ListState::default();
    st.select(Some(state.settings_idx));

    let list = List::new(items)
        .block(
            Block::default()
                .title(" SETTINGS & CONNECTOR MANAGER [Space: Toggle | Enter: Save | Esc: Close] ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .highlight_style(Style::default().bg(Color::DarkGray));

    f.render_stateful_widget(list, area, &mut st);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}

fn save_settings_toml(
    toggles: &[bool; 6],
    docker_filter: &str,
    mt_conns: &[MikrotikConnSpec],
    db_conns: &[DbConnSpec],
    mqtt_conns: &[MqttConnSpec],
) -> std::io::Result<()> {
    let backup = toggles[5];
    let mut toml = format!(
        "# ZeroLogStream Configuration (saved via TUI [c] Settings, by VALDOOS)\n\n\
         [buffer]\nmax_lines = 200_000\nmax_memory_mb = 128\n\n\
         [audit]\nenabled = {backup}\ndir = \"log_backup\"\nzstd_level = 12\nretention_days = 7\nmax_disk_mb = 512\n\n\
         [ui]\nfps = 30\nshow_sidebar = true\n\n\
         [metrics]\nwindow_seconds = 300\nanomaly_z_threshold = 2.5\n\n"
    );

    if toggles[0] {
        toml.push_str(
            "[[sources]]\ntype = \"exec\"\nname = \"net-probe\"\ncommand = [\"/usr/local/share/zerologstream/net_probe.sh\"]\n\n\
             [[sources]]\ntype = \"exec\"\nname = \"journald\"\ncommand = [\"journalctl\", \"-f\", \"-q\", \"-n\", \"0\", \"-p\", \"notice\", \"-o\", \"short-iso\", \"-u\", \"NetworkManager\", \"-u\", \"systemd-resolved\", \"-u\", \"ssh\", \"-u\", \"sshd\"]\n\n",
        );
    }
    if toggles[1] {
        toml.push_str(&format!(
            "[[sources]]\ntype = \"docker\"\nfilter = \"{}\"\n\n",
            docker_filter.replace('"', "\\\"")
        ));
    }
    if toggles[2] {
        if mt_conns.is_empty() {
            toml.push_str(
                "[[sources]]\ntype = \"mikrotik\"\nname = \"mikrotik-hq\"\nbase_url = \"https://192.168.88.1\"\nusername_env = \"env:ZEROLOGSTREAM_MIKROTIK_USER\"\npassword_env = \"env:ZEROLOGSTREAM_MIKROTIK_PASS\"\ntls_insecure = true\npoll_interval_sec = 5\n\n\
                 [[sources]]\ntype = \"udp\"\nname = \"mikrotik-syslog\"\nbind = \"0.0.0.0:5514\"\n\n",
            );
        } else {
            for c in mt_conns {
                let prefix = c.env_prefix();
                toml.push_str(&format!(
                    "[[sources]]\ntype = \"mikrotik\"\nname = \"{}\"\nbase_url = \"{}\"\nusername_env = \"env:{}_USER\"\npassword_env = \"env:{}_PASS\"\ntls_insecure = {}\npoll_interval_sec = {}\n\n",
                    c.name,
                    c.base_url,
                    prefix,
                    prefix,
                    c.tls_insecure,
                    c.poll_interval_sec.max(2),
                ));
                if c.syslog_udp_port > 0 {
                    toml.push_str(&format!(
                        "[[sources]]\ntype = \"udp\"\nname = \"{}-syslog\"\nbind = \"0.0.0.0:{}\"\n\n",
                        c.name, c.syslog_udp_port
                    ));
                }
            }
            write_mikrotik_secrets_env(mt_conns)?;
        }
    }
    if toggles[3] {
        if mqtt_conns.is_empty() {
            toml.push_str(
                "[[sources]]\ntype = \"mqtt\"\nname = \"iot-mqtt\"\nbroker = \"127.0.0.1\"\nport = 1883\ntopics = [\"sensors/+/telemetry/#\"]\nqos = 1\noffline_sec = 60\n\n",
            );
        } else {
            for c in mqtt_conns {
                let topics_toml: Vec<String> =
                    c.topics.iter().map(|t| format!("\"{t}\"")).collect();
                toml.push_str(&format!(
                    "[[sources]]\ntype = \"mqtt\"\nname = \"{}\"\nbroker = \"{}\"\nport = {}\ntls = {}\nqos = {}\noffline_sec = {}\ntopics = [{}]\n",
                    c.name,
                    c.broker,
                    c.port,
                    c.tls,
                    c.qos.as_u8(),
                    c.offline_sec,
                    topics_toml.join(", "),
                ));
                if !c.username.is_empty() {
                    toml.push_str(&format!("username = \"{}\"\n", c.username));
                }
                if !c.password.is_empty() {
                    toml.push_str(&format!("password_env = \"env:{}\"\n", c.env_var_name()));
                }
                if let Some(min) = c.min_val {
                    toml.push_str(&format!("min_val = {min}\n"));
                }
                if let Some(max) = c.max_val {
                    toml.push_str(&format!("max_val = {max}\n"));
                }
                toml.push('\n');
            }
            write_mqtt_secrets_env(mqtt_conns)?;
        }
    }
    if toggles[4] {
        if db_conns.is_empty() {
            toml.push_str(
                "[[sources]]\ntype = \"sqlserver\"\nname = \"mssql-errors\"\nconnection_string = \"env:ZEROLOGSTREAM_MSSQL_URL\"\npoll_interval_sec = 5\nquery = \"SELECT TOP 100 * FROM dbo.AppErrors\"\n\n",
            );
        } else {
            for c in db_conns {
                let env_key = c.env_var_name();
                toml.push_str(&format!(
                    "[[sources]]\ntype = \"database\"\nname = \"{}\"\nprovider = \"{}\"\nhost = \"{}\"\nport = {}\ndatabase = \"{}\"\nusername = \"{}\"\npassword_env = \"env:{}\"\nssl_mode = \"{}\"\npoll_interval_sec = {}\n",
                    c.name,
                    c.provider.as_str(),
                    c.host,
                    c.port,
                    c.database,
                    c.username,
                    env_key,
                    c.ssl_mode.as_str(),
                    c.poll_interval_sec.max(2),
                ));
                if let Some(ref q) = c.custom_query
                    && !q.trim().is_empty()
                {
                    toml.push_str(&format!("query = \"{}\"\n", q.replace('"', "\\\"")));
                }
                toml.push('\n');
            }
            write_db_secrets_env(db_conns)?;
        }
    }

    std::fs::write("zerologstream.toml", toml)
}

fn tab_span<'a>(label: &str, active: bool, color: Color) -> Span<'a> {
    if active {
        Span::styled(
            label.to_string(),
            Style::default()
                .fg(Color::Black)
                .bg(color)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(label.to_string(), Style::default().fg(Color::Gray))
    }
}

fn render_sidebar(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    state: &AppState,
    sources: &[SourceMeta],
) {
    let items: Vec<ListItem<'_>> = sources
        .iter()
        .map(|s| {
            let enabled = !state.disabled_sources.contains(&s.id);
            let check = if enabled { "[x] " } else { "[ ] " };
            let (dot, status_text, status_color) = if !s.connected {
                ("✖ ", "OFFLINE", Color::Red)
            } else if s.error_lines > 0 {
                ("▲ ", "ALERT", Color::Yellow)
            } else {
                ("● ", "OK", Color::Green)
            };
            ListItem::new(vec![
                Line::from(vec![
                    Span::raw(check),
                    Span::styled(dot, Style::default().fg(status_color)),
                    Span::styled(
                        s.name.as_str(),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("  [{}]", s.kind.group_label()),
                        Style::default().fg(Color::DarkGray),
                    ),
                ]),
                Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        format!("{} lines | {} err | ", s.total_lines, s.error_lines),
                        Style::default().fg(Color::Gray),
                    ),
                    Span::styled(status_text, Style::default().fg(status_color)),
                ]),
            ])
        })
        .collect();

    let mut sb_state = ListState::default();
    if !sources.is_empty() {
        sb_state.select(Some(state.sidebar_idx));
    }

    let border_color = if state.focus == FocusPane::Sidebar {
        Color::Yellow
    } else {
        Color::DarkGray
    };

    let list = List::new(items)
        .block(
            Block::default()
                .title(" CONNECTIONS [Tab/Space] ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(border_color)),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(list, area, &mut sb_state);
}

fn render_stream(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    state: &mut AppState,
    sources: &[SourceMeta],
    entries: &[LogEntry],
) {
    let height = area.height.saturating_sub(2) as usize;
    let total = entries.len();
    let offset = if state.follow && total > height {
        total - height
    } else {
        state.selected_idx.saturating_sub(height / 2)
    };
    let end = (offset + height.max(1)).min(total);
    let visible = &entries[offset..end];

    let mut items: Vec<ListItem<'_>> = Vec::with_capacity(visible.len() + 2);
    let mut prev_day = String::new();
    let mut selected_visual_row = None;

    for (rel_idx, entry) in visible.iter().enumerate() {
        let day = format_utc_day(entry.ingest_ts_ns);
        if day != prev_day {
            items.push(ListItem::new(Line::from(Span::styled(
                format!("──────────── {day} (UTC) ────────────"),
                Style::default().fg(Color::DarkGray),
            ))));
            prev_day = day;
        }
        if offset + rel_idx == state.selected_idx {
            selected_visual_row = Some(items.len());
        }
        items.push(ListItem::new(format_entry_line(entry, sources)));
    }

    let mut local_state = ListState::default();
    local_state.select(selected_visual_row);

    let list = List::new(items)
        .block(
            Block::default()
                .title(format!(" LIVE STREAM ({total} matched) "))
                .borders(Borders::ALL),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );

    f.render_stateful_widget(list, area, &mut local_state);
}

fn render_error_groups(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    state: &AppState,
    groups: &[ErrorGroup],
) {
    let items: Vec<ListItem<'_>> = groups
        .iter()
        .map(|g| {
            let hint = smart_diagnose(g.kind, &g.sample);
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", g.kind.as_str()),
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("x{} ({} sources) ", g.count, g.affected_sources),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::raw(&g.sample),
                ]),
                Line::from(Span::styled(
                    format!("    Hint: {hint}"),
                    Style::default().fg(Color::Cyan),
                )),
            ])
        })
        .collect();

    let mut err_state = ListState::default();
    if !groups.is_empty() {
        err_state.select(Some(state.error_idx));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .title(format!(" ERROR GROUPS ({} unique) [e/F2] ", groups.len()))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Red)),
        )
        .highlight_style(Style::default().bg(Color::DarkGray));

    f.render_stateful_widget(list, area, &mut err_state);
}

fn render_playbooks(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    state: &AppState,
    events: &[RemediationEvent],
) {
    let items: Vec<ListItem<'_>> = events
        .iter()
        .map(|ev| {
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("[{:?}] ", ev.outcome),
                        Style::default()
                            .fg(Color::Magenta)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        "{} on [{}] -> {}",
                        ev.playbook_name, ev.source_name, ev.action_summary
                    )),
                ]),
                Line::from(Span::styled(
                    format!("    Diagnosis: {}", ev.diagnosis),
                    Style::default().fg(Color::Cyan),
                )),
            ])
        })
        .collect();

    let mut pb_state = ListState::default();
    if !events.is_empty() {
        pb_state.select(Some(state.playbook_idx));
    }

    let list = List::new(items)
        .block(
            Block::default()
                .title(format!(
                    " PLAYBOOKS & SELF-HEALING AUDIT ({}) [F3] ",
                    events.len()
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Magenta)),
        )
        .highlight_style(Style::default().bg(Color::DarkGray));

    f.render_stateful_widget(list, area, &mut pb_state);
}

fn format_entry_line<'a>(entry: &LogEntry, sources: &[SourceMeta]) -> Line<'a> {
    let level_style = match entry.level {
        LogLevel::Fatal | LogLevel::Error => {
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
        }
        LogLevel::Warn => Style::default().fg(Color::Yellow),
        LogLevel::Info => Style::default().fg(Color::Green),
        LogLevel::Debug => Style::default().fg(Color::Cyan),
        LogLevel::Trace | LogLevel::Unknown => Style::default().fg(Color::Gray),
    };

    let src_name = sources
        .get(usize::from(entry.source_id))
        .map_or("src", |s| s.name.as_str())
        .to_string();

    let src_colors = [Color::Blue, Color::Magenta, Color::Cyan, Color::LightGreen];
    let src_color = src_colors[usize::from(entry.source_id) % src_colors.len()];

    let raw_str = String::from_utf8_lossy(&entry.raw).into_owned();

    let mut spans = vec![
        Span::styled(format!("{} ", entry.level.as_str()), level_style),
        Span::styled(format!("[{src_name}] "), Style::default().fg(src_color)),
    ];

    if entry.error_kind == ErrorKind::SecurityVuln {
        spans.push(Span::styled(
            "[SEC_VULN] ",
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ));
    }

    if entry.format == LogFormat::Json {
        if let Some(compact) = format_json_compact_columns(&raw_str) {
            spans.extend(compact);
        } else {
            spans.extend(highlight_json_inline(&raw_str));
        }
    } else {
        spans.push(Span::raw(raw_str));
    }

    Line::from(spans)
}

/// Formats JSON log entries into Smart Compact Columns:
/// `[TS] [↓RX ↑TX | Latensi | Devices | Conn | User] Pesan Inti`
fn format_json_compact_columns<'a>(raw: &str) -> Option<Vec<Span<'a>>> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = val.as_object()?;

    let mut spans = Vec::with_capacity(8);

    if let Some(ts) = obj
        .get("ts")
        .or_else(|| obj.get("timestamp"))
        .and_then(|v| v.as_str())
    {
        // Extract HH:MM:SS if ISO8601
        let short_ts = ts.split('T').nth(1).and_then(|t| t.get(..8)).unwrap_or(ts);
        spans.push(Span::styled(
            format!("{short_ts} "),
            Style::default().fg(Color::DarkGray),
        ));
    }

    if let (Some(rx), Some(tx)) = (
        obj.get("rx_mbps").and_then(serde_json::Value::as_f64),
        obj.get("tx_mbps").and_then(serde_json::Value::as_f64),
    ) {
        spans.push(Span::styled(
            format!("↓{rx:.2}M "),
            Style::default().fg(Color::LightCyan),
        ));
        spans.push(Span::styled(
            format!("↑{tx:.2}M "),
            Style::default().fg(Color::LightMagenta),
        ));
    }

    if let Some(lat) = obj
        .get("latency_ms")
        .or_else(|| obj.get("duration_ms"))
        .and_then(serde_json::Value::as_u64)
    {
        let lat_color = if lat >= 150 {
            Color::Red
        } else if lat >= 50 {
            Color::Yellow
        } else {
            Color::Green
        };
        spans.push(Span::styled(
            format!("{lat}ms "),
            Style::default().fg(lat_color),
        ));
    }

    if let Some(rssi) = obj.get("rssi_dbm").and_then(serde_json::Value::as_i64) {
        spans.push(Span::styled(
            format!("{rssi}dBm "),
            Style::default().fg(Color::Gray),
        ));
    }

    if let Some(dev) = obj.get("devices").and_then(serde_json::Value::as_u64) {
        spans.push(Span::styled(
            format!("{dev}dev "),
            Style::default().fg(Color::Blue),
        ));
    }

    if let Some(conn) = obj.get("tcp_estab").and_then(serde_json::Value::as_u64) {
        spans.push(Span::styled(
            format!("{conn}conn "),
            Style::default().fg(Color::DarkGray),
        ));
    }

    if let Some(user) = obj
        .get("user")
        .or_else(|| obj.get("src"))
        .and_then(|v| v.as_str())
    {
        spans.push(Span::styled(
            format!("@{user} "),
            Style::default().fg(Color::Yellow),
        ));
    }

    if let (Some(src_ip), Some(dst_ip)) = (
        obj.get("src_ip").and_then(|v| v.as_str()),
        obj.get("dst_ip").and_then(|v| v.as_str()),
    ) {
        spans.push(Span::styled(
            format!("{src_ip}→{dst_ip} "),
            Style::default().fg(Color::Cyan),
        ));
    }

    let msg = obj
        .get("msg")
        .or_else(|| obj.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if !msg.is_empty() {
        spans.push(Span::styled(
            format!("| {msg}"),
            Style::default().fg(Color::White),
        ));
    } else if spans.is_empty() {
        return None;
    }

    Some(spans)
}

/// Lazy single-line JSON syntax highlighter for visible viewport entries.
fn highlight_json_inline<'a>(raw: &str) -> Vec<Span<'a>> {
    let mut spans = Vec::new();
    let mut chars = raw.char_indices().peekable();
    let mut last = 0;

    while let Some((idx, ch)) = chars.next() {
        if ch == '"' {
            if idx > last {
                spans.push(Span::styled(
                    raw[last..idx].to_string(),
                    Style::default().fg(Color::DarkGray),
                ));
            }
            let mut end = idx + 1;
            let mut escaped = false;
            for (j, c2) in chars.by_ref() {
                end = j + c2.len_utf8();
                if escaped {
                    escaped = false;
                } else if c2 == '\\' {
                    escaped = true;
                } else if c2 == '"' {
                    break;
                }
            }
            let token = raw[idx..end].to_string();
            let is_key = chars.peek().is_some_and(|&(_, next_ch)| next_ch == ':');
            let style = if is_key {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default().fg(Color::Green)
            };
            spans.push(Span::styled(token, style));
            last = end;
        }
    }

    if last < raw.len() {
        spans.push(Span::styled(
            raw[last..].to_string(),
            Style::default().fg(Color::Yellow),
        ));
    }
    spans
}

fn render_inspector(f: &mut ratatui::Frame<'_>, area: Rect, entry: Option<&LogEntry>) {
    let content = match entry {
        Some(e) => {
            let text = String::from_utf8_lossy(&e.raw);
            let hint = smart_diagnose(e.error_kind, &text);
            let pretty = if e.format == LogFormat::Json {
                serde_json::from_str::<serde_json::Value>(&text)
                    .and_then(|v| serde_json::to_string_pretty(&v))
                    .unwrap_or_else(|_| text.into_owned())
            } else {
                text.into_owned()
            };
            format!(
                "Kind: {} | Fingerprint: {:#x}\nHint: {}\n{}",
                e.error_kind.as_str(),
                e.error_fingerprint,
                hint,
                pretty
            )
        }
        None => "No log entry selected.".to_string(),
    };

    let inspector = Paragraph::new(content).wrap(Wrap { trim: false }).block(
        Block::default()
            .title(" JSON & DIAGNOSTICS INSPECTOR [Enter] ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(inspector, area);
}

fn render_metrics_tab(
    f: &mut ratatui::Frame<'_>,
    area: Rect,
    metrics: &MetricsSnapshot,
    sources: &[SourceMeta],
    entries: &[LogEntry],
) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(10), Constraint::Min(8)])
        .split(area);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(62), Constraint::Percentage(38)])
        .split(rows[0]);

    let spark_data: Vec<u64> = if metrics.sparkline.is_empty() {
        vec![0]
    } else {
        metrics.sparkline.clone()
    };
    let sparkline = Sparkline::default()
        .block(
            Block::default()
                .title(format!(
                    " THROUGHPUT SPARKLINE ({:.0} lines/sec) ",
                    metrics.lines_per_sec
                ))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Green)),
        )
        .data(&spark_data)
        .style(Style::default().fg(Color::Green));
    f.render_widget(sparkline, top_cols[0]);

    let anomaly_badge = if metrics.anomaly_active {
        Span::styled(
            format!("ANOMALY BURST (z={:.2})", metrics.anomaly_z_score),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!("NORMAL (z={:.2})", metrics.anomaly_z_score),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    };
    let kpis = vec![
        Line::from(vec![
            Span::styled("Latency   : ", Style::default().fg(Color::Cyan)),
            Span::raw(format!(
                "p50={}ms  p95={}ms  p99={}ms",
                metrics.p50_ms, metrics.p95_ms, metrics.p99_ms
            )),
        ]),
        Line::from(vec![
            Span::styled("Error Rate: ", Style::default().fg(Color::Cyan)),
            Span::raw(format!(
                "{:.2}%  (Today: {} err)",
                metrics.error_rate_pct, metrics.daily_errors
            )),
        ]),
        Line::from(vec![
            Span::styled("EWMA State: ", Style::default().fg(Color::Cyan)),
            anomaly_badge,
        ]),
        Line::from(vec![
            Span::styled("Sources   : ", Style::default().fg(Color::Cyan)),
            Span::raw(format!("{} active", sources.len())),
        ]),
    ];
    let kpi_box = Paragraph::new(kpis).block(
        Block::default()
            .title(" LATENCY & ANOMALY ENGINE ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(kpi_box, top_cols[1]);

    let bottom_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);

    let mut sorted_sources = sources.to_vec();
    sorted_sources.sort_by_key(|a| std::cmp::Reverse(a.total_lines));
    let max_src = sorted_sources.first().map_or(1, |s| s.total_lines.max(1));
    let src_items: Vec<ListItem<'_>> = sorted_sources
        .iter()
        .take(15)
        .map(|s| {
            let bar_len = ((s.total_lines * 14) / max_src).max(1) as usize;
            let bar = "█".repeat(bar_len);
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<16} ", s.name),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{bar:<14} "), Style::default().fg(Color::Cyan)),
                Span::raw(format!("{} lines ({} err)", s.total_lines, s.error_lines)),
            ]))
        })
        .collect();
    let src_list = List::new(src_items).block(
        Block::default()
            .title(" TOP SOURCES (VOLUME & ERRORS) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(src_list, bottom_cols[0]);

    let mut talkers: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::new();
    for e in entries.iter().rev().take(2_000) {
        let text = String::from_utf8_lossy(&e.raw);
        if let Some(lbl) = extract_talker_label(&text) {
            let slot = talkers.entry(lbl).or_insert((0, 0));
            slot.0 += 1;
            if e.level.is_error() {
                slot.1 += 1;
            }
        }
    }
    let mut ranked: Vec<(String, usize, usize)> = talkers
        .into_iter()
        .map(|(k, (tot, err))| (k, tot, err))
        .collect();
    ranked.sort_by_key(|a| std::cmp::Reverse(a.1));
    let max_t = ranked.first().map_or(1, |r| r.1.max(1));

    let talker_items: Vec<ListItem<'_>> = ranked
        .iter()
        .take(15)
        .map(|(lbl, tot, err)| {
            let bar_len = ((*tot * 14) / max_t).max(1);
            let bar = "▓".repeat(bar_len);
            let col = if *err > 0 {
                Color::Yellow
            } else {
                Color::Green
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{lbl:<22} "),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!("{bar:<14} "), Style::default().fg(col)),
                Span::raw(format!("{tot} hits ({err} err)")),
            ]))
        })
        .collect();
    let talker_list = List::new(talker_items).block(
        Block::default()
            .title(" TOP TALKERS (IP / APP / PLC TOPIC) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Yellow)),
    );
    f.render_widget(talker_list, bottom_cols[1]);
}

fn extract_talker_label(line: &str) -> Option<String> {
    for key in [r#""user":"#, r#""src_ip":"#] {
        if let Some(idx) = line.find(key) {
            let rest = &line[idx + key.len()..];
            if let Some(stripped) = rest.strip_prefix('"')
                && let Some(end) = stripped.find('"')
            {
                let val = &stripped[..end];
                if !val.is_empty() {
                    return Some(val.chars().take(22).collect());
                }
            }
        }
    }
    for tok in line.split_whitespace() {
        if tok.starts_with('@') && tok.len() > 1 {
            return Some(tok.chars().take(22).collect());
        }
        if tok.contains('.')
            && tok.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && let Some(ip) = tok.split("->").next()
        {
            return Some(ip.chars().take(22).collect());
        }
    }
    None
}

fn hydrate_settings_from_config(state: &mut AppState, cfg: &ZeroLogConfig) {
    state.settings_toggles = [false, false, false, false, false, cfg.audit.enabled];
    state.db_modal.connections.clear();
    state.mqtt_modal.connections.clear();
    state.mikrotik_modal.connections.clear();

    for src in &cfg.sources {
        match src.kind.as_str() {
            "exec" => {
                if matches!(src.name.as_deref(), Some("net-probe" | "journald")) {
                    state.settings_toggles[0] = true;
                }
            }
            "docker" => {
                state.settings_toggles[1] = true;
                state.docker_modal.enabled = true;
                state.docker_modal.filter = src.filter.clone().unwrap_or_default();
            }
            "mikrotik" => {
                state.settings_toggles[2] = true;
                state.mikrotik_modal.connections.push(MikrotikConnSpec {
                    name: src
                        .name
                        .clone()
                        .unwrap_or_else(|| "mikrotik-hq".to_string()),
                    base_url: src
                        .base_url
                        .clone()
                        .unwrap_or_else(|| "https://192.168.88.1".to_string()),
                    username: src
                        .username_env
                        .as_deref()
                        .and_then(resolve_env_secret)
                        .or_else(|| src.username.clone())
                        .unwrap_or_else(|| "admin".to_string()),
                    password: src
                        .password_env
                        .as_deref()
                        .and_then(resolve_env_secret)
                        .unwrap_or_default(),
                    tls_insecure: src.tls_insecure.unwrap_or(true),
                    poll_interval_sec: src.poll_interval_sec.unwrap_or(5),
                    syslog_udp_port: 5514,
                });
            }
            "mqtt" => {
                state.settings_toggles[3] = true;
                let tls = src.tls.unwrap_or(false);
                state.mqtt_modal.connections.push(MqttConnSpec {
                    name: src
                        .name
                        .clone()
                        .unwrap_or_else(|| "factory-mqtt".to_string()),
                    broker: src
                        .broker
                        .clone()
                        .unwrap_or_else(|| "127.0.0.1".to_string()),
                    port: src.port.unwrap_or(if tls { 8883 } else { 1883 }),
                    topics: src.topics.clone().unwrap_or_else(|| vec!["#".to_string()]),
                    username: src.username.clone().unwrap_or_default(),
                    password: src
                        .password_env
                        .as_deref()
                        .and_then(resolve_env_secret)
                        .unwrap_or_default(),
                    tls,
                    qos: MqttQos::from_u8(src.qos.unwrap_or(1)),
                    offline_sec: src.offline_sec.unwrap_or(60),
                    min_val: src.min_val,
                    max_val: src.max_val,
                });
            }
            "database" | "postgres" | "mysql" | "sqlite" | "sqlserver" => {
                state.settings_toggles[4] = true;
                let provider =
                    DbProvider::from_str_lossy(src.provider.as_deref().unwrap_or(&src.kind));
                state.db_modal.connections.push(DbConnSpec {
                    name: src
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("db-{}", provider.as_str())),
                    provider,
                    host: src.host.clone().unwrap_or_else(|| "127.0.0.1".to_string()),
                    port: src.port.unwrap_or_else(|| provider.default_port()),
                    database: src.database.clone().unwrap_or_default(),
                    username: src.username.clone().unwrap_or_default(),
                    password: src
                        .password_env
                        .as_deref()
                        .and_then(resolve_env_secret)
                        .unwrap_or_default(),
                    ssl_mode: src
                        .ssl_mode
                        .as_deref()
                        .map(DbSslMode::from_str_lossy)
                        .unwrap_or(DbSslMode::Prefer),
                    poll_interval_sec: src.poll_interval_sec.unwrap_or(5),
                    custom_query: src.query.clone(),
                });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hydrates_settings_from_toml_config() {
        let toml = r#"
[audit]
enabled = true
dir = "log_backup"

[[sources]]
type = "docker"
filter = "api-"

[[sources]]
type = "database"
name = "prod-pg"
provider = "postgres"
host = "10.0.0.5"
port = 5432
database = "app"
username = "auditor"
"#;
        let cfg: ZeroLogConfig = toml::from_str(toml).expect("parse toml");
        let mut st = AppState::new(None);
        hydrate_settings_from_config(&mut st, &cfg);
        assert!(st.settings_toggles[1]);
        assert!(st.settings_toggles[4]);
        assert!(!st.settings_toggles[0]);
        assert_eq!(st.docker_modal.filter, "api-");
        assert_eq!(st.db_modal.connections.len(), 1);
        assert_eq!(st.db_modal.connections[0].name, "prod-pg");
    }
}
