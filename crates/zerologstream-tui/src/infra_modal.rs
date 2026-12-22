use crossbeam_channel::{Receiver, bounded};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use zerologstream_ingest::docker::discover_docker_containers;
use zerologstream_ingest::mikrotik::test_mikrotik_connection;

#[derive(Debug, Clone)]
pub struct MikrotikConnSpec {
    pub name: String,
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub tls_insecure: bool,
    pub poll_interval_sec: u64,
    pub syslog_udp_port: u16,
}

impl MikrotikConnSpec {
    #[must_use]
    pub fn env_prefix(&self) -> String {
        let slug: String = self
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("ZLS_MT_{}", slug.trim_matches('_'))
    }
}

pub struct MikrotikModalState {
    pub open: bool,
    pub editing_form: bool,
    pub connections: Vec<MikrotikConnSpec>,
    pub list_idx: usize,
    pub edit_idx: Option<usize>,
    pub form: MikrotikConnSpec,
    pub field_idx: usize,
    pub test_status: Option<String>,
    pub test_rx: Option<Receiver<String>>,
}

impl MikrotikModalState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            open: false,
            editing_form: false,
            connections: Vec::new(),
            list_idx: 0,
            edit_idx: None,
            form: default_mikrotik_form(),
            field_idx: 0,
            test_status: None,
            test_rx: None,
        }
    }

    pub fn poll_test_result(&mut self) {
        if let Some(ref rx) = self.test_rx
            && let Ok(msg) = rx.try_recv()
        {
            self.test_status = Some(msg);
            self.test_rx = None;
        }
    }

    fn start_test(&mut self, spec: MikrotikConnSpec) {
        let (tx, rx) = bounded(1);
        self.test_status = Some(format!("Testing MikroTik ({})...", spec.base_url));
        self.test_rx = Some(rx);
        std::thread::spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(test_mikrotik_connection(
                    &spec.base_url,
                    &spec.username,
                    &spec.password,
                    spec.tls_insecure,
                )),
                Err(e) => Err(anyhow::anyhow!("runtime error: {e}")),
            };
            let msg = match res {
                Ok(h) => format!(
                    "OK (MikroTik) — {} RouterOS {} (CPU {}%)",
                    h.board_name, h.version, h.cpu_load
                ),
                Err(e) => format!("ERR: {e:#}"),
            };
            let _ = tx.send(msg);
        });
    }
}

fn default_mikrotik_form() -> MikrotikConnSpec {
    MikrotikConnSpec {
        name: "mikrotik-hq".to_string(),
        base_url: "https://192.168.88.1".to_string(),
        username: "admin".to_string(),
        password: String::new(),
        tls_insecure: true,
        poll_interval_sec: 5,
        syslog_udp_port: 5514,
    }
}

pub fn handle_mikrotik_modal_key(
    state: &mut MikrotikModalState,
    key: KeyEvent,
    mt_toggle: &mut bool,
) {
    if state.editing_form {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('t') {
            state.start_test(state.form.clone());
            return;
        }
        match key.code {
            KeyCode::Esc => {
                state.editing_form = false;
                state.test_status = None;
            }
            KeyCode::F(5) => state.start_test(state.form.clone()),
            KeyCode::Up => state.field_idx = state.field_idx.saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => {
                if state.field_idx + 1 < 7 {
                    state.field_idx += 1;
                } else {
                    state.field_idx = 0;
                }
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if state.field_idx == 4 => {
                state.form.tls_insecure = !state.form.tls_insecure;
            }
            KeyCode::Enter => {
                let mut saved = state.form.clone();
                if saved.name.trim().is_empty() {
                    saved.name = "mikrotik-hq".to_string();
                }
                if let Some(idx) = state.edit_idx {
                    if let Some(slot) = state.connections.get_mut(idx) {
                        *slot = saved;
                    }
                } else {
                    state.connections.push(saved);
                    state.list_idx = state.connections.len().saturating_sub(1);
                }
                *mt_toggle = !state.connections.is_empty();
                state.editing_form = false;
                state.test_status = Some(
                    "MikroTik router staged. Press Enter in Settings to Save & Hot-Reload."
                        .to_string(),
                );
            }
            KeyCode::Backspace => mt_pop_char(&mut state.form, state.field_idx),
            KeyCode::Char(c) => mt_push_char(&mut state.form, state.field_idx, c),
            _ => {}
        }
        return;
    }

    let total_rows = state.connections.len() + 1;
    match key.code {
        KeyCode::Esc => {
            *mt_toggle = !state.connections.is_empty();
            state.open = false;
        }
        KeyCode::Char('j') | KeyCode::Down if state.list_idx + 1 < total_rows => {
            state.list_idx += 1;
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.list_idx = state.list_idx.saturating_sub(1);
        }
        KeyCode::Char('a') => {
            state.edit_idx = None;
            state.form = default_mikrotik_form();
            state.field_idx = 0;
            state.test_status = None;
            state.editing_form = true;
        }
        KeyCode::Enter | KeyCode::Char('e') => {
            if state.list_idx < state.connections.len() {
                state.edit_idx = Some(state.list_idx);
                state.form = state.connections[state.list_idx].clone();
            } else {
                state.edit_idx = None;
                state.form = default_mikrotik_form();
            }
            state.field_idx = 0;
            state.test_status = None;
            state.editing_form = true;
        }
        KeyCode::Char('t') | KeyCode::F(5) => {
            if let Some(conn) = state.connections.get(state.list_idx) {
                state.start_test(conn.clone());
            }
        }
        KeyCode::Char('d') | KeyCode::Delete if state.list_idx < state.connections.len() => {
            state.connections.remove(state.list_idx);
            if state.list_idx >= state.connections.len() && state.list_idx > 0 {
                state.list_idx -= 1;
            }
            *mt_toggle = !state.connections.is_empty();
            state.test_status = Some("MikroTik router removed.".to_string());
        }
        _ => {}
    }
}

fn mt_push_char(form: &mut MikrotikConnSpec, field_idx: usize, c: char) {
    match field_idx {
        0 => form.name.push(c),
        1 => form.base_url.push(c),
        2 => form.username.push(c),
        3 => form.password.push(c),
        5 if c.is_ascii_digit() => {
            let mut s = if form.poll_interval_sec == 0 {
                String::new()
            } else {
                form.poll_interval_sec.to_string()
            };
            s.push(c);
            if let Ok(v) = s.parse::<u64>() {
                form.poll_interval_sec = v;
            }
        }
        6 if c.is_ascii_digit() => {
            let mut s = if form.syslog_udp_port == 0 {
                String::new()
            } else {
                form.syslog_udp_port.to_string()
            };
            s.push(c);
            if let Ok(p) = s.parse::<u16>() {
                form.syslog_udp_port = p;
            }
        }
        _ => {}
    }
}

fn mt_pop_char(form: &mut MikrotikConnSpec, field_idx: usize) {
    match field_idx {
        0 => {
            form.name.pop();
        }
        1 => {
            form.base_url.pop();
        }
        2 => {
            form.username.pop();
        }
        3 => {
            form.password.pop();
        }
        5 => {
            let mut s = form.poll_interval_sec.to_string();
            s.pop();
            form.poll_interval_sec = s.parse::<u64>().unwrap_or(0);
        }
        6 => {
            let mut s = form.syslog_udp_port.to_string();
            s.pop();
            form.syslog_udp_port = s.parse::<u16>().unwrap_or(0);
        }
        _ => {}
    }
}

pub fn render_mikrotik_modal(f: &mut ratatui::Frame<'_>, area: Rect, state: &MikrotikModalState) {
    f.render_widget(Clear, area);

    if state.editing_form {
        let masked_pw = if state.form.password.is_empty() {
            "<empty>".to_string()
        } else {
            "*".repeat(state.form.password.len().min(16))
        };
        let tls_s = if state.form.tls_insecure {
            "true (accept self-signed)"
        } else {
            "false (strict TLS)"
        };
        let poll_s = format!("{}s", state.form.poll_interval_sec.max(2));
        let udp_s = if state.form.syslog_udp_port == 0 {
            "0 (disabled)".to_string()
        } else {
            state.form.syslog_udp_port.to_string()
        };

        let fields = [
            ("Router Name", state.form.name.as_str()),
            ("REST Base URL", state.form.base_url.as_str()),
            ("Username", state.form.username.as_str()),
            ("Password (masked)", masked_pw.as_str()),
            ("TLS Insecure [Space]", tls_s),
            ("Poll Interval", poll_s.as_str()),
            ("Syslog UDP Port", udp_s.as_str()),
        ];

        let mut lines: Vec<Line<'_>> = Vec::with_capacity(fields.len() + 3);
        for (i, (label, val)) in fields.iter().enumerate() {
            let active = i == state.field_idx;
            let prefix = if active { "> " } else { "  " };
            let style = if active {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{prefix}{label:<21}: "), style),
                Span::styled((*val).to_string(), style),
            ]));
        }
        lines.push(Line::from(""));
        if let Some(ref st) = state.test_status {
            let col = if st.starts_with("OK") {
                Color::Green
            } else if st.starts_with("ERR") {
                Color::Red
            } else {
                Color::Cyan
            };
            lines.push(Line::from(Span::styled(
                format!("  Status: {st}"),
                Style::default().fg(col).add_modifier(Modifier::BOLD),
            )));
        }

        let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .title(" MIKROTIK ROUTEROS SETUP [F5/Ctrl+T: Test | Enter: Save | Esc: Back] ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        );
        f.render_widget(p, area);
        return;
    }

    let mut items: Vec<ListItem<'_>> = state
        .connections
        .iter()
        .map(|c| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    "[MIKROTIK] ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    c.name.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    " — {} (user={}, udp={})",
                    c.base_url, c.username, c.syslog_udp_port
                )),
            ]))
        })
        .collect();

    items.push(ListItem::new(Line::from(Span::styled(
        "[+ Add New MikroTik Router]",
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
    ))));

    let mut st = ListState::default();
    st.select(Some(state.list_idx));

    let title = if let Some(ref status) = state.test_status {
        format!(" MIKROTIK MANAGER ({status}) [a: Add | e: Edit | t: Test | d: Del | Esc: Back] ")
    } else {
        " MIKROTIK MANAGER [a: Add | e: Edit | t: Test Connection | d: Delete | Esc: Back] "
            .to_string()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .highlight_style(Style::default().bg(Color::DarkGray));

    f.render_stateful_widget(list, area, &mut st);
}

pub struct DockerModalState {
    pub open: bool,
    pub enabled: bool,
    pub filter: String,
    pub field_idx: usize,
    pub test_status: Option<String>,
    pub test_rx: Option<Receiver<String>>,
}

impl DockerModalState {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            open: false,
            enabled: false,
            filter: String::new(),
            field_idx: 0,
            test_status: None,
            test_rx: None,
        }
    }

    pub fn poll_test_result(&mut self) {
        if let Some(ref rx) = self.test_rx
            && let Ok(msg) = rx.try_recv()
        {
            self.test_status = Some(msg);
            self.test_rx = None;
        }
    }

    fn start_discover(&mut self) {
        let (tx, rx) = bounded(1);
        let filter = if self.filter.trim().is_empty() {
            None
        } else {
            Some(self.filter.trim().to_string())
        };
        self.test_status = Some("Discovering running Docker containers...".to_string());
        self.test_rx = Some(rx);
        std::thread::spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(discover_docker_containers(filter.as_deref())),
                Err(e) => Err(anyhow::anyhow!("runtime error: {e}")),
            };
            let msg = match res {
                Ok(list) if list.is_empty() => {
                    "OK (Docker) — 0 running containers matched".to_string()
                }
                Ok(list) => {
                    let names: Vec<String> = list.iter().take(6).map(|c| c.name.clone()).collect();
                    format!(
                        "OK (Docker) — {} container(s): {}",
                        list.len(),
                        names.join(", ")
                    )
                }
                Err(e) => format!("ERR: {e:#}"),
            };
            let _ = tx.send(msg);
        });
    }
}

pub fn handle_docker_modal_key(
    state: &mut DockerModalState,
    key: KeyEvent,
    docker_toggle: &mut bool,
) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('t') {
        state.start_discover();
        return;
    }
    match key.code {
        KeyCode::Esc => {
            *docker_toggle = state.enabled;
            state.open = false;
        }
        KeyCode::F(5) => state.start_discover(),
        KeyCode::Up => state.field_idx = state.field_idx.saturating_sub(1),
        KeyCode::Down | KeyCode::Tab => state.field_idx = usize::from(state.field_idx == 0),
        KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right if state.field_idx == 0 => {
            state.enabled = !state.enabled;
        }
        KeyCode::Enter => {
            *docker_toggle = state.enabled;
            state.open = false;
        }
        KeyCode::Backspace if state.field_idx == 1 => {
            state.filter.pop();
        }
        KeyCode::Char(c) if state.field_idx == 1 => {
            state.filter.push(c);
        }
        _ => {}
    }
}

pub fn render_docker_modal(f: &mut ratatui::Frame<'_>, area: Rect, state: &DockerModalState) {
    f.render_widget(Clear, area);

    let enabled_s = if state.enabled {
        "[x] Enabled"
    } else {
        "[ ] Disabled"
    };
    let filter_s = if state.filter.is_empty() {
        "<all running containers>"
    } else {
        state.filter.as_str()
    };

    let fields = [
        ("Docker Stream [Space]", enabled_s),
        ("Container Name Filter", filter_s),
    ];

    let mut lines: Vec<Line<'_>> = Vec::with_capacity(6);
    for (i, (label, val)) in fields.iter().enumerate() {
        let active = i == state.field_idx;
        let prefix = if active { "> " } else { "  " };
        let style = if active {
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{prefix}{label:<23}: "), style),
            Span::styled((*val).to_string(), style),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Tip: Press F5 or Ctrl+T to discover & test running Docker containers live.",
        Style::default().fg(Color::Gray),
    )));
    if let Some(ref st) = state.test_status {
        let col = if st.starts_with("OK") {
            Color::Green
        } else if st.starts_with("ERR") {
            Color::Red
        } else {
            Color::Cyan
        };
        lines.push(Line::from(Span::styled(
            format!("  Status: {st}"),
            Style::default().fg(col).add_modifier(Modifier::BOLD),
        )));
    }

    let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
        Block::default()
            .title(" DOCKER AUDIT & STREAM [F5/Ctrl+T: Discover | Enter: Apply | Esc: Back] ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Cyan)),
    );
    f.render_widget(p, area);
}

pub fn write_mikrotik_secrets_env(connections: &[MikrotikConnSpec]) -> std::io::Result<()> {
    if connections.is_empty() {
        return Ok(());
    }
    let existing = std::fs::read_to_string(".env").unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();

    for c in connections {
        let prefix = c.env_prefix();
        let pairs = [
            (format!("{prefix}_USER"), c.username.clone()),
            (format!("{prefix}_PASS"), c.password.clone()),
        ];
        for (key, val) in pairs {
            if val.is_empty() {
                continue;
            }
            let entry = format!("{key}=\"{}\"", val.replace('"', "\\\""));
            if let Some(pos) = lines
                .iter()
                .position(|l| l.trim_start().starts_with(&format!("{key}=")))
            {
                lines[pos] = entry;
            } else {
                lines.push(entry);
            }
        }
    }

    let content = format!("{}\n", lines.join("\n"));
    std::fs::write(".env", content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(".env", std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}
