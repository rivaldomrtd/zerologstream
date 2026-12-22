use crossbeam_channel::{Receiver, bounded};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use zerologstream_ingest::database::{DbConnSpec, DbProvider, DbSslMode, test_db_connection};

pub struct DbModalState {
    pub open: bool,
    pub editing_form: bool,
    pub connections: Vec<DbConnSpec>,
    pub list_idx: usize,
    pub edit_idx: Option<usize>,
    pub form: DbConnSpec,
    pub field_idx: usize,
    pub test_status: Option<String>,
    pub test_rx: Option<Receiver<String>>,
}

impl DbModalState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            open: false,
            editing_form: false,
            connections: Vec::new(),
            list_idx: 0,
            edit_idx: None,
            form: default_form(),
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

    fn start_test(&mut self, spec: DbConnSpec) {
        let (tx, rx) = bounded(1);
        self.test_status = Some(format!(
            "Testing {} ({}:{})...",
            spec.provider.label(),
            spec.host,
            spec.port
        ));
        self.test_rx = Some(rx);
        std::thread::spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(test_db_connection(&spec)),
                Err(e) => Err(anyhow::anyhow!("runtime error: {e}")),
            };
            let msg = match res {
                Ok(ok) => ok,
                Err(e) => format!("ERR: {e:#}"),
            };
            let _ = tx.send(msg);
        });
    }
}

fn default_form() -> DbConnSpec {
    DbConnSpec {
        name: "prod-db".to_string(),
        provider: DbProvider::Postgres,
        host: "127.0.0.1".to_string(),
        port: 5432,
        database: "postgres".to_string(),
        username: "postgres".to_string(),
        password: String::new(),
        ssl_mode: DbSslMode::Prefer,
        poll_interval_sec: 5,
        custom_query: None,
    }
}

pub fn handle_db_modal_key(state: &mut DbModalState, key: KeyEvent, db_toggle: &mut bool) {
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
            KeyCode::Up => {
                state.field_idx = state.field_idx.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Tab => {
                if state.field_idx + 1 < 9 {
                    state.field_idx += 1;
                } else {
                    state.field_idx = 0;
                }
            }
            KeyCode::Left | KeyCode::Right if state.field_idx == 1 || state.field_idx == 7 => {
                cycle_enum_field(&mut state.form, state.field_idx);
            }
            KeyCode::Char(' ') if state.field_idx == 1 || state.field_idx == 7 => {
                cycle_enum_field(&mut state.form, state.field_idx);
            }
            KeyCode::Enter => {
                let mut saved = state.form.clone();
                if saved.name.trim().is_empty() {
                    saved.name = format!("db-{}", saved.provider.as_str());
                }
                if let Some(idx) = state.edit_idx {
                    if let Some(slot) = state.connections.get_mut(idx) {
                        *slot = saved;
                    }
                } else {
                    state.connections.push(saved);
                    state.list_idx = state.connections.len().saturating_sub(1);
                }
                *db_toggle = !state.connections.is_empty();
                state.editing_form = false;
                state.test_status = Some(
                    "DB connection staged. Press Enter in Settings to Save & Hot-Reload."
                        .to_string(),
                );
            }
            KeyCode::Backspace => pop_form_char(&mut state.form, state.field_idx),
            KeyCode::Char(c) => push_form_char(&mut state.form, state.field_idx, c),
            _ => {}
        }
        return;
    }

    let total_rows = state.connections.len() + 1;
    match key.code {
        KeyCode::Esc => {
            *db_toggle = !state.connections.is_empty();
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
            state.form = default_form();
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
                state.form = default_form();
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
            *db_toggle = !state.connections.is_empty();
            state.test_status = Some("Connection removed.".to_string());
        }
        _ => {}
    }
}

fn cycle_enum_field(form: &mut DbConnSpec, field_idx: usize) {
    if field_idx == 1 {
        form.provider = form.provider.next();
        form.port = form.provider.default_port();
        if form.provider == DbProvider::Sqlite {
            form.host = "./app.db".to_string();
            form.database = "./app.db".to_string();
            form.username.clear();
        } else if form.host == "./app.db" {
            form.host = "127.0.0.1".to_string();
            form.database = form.provider.as_str().to_string();
        }
    } else if field_idx == 7 {
        form.ssl_mode = form.ssl_mode.next();
    }
}

fn push_form_char(form: &mut DbConnSpec, field_idx: usize, c: char) {
    match field_idx {
        0 => form.name.push(c),
        2 => form.host.push(c),
        3 => {
            if c.is_ascii_digit() {
                let mut s = if form.port == 0 {
                    String::new()
                } else {
                    form.port.to_string()
                };
                s.push(c);
                if let Ok(p) = s.parse::<u16>() {
                    form.port = p;
                }
            }
        }
        4 => form.database.push(c),
        5 => form.username.push(c),
        6 => form.password.push(c),
        8 => {
            let q = form.custom_query.get_or_insert_with(String::new);
            q.push(c);
        }
        _ => {}
    }
}

fn pop_form_char(form: &mut DbConnSpec, field_idx: usize) {
    match field_idx {
        0 => {
            form.name.pop();
        }
        2 => {
            form.host.pop();
        }
        3 => {
            let mut s = form.port.to_string();
            s.pop();
            form.port = s.parse::<u16>().unwrap_or(0);
        }
        4 => {
            form.database.pop();
        }
        5 => {
            form.username.pop();
        }
        6 => {
            form.password.pop();
        }
        8 => {
            if let Some(ref mut q) = form.custom_query {
                q.pop();
                if q.is_empty() {
                    form.custom_query = None;
                }
            }
        }
        _ => {}
    }
}

pub fn render_db_modal(f: &mut ratatui::Frame<'_>, area: Rect, state: &DbModalState) {
    f.render_widget(Clear, area);

    if state.editing_form {
        let masked_pw = if state.form.password.is_empty() {
            "<empty>".to_string()
        } else {
            "*".repeat(state.form.password.len().min(16))
        };
        let port_str = if state.form.port == 0 {
            "auto".to_string()
        } else {
            state.form.port.to_string()
        };
        let query_str = state
            .form
            .custom_query
            .as_deref()
            .unwrap_or("<optional SELECT ...>");

        let fields = [
            ("Connection Name", state.form.name.as_str()),
            ("Provider [Space]", state.form.provider.label()),
            ("Host / File Path", state.form.host.as_str()),
            ("Port", port_str.as_str()),
            ("Database", state.form.database.as_str()),
            ("Username", state.form.username.as_str()),
            ("Password (masked)", masked_pw.as_str()),
            ("SSL Mode [Space]", state.form.ssl_mode.as_str()),
            ("Custom Read-Only SQL", query_str),
        ];

        let mut lines: Vec<Line<'_>> = Vec::with_capacity(fields.len() + 4);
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
                Span::styled(format!("{prefix}{label:<22}: "), style),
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
                .title(" DATABASE CONNECTION (DBeaver-Style) [F5/Ctrl+T: Test | Enter: Save | Esc: Back] ")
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
            ListItem::new(vec![Line::from(vec![
                Span::styled(
                    format!("[{}] ", c.provider.as_str().to_ascii_uppercase()),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    c.name.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    " — {}@{}:{}/{} (ssl={})",
                    if c.username.is_empty() {
                        "local"
                    } else {
                        &c.username
                    },
                    c.host,
                    c.port,
                    c.database,
                    c.ssl_mode.as_str()
                )),
            ])])
        })
        .collect();

    items.push(ListItem::new(Line::from(Span::styled(
        "[+ Add New Database Connection]",
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
    ))));

    let mut st = ListState::default();
    st.select(Some(state.list_idx));

    let title = if let Some(ref status) = state.test_status {
        format!(" DATABASE MANAGER ({status}) [a: Add | e: Edit | t: Test | d: Del | Esc: Back] ")
    } else {
        " DATABASE MANAGER [a: Add | e: Edit | t: Test Connection | d: Delete | Esc: Back] "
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

pub fn write_db_secrets_env(connections: &[DbConnSpec]) -> std::io::Result<()> {
    if connections.is_empty() {
        return Ok(());
    }
    let existing = std::fs::read_to_string(".env").unwrap_or_default();
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();

    for c in connections {
        if c.password.is_empty() {
            continue;
        }
        let key = c.env_var_name();
        let entry = format!("{key}=\"{}\"", c.password.replace('"', "\\\""));
        if let Some(pos) = lines
            .iter()
            .position(|l| l.trim_start().starts_with(&format!("{key}=")))
        {
            lines[pos] = entry;
        } else {
            lines.push(entry);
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
