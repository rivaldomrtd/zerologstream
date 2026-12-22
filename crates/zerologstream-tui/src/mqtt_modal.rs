use crossbeam_channel::{Receiver, bounded};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use zerologstream_ingest::mqtt::{MqttConnSpec, MqttQos, test_mqtt_connection};

pub struct MqttModalState {
    pub open: bool,
    pub editing_form: bool,
    pub connections: Vec<MqttConnSpec>,
    pub list_idx: usize,
    pub edit_idx: Option<usize>,
    pub form: MqttConnSpec,
    pub topics_buf: String,
    pub min_buf: String,
    pub max_buf: String,
    pub field_idx: usize,
    pub test_status: Option<String>,
    pub test_rx: Option<Receiver<String>>,
}

impl MqttModalState {
    #[must_use]
    pub fn new() -> Self {
        let form = default_form();
        let topics_buf = form.topics.join(",");
        Self {
            open: false,
            editing_form: false,
            connections: Vec::new(),
            list_idx: 0,
            edit_idx: None,
            form,
            topics_buf,
            min_buf: String::new(),
            max_buf: String::new(),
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

    fn start_test(&mut self, spec: MqttConnSpec) {
        let (tx, rx) = bounded(1);
        self.test_status = Some(format!("Testing MQTT ({}:{})...", spec.broker, spec.port));
        self.test_rx = Some(rx);
        std::thread::spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(test_mqtt_connection(&spec)),
                Err(e) => Err(anyhow::anyhow!("runtime error: {e}")),
            };
            let msg = match res {
                Ok(ok) => ok,
                Err(e) => format!("ERR: {e:#}"),
            };
            let _ = tx.send(msg);
        });
    }

    fn load_into_form(&mut self, spec: MqttConnSpec) {
        self.topics_buf = spec.topics.join(",");
        self.min_buf = spec.min_val.map(|v| v.to_string()).unwrap_or_default();
        self.max_buf = spec.max_val.map(|v| v.to_string()).unwrap_or_default();
        self.form = spec;
    }
}

fn default_form() -> MqttConnSpec {
    MqttConnSpec {
        name: "factory-mqtt".to_string(),
        broker: "127.0.0.1".to_string(),
        port: 1883,
        topics: vec!["factory/#".to_string(), "sensors/+/telemetry/#".to_string()],
        username: String::new(),
        password: String::new(),
        tls: false,
        qos: MqttQos::AtLeastOnce,
        offline_sec: 60,
        min_val: None,
        max_val: None,
    }
}

pub fn handle_mqtt_modal_key(state: &mut MqttModalState, key: KeyEvent, mqtt_toggle: &mut bool) {
    if state.editing_form {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('t') {
            state.start_test(build_spec_from_form(state));
            return;
        }
        match key.code {
            KeyCode::Esc => {
                state.editing_form = false;
                state.test_status = None;
            }
            KeyCode::F(5) => state.start_test(build_spec_from_form(state)),
            KeyCode::Up => state.field_idx = state.field_idx.saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => {
                if state.field_idx + 1 < 11 {
                    state.field_idx += 1;
                } else {
                    state.field_idx = 0;
                }
            }
            KeyCode::Left | KeyCode::Right if state.field_idx == 3 || state.field_idx == 4 => {
                cycle_enum(state);
            }
            KeyCode::Char(' ') if state.field_idx == 3 || state.field_idx == 4 => {
                cycle_enum(state);
            }
            KeyCode::Enter => {
                let saved = build_spec_from_form(state);
                if let Some(idx) = state.edit_idx {
                    if let Some(slot) = state.connections.get_mut(idx) {
                        *slot = saved;
                    }
                } else {
                    state.connections.push(saved);
                    state.list_idx = state.connections.len().saturating_sub(1);
                }
                *mqtt_toggle = !state.connections.is_empty();
                state.editing_form = false;
                state.test_status = Some(
                    "MQTT broker staged. Press Enter in Settings to Save & Hot-Reload.".to_string(),
                );
            }
            KeyCode::Backspace => pop_char(state),
            KeyCode::Char(c) => push_char(state, c),
            _ => {}
        }
        return;
    }

    let total_rows = state.connections.len() + 1;
    match key.code {
        KeyCode::Esc => {
            *mqtt_toggle = !state.connections.is_empty();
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
            state.load_into_form(default_form());
            state.field_idx = 0;
            state.test_status = None;
            state.editing_form = true;
        }
        KeyCode::Enter | KeyCode::Char('e') => {
            if state.list_idx < state.connections.len() {
                state.edit_idx = Some(state.list_idx);
                let c = state.connections[state.list_idx].clone();
                state.load_into_form(c);
            } else {
                state.edit_idx = None;
                state.load_into_form(default_form());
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
            *mqtt_toggle = !state.connections.is_empty();
            state.test_status = Some("MQTT broker removed.".to_string());
        }
        _ => {}
    }
}

fn build_spec_from_form(state: &MqttModalState) -> MqttConnSpec {
    let mut spec = state.form.clone();
    if spec.name.trim().is_empty() {
        spec.name = "factory-mqtt".to_string();
    }
    let topics: Vec<String> = state
        .topics_buf
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    spec.topics = if topics.is_empty() {
        vec!["#".to_string()]
    } else {
        topics
    };
    spec.min_val = state.min_buf.trim().parse::<f64>().ok();
    spec.max_val = state.max_buf.trim().parse::<f64>().ok();
    spec
}

fn cycle_enum(state: &mut MqttModalState) {
    if state.field_idx == 3 {
        state.form.tls = !state.form.tls;
        if state.form.tls && state.form.port == 1883 {
            state.form.port = 8883;
        } else if !state.form.tls && state.form.port == 8883 {
            state.form.port = 1883;
        }
    } else if state.field_idx == 4 {
        state.form.qos = state.form.qos.next();
    }
}

fn push_char(state: &mut MqttModalState, c: char) {
    match state.field_idx {
        0 => state.form.name.push(c),
        1 => state.form.broker.push(c),
        2 => {
            if c.is_ascii_digit() {
                let mut s = if state.form.port == 0 {
                    String::new()
                } else {
                    state.form.port.to_string()
                };
                s.push(c);
                if let Ok(p) = s.parse::<u16>() {
                    state.form.port = p;
                }
            }
        }
        5 => state.topics_buf.push(c),
        6 => state.form.username.push(c),
        7 => state.form.password.push(c),
        8 => {
            if c.is_ascii_digit() {
                let mut s = if state.form.offline_sec == 0 {
                    String::new()
                } else {
                    state.form.offline_sec.to_string()
                };
                s.push(c);
                if let Ok(v) = s.parse::<u64>() {
                    state.form.offline_sec = v;
                }
            }
        }
        9 if c.is_ascii_digit() || c == '.' || c == '-' => state.min_buf.push(c),
        10 if c.is_ascii_digit() || c == '.' || c == '-' => state.max_buf.push(c),
        _ => {}
    }
}

fn pop_char(state: &mut MqttModalState) {
    match state.field_idx {
        0 => {
            state.form.name.pop();
        }
        1 => {
            state.form.broker.pop();
        }
        2 => {
            let mut s = state.form.port.to_string();
            s.pop();
            state.form.port = s.parse::<u16>().unwrap_or(0);
        }
        5 => {
            state.topics_buf.pop();
        }
        6 => {
            state.form.username.pop();
        }
        7 => {
            state.form.password.pop();
        }
        8 => {
            let mut s = state.form.offline_sec.to_string();
            s.pop();
            state.form.offline_sec = s.parse::<u64>().unwrap_or(0);
        }
        9 => {
            state.min_buf.pop();
        }
        10 => {
            state.max_buf.pop();
        }
        _ => {}
    }
}

pub fn render_mqtt_modal(f: &mut ratatui::Frame<'_>, area: Rect, state: &MqttModalState) {
    f.render_widget(Clear, area);

    if state.editing_form {
        let masked_pw = if state.form.password.is_empty() {
            "<none>".to_string()
        } else {
            "*".repeat(state.form.password.len().min(16))
        };
        let port_s = state.form.port.to_string();
        let tls_s = if state.form.tls {
            "true (MQTTS)"
        } else {
            "false (TCP)"
        };
        let qos_s = format!("QoS {}", state.form.qos.as_u8());
        let off_s = format!("{}s (0=off)", state.form.offline_sec);
        let min_s = if state.min_buf.is_empty() {
            "<optional>"
        } else {
            &state.min_buf
        };
        let max_s = if state.max_buf.is_empty() {
            "<optional>"
        } else {
            &state.max_buf
        };

        let fields = [
            ("Broker Name", state.form.name.as_str()),
            ("Broker Host", state.form.broker.as_str()),
            ("Port", port_s.as_str()),
            ("TLS [Space]", tls_s),
            ("QoS [Space]", qos_s.as_str()),
            ("Topics (comma-sep)", state.topics_buf.as_str()),
            ("Username", state.form.username.as_str()),
            ("Password (masked)", masked_pw.as_str()),
            ("Watchdog Offline", off_s.as_str()),
            ("Min Threshold", min_s),
            ("Max Threshold", max_s),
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
                .title(" MQTT / PLC BROKER SETUP [F5/Ctrl+T: Test | Enter: Save | Esc: Back] ")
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
                    if c.tls { "[MQTTS] " } else { "[MQTT]  " },
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    c.name.clone(),
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    " — {}:{} (QoS {}, watchdog={}s, topics={})",
                    c.broker,
                    c.port,
                    c.qos.as_u8(),
                    c.offline_sec,
                    c.topics.join(",")
                )),
            ]))
        })
        .collect();

    items.push(ListItem::new(Line::from(Span::styled(
        "[+ Add New MQTT / PLC Broker]",
        Style::default()
            .fg(Color::Green)
            .add_modifier(Modifier::BOLD),
    ))));

    let mut st = ListState::default();
    st.select(Some(state.list_idx));

    let title = if let Some(ref status) = state.test_status {
        format!(" MQTT / PLC MANAGER ({status}) [a: Add | e: Edit | t: Test | d: Del | Esc: Back] ")
    } else {
        " MQTT / PLC MANAGER [a: Add | e: Edit | t: Test Connection | d: Delete | Esc: Back] "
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

pub fn write_mqtt_secrets_env(connections: &[MqttConnSpec]) -> std::io::Result<()> {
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
