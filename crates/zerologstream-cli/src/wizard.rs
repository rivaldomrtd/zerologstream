use std::fs;
use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph};

struct WizardGuard;

impl WizardGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for WizardGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

struct WizardOption {
    label: &'static str,
    desc: &'static str,
    enabled: bool,
    test_addr: Option<&'static str>,
}

/// Runs the interactive TUI Setup Wizard (`zerologstream init`) and writes `zerologstream.toml`
/// + `.env.example`.
pub fn run_setup_wizard(preset: Option<&str>) -> Result<()> {
    if let Some(p) = preset {
        return write_preset(p);
    }

    let _guard = WizardGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let mut options = [
        WizardOption {
            label: "Local Files & Glob Tailer",
            desc: "Tail /var/log/*.log with rotation & day-rollover detection",
            enabled: true,
            test_addr: None,
        },
        WizardOption {
            label: "Docker Containers (Local Socket)",
            desc: "Auto-discover & stream stdout/stderr from running containers",
            enabled: true,
            test_addr: None,
        },
        WizardOption {
            label: "MQTT Broker (IoT / Sensors)",
            desc: "Subscribe wildcard topics sensors/+/telemetry/# (127.0.0.1:1883)",
            enabled: false,
            test_addr: Some("127.0.0.1:1883"),
        },
        WizardOption {
            label: "Network & System Audit (Gateway Probe + journald + TCP 5514)",
            desc: "Live gateway latency, active TCP sockets, journalctl, & Syslog/JSON TCP listener",
            enabled: true,
            test_addr: None,
        },
        WizardOption {
            label: "SQL Server / Database Bridge (exec / tiberius)",
            desc: "Poll error/audit tables using env:ZEROLOGSTREAM_MSSQL_URL",
            enabled: false,
            test_addr: Some("127.0.0.1:1433"),
        },
        WizardOption {
            label: "7-Day Zstd Encrypted Audit Archive",
            desc: "Compress daily logs (Zstd-12) + ChaCha20-Poly1305 for 7-day retention",
            enabled: true,
            test_addr: None,
        },
    ];

    let mut cursor = 0_usize;
    let mut status_msg =
        "Space: Toggle | t: Test TCP Connection | Enter: Generate zerologstream.toml | q: Cancel"
            .to_string();
    let mut saved = false;

    loop {
        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(8),
                    Constraint::Length(3),
                ])
                .split(f.area());

            let header = Paragraph::new(Line::from(vec![
                Span::styled(
                    " [ZeroLogStream • VALDOOS] Setup Wizard ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("— Select connectors & features to enable"),
            ]))
            .block(Block::default().borders(Borders::ALL));
            f.render_widget(header, chunks[0]);

            let items: Vec<ListItem<'_>> = options
                .iter()
                .map(|opt| {
                    let check = if opt.enabled { "[x]" } else { "[ ]" };
                    ListItem::new(vec![
                        Line::from(vec![
                            Span::styled(
                                format!("{check} "),
                                Style::default().fg(if opt.enabled {
                                    Color::Green
                                } else {
                                    Color::DarkGray
                                }),
                            ),
                            Span::styled(opt.label, Style::default().add_modifier(Modifier::BOLD)),
                        ]),
                        Line::from(Span::styled(
                            format!("    {}", opt.desc),
                            Style::default().fg(Color::Gray),
                        )),
                    ])
                })
                .collect();

            let mut list_state = ListState::default();
            list_state.select(Some(cursor));
            let list = List::new(items)
                .block(Block::default().title(" CONNECTORS ").borders(Borders::ALL))
                .highlight_style(Style::default().bg(Color::DarkGray));
            f.render_stateful_widget(list, chunks[1], &mut list_state);

            let footer =
                Paragraph::new(status_msg.as_str()).block(Block::default().borders(Borders::ALL));
            f.render_widget(footer, chunks[2]);
        })?;

        if event::poll(Duration::from_millis(50))?
            && let Event::Key(key) = event::read()?
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Char('j') | KeyCode::Down if cursor + 1 < options.len() => cursor += 1,
                KeyCode::Char('k') | KeyCode::Up => cursor = cursor.saturating_sub(1),
                KeyCode::Char(' ') => options[cursor].enabled = !options[cursor].enabled,
                KeyCode::Char('t') => {
                    if let Some(addr) = options[cursor].test_addr {
                        match TcpStream::connect_timeout(
                            &addr.parse().expect("valid static addr"),
                            Duration::from_millis(600),
                        ) {
                            Ok(_) => status_msg = format!("Test Connection OK: {addr} reachable!"),
                            Err(e) => status_msg = format!("Test Connection {addr}: {e}"),
                        }
                    } else {
                        status_msg = "No TCP endpoint required for this local source.".to_string();
                    }
                }
                KeyCode::Enter => {
                    saved = true;
                    break;
                }
                _ => {}
            }
        }
    }

    drop(_guard);

    if saved {
        generate_files(
            options[0].enabled,
            options[1].enabled,
            options[2].enabled,
            options[3].enabled,
            options[4].enabled,
            options[5].enabled,
        )?;
        println!("Generated zerologstream.toml and .env.example successfully (by VALDOOS).");
    }
    Ok(())
}

fn write_preset(preset: &str) -> Result<()> {
    match preset {
        "network-audit" => generate_files(false, false, false, true, false, true)?,
        "iot-factory" => generate_files(true, true, true, true, true, true)?,
        "microservices" => generate_files(true, true, false, true, false, true)?,
        other => anyhow::bail!(
            "unknown preset '{other}' (expected 'network-audit', 'iot-factory', or 'microservices')"
        ),
    }
    println!("Generated zerologstream.toml for preset '{preset}' (by VALDOOS).");
    Ok(())
}

fn generate_files(
    files: bool,
    docker: bool,
    mqtt: bool,
    tcp: bool,
    sql: bool,
    audit: bool,
) -> Result<()> {
    let mut toml = String::from(
        "# ZeroLogStream Configuration (generated by VALDOOS Setup Wizard)\n\n\
         [buffer]\nmax_lines = 200_000\nmax_memory_mb = 128\n\n",
    );
    toml.push_str(&format!(
        "[audit]\nenabled = {audit}\ndir = \"log_backup\"\nzstd_level = 12\nretention_days = 7\nmax_disk_mb = 512\n\n\
         [ui]\nfps = 30\nshow_sidebar = true\n\n\
         [metrics]\nwindow_seconds = 300\nanomaly_z_threshold = 2.5\n\n"
    ));

    if files {
        toml.push_str(
            "[[sources]]\ntype = \"file\"\nname = \"local-logs\"\npaths = [\"./app.log\"]\n\n",
        );
    }
    if docker {
        toml.push_str("[[sources]]\ntype = \"docker\"\nfilter = \"\"\n\n");
    }
    if mqtt {
        toml.push_str("[[sources]]\ntype = \"mqtt\"\nname = \"sensors-mqtt\"\nbroker = \"127.0.0.1\"\nport = 1883\ntopics = [\"sensors/+/telemetry/#\"]\n\n");
    }
    if tcp {
        toml.push_str(
            "[[sources]]\ntype = \"exec\"\nname = \"net-probe\"\ncommand = [\"./scripts/net_probe.sh\"]\n\n\
             [[sources]]\ntype = \"exec\"\nname = \"journald\"\ncommand = [\"journalctl\", \"-f\", \"-q\", \"-n\", \"0\", \"-p\", \"notice\", \"-o\", \"short-iso\", \"-u\", \"NetworkManager\", \"-u\", \"systemd-resolved\", \"-u\", \"ssh\", \"-u\", \"sshd\"]\n\n\
             [[sources]]\ntype = \"tcp\"\nname = \"network-tcp\"\nbind = \"0.0.0.0:5514\"\n\n\
             # (Optional Enterprise MikroTik) Uncomment when RouterOS REST API v7 is configured:\n\
             # [[sources]]\n# type = \"mikrotik\"\n# name = \"mikrotik-hq\"\n# base_url = \"https://192.0.2.1\"\n# username_env = \"env:ZEROLOGSTREAM_MIKROTIK_USER\"\n# password_env = \"env:ZEROLOGSTREAM_MIKROTIK_PASS\"\n# poll_interval_sec = 5\n\n\
             [[playbooks]]\nname = \"network-timeout-alert\"\nmatch = \"level>=warn timeout\"\ncorrelate_window_sec = 60\ndiagnose = \"Network timeout spike — check gateway, DNS, or firewall\"\ncooldown_sec = 300\nmax_retries = 5\naction = { type = \"log_alert\", message = \"Network timeout burst detected\" }\n\n\
             [[playbooks]]\nname = \"security-vuln-alert\"\nmatch = \"level>=warn /telnet|winbox|brute|port scan|rogue/\"\ncorrelate_window_sec = 60\ndiagnose = \"Security vulnerability or brute-force detected — inspect source IP immediately\"\ncooldown_sec = 120\nmax_retries = 5\naction = { type = \"log_alert\", message = \"Network security alert\" }\n\n",
        );
    }
    if sql {
        toml.push_str("[[sources]]\ntype = \"sqlserver\"\nname = \"mssql-errors\"\nconnection_string = \"env:ZEROLOGSTREAM_MSSQL_URL\"\npoll_interval_sec = 5\nquery = \"SELECT TOP 100 * FROM dbo.AppErrors\"\n\n[sinks.sqlserver_audit]\nconnection_string = \"env:ZEROLOGSTREAM_MSSQL_URL\"\ntable = \"dbo.IncidentAuditLog\"\n\n");
    }

    fs::write(Path::new("zerologstream.toml"), toml)?;
    fs::write(
        Path::new(".env.example"),
        "# Store sensitive credentials here (never commit .env)\nZEROLOGSTREAM_MSSQL_URL=Server=localhost,1433;Database=Ops;Integrated Security=true\n",
    )?;
    Ok(())
}
