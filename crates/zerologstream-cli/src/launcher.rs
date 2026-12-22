use std::io;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchChoice {
    NetworkCockpit,
    MikroTikSetup,
    DockerLogs,
    CustomWizard,
    Quit,
}

struct LauncherGuard;

impl LauncherGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for LauncherGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

/// Interactive 1-click Smart Auto-Launcher shown when `zerologstream` is invoked
/// with no arguments and no `zerologstream.toml` present.
pub fn run_auto_launcher() -> Result<LaunchChoice> {
    let _guard = LauncherGuard::enter()?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let modes = [
        (
            "[1] Personal Local Network Cockpit",
            "Live RX/TX Mbps, gateway latency, per-process flows (@chrome/@firefox), & 7-day log_backup/",
            LaunchChoice::NetworkCockpit,
        ),
        (
            "[2] Enterprise MikroTik Guided Setup (CLI)",
            "Step-by-step RouterOS REST API + Syslog setup with live connection test",
            LaunchChoice::MikroTikSetup,
        ),
        (
            "[3] Docker & Microservices Logs",
            "Auto-discover running Docker containers and group errors/traces in real-time",
            LaunchChoice::DockerLogs,
        ),
        (
            "[4] Custom Setup Wizard (MQTT / SQL Server / Files / Backup)",
            "Pick only the connectors you need and generate zerologstream.toml",
            LaunchChoice::CustomWizard,
        ),
    ];

    let mut idx = 0_usize;
    loop {
        terminal.draw(|f| {
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(10),
                    Constraint::Length(3),
                ])
                .split(f.area());

            let header = Paragraph::new(Line::from(vec![
                Span::styled(
                    " [ZeroLogStream • VALDOOS] ",
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::raw("Choose your mode or configure connectors:"),
            ]))
            .block(Block::default().borders(Borders::ALL));
            f.render_widget(header, chunks[0]);

            let items: Vec<ListItem<'_>> = modes
                .iter()
                .map(|(title, desc, _)| {
                    ListItem::new(vec![
                        Line::from(Span::styled(
                            *title,
                            Style::default()
                                .fg(Color::Green)
                                .add_modifier(Modifier::BOLD),
                        )),
                        Line::from(Span::styled(
                            format!("    {desc}"),
                            Style::default().fg(Color::Gray),
                        )),
                    ])
                })
                .collect();

            let mut state = ListState::default();
            state.select(Some(idx));
            let list = List::new(items)
                .block(
                    Block::default()
                        .title(" QUICK LAUNCH ")
                        .borders(Borders::ALL),
                )
                .highlight_style(Style::default().bg(Color::DarkGray));
            f.render_stateful_widget(list, chunks[1], &mut state);

            let footer = Paragraph::new(
                " [1-4] Quick Pick  |  [j/k / ↑↓] Navigate  |  [Enter] Launch  |  [q] Quit ",
            )
            .block(Block::default().borders(Borders::ALL));
            f.render_widget(footer, chunks[2]);
        })?;

        if event::poll(Duration::from_millis(50))?
            && let Event::Key(key) = event::read()?
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => return Ok(LaunchChoice::Quit),
                KeyCode::Char('1') => return Ok(LaunchChoice::NetworkCockpit),
                KeyCode::Char('2') => return Ok(LaunchChoice::MikroTikSetup),
                KeyCode::Char('3') => return Ok(LaunchChoice::DockerLogs),
                KeyCode::Char('4') => return Ok(LaunchChoice::CustomWizard),
                KeyCode::Char('j') | KeyCode::Down if idx + 1 < modes.len() => idx += 1,
                KeyCode::Char('k') | KeyCode::Up => idx = idx.saturating_sub(1),
                KeyCode::Enter => return Ok(modes[idx].2),
                _ => {}
            }
        }
    }
}
