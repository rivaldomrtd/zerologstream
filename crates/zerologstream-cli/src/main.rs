mod ipc;
mod launcher;
mod ops;
mod setup;
mod wizard;

use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};
use crossbeam_channel::bounded;
use parking_lot::RwLock;
use tokio_util::sync::CancellationToken;
use zerologstream_core::audit::format_utc_day;
use zerologstream_core::config::resolve_env_secret;
use zerologstream_core::parser::build_log_entry;
use zerologstream_core::{
    AuditArchive, BoundedRingBuffer, BufferConfig, SourceKind, ZeroLogConfig,
};
use zerologstream_ingest::database::{DbAuditSource, DbConnSpec, DbProvider, DbSslMode};
use zerologstream_ingest::dns::DnsAuditSource;
use zerologstream_ingest::docker::{DockerContainerSource, discover_docker_containers};
#[cfg(feature = "mikrotik")]
use zerologstream_ingest::mikrotik::MikroTikSource;
#[cfg(feature = "mqtt")]
use zerologstream_ingest::mqtt::{MqttConnSpec, MqttQos, MqttSource};
use zerologstream_ingest::network::{ExecSource, TcpLineSource, UdpLineSource};
#[cfg(feature = "pcap")]
use zerologstream_ingest::pcap::PacketInspectorSource;
#[cfg(feature = "sqlserver")]
use zerologstream_ingest::sqlserver::{SqlServerSource, write_sqlserver_audit};
use zerologstream_ingest::{FileTailSource, LogSource, StdinSource};
use zerologstream_metrics::MetricsEngine;
use zerologstream_remediate::{DaemonStateStore, PlaybookEngine};
use zerologstream_tui::CockpitState;

#[derive(Parser, Debug)]
#[command(
    name = "zerologstream",
    version = concat!(env!("CARGO_PKG_VERSION"), " (by VALDOOS)"),
    about = "ZeroLogStream by VALDOOS — Ultra-fast, zero-leak log streamer & cockpit TUI"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Log files to tail (supports multiple files)
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,

    /// Path to TOML configuration file
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Run headless 24/7 daemon with 7-day Zstd audit archive and self-healing playbooks
    #[arg(long)]
    daemon: bool,

    /// Attach TUI to a running --daemon instance via local IPC
    #[arg(long)]
    attach: bool,

    /// Simulate playbooks without executing side effects
    #[arg(long)]
    dry_run: bool,

    /// Enable 7-day Zstd-compressed + encrypted audit archive in TUI mode
    #[arg(long)]
    audit: bool,

    /// Auto-discover and stream running Docker containers via local socket
    #[arg(long)]
    docker: bool,

    /// Stream live local network & system audit (net-probe, journald, TCP/UDP 5514, DNS)
    #[arg(long)]
    network: bool,

    /// Optional DNS Audit Forwarder bind address (e.g. 0.0.0.0:53 with sudo, or 0.0.0.0:5353)
    #[arg(long, value_name = "ADDR")]
    dns_bind: Option<String>,

    /// Enable Zeek-style packet inspection (TLS SNI & cleartext L7, requires sudo/CAP_NET_RAW)
    #[arg(long)]
    pcap: bool,

    /// Optional network interface name for --pcap (e.g. wlo1, eth0)
    #[arg(long, value_name = "IFACE")]
    pcap_iface: Option<String>,

    /// Optional substring filter for Docker container names
    #[arg(long, value_name = "PATTERN")]
    docker_filter: Option<String>,

    /// Maximum lines retained in the in-memory ring buffer
    #[arg(long, default_value_t = 200_000)]
    max_lines: usize,

    /// Maximum RAM budget in MiB for the ring buffer
    #[arg(long, default_value_t = 128)]
    max_memory_mb: usize,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Interactive TUI Setup Wizard to generate zerologstream.toml and .env.example
    Init {
        /// Optional preset ('network-audit', 'iot-factory', or 'microservices')
        #[arg(long)]
        preset: Option<String>,
    },
    /// Guided CLI setup for complex enterprise connectors (e.g. `zerologstream setup mikrotik`)
    Setup {
        #[command(subcommand)]
        target: SetupTarget,
    },
    /// Run pre-flight diagnostics on config, permissions, Docker, and broker reachability
    Doctor {
        /// Optional path to zerologstream.toml
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Install ZeroLogStream --daemon as an OS background service
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Start ZeroLogStream detached in the background (with PID file & 7-day log_backup/)
    Start {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Stop the running background ZeroLogStream session cleanly
    Stop,
    /// Check whether a background ZeroLogStream session is running
    Status,
    /// Inspect or decrypt the 7-day Zstd+ChaCha20 log_backup/ archive
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
}

#[derive(Subcommand, Debug)]
enum AuditAction {
    /// List available daily encrypted backup files in log_backup/
    List {
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Decrypt and print logs for a given UTC day (YYYY-MM-DD)
    Read {
        #[arg(long)]
        day: String,
        #[arg(long)]
        grep: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum SetupTarget {
    /// Step-by-step MikroTik RouterOS REST API + Syslog configurator with connection test
    Mikrotik,
}

#[derive(Subcommand, Debug)]
enum ServiceAction {
    /// Install systemd user service (Linux) or print sc.exe command (Windows)
    Install {
        #[arg(long, default_value = "zerologstream.toml")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Init { preset }) => return wizard::run_setup_wizard(preset.as_deref()),
        Some(Commands::Setup {
            target: SetupTarget::Mikrotik,
        }) => return setup::run_mikrotik_cli_setup().await,
        Some(Commands::Doctor { config }) => return ops::run_doctor(config.as_deref()).await,
        Some(Commands::Service {
            action: ServiceAction::Install { config },
        }) => return ops::install_service(&config),
        Some(Commands::Start { config }) => return ops::start_background(config.as_deref()),
        Some(Commands::Stop) => return ops::stop_background(),
        Some(Commands::Status) => return ops::status_background(),
        Some(Commands::Audit { action }) => match action {
            AuditAction::List { config } => return ops::run_audit_list(config.as_deref()),
            AuditAction::Read { day, grep, config } => {
                return ops::run_audit_read(config.as_deref(), &day, grep.as_deref());
            }
        },
        None => {}
    }

    let mut auto_config_path = cli.config.clone();
    if auto_config_path.is_none() {
        let local_cfg = PathBuf::from("zerologstream.toml");
        if local_cfg.exists() {
            auto_config_path = Some(local_cfg);
        } else if let Ok(home) = std::env::var("HOME") {
            let user_cfg = PathBuf::from(home).join(".config/zerologstream/config.toml");
            if user_cfg.exists() {
                auto_config_path = Some(user_cfg);
            }
        }
    }

    let mut run_network = cli.network;
    let mut run_docker = cli.docker;
    #[allow(unused_mut)]
    let mut run_pcap = cli.pcap;
    let mut run_audit = cli.audit;

    // Zero-confusion single-command `zerologstream` Smart Auto-Launcher
    if auto_config_path.is_none()
        && cli.files.is_empty()
        && !run_network
        && !run_docker
        && !run_pcap
        && cli.dns_bind.is_none()
        && !cli.daemon
        && !cli.attach
        && std::io::stdin().is_terminal()
    {
        match launcher::run_auto_launcher()? {
            launcher::LaunchChoice::NetworkCockpit => {
                run_network = true;
                run_audit = true;
                #[cfg(unix)]
                {
                    run_pcap = true;
                }
            }
            launcher::LaunchChoice::MikroTikSetup => {
                return setup::run_mikrotik_cli_setup().await;
            }
            launcher::LaunchChoice::DockerLogs => {
                run_docker = true;
                run_audit = true;
            }
            launcher::LaunchChoice::CustomWizard => {
                return wizard::run_setup_wizard(None);
            }
            launcher::LaunchChoice::Quit => return Ok(()),
        }
    }

    let mut cfg = if let Some(ref path) = auto_config_path {
        ZeroLogConfig::from_file(path)?
    } else {
        ZeroLogConfig::default()
    };

    if cli.daemon || run_audit {
        cfg.audit.enabled = true;
    }

    let buffer = Arc::new(RwLock::new(BoundedRingBuffer::new(BufferConfig {
        max_lines: cli.max_lines.max(cfg.buffer.max_lines),
        max_bytes: cli.max_memory_mb.max(cfg.buffer.max_memory_mb) * 1024 * 1024,
    })));

    let metrics = Arc::new(RwLock::new(MetricsEngine::new(
        cfg.metrics.window_seconds,
        cfg.metrics.anomaly_z_threshold,
    )));

    let state_store = if cli.daemon {
        DaemonStateStore::open(&PathBuf::from(".zerologstream-state.redb")).ok()
    } else {
        None
    };

    let playbooks = Arc::new(RwLock::new(PlaybookEngine::new(
        cfg.playbooks.clone(),
        cli.dry_run,
        state_store,
    )));

    let audit_archive = if cfg.audit.enabled {
        Some(AuditArchive::open(&cfg.audit)?)
    } else {
        None
    };

    if cli.attach {
        ipc::fetch_daemon_snapshot(&buffer)?;
        return zerologstream_tui::run_tui(CockpitState {
            store: buffer,
            metrics,
            playbooks,
            reload_tx: None,
        });
    }

    let (tx, rx) = bounded(1024);
    let (reload_tx, reload_rx) = bounded::<()>(8);
    let cancel = CancellationToken::new();
    let mut gen_cancel = cancel.child_token();

    spawn_config_sources(&cfg, &buffer, &tx, &gen_cancel).await?;

    if run_docker {
        let containers = discover_docker_containers(cli.docker_filter.as_deref()).await?;
        for c in containers {
            let src_id = buffer
                .write()
                .register_source(c.name.clone(), SourceKind::Docker);
            spawn_source(
                Box::new(DockerContainerSource::new(src_id, c.container_id, c.name)),
                &tx,
                &gen_cancel,
            );
        }
    }

    if run_network {
        let probe_path = if PathBuf::from("./scripts/net_probe.sh").exists() {
            "./scripts/net_probe.sh".to_string()
        } else {
            "/usr/local/share/zerologstream/net_probe.sh".to_string()
        };
        let probe_id = buffer
            .write()
            .register_source("net-probe", SourceKind::Network);
        spawn_source(
            Box::new(ExecSource::new(
                probe_id,
                "net-probe".to_string(),
                probe_path,
                Vec::new(),
            )),
            &tx,
            &gen_cancel,
        );

        let j_id = buffer
            .write()
            .register_source("journald", SourceKind::Network);
        spawn_source(
            Box::new(ExecSource::new(
                j_id,
                "journald".to_string(),
                "journalctl".to_string(),
                vec![
                    "-f".to_string(),
                    "-q".to_string(),
                    "-n".to_string(),
                    "0".to_string(),
                    "-p".to_string(),
                    "notice".to_string(),
                    "-o".to_string(),
                    "short-iso".to_string(),
                    "-u".to_string(),
                    "NetworkManager".to_string(),
                    "-u".to_string(),
                    "systemd-resolved".to_string(),
                    "-u".to_string(),
                    "ssh".to_string(),
                    "-u".to_string(),
                    "sshd".to_string(),
                ],
            )),
            &tx,
            &gen_cancel,
        );

        let tcp_id = buffer
            .write()
            .register_source("network-tcp", SourceKind::Network);
        spawn_source(
            Box::new(TcpLineSource::new(
                tcp_id,
                "network-tcp".to_string(),
                "0.0.0.0:5514".to_string(),
            )),
            &tx,
            &gen_cancel,
        );

        let udp_id = buffer
            .write()
            .register_source("syslog-udp", SourceKind::Network);
        spawn_source(
            Box::new(UdpLineSource::new(
                udp_id,
                "syslog-udp".to_string(),
                "0.0.0.0:5514".to_string(),
            )),
            &tx,
            &gen_cancel,
        );

        let dns_bind = cli
            .dns_bind
            .clone()
            .unwrap_or_else(|| "0.0.0.0:5353".to_string());
        let dns_id = buffer
            .write()
            .register_source("dns-audit", SourceKind::Network);
        spawn_source(
            Box::new(DnsAuditSource::new(
                dns_id,
                "dns-audit".to_string(),
                dns_bind,
                "1.1.1.1:53".to_string(),
                Vec::new(),
            )),
            &tx,
            &gen_cancel,
        );
    } else if let Some(dns_bind) = cli.dns_bind.clone() {
        let dns_id = buffer
            .write()
            .register_source("dns-audit", SourceKind::Network);
        spawn_source(
            Box::new(DnsAuditSource::new(
                dns_id,
                "dns-audit".to_string(),
                dns_bind,
                "1.1.1.1:53".to_string(),
                Vec::new(),
            )),
            &tx,
            &gen_cancel,
        );
    }

    #[cfg(feature = "pcap")]
    if run_pcap {
        let pcap_id = buffer.write().register_source("pcap", SourceKind::Network);
        spawn_source(
            Box::new(PacketInspectorSource::new(
                pcap_id,
                "pcap".to_string(),
                cli.pcap_iface.clone(),
            )),
            &tx,
            &gen_cancel,
        );
    }

    if cli.files.is_empty()
        && !run_docker
        && !run_network
        && !run_pcap
        && cli.dns_bind.is_none()
        && cfg.sources.is_empty()
        && !std::io::stdin().is_terminal()
    {
        let src_id = buffer.write().register_source("stdin", SourceKind::Stdin);
        spawn_source(Box::new(StdinSource::new(src_id)), &tx, &gen_cancel);
    } else {
        for path in &cli.files {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            let src_id = buffer.write().register_source(name, SourceKind::File);
            spawn_source(
                Box::new(FileTailSource::new(src_id, path.clone())),
                &tx,
                &gen_cancel,
            );
        }
    }

    // Dynamic Hot-Reload task: preserves RingBuffer & log_backup/ when [c] Settings saves
    let reload_buffer = Arc::clone(&buffer);
    let reload_tx_sources = tx.clone();
    let reload_root_cancel = cancel.clone();
    let reload_rt = tokio::runtime::Handle::current();
    tokio::spawn(async move {
        loop {
            if reload_root_cancel.is_cancelled() {
                break;
            }
            if reload_rx.try_recv().is_ok() {
                gen_cancel.cancel();
                gen_cancel = reload_root_cancel.child_token();
                if let Ok(new_cfg) = ZeroLogConfig::from_file(&PathBuf::from("zerologstream.toml"))
                {
                    let _ = spawn_config_sources(
                        &new_cfg,
                        &reload_buffer,
                        &reload_tx_sources,
                        &gen_cancel,
                    )
                    .await;
                    let names: Vec<String> = new_cfg
                        .sources
                        .iter()
                        .map(|s| s.name.clone().unwrap_or_else(|| s.kind.clone()))
                        .collect();
                    let audit_id = reload_buffer
                        .write()
                        .register_source("config-audit", SourceKind::Network);
                    let now_ns = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(0))
                        .unwrap_or(0);
                    let msg = format!(
                        r#"{{"source":"config-audit","level":"INFO","user":"auditor","msg":"[CONFIG_RELOAD] Pemantauan diperbarui & refresh | active_sources=[{}] | backup={}"}}"#,
                        names.join(", "),
                        if new_cfg.audit.enabled {
                            format!("{}(7d)", new_cfg.audit.dir)
                        } else {
                            "off".to_string()
                        }
                    );
                    let _ = reload_tx_sources.send(zerologstream_ingest::RawBatch {
                        source_id: audit_id,
                        ingest_ts_ns: now_ns,
                        lines: vec![bytes::Bytes::from(msg)],
                    });
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let _ = reload_rt;
    });

    if cli.daemon {
        ipc::spawn_ipc_server(Arc::clone(&buffer), cancel.clone());
    }

    // Dedicated background thread for Zstd+ChaCha20 audit archive so it never stalls live TUI
    let audit_tx = audit_archive.map(|archive| {
        let (atx, arx) = bounded::<(i64, Vec<u8>)>(256);
        let cancel_audit = cancel.clone();
        std::thread::spawn(move || {
            let mut pending_bytes = Vec::with_capacity(64 * 1024);
            let mut last_ts = 0_i64;
            let mut last_flush = std::time::Instant::now();
            while !cancel_audit.is_cancelled() {
                match arx.recv_timeout(std::time::Duration::from_millis(200)) {
                    Ok((ts, chunk)) => {
                        last_ts = ts;
                        pending_bytes.extend_from_slice(&chunk);
                    }
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                }
                if !pending_bytes.is_empty()
                    && (pending_bytes.len() >= 64 * 1024
                        || last_flush.elapsed() >= std::time::Duration::from_secs(2))
                {
                    let day = format_utc_day(last_ts);
                    let _ = archive.append_chunk(&day, &pending_bytes);
                    pending_bytes.clear();
                    last_flush = std::time::Instant::now();
                }
            }
            if !pending_bytes.is_empty() {
                let day = format_utc_day(last_ts);
                let _ = archive.append_chunk(&day, &pending_bytes);
            }
        });
        atx
    });

    let store_writer = Arc::clone(&buffer);
    let metrics_writer = Arc::clone(&metrics);
    let pb_writer = Arc::clone(&playbooks);
    let cancel_consumer = cancel.clone();
    let rt_handle = tokio::runtime::Handle::current();
    let sql_audit_sink = cfg.sinks.sqlserver_audit.clone();
    std::thread::spawn(move || {
        while !cancel_consumer.is_cancelled() {
            match rx.recv_timeout(std::time::Duration::from_millis(16)) {
                Ok(batch) => {
                    let mut parsed_entries = Vec::with_capacity(batch.lines.len());
                    let mut audit_bytes = if audit_tx.is_some() {
                        Vec::with_capacity(batch.lines.len() * 64)
                    } else {
                        Vec::new()
                    };

                    {
                        let mut guard = store_writer.write();
                        for raw in batch.lines {
                            if audit_tx.is_some() {
                                audit_bytes.extend_from_slice(&raw);
                                audit_bytes.push(b'\n');
                            }
                            let id = guard.allocate_id();
                            let entry =
                                build_log_entry(id, batch.ingest_ts_ns, batch.source_id, raw);
                            parsed_entries.push(entry.clone());
                            guard.push(entry);
                        }
                    }

                    metrics_writer.write().observe_batch(&parsed_entries);

                    let sources_snap = store_writer.read().sources().to_vec();
                    let pb_events = pb_writer
                        .write()
                        .evaluate_batch(&parsed_entries, &sources_snap);

                    #[cfg(feature = "sqlserver")]
                    if let Some(ref sink) = sql_audit_sink
                        && !pb_events.is_empty()
                        && let Some(conn_str) = resolve_env_secret(&sink.connection_string)
                    {
                        let table = sink.table.clone();
                        for ev in pb_events {
                            let c = conn_str.clone();
                            let t = table.clone();
                            rt_handle.spawn(async move {
                                let outcome = format!("{:?}", ev.outcome);
                                let _ = write_sqlserver_audit(
                                    &c,
                                    &t,
                                    &ev.playbook_name,
                                    &ev.source_name,
                                    &ev.diagnosis,
                                    &ev.action_summary,
                                    &outcome,
                                )
                                .await;
                            });
                        }
                    }

                    if let Some(ref atx) = audit_tx
                        && !audit_bytes.is_empty()
                    {
                        let _ = atx.try_send((batch.ingest_ts_ns, audit_bytes));
                    }
                }
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    if cli.daemon {
        println!(
            "ZeroLogStream daemon (by VALDOOS) running. Stop with 'zerologstream stop' or Ctrl+C."
        );
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate())?;
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await?;
        }
        cancel.cancel();
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        Ok(())
    } else {
        let res = zerologstream_tui::run_tui(CockpitState {
            store: Arc::clone(&buffer),
            metrics,
            playbooks,
            reload_tx: Some(reload_tx),
        });
        cancel.cancel();
        res
    }
}

async fn spawn_config_sources(
    cfg: &ZeroLogConfig,
    buffer: &Arc<RwLock<BoundedRingBuffer>>,
    tx: &crossbeam_channel::Sender<zerologstream_ingest::RawBatch>,
    cancel: &CancellationToken,
) -> Result<()> {
    for src_cfg in &cfg.sources {
        match src_cfg.kind.as_str() {
            "file" => {
                if let Some(ref paths) = src_cfg.paths {
                    for p in paths {
                        let pb = PathBuf::from(p);
                        let name = src_cfg.name.clone().unwrap_or_else(|| p.clone());
                        let src_id = buffer.write().register_source(name, SourceKind::File);
                        spawn_source(Box::new(FileTailSource::new(src_id, pb)), tx, cancel);
                    }
                }
            }
            "docker" => {
                let containers = discover_docker_containers(src_cfg.filter.as_deref()).await?;
                for c in containers {
                    let src_id = buffer
                        .write()
                        .register_source(c.name.clone(), SourceKind::Docker);
                    spawn_source(
                        Box::new(DockerContainerSource::new(src_id, c.container_id, c.name)),
                        tx,
                        cancel,
                    );
                }
            }
            #[cfg(feature = "mqtt")]
            "mqtt" => {
                let name = src_cfg.name.clone().unwrap_or_else(|| "mqtt".to_string());
                let broker = src_cfg
                    .broker
                    .clone()
                    .unwrap_or_else(|| "127.0.0.1".to_string());
                let tls = src_cfg.tls.unwrap_or(false);
                let port = src_cfg.port.unwrap_or(if tls { 8883 } else { 1883 });
                let topics = src_cfg
                    .topics
                    .clone()
                    .unwrap_or_else(|| vec!["#".to_string()]);
                let username = src_cfg.username.clone().unwrap_or_default();
                let password = src_cfg
                    .password_env
                    .as_deref()
                    .and_then(resolve_env_secret)
                    .unwrap_or_default();
                let qos = MqttQos::from_u8(src_cfg.qos.unwrap_or(1));
                let offline_sec = src_cfg.offline_sec.unwrap_or(60);
                let spec = MqttConnSpec {
                    name: name.clone(),
                    broker,
                    port,
                    topics,
                    username,
                    password,
                    tls,
                    qos,
                    offline_sec,
                    min_val: src_cfg.min_val,
                    max_val: src_cfg.max_val,
                };
                let src_id = buffer.write().register_source(name, SourceKind::MqttPlc);
                spawn_source(Box::new(MqttSource::new(src_id, spec)), tx, cancel);
            }
            "tcp" => {
                let name = src_cfg.name.clone().unwrap_or_else(|| "tcp".to_string());
                let bind = src_cfg
                    .bind
                    .clone()
                    .unwrap_or_else(|| "127.0.0.1:5514".to_string());
                let src_id = buffer
                    .write()
                    .register_source(name.clone(), SourceKind::Network);
                spawn_source(Box::new(TcpLineSource::new(src_id, name, bind)), tx, cancel);
            }
            "udp" => {
                let name = src_cfg.name.clone().unwrap_or_else(|| "udp".to_string());
                let bind = src_cfg
                    .bind
                    .clone()
                    .unwrap_or_else(|| "0.0.0.0:5514".to_string());
                let src_id = buffer
                    .write()
                    .register_source(name.clone(), SourceKind::Network);
                spawn_source(Box::new(UdpLineSource::new(src_id, name, bind)), tx, cancel);
            }
            "dns_audit" => {
                let name = src_cfg
                    .name
                    .clone()
                    .unwrap_or_else(|| "dns-audit".to_string());
                let bind = src_cfg
                    .bind
                    .clone()
                    .unwrap_or_else(|| "0.0.0.0:5353".to_string());
                let upstream = src_cfg
                    .broker
                    .clone()
                    .unwrap_or_else(|| "1.1.1.1:53".to_string());
                let watchlist = src_cfg.watchlist.clone().unwrap_or_default();
                let src_id = buffer
                    .write()
                    .register_source(name.clone(), SourceKind::Network);
                spawn_source(
                    Box::new(DnsAuditSource::new(src_id, name, bind, upstream, watchlist)),
                    tx,
                    cancel,
                );
            }
            #[cfg(feature = "pcap")]
            "pcap" => {
                let name = src_cfg.name.clone().unwrap_or_else(|| "pcap".to_string());
                let src_id = buffer
                    .write()
                    .register_source(name.clone(), SourceKind::Network);
                spawn_source(
                    Box::new(PacketInspectorSource::new(
                        src_id,
                        name,
                        src_cfg.iface.clone(),
                    )),
                    tx,
                    cancel,
                );
            }
            "exec" => {
                if let Some(ref cmd) = src_cfg.command
                    && let Some((program, args)) = cmd.split_first()
                {
                    let name = src_cfg.name.clone().unwrap_or_else(|| program.clone());
                    let src_id = buffer
                        .write()
                        .register_source(name.clone(), SourceKind::Network);
                    spawn_source(
                        Box::new(ExecSource::new(
                            src_id,
                            name,
                            program.clone(),
                            args.to_vec(),
                        )),
                        tx,
                        cancel,
                    );
                }
            }
            "database" | "postgres" | "mysql" | "sqlite" => {
                let provider = DbProvider::from_str_lossy(
                    src_cfg.provider.as_deref().unwrap_or(&src_cfg.kind),
                );
                let name = src_cfg
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("db-{}", provider.as_str()));
                let host = src_cfg
                    .host
                    .clone()
                    .unwrap_or_else(|| "127.0.0.1".to_string());
                let port = src_cfg.port.unwrap_or_else(|| provider.default_port());
                let database = src_cfg.database.clone().unwrap_or_default();
                let username = src_cfg.username.clone().unwrap_or_default();
                let password = src_cfg
                    .password_env
                    .as_deref()
                    .and_then(resolve_env_secret)
                    .unwrap_or_default();
                let ssl_mode = src_cfg
                    .ssl_mode
                    .as_deref()
                    .map(DbSslMode::from_str_lossy)
                    .unwrap_or(DbSslMode::Prefer);
                let poll_interval_sec = src_cfg.poll_interval_sec.unwrap_or(5);
                let spec = DbConnSpec {
                    name: name.clone(),
                    provider,
                    host,
                    port,
                    database,
                    username,
                    password,
                    ssl_mode,
                    poll_interval_sec,
                    custom_query: src_cfg.query.clone(),
                };
                let src_id = buffer.write().register_source(name, SourceKind::Database);
                spawn_source(Box::new(DbAuditSource::new(src_id, spec)), tx, cancel);
            }
            #[cfg(feature = "sqlserver")]
            "sqlserver" => {
                if let Some(ref conn_raw) = src_cfg.connection_string
                    && let Some(conn_str) = resolve_env_secret(conn_raw)
                {
                    let name = src_cfg
                        .name
                        .clone()
                        .unwrap_or_else(|| "sqlserver".to_string());
                    let query = src_cfg.query.clone().unwrap_or_else(|| {
                        "SELECT TOP 100 * FROM dbo.AppErrors ORDER BY 1 DESC".to_string()
                    });
                    let interval = src_cfg.poll_interval_sec.unwrap_or(5);
                    let src_id = buffer
                        .write()
                        .register_source(name.clone(), SourceKind::Database);
                    spawn_source(
                        Box::new(SqlServerSource::new(
                            src_id, name, conn_str, query, interval,
                        )),
                        tx,
                        cancel,
                    );
                } else {
                    let name = src_cfg
                        .name
                        .clone()
                        .unwrap_or_else(|| "db-sqlserver".to_string());
                    let password = src_cfg
                        .password_env
                        .as_deref()
                        .and_then(resolve_env_secret)
                        .unwrap_or_default();
                    let spec = DbConnSpec {
                        name: name.clone(),
                        provider: DbProvider::SqlServer,
                        host: src_cfg
                            .host
                            .clone()
                            .unwrap_or_else(|| "127.0.0.1".to_string()),
                        port: src_cfg.port.unwrap_or(1433),
                        database: src_cfg.database.clone().unwrap_or_default(),
                        username: src_cfg.username.clone().unwrap_or_default(),
                        password,
                        ssl_mode: src_cfg
                            .ssl_mode
                            .as_deref()
                            .map(DbSslMode::from_str_lossy)
                            .unwrap_or(DbSslMode::Prefer),
                        poll_interval_sec: src_cfg.poll_interval_sec.unwrap_or(5),
                        custom_query: src_cfg.query.clone(),
                    };
                    let src_id = buffer.write().register_source(name, SourceKind::Database);
                    spawn_source(Box::new(DbAuditSource::new(src_id, spec)), tx, cancel);
                }
            }
            #[cfg(feature = "mikrotik")]
            "mikrotik" => {
                if let Some(ref base_url) = src_cfg.base_url {
                    let user = src_cfg
                        .username_env
                        .as_deref()
                        .and_then(resolve_env_secret)
                        .unwrap_or_else(|| "admin".to_string());
                    let pass = src_cfg
                        .password_env
                        .as_deref()
                        .and_then(resolve_env_secret)
                        .unwrap_or_default();
                    let name = src_cfg
                        .name
                        .clone()
                        .unwrap_or_else(|| "mikrotik".to_string());
                    let interval = src_cfg.poll_interval_sec.unwrap_or(5);
                    let tls_insecure = src_cfg.tls_insecure.unwrap_or(false);
                    let src_id = buffer
                        .write()
                        .register_source(name.clone(), SourceKind::Network);
                    let mt_src = MikroTikSource::new(
                        src_id,
                        name,
                        base_url.clone(),
                        user,
                        pass,
                        tls_insecure,
                        interval,
                    )?;
                    spawn_source(Box::new(mt_src), tx, cancel);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn spawn_source(
    src: Box<dyn LogSource>,
    tx: &crossbeam_channel::Sender<zerologstream_ingest::RawBatch>,
    cancel: &CancellationToken,
) {
    let tx_clone = tx.clone();
    let cancel_clone = cancel.clone();
    tokio::spawn(async move {
        let _ = src.run(tx_clone, cancel_clone).await;
    });
}
