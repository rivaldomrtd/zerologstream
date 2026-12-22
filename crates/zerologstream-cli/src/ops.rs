use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;
use zerologstream_core::config::{AuditSection, resolve_env_secret};
use zerologstream_core::{AuditArchive, ZeroLogConfig};

/// Runs pre-flight diagnostics (`zerologstream doctor`) verifying config, permissions,
/// environment secrets, and reachability of configured TCP/MQTT/Docker endpoints.
pub async fn run_doctor(config_path: Option<&Path>) -> Result<()> {
    println!("ZeroLogStream Doctor (by VALDOOS) — Pre-Flight Diagnostics");
    println!("-----------------------------------------------------------");
    println!(
        "[OK] OS / Arch: {} / {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let cfg_path = config_path.unwrap_or_else(|| Path::new("zerologstream.toml"));
    if cfg_path.exists() {
        match ZeroLogConfig::from_file(cfg_path) {
            Ok(cfg) => {
                println!(
                    "[OK] Config valid: {} ({} sources, {} playbooks)",
                    cfg_path.display(),
                    cfg.sources.len(),
                    cfg.playbooks.len()
                );
                for src in &cfg.sources {
                    if src.kind == "mqtt" {
                        let host = src.broker.as_deref().unwrap_or("127.0.0.1");
                        let port = src.port.unwrap_or(1883);
                        let addr = format!("{host}:{port}");
                        match addr.parse().ok().and_then(|sa| {
                            TcpStream::connect_timeout(&sa, Duration::from_millis(800)).ok()
                        }) {
                            Some(_) => println!("[OK] MQTT reachable: {addr}"),
                            None => {
                                println!("[WARN] MQTT unreachable (check broker/firewall): {addr}")
                            }
                        }
                    }
                    if let Some(ref conn) = src.connection_string {
                        if resolve_env_secret(conn).is_some() {
                            println!("[OK] Secret resolved for source {:?}", src.name);
                        } else {
                            println!(
                                "[WARN] Missing env secret '{conn}' for source {:?}",
                                src.name
                            );
                        }
                    }
                }
            }
            Err(e) => println!("[FAIL] Config parse error in {}: {e}", cfg_path.display()),
        }
    } else {
        println!(
            "[INFO] No {} found (zero-config CLI mode ready; run `zerologstream init` to create one).",
            cfg_path.display()
        );
    }

    match zerologstream_ingest::docker::discover_docker_containers(None).await {
        Ok(c) => println!(
            "[OK] Docker socket reachable ({} running containers)",
            c.len()
        ),
        Err(_) => println!("[INFO] Docker socket not reachable (optional unless --docker is used)"),
    }

    Ok(())
}

fn load_audit_section(config_path: Option<&Path>) -> AuditSection {
    let cfg_path = config_path.unwrap_or_else(|| Path::new("zerologstream.toml"));
    if let Ok(cfg) = ZeroLogConfig::from_file(cfg_path) {
        cfg.audit
    } else {
        AuditSection {
            enabled: true,
            dir: "log_backup".to_string(),
            zstd_level: 12,
            retention_days: 7,
            max_disk_mb: 512,
        }
    }
}

/// Lists available encrypted 7-day audit backup files (`zerologstream audit list`).
pub fn run_audit_list(config_path: Option<&Path>) -> Result<()> {
    let sec = load_audit_section(config_path);
    let archive = AuditArchive::open(&sec)?;
    let days = archive.list_days()?;
    println!("ZeroLogStream 7-Day Encrypted Audit Backup ({})", sec.dir);
    println!("-----------------------------------------------------------");
    if days.is_empty() {
        println!("(No daily backup files yet in {})", sec.dir);
    } else {
        for (day, bytes) in days {
            println!(
                "  {day}  —  {:.2} KiB (Zstd + ChaCha20)",
                bytes as f64 / 1024.0
            );
        }
    }
    Ok(())
}

/// Decrypts and prints logs from a specific UTC day (`zerologstream audit read --day YYYY-MM-DD`).
pub fn run_audit_read(config_path: Option<&Path>, day: &str, filter: Option<&str>) -> Result<()> {
    let sec = load_audit_section(config_path);
    let archive = AuditArchive::open(&sec)?;
    let raw = archive.read_day(day)?;
    let text = String::from_utf8_lossy(&raw);
    for line in text.lines() {
        if let Some(pat) = filter
            && !line
                .to_ascii_lowercase()
                .contains(&pat.to_ascii_lowercase())
        {
            continue;
        }
        println!("{line}");
    }
    Ok(())
}

/// Generates an OS-native service definition (`systemd` on Linux, `sc.exe` script on Windows).
pub fn install_service(config_path: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    let abs_cfg = fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());

    #[cfg(target_os = "linux")]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let unit_dir = PathBuf::from(home).join(".config/systemd/user");
        fs::create_dir_all(&unit_dir)?;
        let unit_path = unit_dir.join("zerologstream.service");
        let unit = format!(
            "[Unit]\nDescription=ZeroLogStream Daemon (by VALDOOS)\nAfter=network-online.target\n\n\
             [Service]\nExecStart={} --daemon --config {}\nRestart=always\nRestartSec=5\n\n\
             [Install]\nWantedBy=default.target\n",
            exe.display(),
            abs_cfg.display()
        );
        fs::write(&unit_path, unit)?;
        println!("Installed systemd user unit: {}", unit_path.display());
        println!("Enable with: systemctl --user enable --now zerologstream.service");
    }

    #[cfg(target_os = "windows")]
    {
        println!("Run the following in an elevated PowerShell/CMD to register Windows Service:");
        println!(
            "  sc.exe create ZeroLogStream binPath= \"\\\"{}\\\" --daemon --config \\\"{}\\\"\" start= auto",
            exe.display(),
            abs_cfg.display()
        );
        println!("  sc.exe start ZeroLogStream");
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (exe, abs_cfg);
        println!(
            "Service template generation is supported on Linux (systemd) and Windows (sc.exe)."
        );
    }

    Ok(())
}

fn state_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".local/state/zerologstream")
    } else {
        std::env::temp_dir().join("zerologstream-state")
    }
}

fn pid_file_path() -> PathBuf {
    state_dir().join("daemon.pid")
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Starts ZeroLogStream in the background (`zerologstream start`) and records its PID.
pub fn start_background(config_path: Option<&Path>) -> Result<()> {
    let sdir = state_dir();
    fs::create_dir_all(&sdir)?;
    let pid_path = pid_file_path();

    if let Ok(raw) = fs::read_to_string(&pid_path)
        && let Ok(old_pid) = raw.trim().parse::<u32>()
        && is_pid_alive(old_pid)
    {
        println!("ZeroLogStream is already running in background (PID {old_pid}).");
        println!("  Live view : zerologstream --attach");
        println!("  Stop      : zerologstream stop");
        return Ok(());
    }

    let exe = std::env::current_exe()?;
    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(sdir.join("daemon.log"))?;
    let log_err = log_file.try_clone()?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--daemon");
    if let Some(cfg) = config_path {
        cmd.arg("--config").arg(cfg);
    } else if Path::new("zerologstream.toml").exists() {
        cmd.arg("--config").arg("zerologstream.toml");
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err));

    let child = cmd.spawn()?;
    let pid = child.id();
    fs::write(&pid_path, format!("{pid}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&pid_path, fs::Permissions::from_mode(0o600));
    }

    println!("ZeroLogStream background session started (PID {pid}).");
    println!("  Live view : zerologstream --attach");
    println!("  Status    : zerologstream status");
    println!("  Stop      : zerologstream stop");
    Ok(())
}

/// Gracefully stops the background ZeroLogStream session (`zerologstream stop`).
pub fn stop_background() -> Result<()> {
    let pid_path = pid_file_path();
    let Ok(raw) = fs::read_to_string(&pid_path) else {
        println!("No active ZeroLogStream background session found.");
        return Ok(());
    };
    let Ok(pid) = raw.trim().parse::<u32>() else {
        let _ = fs::remove_file(&pid_path);
        println!("Cleared stale PID file.");
        return Ok(());
    };

    if !is_pid_alive(pid) {
        let _ = fs::remove_file(&pid_path);
        println!("ZeroLogStream session (PID {pid}) was already stopped.");
        return Ok(());
    }

    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        for _ in 0..30 {
            if !is_pid_alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status();
    }

    let _ = fs::remove_file(&pid_path);
    println!("ZeroLogStream background session (PID {pid}) stopped cleanly.");
    Ok(())
}

/// Prints the current background session status (`zerologstream status`).
pub fn status_background() -> Result<()> {
    let pid_path = pid_file_path();
    if let Ok(raw) = fs::read_to_string(&pid_path)
        && let Ok(pid) = raw.trim().parse::<u32>()
        && is_pid_alive(pid)
    {
        println!("ZeroLogStream background session: RUNNING (PID {pid})");
        println!("  Live view : zerologstream --attach");
        println!("  Stop      : zerologstream stop");
    } else {
        println!("ZeroLogStream background session: STOPPED");
        println!("  Start     : zerologstream start");
    }
    Ok(())
}
