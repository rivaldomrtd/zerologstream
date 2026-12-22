use std::fs;
use std::io::{self, Write};
use std::path::Path;

use anyhow::Result;
use zerologstream_ingest::mikrotik::test_mikrotik_connection;

fn prompt_with_default(label: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        print!("{label}: ");
    } else {
        print!("{label} [{default}]: ");
    }
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

/// Guided step-by-step CLI setup for Enterprise MikroTik (`zerologstream setup mikrotik`),
/// including live `/rest/system/resource` verification and safe `.env` storage.
pub async fn run_mikrotik_cli_setup() -> Result<()> {
    println!("==============================================================");
    println!("  ZeroLogStream • Enterprise MikroTik Guided Setup (VALDOOS)  ");
    println!("==============================================================");
    println!("Prasyarat di RouterOS v7: aktifkan `/ip service enable www-ssl` (atau `www`).\n");

    let base_url = prompt_with_default(
        "1) URL RouterOS REST API (cth: https://192.168.88.1)",
        "https://192.168.88.1",
    )?;
    let insecure_ans = prompt_with_default(
        "2) Terima sertifikat HTTPS self-signed? (y/n)",
        "y",
    )?;
    let tls_insecure = matches!(insecure_ans.to_ascii_lowercase().as_str(), "y" | "yes");

    let username = prompt_with_default("3) Username RouterOS", "admin")?;
    let password = prompt_with_default("4) Password RouterOS (disimpan ke .env)", "")?;
    let interval_str = prompt_with_default("5) Interval polling (detik)", "5")?;
    let poll_interval: u64 = interval_str.parse().unwrap_or(5).max(2);

    let syslog_ans = prompt_with_default(
        "6) Aktifkan listener Remote Syslog UDP port 5514? (y/n)",
        "y",
    )?;
    let enable_syslog = matches!(syslog_ans.to_ascii_lowercase().as_str(), "y" | "yes");

    println!("\nMenguji koneksi ke {base_url}/rest/system/resource ...");
    match test_mikrotik_connection(&base_url, &username, &password, tls_insecure).await {
        Ok(health) => {
            println!(
                "[OK] Terhubung ke {} (RouterOS {}, CPU {}%)",
                health.board_name, health.version, health.cpu_load
            );
        }
        Err(e) => {
            println!("[WARN] Koneksi belum berhasil: {e}");
            let save_anyway = prompt_with_default(
                "Tetap simpan konfigurasi agar bisa diedit nanti? (y/n)",
                "y",
            )?;
            if !matches!(save_anyway.to_ascii_lowercase().as_str(), "y" | "yes") {
                println!("Setup dibatalkan.");
                return Ok(());
            }
        }
    }

    let mut toml = format!(
        "# ZeroLogStream — Enterprise MikroTik Config (by VALDOOS)\n\n\
         [buffer]\nmax_lines = 200_000\nmax_memory_mb = 128\n\n\
         [audit]\nenabled = true\ndir = \"log_backup\"\nzstd_level = 12\nretention_days = 7\nmax_disk_mb = 512\n\n\
         [ui]\nfps = 30\nshow_sidebar = true\n\n\
         [metrics]\nwindow_seconds = 300\nanomaly_z_threshold = 2.5\n\n\
         [[sources]]\ntype = \"mikrotik\"\nname = \"mikrotik-hq\"\n\
         base_url = \"{base_url}\"\n\
         username_env = \"env:ZEROLOGSTREAM_MIKROTIK_USER\"\n\
         password_env = \"env:ZEROLOGSTREAM_MIKROTIK_PASS\"\n\
         tls_insecure = {tls_insecure}\n\
         poll_interval_sec = {poll_interval}\n\n"
    );

    if enable_syslog {
        toml.push_str(
            "[[sources]]\ntype = \"udp\"\nname = \"mikrotik-syslog\"\nbind = \"0.0.0.0:5514\"\n\n",
        );
    }

    toml.push_str(
        "[[playbooks]]\nname = \"mikrotik-high-bandwidth\"\nmatch = \"level>=warn mikrotik queue\"\n\
         correlate_window_sec = 60\ndiagnose = \"User melebihi 50 Mbps — periksa Simple Queue atau batasi di RouterOS\"\n\
         cooldown_sec = 180\nmax_retries = 5\naction = { type = \"log_alert\", message = \"MikroTik user bandwidth alert\" }\n",
    );

    fs::write(Path::new("zerologstream.toml"), toml)?;

    let env_content = format!(
        "# Sensitive credentials (auto-ignored by .gitignore)\n\
         ZEROLOGSTREAM_MIKROTIK_USER={username}\n\
         ZEROLOGSTREAM_MIKROTIK_PASS={password}\n"
    );
    fs::write(Path::new(".env"), env_content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(Path::new(".env"), fs::Permissions::from_mode(0o600));
    }

    fs::write(
        Path::new(".env.example"),
        "ZEROLOGSTREAM_MIKROTIK_USER=admin\nZEROLOGSTREAM_MIKROTIK_PASS=change_me\n",
    )?;

    println!("\n[SELESAI] Konfigurasi disimpan ke zerologstream.toml & .env (0600).");
    println!("Sekarang Anda cukup jalankan: zerologstream");
    Ok(())
}
