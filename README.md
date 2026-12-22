<div align="center">

# ZeroLogStream (`by VALDOOS`)

**Ultra-Fast, 100% Air-Gapped Rust Telemetry, Security & Log Audit Cockpit**

[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Security](https://img.shields.io/badge/Alerts-100%25%20Air--Gapped%20In--CLI-3fb950.svg)](#air-gapped-in-cli-alerts)
[![Unsafe](https://img.shields.io/badge/Core%20Crates-forbid(unsafe__code)-58a6ff.svg)](crates/zerologstream-ingest/src/lib.rs)

*Single binary • Zero external DB/ODBC drivers • **2.99M lines/s** SIMD parser • **2.60M lines/s** ring buffer • 7-day Zstd + ChaCha20-Poly1305 backup*

<br/>

<img src="docs/assets/cockpit-preview.svg" alt="ZeroLogStream 30 FPS Cockpit TUI Preview" width="100%"/>

</div>

---

## Why ZeroLogStream?

Traditional tools like `tail -f`, `lnav`, or heavy cloud agents either freeze your terminal under log bursts, require external drivers, or ship sensitive company telemetry to third-party servers. **ZeroLogStream** gives you a single static Rust binary with:

- **100% Air-Gapped Security (Zero Outbound Webhooks):** All alerts (`[F2] Errors`, `[F3] Playbooks`, `[DB_DANGEROUS_DDL]`, `[PLC_SENSOR_FAULT]`, `[CONFIG_RELOAD]`) stay **strictly inside your CLI/TUI and encrypted local `log_backup/`** — nothing is ever sent to Slack, Discord, Telegram, or external AI APIs.
- **DBeaver-Style Multi-DB Audit (Pure-Rust):** Connect to **PostgreSQL**, **MySQL/MariaDB**, **SQL Server**, and **SQLite** with live `Test Connection`, masked credentials stored in `.env` (`chmod 600`), and read-only auditing for failed logins, dangerous DDL (`DROP`/`TRUNCATE`/`GRANT`), lock waits, deadlocks, and slow queries.
- **Enterprise MQTT & PLC/Sensor Audit:** Multi-broker `rumqttc` with TLS (`8883`), QoS `0/1/2`, topic enrichment, `E-Stop`/`NaN`/`CRC` fault detection, `min`/`max` numeric thresholds, and **offline heartbeat watchdog** (`[PLC_HEARTBEAT_LOST]`).
- **Enterprise MikroTik, Docker & Local Network:** Multi-router RouterOS REST API v7 + Syslog UDP `5514`, Docker container discovery (`bollard`), live per-app TCP flows (`ss`), `journald`, and optional Zeek-style `--pcap` TLS SNI inspection.
- **Dynamic Hot-Reload (`[c] Settings`):** Toggle, edit, and test connectors inside the TUI. Pressing `Enter` saves `zerologstream.toml` + `.env`, hot-reloads sources **without clearing existing logs**, and logs a `[CONFIG_RELOAD]` audit trail entry.

---

## Zero-Leak Air-Gapped Architecture

<img src="docs/assets/architecture.svg" alt="ZeroLogStream Zero-Leak Air-Gapped Architecture" width="100%"/>

### Measured Core Benchmarks
Benchmarked with Criterion (`cargo bench -p zerologstream-core --bench ingest_bench`):
- **`fast_parse_10k_json`:** `3.34 ms` mean (**2.99M lines/sec** zero-AST SIMD Aho-Corasick scanning)
- **`ring_buffer_ingest_10k`:** `3.85 ms` mean (**2.60M lines/sec** bounded lock-free ingestion)

---

## Quick Start

### 1. Install
**Option A — Pre-built Release (Recommended):**
Download from **GitHub Releases** (`SHA256SUMS.txt` included):
- **Debian / Ubuntu (`.deb`):** `sudo apt install ./zerologstream_*.deb`
- **Linux Static Binary:** `chmod +x zerologstream-linux-x86_64 && sudo mv zerologstream-linux-x86_64 /usr/local/bin/zerologstream`
- **Windows (`.exe`):** Download `zerologstream-windows-x86_64.exe` and run directly from PowerShell/CMD

**Option B — Build from Source (Linux/macOS):**
```bash
git clone https://github.com/valdoos/zerologstream.git
cd zerologstream
./install.sh
```

### 2. Launch (Smart Auto-Launcher)
Simply run `zerologstream` with no arguments to pick a profile, or press **`c`** anytime inside the TUI to open the **Connector & Settings Manager**:
```bash
zerologstream
```

<details>
<summary><b>Interactive CLI Commands & Flags (Click to expand)</b></summary>

```bash
# 1. Guided MikroTik Enterprise setup with live connection test
zerologstream setup mikrotik

# 2. Interactive config wizard (writes zerologstream.toml & .env.example)
zerologstream init --preset network-audit

# 3. Pre-flight diagnostics (config, secrets, Docker, broker reachability)
zerologstream doctor

# 4. Inspect & decrypt 7-day Zstd+ChaCha20 encrypted backup (log_backup/)
zerologstream audit list
zerologstream audit read --day 2026-12-22
zerologstream audit read --day 2026-12-22 --grep "DB_DANGEROUS_DDL"

# 5. Tail local files or pipe from any command
zerologstream /var/log/nginx/*.log ./worker.log
docker logs -f api | zerologstream

# 6. Run in background (start / status / attach / stop)
zerologstream start --config ./zerologstream.toml
zerologstream status
zerologstream --attach
zerologstream stop
```

</details>

---

## In-TUI Connector Sub-Menus (`[c] Settings`)

Press **`c`** inside ZeroLogStream to configure every connector without restarting, then press **`Enter`** to **Save & Hot-Reload**:

<details>
<summary><b>1. Database Audit & Monitor (DBeaver-Style Multi-Connection)</b></summary>

- Select **Database Audit & Monitor** and press **`Space`** (or `d`).
- Press **`a`** to add a connection, cycle **Provider** with **`Space`** (`PostgreSQL :5432`, `MySQL/MariaDB :3306`, `SQL Server :1433`, `SQLite`), fill `Host`, `Port`, `Database`, `Username`, `Password` (masked `****`), `SSL Mode`, and optional `Custom Read-Only SQL`.
- Press **`F5` / `Ctrl+T` / `t`** to run a live **`Test Connection`**.
- Passwords are written to `.env` (`chmod 600`) and referenced as `env:ZLS_DB_<NAME>_PASS` in `zerologstream.toml`.

</details>

<details>
<summary><b>2. MQTT Broker & PLC/Sensor Audit</b></summary>

- Select **MQTT Broker & PLC Audit** and press **`Space`** (or `m`).
- Configure multiple brokers with `TLS` (`8883` / `1883`), `QoS 0/1/2`, comma-separated `Topics`, `Username`/`Password` (`.env` `0600`), `Watchdog Offline (sec)`, and numeric `Min`/`Max` thresholds.
- Automatically flags `[PLC_SENSOR_FAULT]` (`E-STOP`, `NaN`, `CRC`, `fault`), `[PLC_THRESHOLD_ALERT]`, and `[PLC_HEARTBEAT_LOST]`.

</details>

<details>
<summary><b>3. Enterprise MikroTik & Docker Containers</b></summary>

- **MikroTik (`Space` / `r`):** Add multiple routers (`REST Base URL`, `Username`, `Password` in `.env`, `TLS Insecure`, `Poll Interval`, `Syslog UDP Port`) with live **`Test Connection`** to `/rest/system/resource`.
- **Docker (`Space`):** Set an optional container name filter (e.g. `api-`) and press **`F5` / `Ctrl+T`** to **`Discover`** running containers live.

</details>

---

## Background Daemon & 7-Day Encrypted Audit

Run ZeroLogStream 24/7 in the background with automatic **Zstd + ChaCha20-Poly1305** daily backup (`log_backup/`, auto-pruned after 7 days):

```bash
# Start detached background session (writes PID to ~/.local/state/zerologstream/daemon.pid)
zerologstream start --config ./zerologstream.toml

# Check status or attach live TUI anytime
zerologstream status
zerologstream --attach

# Stop cleanly (flushes pending logs to log_backup/ before exit)
zerologstream stop
```

### Forensically Inspect Encrypted Backups
```bash
# List available daily encrypted archives
zerologstream audit list

# Decrypt & search logs from a specific UTC day
zerologstream audit read --day 2026-12-22
zerologstream audit read --day 2026-12-22 --grep "DB_DANGEROUS_DDL"
```

---

## Metrics & Top Talkers (`[F4]`)

Press **`F4`** inside the TUI to open the real-time observability view:
- **Throughput Sparkline** (`lines/sec`) + **Latency Quantiles** (`p50`, `p95`, `p99` via `hdrhistogram`)
- **EWMA Anomaly Detector** (`z-score` burst status + today's error count)
- **Top Sources** (ranked by log volume & errors) & **Top Talkers** (most active IPs, `@process` names, DB users, and PLC/MQTT topics)

---

## Air-Gapped In-CLI Alerts & Keybindings

All alerts stay **100% local in your terminal and encrypted `log_backup/`** — zero data is ever transmitted to external notification providers.

| Key | Action |
| :--- | :--- |
| `c` | Open **Settings & Connector Manager** (`Enter` = Save, Hot-Reload & emit `[CONFIG_RELOAD]`) |
| `/` | Hybrid DSL filter (e.g. `level>=warn (prod-pg \| factory-mqtt) -health`) |
| `F1` / `F2` / `F3` / `F4` | Switch between **Live Stream**, **Deduplicated Errors (`e`)**, **Playbooks**, and **Metrics & Top Talkers** |
| `Tab` / `Space` | Focus Sidebar / Toggle source visibility or Pause/Follow stream |
| `d` | Toggle **Today-only** vs **All** buffered logs |
| `x` | Export filtered incident snapshot & diagnostics to Markdown (`.md`) |
| `Enter` | Open **JSON & Diagnostics Inspector** for the selected log line |
| `q` | Quit |

---

## Security & Architecture Docs
- [BLUEPRINT.md](BLUEPRINT.md) — Canonical architecture, data models, and Decision & Revision Log
- [SECURITY.md](SECURITY.md) — Zero-leak threat model, `#![forbid(unsafe_code)]` policy, and reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development & PR guidelines
