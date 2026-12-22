# ZeroLogStream — Architectural Blueprint

> **Program Name:** `zerologstream` (`zerologstream.exe` di Windows, `zerologstream` di Linux/macOS)  
> **Signature / Author:** `VALDOOS` (tampil halus di `--version`, header `init`, dan status bar TUI)  
> **Bahasa:** Rust (Edition 2024)  
> **Lisensi:** Dual-licensed MIT OR Apache-2.0  
> **Target Performa:** Menelan **500.000–1.000.000 baris log/detik** (7x+ lebih cepat dari tool konvensional) dengan RAM terikat (< 150 MB default), parallel query < 10 ms, dan UI 30 FPS tanpa freeze.

---

## 1. Visi & Prinsip Desain

Saat melakukan debugging microservices, Docker container, atau ribuan sensor IoT/enterprise, `tail -f` dan `docker logs -f` terlalu mentah, terpisah-pisah antar terminal, dan membanjiri layar dengan error duplikat. `zerologstream` dirancang sebagai **Real-Time Edge & Operations Triage Console** — bukan pengganti *long-term storage* (ClickHouse/TimescaleDB/ELK), melainkan jendela terminal super cepat untuk memantau stream masif, mendeteksi anomali, dan meneruskan insiden ke ekosistem perusahaan.

**Keunggulan vs Tool Populer di GitHub (`lnav`, `tailspin`, `hl`, `stern`, `lazydocker`):**
| Fitur / Aspek | `tail -f` / `tailspin` | `lnav` | `stern` / `lazydocker` | **`zerologstream` (VALDOOS)** |
| :--- | :--- | :--- | :--- | :--- |
| **Throughput & Query** | Cepat, tanpa query terstruktur | C++, lambat di stream masif | Fokus K8s/Docker saja | **SIMD (`500k–1M/s`) + Parallel `<10ms`** |
| **Sumber Data** | File / Stdin saja | File lokal | K8s / Docker saja | **File, Docker, K8s, SQL/NoSQL, MQTT, PLC** |
| **Analisa Error & Trace** | Tidak ada | SQL query manual | Tidak ada | **Auto Error Grouping (`e`) + Trace Follow (`t`)** |
| **Metrik & Anomali** | Tidak ada | Tidak ada | CPU/RAM dasar | **HDRHistogram p95 + EWMA Anomaly Burst** |
| **Keamanan & Audit** | Tidak ada | Tidak ada | Tidak ada | **PII Redaction + 7-Day Zstd + ChaCha20** |
| **Self-Healing 24/7** | Tidak ada | Tidak ada | Tidak ada | **Daemon + Deterministic Playbooks** |

**Prinsip Desain Utama:**
1. **Zero-Freeze UI:** UI thread (`ratatui`) tidak pernah melakukan I/O disk/network, kompilasi regex, atau full-scan array. UI hanya membaca *immutable snapshot* / *viewport slice* pada *fixed tick* 30 FPS.
2. **Dual-Mode Single Binary:** Satu binary yang sama bisa berjalan sebagai **TUI Interaktif** (`zerologstream`), **Daemon 24/7** (`zerologstream --daemon`) untuk analisa & *self-healing* mandiri, atau **Attach TUI** (`zerologstream --attach`) untuk memantau daemon yang sedang berjalan lewat IPC lokal.
3. **Bounded Memory:** RAM dijaga ketat menggunakan *Bounded Ring Buffer* dengan batas baris dan batas byte (mis. max 200.000 baris atau 128 MB), ditambah opsi *spill* ke temporary file berbasis `memmap2` untuk scrollback panjang.
4. **Lazy Full-Parse & SIMD Fast-Path:** Saat ingest, hanya metadata ringan (timestamp, log level, source ID, `trace_id` hash, format hint) yang diekstrak menggunakan pemindaian byte SIMD (`memchr`). Parsing JSON penuh (`sonic-rs`) dan *syntax highlighting* hanya dilakukan secara *lazy* untuk baris yang terlihat di layar atau sedang diinspeksi.
5. **Zero-Confusion Single Command (`zerologstream`):** Cukup ketik `zerologstream` tanpa argumen — otomatis memuat `zerologstream.toml` (lokal atau `~/.config/zerologstream/config.toml`), atau menampilkan **Smart Auto-Launcher 1-Klik** (`[1] Network & Security`, `[2] Docker`, `[3] Enterprise Wizard`).

---

## 2. Arsitektur Sistem & Aliran Data

```mermaid
flowchart LR
    subgraph Sources["Ingestion Sources (Tokio Tasks)"]
        F["File / Glob & Stdin"]
        D["Docker / K8s"]
        M["MQTT (Sensors)"]
        SQL["SQL Server (tiberius)"]
        NET["HTTP / Syslog / Kafka"]
    end

    subgraph Pipeline["Ingest & RingBuffer"]
        B["Batcher (16ms / 1k lines)"]
        LP["Fast-Path Parser + Smart Error\n(Level, TS, Trace, Fingerprint)"]
        RB["Bounded RingBuffer\n+ Optional Mmap Spill"]
    end

    subgraph Workers["Background Workers & Autonomous Engine"]
        QW["Async Query Worker\n(Regex + Field DSL)"]
        ME["Metrics & Anomaly Engine\n(HDRHistogram + EWMA)"]
        PE["Playbook & Self-Healing Engine\n(100% Deterministic + Guardrails)"]
        SK["Outputs & Audit Sinks\n(SQL Server Audit, MQTT Cmd, Webhook, /metrics)"]
    end

    subgraph UI["TUI Thread (30 FPS Fixed Tick / --attach IPC)"]
        TUI["Ratatui Renderer\n(Metrics, Sidebar, Stream, Error Groups, JSON)"]
    end

    F & D & M & SQL & NET --> B --> LP --> RB
    RB -->|New Batch Event| QW
    RB -->|Extracted Values| ME
    RB & ME -->|Trigger & Correlate| PE
    PE -->|Write Incident & Execute Fix| SK
    ME -->|Anomaly Alert| SK
    RB -->|Viewport Slice| TUI
    QW -->|Matched Indices| TUI
    ME -->|Metrics Snapshot| TUI
```

### Mekanisme Anti-Freeze, Backpressure & IPC (`--attach`)
- **Batching:** Producer tidak mengirim 1 event per baris ke UI/Store. Baris dikumpulkan dalam `Vec<RawLogLine>` di channel (`crossbeam-channel` atau `tokio::sync::mpsc` bounded) dengan flush setiap **16 ms** atau **1.000 baris**.
- **Single-Writer / Shared Store:** Store utama memegang *ring buffer* dengan `parking_lot::RwLock` (lock hanya dipegang dalam hitungan mikrodetik saat append batch atau copy slice viewport) atau pola *actor*.
- **Viewport-Only Rendering:** `ratatui` hanya me-render `N` baris yang muat di tinggi terminal (mis. 40–60 baris), bukan seluruh isi buffer.
- **IPC `--attach` Isolation:** Mode `--daemon` mengirim snapshot metrik & batch viewport ke client `--attach` menggunakan framing biner `postcard` di atas `interprocess` (Unix Domain Socket di Unix, Named Pipe di Windows) dengan **bounded per-client channel (drop-oldest)**. Jika terminal `--attach` lambat/macet, frame lama di-drop sehingga daemon 24/7 tidak pernah terblokir.

---

## 3. Struktur Cargo Workspace

Memecah proyek menjadi workspace modular memudahkan testing, kompilasi paralel, dan kontribusi open-source:

```text
zerologstream/
├── Cargo.toml                  # Workspace manifest & shared dependencies
├── crates/
│   ├── zerologstream-core/     # LogEntry, RingBuffer, ZstdAuditArchive, Config, Error types
│   ├── zerologstream-ingest/   # Trait LogSource + File, Stdin, Docker, MQTT, SQL Server, dll.
│   ├── zerologstream-query/    # Hybrid DSL parser, Regex & field predicate evaluator
│   ├── zerologstream-metrics/  # Sliding-window HDRHistogram, EWMA anomaly, auto-extractors
│   ├── zerologstream-remediate/# Deterministic Playbook Engine, Correlator & Guardrails
│   ├── zerologstream-tui/      # Ratatui state, 4-pane layout, lazy JSON highlighter, keymaps
│   └── zerologstream-cli/      # Binary entrypoint (TUI, --daemon, --attach, init, doctor, service)
├── benches/                    # Criterion benchmarks (ingest throughput, regex filter, parse)
├── examples/                   # Sample zerologstream.toml & synthetic log generator
└── BLUEPRINT.md
```

### Pilihan Crate Utama
| Domain | Crate Rekomendasi | Alasan |
| :--- | :--- | :--- |
| **Async Runtime** | `tokio` | Ekosistem standar untuk Docker socket (`bollard`), file I/O, dan future v2 (MQTT/TCP). |
| **TUI & Terminal** | `ratatui`, `crossterm` | Standar industri TUI Rust, performa tinggi, backend lintas platform. |
| **Buffer & Memory** | `bytes`, `compact_str`, `memmap2`, `zstd` | Zero-copy slicing (`bytes`), inline short strings (`compact_str`), serta *zero-disk default* + opsi spill terkompresi `zstd` (hemat 5–10x). |
| **Concurrency** | `crossbeam-channel`, `parking_lot` | Channel MPSC cepat untuk batching dan `RwLock` ringan tanpa poisoning overhead. |
| **File, Docker & DB** | `notify`, `glob`, `bollard`, `tiberius`, `rumqttc` | File watcher, Docker Engine API, pure-Rust async SQL Server driver (`tiberius`), dan MQTT client (`rumqttc`). |
| **Parsing & Query** | `sonic-rs`, `serde_json`, `regex`, `aho-corasick`, `memchr`, `rayon` | SIMD JSON parser (`sonic-rs`) untuk throughput ekstrem, pre-filter SIMD (`memchr` + `aho-corasick`), dan parallel chunked search (`rayon`). |
| **Metrics** | `hdrhistogram` | Akurasi tinggi untuk p50/p95/p99 latensi dengan jejak memori konstan. |
| **CLI & Config** | `clap` (derive), `serde`, `toml` | Ergonomis untuk zero-config CLI sekaligus mendukung file konfigurasi. |
| **State & IPC** | `redb`, `postcard`, `interprocess` | Embedded ACID KV store (`redb`) untuk checkpoint/cooldown daemon, framing biner cepat (`postcard`), dan IPC lintas platform (`interprocess`). |
| **Security** | `chacha20poly1305`, `zeroize`, `rustls` | Enkripsi ephemeral spill file, pembersihan secret di RAM, dan TLS 1.3/mTLS murni Rust. |

---

## 4. Model Data & Manajemen Memori (`zerologstream-core`)

### Struktur `LogEntry` Ringan
Agar 200.000 baris log tidak memakan ratusan MB hanya untuk pointer dan metadata:

```rust
pub struct LogEntry {
    pub id: u64,                     // Monotonic sequence ID
    pub ingest_ts_ns: i64,           // UTC epoch nanos saat diterima (urutan fisik RingBuffer O(1))
    pub event_ts_ns: i64,            // UTC epoch nanos dari log/sensor (untuk tampilan & query rentang waktu)
    pub source_id: u16,              // Index ke tabel SourceMetadata
    pub level: LogLevel,             // Enum u8: Trace, Debug, Info, Warn, Error, Fatal, Unknown
    pub format: LogFormat,           // Enum u8: Json, Logfmt, Plain
    pub error_kind: ErrorKind,       // Enum u8: None, NetworkTimeout, SensorPayload, Client4xx, Crash5xx, Custom
    pub error_fingerprint: u64,      // 64-bit hash pola error (0 jika bukan error) untuk deduplikasi ribuan sensor
    pub trace_hash: u64,             // FNV/XXH3 hash dari trace_id/request_id (0 jika tidak ada)
    pub raw: Bytes,                  // Raw line bytes (termasuk folded multi-line stacktrace)
    pub msg_range: Option<(u32, u32)>, // Byte range pesan utama untuk preview cepat
}
```

### Strategi Ring Buffer + Zero-Disk Default & 7-Day Zstd Audit Archive
1. **Tier 1 — Zero-Disk Default (100% RAM):** Secara default, mode TUI normal **tidak menulis 1 byte pun ke disk**. `VecDeque<LogEntry>` dibatasi kapasitas ganda: `max_lines` (default: `200_000`) dan `max_bytes` (default: `128 MiB`). Urutan fisik selalu append-only berdasarkan `ingest_ts_ns` agar aman terhadap *clock skew* & log *out-of-order* dari banyak sensor.
2. **Tier 2 — 7-Day High-Compression Audit Archive (`--daemon` / `--audit`):**
   - Pada mode `--daemon` (atau `--audit` di TUI), log harian yang ter-evict atau melewati batas hari dikompresi per blok menggunakan **`zstd` level tinggi (level 9–19)** — menghemat ruang disk hingga **10–20x** — lalu dienkripsi ChaCha20-Poly1305.
   - **Retensi 7 Hari (`retention_days = 7`):** Log hari kemarin **tidak dihapus selama 7 hari** untuk kebutuhan audit jika terjadi kesalahan, dan otomatis di-prune pada hari ke-8 (atau jika menyentuh batas kuota `max_disk_mb`).

---

## 5. Ingestion Engine (`zerologstream-ingest`)

Semua sumber log mengimplementasikan satu trait seragam agar mudah diperluas di v2:

```rust
#[async_trait]
pub trait LogSource: Send + Sync {
    fn id(&self) -> SourceId;
    fn name(&self) -> &str;
    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()>;
}
```

### Implementasi v1 (Cross-Platform Linux/macOS/Windows)
1. **Local File & Glob Tailer:**
   - Mendukung path tunggal atau glob (`/var/log/services/*.log`).
   - Melacak **file identity** (`inode` di Unix, `file_index` di Windows via abstraksi `#[cfg(unix)]`/`#[cfg(windows)]` tipis) + file size untuk mendeteksi *log rotation* (`copytruncate` maupun `rename`) secara akurat tanpa kehilangan baris.
   - **Smart Day-Rollover:** Re-scan glob berkala otomatis mendeteksi file tanggal baru (mis. `app-2026-12-23.log`), beralih mengikuti file hari baru, dan menutup *file descriptor* file kemarin agar tidak terjadi kebocoran handle.
   - Menggunakan `notify` untuk event-driven wake-up, dengan fallback polling ringan (100ms) untuk filesystem yang tidak mendukung inotify (mis. NFS/Docker bind mount tertentu).
2. **Stdin / Pipe Source:**
   - Membaca `tokio::io::stdin()` dengan `BufReader` berkapasitas 64 KB.
   - Tetap menjaga agar TUI mengambil input keyboard langsung dari TTY (`/dev/tty` di Unix, `CONIN$` / `crossterm` console handle di Windows) — pola wajib untuk aplikasi TUI yang menerima pipe!
3. **Docker Socket Source (`bollard`) & Docker Manager:**
   - Auto-discover container yang sedang berjalan (`--docker`, `--docker-filter`, atau sub-menu **Docker Manager** di `[c] Settings` dengan live *Discover/Test Containers*).
   - Menangani demultiplexing stream `stdout`/`stderr` Docker secara otomatis dan melabeli setiap baris dengan nama container.

### Katalog Konektor Lengkap (Modular Feature Flags)
Agar binary tetap ringan, cepat dikompilasi, dan tidak memakan RAM saat konektor tidak dipakai, semua konektor tambahan diaktifkan via Cargo *feature flags* (build rilis `full` menyertakan seluruh konektor):
- **OS, Files & Containers:** Local Files/Glob, Stdin/Pipe, Systemd `journald` (Linux), Windows Event Log (Windows), Docker Socket (`bollard`), Kubernetes Pods (`kube-rs`).
- **Databases (Multi-Provider Pure-Rust Audit Suite & Sink):**
  - **Provider Native (Pure-Rust, 0 driver eksternal):** PostgreSQL (`tokio-postgres`), MySQL/MariaDB (`mysql_async`), SQL Server (`tiberius`), & SQLite (`rusqlite` bundled).
  - **Full Security + Health + Custom Table Audit (Read-Only):** Memantau login gagal/brute-force, aktivitas DDL/DCL berbahaya (`DROP`, `TRUNCATE`, `ALTER USER`, `GRANT`), sesi aktif & deadlock/blocking, query lambat, serta polling tabel error opsional — seluruh payload melewati `redact_secrets` agar PII/password tidak pernah bocor.
  - **DBeaver-Style Multi-Connection Sub-Menu (`[c] Settings`):** Mendukung banyak koneksi DB sekaligus dengan form `Provider`, `Host`, `Port`, `Database`, `Username`, `Password` (masked `****`), `SSL Mode`, & live `Test Connection`. Konfigurasi disimpan ke `zerologstream.toml` dengan referensi `env:ZLS_DB_<NAME>_PASS` dan secret otomatis ditulis ke `.env` lokal (`chmod 600`, masuk `.gitignore`).
- **IoT & Industrial / PLC (Enterprise MQTT + Sensor/PLC Audit):**
  - **Koneksi Broker Enterprise (`rumqttc`):** Mendukung multi-broker, autentikasi Username/Password (`.env` `0600`), TLS (`8883`) / TCP (`1883`), QoS `0`/`1`/`2`, dan sub-menu **MQTT Manager** di `[c] Settings` dengan live `Test Connection`.
  - **Full PLC & Sensor Audit:** Memperkaya setiap pesan dengan `topic` + payload terstruktur (`[MQTT_SENSOR]`), mendeteksi *fault*/`E-Stop`/`NaN`/`CRC` (`[PLC_SENSOR_FAULT]`), menjaga ambang batas numerik `min`/`max` (`[PLC_THRESHOLD_ALERT]`), dan **Watchdog Offline** jika PLC/sensor berhenti mengirim data lebih dari `offline_sec` detik (`[PLC_HEARTBEAT_LOST]`) — seluruh log teraudit tersimpan 7 hari di `log_backup/`.
  - **Ekstensi Industri:** Modbus-TCP (`tokio-modbus`) & OPC-UA (register/tag mesin & PLC pabrik).
- **Message Bus & Network:** Kafka/Redpanda (`rskafka`), NATS (`async-nats`), RabbitMQ (`lapin`), gRPC/OTLP, TCP/UDP Syslog, & HTTP Webhook receiver.
- **Dual-Layer Network & MikroTik Engine:**
  - *Audit Jaringan Pribadi (Lokal):* Membaca `/proc/net/dev` (RX/TX Mbps real-time), koneksi per-aplikasi aktif (`ss` `@firefox-esr`, `@chrome`, `src_ip -> dst_ip:port`), `journald` (NetworkManager/SSH), serta opsional `--pcap` (Zeek-style TLS SNI & cleartext L7).
  - *Audit MikroTik Perusahaan (`type = "mikrotik"`):* Terhubung via **RouterOS REST API v7** (`https://<router>/rest/...`, mendukung `tls_insecure` untuk sertifikat *self-signed* + kredensial `.env`) & **Remote Syslog UDP `5514`**, memantau **CPU/RAM router (`/rest/system/resource`)**, **Interface RX/TX (`/rest/interface`)**, **Simple Queues per-user (`/rest/queue/simple`)**, dan **DHCP Leases (`/rest/ip/dhcp-server/lease`)**, lengkap dengan **MikroTik Manager** di `[c] Settings` (multi-router + live `Test Connection`) & **Guided CLI Setup (`zerologstream setup mikrotik`)**.
- **Universal External Connector (`type = "exec"`):** *Escape hatch* untuk alat/PLC lawas atau API internal apa pun — jalankan script/binary eksternal yang mencetak JSON lines ke `stdout`.

### Outputs & Sinks (Integrasi Eksternal)
- **SQL Server Audit Table (`tiberius`):** Menyimpan histori insiden & status perbaikan mandiri.
- **100% Air-Gapped In-CLI / TUI Alerts (Zero External Webhook):** Seluruh alert (`[F2] Errors`, `[F3] Playbooks`, `[CONFIG_RELOAD]`, `[DB_DANGEROUS_DDL]`, `[PLC_SENSOR_FAULT]`, `[SEC_VULN]`) ditampilkan dan disimpan **eksklusif di dalam CLI/TUI & `log_backup/` lokal** — **tidak pernah** dikirim ke provider eksternal (Slack/Discord/Telegram) demi keamanan data perusahaan.
- **Prometheus `/metrics` Endpoint:** Opsional `--metrics-port 9090` untuk mengekspos throughput, *error rate* per `ErrorKind`, dan kuantil latensi ke Grafana/Prometheus perusahaan.
- **Incident Snapshot Export:** Ekspor hasil filter + ringkasan metrik ke file JSONL atau Markdown untuk lampiran tiket/post-mortem.

---

## 6. Pipeline Parsing, Smart Error Engine & Lazy Highlighting

Saat puluhan ribu baris masuk per detik, menjalankan `serde_json::from_slice` menjadi `serde_json::Value` pada *setiap* baris akan menciptakan jutaan alokasi heap kecil.

### Two-Phase Lazy Parsing
1. **Phase 1 (Ingest - Fast Path):**
   - Cek byte pertama (setelah trim whitespace): jika `{` → tandai `LogFormat::Json`; jika mengandung `key=value` → `LogFormat::Logfmt`; selainnya `Plain`.
   - **Multi-Line Stacktrace Folding:** Baris lanjutan yang diawali indentasi/tab atau pola stacktrace (`at ...`, `Caused by:`, `Traceback`) otomatis digabung ke `LogEntry` induknya agar 1 crash tidak pecah menjadi puluhan baris terpisah.
   - Ekstrak **Level** dan **Timestamp** menggunakan pemindaian byte SIMD (`memchr`) tanpa alokasi `Value` penuh.
2. **Phase 2 (Viewport & Inspector - Lazy Path):**
   - Hanya untuk baris yang sedang tampil di layar TUI (atau saat user membuka JSON Inspector Drawer): parse baris tersebut dengan `sonic-rs` / `serde_json` dan konversi menjadi `Vec<ratatui::text::Span>` berwarna (key: cyan, string: green, number: yellow, bool/null: magenta, error: bold red).
   - Hasil render `Span` untuk baris yang terlihat di-cache dalam LRU kecil (mis. 512 baris terakhir) agar scrolling naik-turun terasa instan.

### Smart Error Engine (Klasifikasi & Fingerprinting)
Agar tidak tertipu oleh log yang tidak menulis `"level": "ERROR"` atau kebanjiran ribuan error identik dari banyak sensor:
1. **Error Classification (`ErrorKind`):** Mengklasifikasikan error berdasarkan kombinasi `level`, `status_code`, dan pola pesan:
   - `Crash5xx`: `panic!`, `SIGSEGV`, `OOM`, `exception`, HTTP `500`/`502`/`503`.
   - `NetworkTimeout`: `ETIMEDOUT`, `connection refused`, `broken pipe`, `504`.
   - `SensorPayload`: `CRC mismatch`, `NaN`, `out of range`, `schema invalid`, `sensor offline`.
   - `Client4xx`: `401`/`403`/`404`/`429` (dipisahkan agar tidak mencemari metrik crash server).
   - `SecurityVuln`: Brute-force SSH/Winbox/RDP (`22`/`8291`/`3389`), port scan, protokol cleartext rentan (`Telnet:23`/`FTP:21`/`HTTP:80`), rogue device/MAC baru, atau lonjakan outbound mencurigakan.
   - `Custom`: Aturan regex/key tambahan dari `zerologstream.toml`.
2. **Error Fingerprinting & Deduplication:** Menormalisasi token dinamis (angka, UUID, IP, timestamp) secara *zero-alloc* menjadi pola kanonik lalu menghitung 64-bit `error_fingerprint`. Ribuan error identik dari 500 sensor otomatis dikelompokkan menjadi **1 grup error + total counter + jumlah sensor terdampak**.

---

## 7. Async Query & Filter Engine (`zerologstream-query`)

User membutuhkan filter yang cepat namun ekspresif untuk debugging microservice.

### Hybrid Query DSL
Mendukung kombinasi teks bebas/regex dan predikat terstruktur:
- **Teks / Regex bebas:** `timeout` atau `/err.*connection refused/i`
- **Field Predicates:** `level:error`, `level>=warn`, `source:auth-api`, `status>=500`, `latency>200ms`
- **Operator Logika:** `AND` (spasi implisit), `OR`, `NOT` / `-` (contoh: `source:api -healthcheck level>=warn`)

### Eksekusi Asinkron & Parallel Tanpa Freeze
1. **Debouncing:** Saat user mengetik di search bar (`/`), query worker menunggu 50–80 ms setelah keystroke terakhir sebelum memulai *full scan* atas buffer saat ini.
2. **SIMD Pre-filtering:** Jika query mengandung literal teks, gunakan `memchr::memmem` / `aho-corasick` pada raw bytes sebelum mengevaluasi regex atau parsing field JSON.
3. **Parallel Chunked Search (`rayon`):** Saat melakukan *full scan* atas 200.000+ baris di RingBuffer, buffer dibagi menjadi chunk (mis. 8.192 baris/chunk) dan dievaluasi secara paralel lintas core CPU untuk mencapai latensi < 10 ms.
4. **Incremental Tail Matching:** Setelah hasil filter awal selesai (`Vec<u64>` berisi matching `LogEntry::id`), setiap batch log baru yang masuk langsung diuji terhadap query aktif secara inkremental sehingga mode *Follow* (`tail`) tetap terfilter secara real-time.

### Live Trace Correlation (Killer Feature #1)
- Saat ingest (fast-path), engine otomatis mendeteksi key umum (`trace_id`, `traceId`, `request_id`, `req_id`, `correlation_id`) dan menyimpan hash 64-bit (`trace_hash`) di `LogEntry` serta indeks ringan per `trace_hash`.
- User cukup menekan tombol **`t`** pada baris log mana saja untuk langsung mengisolasi dan mengikuti seluruh alur eksekusi *request* tersebut lintas microservice/container secara kronologis.

---

## 8. Real-Time Metrics & Aggregation Engine (`zerologstream-metrics`)

Memberikan visibilitas kesehatan sistem langsung di atas stream log tanpa perlu membuka Grafana/Prometheus.

### Komponen Metrik
1. **Sliding Window (1m & 5m) + Daily Reset:** Menggunakan *ring of time-buckets* (60 bucket @ 1 detik untuk window 1m, 60 bucket @ 5 detik untuk window 5m) yang tetap mulus melewati tengah malam, sementara *daily counters* (total error/insiden hari ini) otomatis di-reset pada pukul `00:00`.
2. **Throughput & Error Rate:**
   - Total lines/sec (ditampilkan sebagai Sparkline).
   - Error count & Error percentage (`(Error + Fatal) / Total`).
3. **Latency Percentiles (`hdrhistogram`):**
   - Menghitung `p50`, `p95`, `p99` secara real-time.
   - **Auto-detect Extractors:** Secara default mencari key JSON/logfmt umum (`latency_ms`, `duration_ms`, `duration`, `elapsed`, `rt`) serta status HTTP (`status`, `status_code`).
   - **Custom Extractors:** User dapat mendefinisikan regex atau JSON key kustom di `zerologstream.toml` (mis. untuk mengonversi detik ke milidetik).
4. **Anomaly Burst Detection (Killer Feature #2):**
   - Menghitung *Exponentially Weighted Moving Average* (EWMA) dan Z-score secara kontinu pada *error rate* dan *p95 latency*.
   - Jika terjadi lonjakan signifikan (mis. `Z > 2.5`), Top Metrics Bar otomatis menampilkan indikator **`[ANOMALY: Err Spike]`** dan menandai timestamp burst tersebut agar developer langsung tahu kapan insiden dimulai.

### Deterministic Root-Cause & Self-Healing Engine (`zerologstream-remediate`)
Dirancang **100% deterministik (berbasis TOML Playbook, tanpa AI/LLM)** agar perilaku sistem dapat diprediksi, berlatensi sub-milidetik, dan aman untuk operasional perusahaan:
1. **Cross-Source Correlator ("Kenapa Error?"):** Saat kondisi pemicu terpenuhi (mis. `temp > 85°C`), engine memeriksa *sliding window* 60 detik terakhir untuk `source_id` / `sensor_id` yang sama guna mencari korelasi (mis. `"fan_rpm == 0"` atau `"mqtt_reconnect > 3"`) dan menghasilkan diagnosa terstruktur.
2. **Autonomous Remediation Actions:**
   - **MQTT Command:** Publish payload perintah perbaikan (mis. `sensors/{id}/cmd` -> `{"action":"recalibrate"}` atau `{"fan":"max"}`).
   - **Container / Service Action:** Restart container Docker spesifik via `bollard` atau panggil Webhook/script terparameterisasi.
   - **Write Incident & Audit:** Mencatat insiden, diagnosa, dan status aksi ke tabel audit **SQL Server** (`tiberius`) serta JSONL lokal.
3. **Production Guardrails & State Persistence (`redb`):**
   - **Cooldown & Circuit Breaker:** Mencegah aksi berulang pada sensor/service yang sama dan menghentikan auto-fix jika gagal > N kali berturut-turut.
   - **Persistent Daemon State (`redb`):** Checkpoint polling SQL Server (`last_ts`), status *cooldown*, dan status *circuit breaker* disimpan ke embedded ACID KV store lokal (`state.redb`, permission `0600`) dengan flush periodik & *graceful shutdown* agar aman saat daemon restart.
   - **Dry-Run Mode (`--dry-run`):** Simulasi penuh diagnosa dan rencana aksi tanpa mengeksekusi perubahan nyata.

---

## 9. Desain TUI & UX (`zerologstream-tui`)

Menggunakan pola **Cockpit Multi-Koneksi (4-Pane Layout)** yang dirender pada **30 FPS fixed tick** (`33.3 ms`):

```text
+---------------------------------------------------------------------------------+
| [ZeroLogStream • VALDOOS] [F1] Stream | [F2] Errors(3) | [F3] Playbooks         |
| Net: ↓42.5Mbps ↑8.1Mbps | Dev: 14 | p95:12ms | Loss:0.0% | Err:0.2% [FOLLOW]  |
+---------------------+-----------------------------------------------------------+
| CONNECTIONS [s]     | [Scope: Today] Filter: level>=warn               (1,240)  |
| ▼ NETWORK / MIKROTIK| ────────────── 2026-12-23 (Today) ──────────────          |
|   ● wifi-wlo1   42M | 00:00:01 INFO  [wifi-wlo1] ↓42M ↑8M 12ms gw=ok (18 conn)  |
|   ▲ mikrotik-hq 120 | 00:00:02 WARN  [mikrotik]  user=budi ↑95M queue-limit     |
| ▼ DATABASES         | 00:00:03 ERROR [mssql-erp] Deadlock 1205 on dbo.Orders    |
|   ✖ mssql-erp   12/s|                                                           |
+---------------------+-----------------------------------------------------------+
| INSPECTOR & DIAGNOSTICS [Enter]                                                 |
| {"sensor_id":"temp-04","temp":86.4,"fan_rpm":0}                                 |
| Hint: Korelasi fan_rpm==0 (12s lalu). Playbook: throttle_and_cool [OK]          |
+---------------------------------------------------------------------------------+
| [/] Filter [d] Today/All [t] Trace [e] Errors [Space] Multi-Select/Pause [q]Quit|
+---------------------------------------------------------------------------------+
```

- **Smart Compact Columns:** Di stream utama, baris JSON/log diringkas otomatis menjadi kolom padat `[TS] [LVL] [SRC] [Badges: ↓RX ↑TX | Latensi | src_ip -> dst_ip:port | User] Pesan Inti` agar sangat mudah dibaca sekilas; payload JSON lengkap tetap tersedia di panel Inspector (`Enter`).
- **2-Line Grouped Connection Sidebar (34 cols, anti-terpotong):** Mengelompokkan koneksi di bawah header kategori (`▼ NETWORK`, `▼ MIKROTIK`, `▼ DATABASES`, `▼ FILES`) dengan 2 baris per koneksi (Baris 1: `[x] ● nama-koneksi`, Baris 2: `    1.2k lines | 0 err | OK`) sehingga nama & metrik tidak pernah terpotong membingungkan.
- **Color-Coded Source Badges & Day Separator:** Setiap koneksi mendapat warna badge konsisten di stream, dan pergantian hari ditandai banner pemisah visual (`── YYYY-MM-DD ──`).

### Keybindings Utama (Vim-Friendly)
| Tombol | Aksi |
| :--- | :--- |
| `F1` / `F2` / `F3` | Pindah tampilan utama: **Live Stream** / **Error Groups** / **Playbooks & Audit** |
| `j` / `k` atau `↑` / `↓` | Navigasi baris log (otomatis pause follow saat scroll ke atas) |
| `g` / `G` | Lompat ke baris paling awal / paling akhir (dan aktifkan Follow) |
| `Space` atau `f` | Toggle Pause / Follow tail (atau toggle koneksi saat fokus di Sidebar) |
| `d` | Toggle rentang waktu cepat: **`Today` (hari ini saja)** vs **`All` (semua di buffer)** |
| `/` | Fokus ke Filter / Query bar |
| `Esc` | Bersihkan fokus input / tutup Inspector Drawer |
| `Enter` | Buka / tutup JSON & Diagnostics Inspector Drawer untuk baris terpilih |
| `t` | **Trace Follow:** Isolasi & filter seluruh log dengan `trace_id`/`request_id` yang sama lintas service |
| `e` | **Error Groups:** Shortcut langsung ke tampilan grup `error_fingerprint` & `ErrorKind` |
| `s` | Toggle / Fokus Left Sidebar (Connections & Quick Level Filters) |
| `1`–`5` | Quick filter minimum level (`Trace`, `Debug`, `Info`, `Warn`, `Error`) |
| `y` | Copy raw log line atau formatted JSON ke clipboard |
| `c` | **Settings:** Buka panel Settings & Connector Manager untuk toggle/simpan konektor & backup `log_backup/` |
| `x` | **Export Incident Report:** Simpan ringkasan insiden, metrik `p95`, & error groups ke file `.md` |
| `q` | Keluar aplikasi dengan membersihkan terminal state secara aman |

---

## 10. CLI, Konfigurasi & Penginstalan Anti-Error (`zerologstream-cli`)

### Penginstalan Self-Contained & Pre-Flight Tools
Dirancang agar langsung berjalan mulus di PC maupun server tanpa error dependensi atau permission:
- **Static Zero-Dependency Binaries:**
  - **Windows (`.exe`):** Di-build dengan *static CRT* (`+crt-static`) sehingga **tidak membutuhkan** `VCRUNTIME140.dll` atau runtime tambahan.
  - **Linux:** Di-build statis (`x86_64-unknown-linux-musl` / `aarch64`) sehingga bebas dari masalah versi `glibc` antar distro.
  - **macOS:** Universal binary (`arm64` + `x86_64`) via Homebrew atau release archive.
- **One-Line Installers & Package Managers:** Tersedia script `curl | sh` (Linux/macOS), PowerShell `irm | iex` (Windows), Winget/Scoop, Homebrew, dan Docker image resmi.
- **Built-in Diagnostics (`zerologstream doctor`):** Memeriksa izin file/socket, ketersediaan port, sertifikat TLS, dan konektivitas ke DB/MQTT sebelum dijalankan.
- **Auto Service Installer (`zerologstream service install`):** Otomatis mendaftarkan `--daemon` sebagai `systemd` unit (Linux) atau Windows Service (Windows Server) dengan permission `0600` yang aman.

### Interactive TUI Setup Wizard (`zerologstream init`)
1. Jalankan `zerologstream init` (atau `zerologstream init --preset iot-factory` / `--preset microservices`).
2. Muncul tampilan checklist interaktif di terminal berdasarkan kategori: **Files & Containers**, **Databases**, **IoT & PLC**, **Network/Bus**, dan **Alerts/Sinks**.
3. Pengguna mengisi host/port/topic, menekan tombol **`[Test Connection]`** untuk verifikasi langsung, lalu wizard otomatis menghasilkan `zerologstream.toml` + `.env.example`.

### Zero-Config & CLI Usage
```bash
# Cek kesiapan sistem & koneksi sebelum jalan
zerologstream doctor

# Setup interaktif (buat zerologstream.toml & .env.example otomatis)
zerologstream init

# Tail multiple files & glob (tanpa config)
zerologstream /var/log/api/*.log ./worker.log

# Pipe dari command lain
kubectl logs -f deploy/api | zerologstream

# Stream dari Docker containers yang sedang berjalan
zerologstream --docker --docker-filter "name=backend-"

# Jalankan sebagai Daemon 24/7 + Arsip Audit 7 Hari Terkompresi Zstd
zerologstream --daemon --config ./zerologstream.toml

# Install otomatis sebagai background service OS (systemd / Windows Service)
zerologstream service install --config ./zerologstream.toml

# Attach TUI ke daemon yang sedang berjalan via IPC lokal
zerologstream --attach
```

### Contoh `zerologstream.toml`
```toml
[buffer]
max_lines = 200_000
max_memory_mb = 128

[audit]
enabled = true                 # Otomatis aktif di --daemon, opsional --audit di TUI
compression = "zstd"           # Zstd level tinggi (10-20x hemat disk)
zstd_level = 12
retention_days = 7             # Simpan arsip audit 7 hari sebelum auto-prune
max_disk_mb = 512

[ui]
fps = 30
theme = "catppuccin-mocha"
show_sidebar = true

[[sources]]
type = "file"
name = "api-gateway"
paths = ["/var/log/api/*.log"]

[[sources]]
type = "mqtt"
broker = "mqtt://broker.company.local:1883"
topics = ["sensors/+/telemetry/#"]

[[sources]]
type = "sqlserver"
name = "erp-db"
connection_string = "env:ZEROLOGSTREAM_MSSQL_URL"
poll_interval_sec = 5
query = "SELECT TOP 100 ts, level, msg FROM dbo.AppErrors WHERE ts > @last_ts"

[sinks.sqlserver_audit]
connection_string = "env:ZEROLOGSTREAM_MSSQL_URL"
table = "dbo.IncidentAuditLog"

[[playbooks]]
name = "overheat-sensor-recovery"
match = "source:sensors/* temp>85"
correlate_window_sec = 60
diagnose = "if fan_rpm==0 then 'Fan Failure' else 'Ambient Overheat'"
cooldown_sec = 300
max_retries = 3
action = { type = "mqtt_publish", topic = "sensors/${sensor_id}/cmd", payload = '{"action":"throttle_and_cool"}' }

[metrics]
window_seconds = 300
latency_keys = ["latency_ms", "duration_ms", "elapsed"]
error_levels = ["ERROR", "FATAL"]
```

---

## 11. Security & Zero-Leak Architecture

Dirancang **100% Air-Gapped & Tanpa AI** (*zero external AI calls*) untuk menjamin log sensitif perusahaan tidak pernah bocor keluar server maupun ke pihak tidak berwenang:

1. **Ingest PII & Secret Redaction:**
   - Sebelum data masuk ke `RingBuffer`, TUI, atau ekspor snapshot, *fast-path redactor* (`aho-corasick` + regex) otomatis menyensor token (`Bearer ...`, JWT, API key), `password=...`, *connection string*, dan pola PII kustom menjadi `[REDACTED]`.
2. **Encrypted Ephemeral Spill & Memory Hygiene:**
   - Default adalah **Zero-Disk** (0 byte ditulis ke disk). Jika `--spill` aktif, blok log dikompresi dengan **`zstd`** lalu dienkripsi menggunakan kunci **ChaCha20-Poly1305** *ephemeral* di RAM (`zeroize` saat drop) dengan permission file **`0600`**, dibatasi kuota ketat (`max_disk_mb`), dan otomatis dihapus saat keluar atau pergantian hari.
3. **IPC (`--attach`) & Network Isolation:**
   - Mode `--attach` menggunakan `interprocess` (Unix Domain Socket `0600` + verifikasi **OS Peer UID** di Linux/macOS; Named Pipe + ACL di Windows) — hanya user OS yang sama (atau `root`/Administrator) yang bisa melihat stream daemon.
   - Semua koneksi eksternal (MQTT, SQL Server `tiberius`, Webhook) mewajibkan **TLS 1.3 / mTLS** (`rustls`), dan credential hanya dibaca dari `env:` / OS keyring (tidak pernah ditulis plaintext di `.toml` atau tercetak di log error).
4. **Anti-Injection Playbook Guardrails:**
   - Playbook *self-healing* **tidak pernah** memanggil `sh -c` dengan data log mentah. Variabel template seperti `${sensor_id}` divalidasi ketat (`^[a-zA-Z0-9._-]+$`) dan dikirim melalui API terstruktur (*parameterized query*, payload MQTT, atau array argumen langsung).
5. **Memory Safety & Supply-Chain Security:**
   - **`#![forbid(unsafe_code)]`** diterapkan pada crate `query`, `metrics`, `remediate`, dan `tui` untuk menjamin *memory safety* penuh (`zerologstream-core` memakai `#![deny(unsafe_code)]` dan hanya mengisolasi `memmap2` dengan komentar `// SAFETY:`).
   - **CI Supply-Chain Gates:** `cargo-audit` & `cargo-deny` berjalan di setiap PR untuk memblokir dependensi dengan CVE atau lisensi bermasalah.
   - **Verified Releases:** Setiap rilis binary menyertakan `SHA256SUMS`, SBOM (`cargo-cyclonedx`), dan *SLSA Provenance / Sigstore Cosign* agar pengguna yakin binary bebas manipulasi.

---

## 12. Roadmap Open-Source & Benchmarking

### Fase Implementasi (Benchmark-Driven Vertical Slice)
- **Phase 1 — Benchmark-Driven Core & Vertical Slice MVP:**
  - Scaffold Cargo Workspace (`core`, `ingest`, `query`, `metrics`, `tui`, `cli`).
  - Implementasi `LogEntry`, `BoundedRingBuffer`, dan fast-path SIMD parser (`memchr` + `sonic-rs`).
  - Bangun `benches/` dengan synthetic log generator (`criterion`) untuk memvalidasi target **500k–1M baris/detik**.
  - Vertical slice File & Stdin ingest (`/dev/tty` input handling) + TUI 30 FPS dasar dengan lazy JSON highlighting.
- **Phase 2 — Parallel Query, Trace Correlation & Docker:** Hybrid Query DSL, `rayon` parallel chunked search (< 10 ms), Live Trace Correlation (`t`), integrasi `bollard` Docker socket, Sidebar sources.
- **Phase 3 — Metrics, Anomaly Detection & Spill:** `hdrhistogram` sliding window, EWMA/Z-score anomaly burst detector, sparklines di top bar, JSON Inspector Drawer, opsional `memmap2` disk spill.
- **Phase 4 — Ekosistem v2:** MQTT broker (`rumqttc`), Kubernetes pods, TCP/UDP listener, custom themes, dan distribusi binary (`cargo-dist` / Homebrew / AUR).

### Rencana Benchmark, Fault-Injection & Open-Source Hygiene
1. **Benchmarks (`benches/`):**
   - **Ingest Throughput:** Menelan **500.000–1.000.000 baris JSON log/detik** ke `RingBuffer` tanpa drop atau spike RAM.
   - **Filter Latency:** Evaluasi parallel hybrid query pada 200.000 baris di bawah **10 ms**.
   - **Render Budget:** Satu frame `ratatui` 4-pane di bawah **4 ms** (jauh di bawah budget 33.3 ms untuk 30 FPS).
2. **Fault-Injection Testing:** Pengujian otomatis untuk byte non-UTF8 / korup, *MQTT reconnect storm*, *SQL Server timeout*, dan kondisi disk penuh saat `--spill`.
3. **Open-Source Hygiene & Hardened Cross-Platform CI:** Lengkapi repositori dengan `LICENSE` (MIT/Apache-2.0), `README.md` (dengan demo terminal), `CONTRIBUTING.md`, `SECURITY.md`, dan `.github/workflows/ci.yml` yang menjalankan:
   - Matrix build **Windows (`.exe` `+crt-static`)**, **Linux (`x86_64-unknown-linux-musl` static)**, dan **macOS (Universal)**.
   - `cargo test`, `cargo clippy -- -D warnings`, `cargo-audit`, & `cargo-deny` pada setiap PR, serta rilis otomatis dengan `SHA256SUMS` + SBOM + SLSA Provenance.

---

## 13. Konvensi Dokumentasi & Decision Log

- **Single Source of Truth:** `BLUEPRINT.md` adalah dokumen arsitektur utama. Jika suatu komponen berkembang terlalu detail, spesifikasinya dapat dipindah ke `docs/specs/<komponen>.md` dan bagian di `BLUEPRINT.md` diganti ringkasan + tautan (tanpa duplikasi).
- **Update In-Place:** Setiap perombakan dari `/grill-me` langsung memperbarui bagian terkait di dokumen ini dan mencatat 1 baris ringkas di tabel di bawah.

### Decision & Revision Log
| Tanggal | Area | Keputusan / Perubahan |
| :--- | :--- | :--- |
| 2026-12-22 | Core Architecture | Blueprint awal disepakati: Cargo workspace modular, v1 ingest (File/Stdin/Docker), Bounded RingBuffer + optional `memmap2` spill, lazy JSON parse, async hybrid query worker, `hdrhistogram` sliding-window metrics, 30 FPS 4-pane `ratatui` TUI. |
| 2026-12-22 | Docs & Workflow | Menambahkan `AGENTS.md` dan `.agents/rules/blueprint-sync.md` untuk sinkronisasi otomatis `/grill-me` ke `BLUEPRINT.md` secara in-place tanpa tumpang tindih. |
| 2026-12-22 | Performance & Killer Features | Upgrade target ke **500k–1M lines/sec** (`sonic-rs` + `memchr` SIMD + `rayon` parallel search < 10ms), tambah **Live Trace Correlation** (`t`) & **EWMA/Z-score Anomaly Burst Detection**, serta pilih pendekatan **Benchmark-Driven Vertical Slice** untuk Phase 1. |
| 2026-12-22 | Enterprise Telemetry & Smart Error | Posisikan sebagai **Enterprise Telemetry Hub** (konektor modular MQTT/Kafka/NATS/K8s/TCP + output Webhook/Prometheus `/metrics`/Export) dan tambah **Smart Error Engine** (multi-line stacktrace folding, `ErrorKind` classification, & 64-bit `error_fingerprint` deduplication `e`). |
| 2026-12-22 | Dual-Mode, SQL Server & Self-Healing | Tetapkan arsitektur **Dual-Mode Single Binary** (TUI + `--daemon` + `--attach` IPC), peran ganda **SQL Server** (`tiberius` input reader & audit sink), serta **100% Deterministic Playbook Engine** (`logstreamer-remediate`, tanpa AI/LLM) dengan *cross-source correlator*, *cooldown*, *circuit breaker*, dan `--dry-run`. |
| 2026-12-22 | Setup Wizard & Connector Catalog | Tambah **Interactive TUI Setup Wizard (`logstreamer init`)** dengan *Test Connection* & preset, serta perluas katalog konektor modular (Postgres, MySQL, SQLite, Modbus-TCP/OPC-UA untuk PLC, + Universal `exec` JSONL connector). |
| 2026-12-22 | Security & Zero-Leak | Tetapkan **100% Tanpa AI** (air-gapped, pure deterministic/statistical) + **Enterprise Zero-Leak Suite**: ingest secret/PII redaction, ChaCha20-Poly1305 encrypted spill (`0600`), IPC UID auth, TLS/mTLS (`rustls`), & anti-injection playbooks. |
| 2026-12-22 | Gap Closure & Hardening | Tambah **Dual-Timestamp** (`ingest_ts_ns` + `event_ts_ns`), **Daemon State Persistence** (`redb`), **IPC `--attach` Isolation** (`postcard` + `interprocess` drop-oldest), abstraksi **Cross-Platform** (Linux/macOS/Windows), & rencana *fault-injection testing* + open-source hygiene. |
| 2026-12-22 | Cockpit UI, Day-Rollover & Min-Disk | Desain **Cockpit Multi-Koneksi** (grouped sidebar + status `●`/`▲`/`✖` + tab `F1`-`F3`), **Smart Day-Rollover** (auto-follow file tanggal baru + banner pemisah hari + toggle `Today`/`All` `d`), dan **Zero-Disk Default + Zstd Bounded Spill** (0 byte disk di mode normal). |
| 2026-12-22 | Branding, 7-Day Audit & Packaging | Tetapkan nama **`zerologstream`** (signature **`VALDOOS`**), arsip audit **7 hari terkompresi `zstd` level tinggi** di `--daemon`/`--audit`, perluas katalog konektor (Redis, MongoDB, RabbitMQ, OTLP, journald, WinEvent), & packaging statis + `doctor` + `service install`. |
| 2026-12-22 | Competitive Edge & Supply-Chain CI | Tambah **Matriks Keunggulan vs GitHub Tools (`lnav`/`stern`/`tailspin`)**, `#![forbid(unsafe_code)]` di crate inti (`#![deny(unsafe_code)]` + isolasi `memmap2` di `core`), `cargo-audit`/`cargo-deny` PR gates, & matrix CI Windows/Linux/macOS dengan SBOM + SLSA Provenance. |
| 2026-12-22 | Native SQL Server & Release Build | Implementasi driver native SQL Server (`tiberius`) untuk polling tabel error & audit sink terparameterisasi (`@P1..@P5`), serta verifikasi build release `zerologstream` v0.1.0 (`by VALDOOS`). |
| 2026-12-22 | Compact Columns & Dual-Layer Network | Upgrade tampilan stream menjadi **Smart Compact Columns** (`[TS] [LVL] [SRC] [↓RX ↑TX/Latensi/User] Pesan Inti`) + Header Network (`↓Mbps ↑Mbps \| Devices \| p95 \| Loss%`), serta rancang **Dual-Layer Network Engine** (Wi-Fi Rumah lokal `/proc/net/dev` + `iw` + `ss` & MikroTik Perusahaan RouterOS REST API v7 + auto-throttle/block). |
| 2026-12-22 | IP Audit, Smart Dict & 2-Line Sidebar | Tambah **Network Security & IP Audit Suite** (`src_ip -> dst_ip:port`, deteksi brute-force/port-scan/cleartext/rogue device `SecurityVuln`), kamus diagnosa keamanan jaringan pintar, profil **Router Rumah vs MikroTik Perusahaan**, & **2-Line Grouped Sidebar** (34 cols) anti-terpotong. |
| 2026-12-22 | LAN Discovery & Native MikroTik | Tambah **Baseline-on-First-Scan LAN/Wi-Fi Device Discovery** (deteksi perangkat baru & ARP spoof `IP->MAC` berubah) + implementasi konektor native **`MikroTikSource`** (`reqwest` + `rustls`, RouterOS REST API v7 DHCP leases & Simple Queues). |
| 2026-12-22 | Pure-Rust DNS Audit Forwarder | Tambah **`DnsAuditSource`** (`type = "dns_audit"`) berbasis `tokio::net::UdpSocket` tanpa dependensi eksternal untuk meneruskan query DNS ke upstream (`1.1.1.1:53`) sambil mencatat `src_ip -> domain` dari HP/perangkat Wi-Fi secara real-time. |
| 2026-12-22 | Zeek-Style Packet Audit (`pcap`) | Rancang **`type = "pcap"`** (feature flag `pcap`): ekstraksi ringkas L3/L4 header, TLS ClientHello SNI hostname, DNS, & payload cleartext L7 (HTTP/MQTT/Telnet) yang otomatis melewati `redact_secrets` agar tetap ringan & aman. |
| 2026-12-22 | Alert-Only Watchlist & Pcap Impl | Implementasi **`PacketInspectorSource`** (`pnet_datalink` + `etherparse`, TLS SNI + cleartext L7) dan **DNS Watchlist Alert-Only** (sistem hanya memberi alert `WARN` ke auditor tanpa memblokir trafik secara sepihak). |
| 2026-12-22 | Single-Command UX & Polish | Tambah **Smart Auto-Launcher** saat `zerologstream` dijalankan tanpa argumen + auto-load `~/.config/zerologstream/config.toml`, **Live Sparkline (`▁▂▄▇█`)** di header TUI, **`[x]` Export Incident Report (`.md`)**, dan `install.sh`. |
| 2026-12-23 | Enterprise MikroTik & Local Focus | Hapus scan device router rumah dari alur default; fokus pada **Audit Jaringan Pribadi Lokal** & **Full MikroTik Enterprise** (CPU/RAM/Interface/Queues/DHCP + `tls_insecure` + **Guided CLI Setup `zerologstream setup mikrotik`** dengan live connection test). |
| 2026-12-23 | In-TUI Settings & `log_backup` | Tambah tombol **`[c] Settings`** di dalam TUI untuk toggle & simpan konektor ke `zerologstream.toml`, perluas Launcher 1-klik (`Network`, `MikroTik`, `Docker`, `Custom Wizard`), dan tetapkan folder backup harian 7 hari ke **`log_backup/`**. |
| 2026-12-23 | Dynamic Hot-Reload | Tekan `Enter` di `[c] Settings` langsung melakukan *hot-reload* konektor & `log_backup/` tanpa restart aplikasi dan tanpa menghapus log yang sudah masuk di `RingBuffer`. |
| 2026-12-23 | DBeaver-Style Multi-DB Audit | Desain **Multi-Provider Pure-Rust DB Audit** (PostgreSQL, MySQL/MariaDB, SQL Server, SQLite) dengan sub-menu multi-koneksi ala DBeaver, `Test Connection`, simpan secret ke `.env` (`0600`) + `env:` di `zerologstream.toml`, & audit read-only keamanan/kesehatan/deadlock + redaksi PII. |
| 2026-12-23 | Enterprise MQTT & PLC Audit | Tambah **Enterprise MQTT Manager** di `[c] Settings` (multi-broker, Auth `.env`, TLS `8883`, QoS `0/1/2`, `Test Connection`) + **Full PLC/Sensor Audit** (topic enrichment, `E-Stop`/`NaN`/`CRC` fault, threshold `min`/`max`, & offline watchdog `offline_sec`). |
| 2026-12-23 | MikroTik/Docker Sub-Menus & Reload Audit | Tambah sub-menu **MikroTik Manager** (multi-router + `.env` `0600` + `Test Connection`) & **Docker Manager** (filter + live `Discover Containers`) di `[c] Settings`, serta catat event audit `[CONFIG_RELOAD]` ke Stream & `log_backup/` setiap kali konfigurasi di-refresh. |
| 2026-12-23 | Air-Gapped In-CLI Alerts & Docs | Putuskan seluruh alert tetap **100% di dalam CLI/TUI** (tanpa webhook eksternal demi keamanan data), perketat `.gitignore`, & lengkapi `README.md` dengan SVG interaktif. |
| 2026-12-23 | `[F4]` Metrics & Top Talkers | Tambah tab **`[F4] Metrics`** di Cockpit TUI: grafik throughput `Sparkline`, kuantil latensi `p50`/`p95`/`p99`, EWMA Z-score, Top Sources, & **Top Talkers** (IP/app/topic teraktif). |
| 2026-12-23 | Background `start`/`stop` & DB Pool | Tambah perintah **`zerologstream start`**, **`zerologstream stop`**, & **`zerologstream status`** (detached daemon + PID file + graceful `SIGTERM` flush ke `log_backup/`), serta optimasi **persistent connection reuse** di `DbAuditSource`. |
| 2026-12-23 | `.deb` & Windows `.exe` Release CI | Tambah metadata `cargo-deb` + job `build-deb` & `release` (`softprops/action-gh-release`) di `.github/workflows/ci.yml` untuk rilis otomatis `.deb`, `.exe`, binary statis Linux/macOS, & `SHA256SUMS.txt`. |
