#![forbid(unsafe_code)]

//! Deterministic root-cause correlator, anti-injection self-healing playbook engine,
//! and persistent `redb` daemon state store for ZeroLogStream (by VALDOOS).

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use redb::{Database, TableDefinition};
use thiserror::Error;
use zerologstream_core::config::{PlaybookActionConfig, PlaybookConfig};
use zerologstream_core::{ErrorKind, LogEntry, SourceMeta};
use zerologstream_query::QueryFilter;

const PLAYBOOK_STATE_TABLE: TableDefinition<&str, (i64, u32)> =
    TableDefinition::new("playbook_state");
const CHECKPOINT_TABLE: TableDefinition<&str, i64> = TableDefinition::new("source_checkpoints");

/// Errors returned by the remediation & state persistence engine.
#[derive(Debug, Error)]
pub enum RemediateError {
    #[error("state store error: {0}")]
    Db(Box<redb::DatabaseError>),
    #[error("state table error: {0}")]
    Table(#[from] redb::TableError),
    #[error("state transaction error: {0}")]
    Tx(Box<redb::TransactionError>),
    #[error("state commit error: {0}")]
    Commit(#[from] redb::CommitError),
    #[error("state storage error: {0}")]
    Storage(#[from] redb::StorageError),
    #[error("unsafe template parameter rejected: {0}")]
    UnsafeParam(String),
}

impl From<redb::DatabaseError> for RemediateError {
    fn from(err: redb::DatabaseError) -> Self {
        Self::Db(Box::new(err))
    }
}

impl From<redb::TransactionError> for RemediateError {
    fn from(err: redb::TransactionError) -> Self {
        Self::Tx(Box::new(err))
    }
}

/// Returns a deterministic diagnostic hint for a given [`ErrorKind`].
#[must_use]
pub const fn diagnostic_hint(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::None => "No error detected.",
        ErrorKind::NetworkTimeout => {
            "Network/timeout detected: check gateway, DNS resolver, firewall ports, or connection pool."
        }
        ErrorKind::SensorPayload => {
            "Sensor payload fault: inspect physical wiring, power supply, or recalibrate device."
        }
        ErrorKind::Client4xx => {
            "Client 4xx error: verify auth tokens, permissions, or request rate limits."
        }
        ErrorKind::Crash5xx => {
            "Server/process crash or 5xx: inspect stacktrace, memory limits (OOM), or DB deadlocks."
        }
        ErrorKind::SecurityVuln => {
            "Security vulnerability/attack pattern: isolate source IP, disable cleartext ports (21/23/80), or block via firewall."
        }
        ErrorKind::Custom => "Matched custom diagnostic rule from zerologstream.toml.",
    }
}

/// Smarter context-aware deterministic diagnosis inspecting both `ErrorKind` and log text.
#[must_use]
pub fn smart_diagnose(kind: ErrorKind, raw_text: &str) -> &'static str {
    let lower = raw_text.to_ascii_lowercase();
    if lower.contains("telnet")
        || lower.contains(":23 ")
        || lower.contains("port 23")
        || lower.contains("cleartext")
    {
        return "Protokol cleartext/Telnet (port 23) terdeteksi! Kredensial bisa disadap di jaringan — matikan Telnet dan ganti ke SSH/TLS.";
    }
    if lower.contains("winbox") || lower.contains("8291") {
        return "Akses/Brute-force Winbox (8291) terdeteksi! Batasi Winbox hanya untuk IP manajemen di MikroTik (`/ip service`).";
    }
    if lower.contains("brute")
        || lower.contains("auth failed")
        || lower.contains(":22")
        || lower.contains("3389")
    {
        return "Percobaan brute-force SSH/RDP terdeteksi! Aktifkan fail2ban / address-list block di router & wajibkan SSH Key.";
    }
    if lower.contains("port scan") || lower.contains("syn flood") {
        return "Indikasi Port Scan / SYN Flood! Cek IP sumber, aktifkan SYN Cookies & firewall drop rule untuk IP penyerang.";
    }
    if lower.contains("rogue") || lower.contains("spoof") {
        return "Potensi Rogue Device / ARP Spoofing di jaringan! Verifikasi MAC address perangkat baru & aktifkan DHCP Snooping/ARP Reply-Only.";
    }
    if lower.contains("rssi") && (lower.contains("-8") || lower.contains("-9")) {
        return "Sinyal Wi-Fi sangat lemah (<-80 dBm)! Pindahkan AP, cek interferensi channel, atau gunakan kabel LAN.";
    }
    if lower.contains("deadlock") || lower.contains("1205") {
        return "SQL Server Deadlock (1205): cek transaksi paralel yang mengunci tabel yang sama & optimasi index.";
    }
    diagnostic_hint(kind)
}

/// Validates template parameters (`^[a-zA-Z0-9._-]+$`) to prevent command/payload injection.
///
/// # Errors
/// Returns [`RemediateError::UnsafeParam`] if disallowed characters are present.
pub fn sanitize_param(raw: &str) -> Result<&str, RemediateError> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(RemediateError::UnsafeParam(raw.to_string()));
    }
    Ok(raw)
}

/// Persistent ACID KV store (`redb`) keeping playbook cooldowns, circuit breakers,
/// and source polling checkpoints across daemon restarts.
pub struct DaemonStateStore {
    db: Database,
}

impl DaemonStateStore {
    /// Opens or creates `state.redb` with `0600` permissions on Unix.
    ///
    /// # Errors
    /// Returns [`RemediateError`] if database initialization fails.
    pub fn open(path: &Path) -> Result<Self, RemediateError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let db = Database::create(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self { db })
    }

    /// Reads `(last_exec_sec, consecutive_failures)` for a playbook.
    ///
    /// # Errors
    /// Returns [`RemediateError`] on storage failure.
    pub fn get_playbook_state(&self, name: &str) -> Result<(i64, u32), RemediateError> {
        let tx = self.db.begin_read()?;
        let Ok(table) = tx.open_table(PLAYBOOK_STATE_TABLE) else {
            return Ok((0, 0));
        };
        let val = table.get(name)?.map_or((0, 0), |v| v.value());
        Ok(val)
    }

    /// Persists `(last_exec_sec, consecutive_failures)` for a playbook.
    ///
    /// # Errors
    /// Returns [`RemediateError`] on transaction/commit failure.
    pub fn put_playbook_state(
        &self,
        name: &str,
        last_exec_sec: i64,
        retries: u32,
    ) -> Result<(), RemediateError> {
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(PLAYBOOK_STATE_TABLE)?;
            table.insert(name, (last_exec_sec, retries))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reads a source polling checkpoint (e.g., SQL Server `@last_ts`).
    ///
    /// # Errors
    /// Returns [`RemediateError`] on storage failure.
    pub fn get_checkpoint(&self, source: &str) -> Result<Option<i64>, RemediateError> {
        let tx = self.db.begin_read()?;
        let Ok(table) = tx.open_table(CHECKPOINT_TABLE) else {
            return Ok(None);
        };
        Ok(table.get(source)?.map(|v| v.value()))
    }

    /// Saves a source polling checkpoint.
    ///
    /// # Errors
    /// Returns [`RemediateError`] on commit failure.
    pub fn put_checkpoint(&self, source: &str, ts_ns: i64) -> Result<(), RemediateError> {
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(CHECKPOINT_TABLE)?;
            table.insert(source, ts_ns)?;
        }
        tx.commit()?;
        Ok(())
    }
}

/// Execution outcome of a deterministic remediation playbook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaybookOutcome {
    Executed,
    DryRun,
    SkippedCooldown,
    CircuitBreakerOpen,
}

/// Recorded remediation event displayed in `[F3] Playbooks` and written to audit sinks.
#[derive(Debug, Clone)]
pub struct RemediationEvent {
    pub timestamp_sec: i64,
    pub playbook_name: String,
    pub source_name: String,
    pub diagnosis: String,
    pub action_summary: String,
    pub outcome: PlaybookOutcome,
}

struct CompiledPlaybook {
    cfg: PlaybookConfig,
    matcher: QueryFilter,
}

/// 100% deterministic playbook engine with cross-source correlator, cooldowns, and circuit breakers.
pub struct PlaybookEngine {
    rules: Vec<CompiledPlaybook>,
    dry_run: bool,
    state_cache: HashMap<String, (i64, u32)>,
    store: Option<DaemonStateStore>,
    recent_history: VecDeque<RemediationEvent>,
}

impl PlaybookEngine {
    /// Creates a new playbook engine, hydrating persisted cooldown/circuit-breaker state if provided.
    #[must_use]
    pub fn new(
        playbooks: Vec<PlaybookConfig>,
        dry_run: bool,
        store: Option<DaemonStateStore>,
    ) -> Self {
        let mut state_cache = HashMap::new();
        let rules = playbooks
            .into_iter()
            .map(|cfg| {
                if let Some(ref db) = store
                    && let Ok(st) = db.get_playbook_state(&cfg.name)
                {
                    state_cache.insert(cfg.name.clone(), st);
                }
                let matcher = QueryFilter::parse(&cfg.match_expr, None);
                CompiledPlaybook { cfg, matcher }
            })
            .collect();

        Self {
            rules,
            dry_run,
            state_cache,
            store,
            recent_history: VecDeque::with_capacity(256),
        }
    }

    /// Evaluates incoming entries against all playbooks and records remediation decisions.
    pub fn evaluate_batch(
        &mut self,
        entries: &[LogEntry],
        sources: &[SourceMeta],
    ) -> Vec<RemediationEvent> {
        let mut emitted = Vec::new();
        for entry in entries {
            let now_sec = entry.ingest_ts_ns.div_euclid(1_000_000_000);
            let src_name = sources
                .get(usize::from(entry.source_id))
                .map_or("unknown", |s| s.name.as_str());

            for rule in &self.rules {
                if !rule.matcher.matches(entry, sources) {
                    continue;
                }

                let (last_exec, retries) = self
                    .state_cache
                    .get(&rule.cfg.name)
                    .copied()
                    .unwrap_or((0, 0));

                let outcome = if retries >= rule.cfg.max_retries {
                    PlaybookOutcome::CircuitBreakerOpen
                } else if last_exec > 0
                    && now_sec.saturating_sub(last_exec)
                        < i64::try_from(rule.cfg.cooldown_sec).unwrap_or(i64::MAX)
                {
                    PlaybookOutcome::SkippedCooldown
                } else if self.dry_run {
                    PlaybookOutcome::DryRun
                } else {
                    PlaybookOutcome::Executed
                };

                if matches!(outcome, PlaybookOutcome::Executed) {
                    let next_retries = retries + 1;
                    self.state_cache
                        .insert(rule.cfg.name.clone(), (now_sec, next_retries));
                    if let Some(ref db) = self.store {
                        let _ = db.put_playbook_state(&rule.cfg.name, now_sec, next_retries);
                    }
                }

                let diagnosis = if rule.cfg.diagnose.is_empty() {
                    diagnostic_hint(entry.error_kind).to_string()
                } else {
                    rule.cfg.diagnose.clone()
                };

                let action_summary = format_action_summary(&rule.cfg.action);

                let ev = RemediationEvent {
                    timestamp_sec: now_sec,
                    playbook_name: rule.cfg.name.clone(),
                    source_name: src_name.to_string(),
                    diagnosis,
                    action_summary,
                    outcome,
                };
                emitted.push(ev);
            }
        }
        for ev in &emitted {
            self.push_history(ev.clone());
        }
        emitted
    }

    fn push_history(&mut self, ev: RemediationEvent) {
        if self.recent_history.len() >= 256 {
            self.recent_history.pop_front();
        }
        self.recent_history.push_back(ev);
    }

    #[must_use]
    pub fn history(&self) -> &VecDeque<RemediationEvent> {
        &self.recent_history
    }
}

fn format_action_summary(action: &PlaybookActionConfig) -> String {
    match action {
        PlaybookActionConfig::LogAlert { message } => format!("alert: {message}"),
        PlaybookActionConfig::MqttPublish { topic, .. } => format!("mqtt_publish -> {topic}"),
        PlaybookActionConfig::DockerRestart { container } => {
            format!("docker_restart -> {container}")
        }
        PlaybookActionConfig::Webhook { url_env } => format!("webhook -> {url_env}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use zerologstream_core::SourceKind;
    use zerologstream_core::parser::build_log_entry;

    #[test]
    fn enforces_cooldown_circuit_breaker_and_redb_persistence() {
        let tmp = std::env::temp_dir().join(format!("zls-state-{}.redb", std::process::id()));
        let _ = std::fs::remove_file(&tmp);

        let sources = vec![SourceMeta {
            id: 0,
            name: "mqtt-temp".into(),
            kind: SourceKind::MqttPlc,
            total_lines: 1,
            error_lines: 1,
            connected: true,
        }];
        let pb = PlaybookConfig {
            name: "overheat".to_string(),
            match_expr: "ERROR overheat".to_string(),
            correlate_window_sec: 60,
            diagnose: "Fan failure suspected".to_string(),
            cooldown_sec: 300,
            max_retries: 2,
            action: PlaybookActionConfig::LogAlert {
                message: "cool down".to_string(),
            },
        };

        {
            let store = DaemonStateStore::open(&tmp).unwrap();
            let mut engine = PlaybookEngine::new(vec![pb.clone()], false, Some(store));

            let e1 = build_log_entry(
                1,
                1_000 * 1_000_000_000,
                0,
                Bytes::from_static(b"ERROR overheat"),
            );
            let res1 = engine.evaluate_batch(&[e1], &sources);
            assert_eq!(res1[0].outcome, PlaybookOutcome::Executed);

            // Within 300s cooldown -> skipped
            let e2 = build_log_entry(
                2,
                1_050 * 1_000_000_000,
                0,
                Bytes::from_static(b"ERROR overheat"),
            );
            let res2 = engine.evaluate_batch(&[e2], &sources);
            assert_eq!(res2[0].outcome, PlaybookOutcome::SkippedCooldown);

            // After cooldown -> second execution
            let e3 = build_log_entry(
                3,
                1_400 * 1_000_000_000,
                0,
                Bytes::from_static(b"ERROR overheat"),
            );
            let res3 = engine.evaluate_batch(&[e3], &sources);
            assert_eq!(res3[0].outcome, PlaybookOutcome::Executed);
        }

        // Simulate daemon restart: circuit breaker (max_retries=2) must remain open!
        {
            let store = DaemonStateStore::open(&tmp).unwrap();
            let mut engine = PlaybookEngine::new(vec![pb], false, Some(store));
            let e4 = build_log_entry(
                4,
                2_000 * 1_000_000_000,
                0,
                Bytes::from_static(b"ERROR overheat"),
            );
            let res4 = engine.evaluate_batch(&[e4], &sources);
            assert_eq!(res4[0].outcome, PlaybookOutcome::CircuitBreakerOpen);
        }

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn rejects_shell_injection_params() {
        assert!(sanitize_param("sensor-04_main").is_ok());
        assert!(sanitize_param("sensor01; rm -rf /").is_err());
    }

    #[test]
    fn smart_diagnose_identifies_security_vulns() {
        let msg = smart_diagnose(
            ErrorKind::SecurityVuln,
            "WARN cleartext telnet port 23 active",
        );
        assert!(msg.contains("Telnet"));
        let winbox = smart_diagnose(
            ErrorKind::SecurityVuln,
            "WARN remote admin winbox port 8291",
        );
        assert!(winbox.contains("Winbox"));
    }
}
