use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when loading or validating `zerologstream.toml`.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML config: {0}")]
    Parse(#[from] toml::de::Error),
}

/// Top-level configuration loaded from `zerologstream.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ZeroLogConfig {
    pub buffer: BufferSection,
    pub audit: AuditSection,
    pub ui: UiSection,
    pub metrics: MetricsSection,
    pub sinks: SinksSection,
    pub sources: Vec<SourceConfig>,
    pub playbooks: Vec<PlaybookConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SinksSection {
    pub sqlserver_audit: Option<SqlServerAuditConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlServerAuditConfig {
    pub connection_string: String,
    #[serde(default = "default_audit_table")]
    pub table: String,
}

fn default_audit_table() -> String {
    "dbo.IncidentAuditLog".to_string()
}

impl ZeroLogConfig {
    /// Loads configuration from a TOML file.
    ///
    /// # Errors
    /// Returns [`ConfigError`] if reading or TOML deserialization fails.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        let cfg = toml::from_str(&content)?;
        Ok(cfg)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BufferSection {
    pub max_lines: usize,
    pub max_memory_mb: usize,
}

impl Default for BufferSection {
    fn default() -> Self {
        Self {
            max_lines: 200_000,
            max_memory_mb: 128,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditSection {
    pub enabled: bool,
    pub dir: String,
    pub zstd_level: i32,
    pub retention_days: u32,
    pub max_disk_mb: u64,
}

impl Default for AuditSection {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: "log_backup".to_string(),
            zstd_level: 12,
            retention_days: 7,
            max_disk_mb: 512,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSection {
    pub fps: u64,
    pub show_sidebar: bool,
}

impl Default for UiSection {
    fn default() -> Self {
        Self {
            fps: 30,
            show_sidebar: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsSection {
    pub window_seconds: usize,
    pub anomaly_z_threshold: f64,
}

impl Default for MetricsSection {
    fn default() -> Self {
        Self {
            window_seconds: 300,
            anomaly_z_threshold: 2.5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceConfig {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: Option<String>,
    pub paths: Option<Vec<String>>,
    pub filter: Option<String>,
    pub broker: Option<String>,
    pub port: Option<u16>,
    pub topics: Option<Vec<String>>,
    pub bind: Option<String>,
    pub command: Option<Vec<String>>,
    pub connection_string: Option<String>,
    pub query: Option<String>,
    pub poll_interval_sec: Option<u64>,
    pub base_url: Option<String>,
    pub username_env: Option<String>,
    pub password_env: Option<String>,
    pub tls_insecure: Option<bool>,
    pub iface: Option<String>,
    pub watchlist: Option<Vec<String>>,
    pub provider: Option<String>,
    pub host: Option<String>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub ssl_mode: Option<String>,
    pub tls: Option<bool>,
    pub qos: Option<u8>,
    pub offline_sec: Option<u64>,
    pub min_val: Option<f64>,
    pub max_val: Option<f64>,
}

/// Resolves `env:VAR_NAME` references from process environment or local `.env` file
/// without ever logging or storing plaintext secrets in config.
#[must_use]
pub fn resolve_env_secret(raw: &str) -> Option<String> {
    if let Some(var) = raw.strip_prefix("env:") {
        if let Ok(val) = std::env::var(var) {
            return Some(val);
        }
        if let Ok(dotenv) = std::fs::read_to_string(".env") {
            for line in dotenv.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=')
                    && k.trim() == var
                {
                    return Some(v.trim().trim_matches('"').trim_matches('\'').to_string());
                }
            }
        }
        None
    } else {
        Some(raw.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookConfig {
    pub name: String,
    #[serde(rename = "match")]
    pub match_expr: String,
    #[serde(default = "default_correlate_sec")]
    pub correlate_window_sec: u64,
    #[serde(default)]
    pub diagnose: String,
    #[serde(default = "default_cooldown_sec")]
    pub cooldown_sec: u64,
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    pub action: PlaybookActionConfig,
}

const fn default_correlate_sec() -> u64 {
    60
}
const fn default_cooldown_sec() -> u64 {
    300
}
const fn default_max_retries() -> u32 {
    3
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PlaybookActionConfig {
    LogAlert { message: String },
    MqttPublish { topic: String, payload: String },
    DockerRestart { container: String },
    Webhook { url_env: String },
}
