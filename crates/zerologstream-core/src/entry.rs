use bytes::Bytes;
use compact_str::CompactString;
use serde::{Deserialize, Serialize};

/// Unique identifier for an ingestion source.
pub type SourceId = u16;

/// Log severity level stored as a single byte.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
    Unknown = 6,
}

impl LogLevel {
    /// Short 5-char label for TUI rendering.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO ",
            Self::Warn => "WARN ",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
            Self::Unknown => "UNKWN",
        }
    }

    /// Returns true if this entry represents an error or fatal condition.
    #[must_use]
    pub const fn is_error(self) -> bool {
        matches!(self, Self::Error | Self::Fatal)
    }
}

/// Detected log line format.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogFormat {
    Json = 0,
    Logfmt = 1,
    Plain = 2,
}

/// Smart error category for non-AI deterministic triage.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorKind {
    None = 0,
    NetworkTimeout = 1,
    SensorPayload = 2,
    Client4xx = 3,
    Crash5xx = 4,
    SecurityVuln = 5,
    Custom = 6,
}

impl ErrorKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::NetworkTimeout => "NET_TIMEOUT",
            Self::SensorPayload => "SENSOR_FAULT",
            Self::Client4xx => "CLIENT_4XX",
            Self::Crash5xx => "CRASH_5XX",
            Self::SecurityVuln => "SEC_VULN",
            Self::Custom => "CUSTOM",
        }
    }
}

/// Connection category for grouping in the Cockpit TUI sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SourceKind {
    File,
    Stdin,
    Docker,
    Database,
    MqttPlc,
    Network,
}

impl SourceKind {
    #[must_use]
    pub const fn group_label(self) -> &'static str {
        match self {
            Self::File => "FILES",
            Self::Stdin => "STDIN",
            Self::Docker => "DOCKER",
            Self::Database => "DATABASES",
            Self::MqttPlc => "MQTT / PLC",
            Self::Network => "NETWORK",
        }
    }
}

/// Metadata for a registered log source.
#[derive(Debug, Clone)]
pub struct SourceMeta {
    pub id: SourceId,
    pub name: CompactString,
    pub kind: SourceKind,
    pub total_lines: u64,
    pub error_lines: u64,
    pub connected: bool,
}

/// Compact, zero-copy log entry stored in the bounded ring buffer.
#[derive(Debug, Clone)]
pub struct LogEntry {
    pub id: u64,
    pub ingest_ts_ns: i64,
    pub event_ts_ns: i64,
    pub source_id: SourceId,
    pub level: LogLevel,
    pub format: LogFormat,
    pub error_kind: ErrorKind,
    pub error_fingerprint: u64,
    pub trace_hash: u64,
    pub raw: Bytes,
}
