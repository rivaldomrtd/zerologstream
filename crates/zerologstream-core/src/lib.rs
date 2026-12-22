#![deny(unsafe_code)]

//! Core data models, bounded ring buffer, fast-path SIMD parser, and secret redaction
//! for **ZeroLogStream** (by VALDOOS).

pub mod audit;
pub mod config;
pub mod entry;
pub mod parser;
pub mod redactor;
pub mod ring_buffer;

pub use audit::{AuditArchive, AuditError};
pub use config::ZeroLogConfig;
pub use entry::{ErrorKind, LogEntry, LogFormat, LogLevel, SourceId, SourceKind, SourceMeta};
pub use parser::fast_parse_line;
pub use redactor::redact_secrets;
pub use ring_buffer::{BoundedRingBuffer, BufferConfig, BufferStats};
