use std::sync::LazyLock;

use aho_corasick::{AhoCorasick, MatchKind};
use bytes::Bytes;
use memchr::memmem;

use crate::entry::{ErrorKind, LogEntry, LogFormat, LogLevel, SourceId};

/// Parsed metadata extracted on the fast path without full JSON AST allocation.
#[derive(Debug, Clone, Copy)]
pub struct FastParsedMeta {
    pub format: LogFormat,
    pub level: LogLevel,
    pub error_kind: ErrorKind,
    pub error_fingerprint: u64,
    pub trace_hash: u64,
}

static TOKEN_MATCHER: LazyLock<AhoCorasick> = LazyLock::new(|| {
    const PATTERNS: &[&[u8]] = &[
        b"fatal",              // 0
        b"panic",              // 1
        b"error",              // 2
        b"\"err\"",            // 3
        b"warn",               // 4
        b"info",               // 5
        b"debug",              // 6
        b"trace_id",           // 7 (must precede "trace" for LeftmostFirst)
        b"traceid",            // 8
        b"request_id",         // 9
        b"correlation_id",     // 10
        b"trace",              // 11
        b"etimedout",          // 12
        b"connection refused", // 13
        b"timeout",            // 14
        b" 504",               // 15
        b"crc",                // 16
        b"nan",                // 17
        b"out of range",       // 18
        b"sensor offline",     // 19
        b"sigsegv",            // 20
        b"oomkilled",          // 21
        b" 500",               // 22
        b" 502",               // 23
        b" 503",               // 24
        b" 401",               // 25
        b" 403",               // 26
        b" 404",               // 27
        b" 429",               // 28
        b"brute",              // 29
        b"port scan",          // 30
        b"telnet",             // 31
        b"cleartext",          // 32
        b"rogue",              // 33
        b"spoof",              // 34
        b"syn flood",          // 35
        b"winbox",             // 36
        b"auth failed",        // 37
    ];
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .match_kind(MatchKind::LeftmostFirst)
        .build(PATTERNS)
        .expect("static pattern table is valid")
});

/// Fast-path line parser using single-pass Aho-Corasick SIMD scanning with zero heap allocations.
#[must_use]
pub fn fast_parse_line(line: &[u8]) -> FastParsedMeta {
    let trimmed = trim_ascii_start(line);
    let format = detect_format(trimmed);

    let mut level = LogLevel::Unknown;
    let mut error_kind = ErrorKind::None;
    let mut trace_hash = 0_u64;

    for m in TOKEN_MATCHER.find_iter(trimmed) {
        match m.pattern().as_usize() {
            0 | 1 => {
                if level == LogLevel::Unknown || level < LogLevel::Fatal {
                    level = LogLevel::Fatal;
                }
                if m.pattern().as_usize() == 1 && error_kind == ErrorKind::None {
                    error_kind = ErrorKind::Crash5xx;
                }
            }
            2 | 3 => {
                if level == LogLevel::Unknown || level < LogLevel::Error {
                    level = LogLevel::Error;
                }
            }
            4 => {
                if level == LogLevel::Unknown || level < LogLevel::Warn {
                    level = LogLevel::Warn;
                }
            }
            5 if level == LogLevel::Unknown => level = LogLevel::Info,
            6 if level == LogLevel::Unknown => level = LogLevel::Debug,
            7..=10 if trace_hash == 0 => {
                trace_hash = extract_trace_val(&trimmed[m.end()..]);
            }
            11 if level == LogLevel::Unknown => level = LogLevel::Trace,
            12..=15 => error_kind = ErrorKind::NetworkTimeout,
            16..=19 => error_kind = ErrorKind::SensorPayload,
            20..=24 if error_kind == ErrorKind::None => error_kind = ErrorKind::Crash5xx,
            25..=28 if error_kind == ErrorKind::None => error_kind = ErrorKind::Client4xx,
            29..=37 => error_kind = ErrorKind::SecurityVuln,
            _ => {}
        }
    }

    if matches!(level, LogLevel::Trace | LogLevel::Debug | LogLevel::Info) {
        error_kind = ErrorKind::None;
    } else if error_kind == ErrorKind::None && level.is_error() {
        error_kind = ErrorKind::Crash5xx;
    }

    let error_fingerprint = if level.is_error() || error_kind != ErrorKind::None {
        compute_error_fingerprint(trimmed)
    } else {
        0
    };

    FastParsedMeta {
        format,
        level,
        error_kind,
        error_fingerprint,
        trace_hash,
    }
}

/// Builds a [`LogEntry`] from raw bytes using the fast-path parser.
#[must_use]
pub fn build_log_entry(
    id: u64,
    ingest_ts_ns: i64,
    source_id: SourceId,
    raw: Bytes,
) -> LogEntry {
    let meta = fast_parse_line(&raw);
    LogEntry {
        id,
        ingest_ts_ns,
        event_ts_ns: ingest_ts_ns,
        source_id,
        level: meta.level,
        format: meta.format,
        error_kind: meta.error_kind,
        error_fingerprint: meta.error_fingerprint,
        trace_hash: meta.trace_hash,
        raw,
    }
}

#[inline]
fn trim_ascii_start(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

#[inline]
fn detect_format(trimmed: &[u8]) -> LogFormat {
    if trimmed.first() == Some(&b'{') && trimmed.last() == Some(&b'}') {
        return LogFormat::Json;
    }
    if memchr::memchr(b'=', trimmed).is_some()
        && (memmem::find(trimmed, b"level=").is_some()
            || memmem::find(trimmed, b"lvl=").is_some()
            || memmem::find(trimmed, b"msg=").is_some())
    {
        return LogFormat::Logfmt;
    }
    LogFormat::Plain
}

/// Zero-alloc FNV-1a 64-bit fingerprint normalizing digits to `#` so identical errors
/// across thousands of sensors group together.
#[inline]
fn compute_error_fingerprint(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut in_digits = false;
    for &b in bytes.iter().take(512) {
        if b.is_ascii_digit() {
            if !in_digits {
                hash ^= u64::from(b'#');
                hash = hash.wrapping_mul(0x0100_0000_01b3);
                in_digits = true;
            }
        } else {
            in_digits = false;
            hash ^= u64::from(b.to_ascii_lowercase());
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }
    hash
}

#[inline]
fn extract_trace_val(rest: &[u8]) -> u64 {
    let mut idx = 0;
    while idx < rest.len() && matches!(rest[idx], b'"' | b':' | b'=' | b' ') {
        idx += 1;
    }
    let val_start = idx;
    while idx < rest.len()
        && (rest[idx].is_ascii_alphanumeric() || matches!(rest[idx], b'-' | b'_'))
    {
        idx += 1;
    }
    if idx > val_start {
        fnv1a_64(&rest[val_start..idx])
    } else {
        0
    }
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_error_and_trace_hash() {
        let line = br#"{"ts":"2026-12-22T12:00:00Z","level":"ERROR","trace_id":"abc-123","msg":"timeout"}"#;
        let meta = fast_parse_line(line);
        assert_eq!(meta.format, LogFormat::Json);
        assert_eq!(meta.level, LogLevel::Error);
        assert_eq!(meta.error_kind, ErrorKind::NetworkTimeout);
        assert_ne!(meta.error_fingerprint, 0);
        assert_ne!(meta.trace_hash, 0);
    }

    #[test]
    fn groups_identical_errors_with_different_sensor_ids() {
        let a = fast_parse_line(br#"ERROR sensor-01 CRC mismatch at register 4001"#);
        let b = fast_parse_line(br#"ERROR sensor-99 CRC mismatch at register 4009"#);
        assert_eq!(a.error_kind, ErrorKind::SensorPayload);
        assert_eq!(a.error_fingerprint, b.error_fingerprint);
    }

    #[test]
    fn info_log_with_timeout_is_not_classified_as_error() {
        let line = br#"2026-12-22T22:13:30+07:00 zero-dev NetworkManager[1611]: <info> [1797952410.6109] dhcp4 (wlo1): activation: beginning transaction (timeout in 45 seconds)"#;
        let meta = fast_parse_line(line);
        assert_eq!(meta.level, LogLevel::Info);
        assert_eq!(meta.error_kind, ErrorKind::None);
        assert_eq!(meta.error_fingerprint, 0);
    }
}
