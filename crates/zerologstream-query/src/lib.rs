#![forbid(unsafe_code)]

//! Parallel hybrid query DSL & error-group aggregator for ZeroLogStream.

use std::collections::{HashMap, HashSet};

use memchr::memmem;
use rayon::prelude::*;
use regex::Regex;
use zerologstream_core::{ErrorKind, LogEntry, LogLevel, SourceId, SourceMeta};

/// A single compiled predicate in the hybrid query DSL.
#[derive(Debug, Clone)]
enum Predicate {
    LevelExact(LogLevel),
    LevelMin(LogLevel),
    SourceName(String),
    Literal(Vec<u8>),
    Regex(Regex),
}

/// Compiled hybrid query supporting `level>=warn`, `source:api`, `-exclude`, `/regex/`,
/// free-text literals, trace isolation, source multi-select, and time scope.
#[derive(Debug, Clone, Default)]
pub struct QueryFilter {
    pub min_level: Option<LogLevel>,
    pub trace_hash: Option<u64>,
    pub enabled_sources: Option<HashSet<SourceId>>,
    pub since_ts_ns: Option<i64>,
    includes: Vec<Predicate>,
    excludes: Vec<Predicate>,
}

impl QueryFilter {
    /// Parses a hybrid query string such as `level>=warn source:api -healthcheck /timeout.*/`.
    #[must_use]
    pub fn parse(raw: &str, min_level: Option<LogLevel>) -> Self {
        let mut filter = Self {
            min_level,
            ..Self::default()
        };

        for token in raw.split_whitespace() {
            if let Some(rest) = token.strip_prefix('-') {
                if !rest.is_empty()
                    && let Some(pred) = parse_predicate(rest)
                {
                    filter.excludes.push(pred);
                }
            } else if let Some(pred) = parse_predicate(token) {
                filter.includes.push(pred);
            }
        }

        filter
    }

    /// Evaluates whether a single [`LogEntry`] matches all active predicates.
    #[must_use]
    pub fn matches(&self, entry: &LogEntry, sources: &[SourceMeta]) -> bool {
        if let Some(min) = self.min_level
            && (entry.level < min || entry.level == LogLevel::Unknown)
        {
            return false;
        }
        if let Some(th) = self.trace_hash
            && entry.trace_hash != th
        {
            return false;
        }
        if let Some(ref enabled) = self.enabled_sources
            && !enabled.contains(&entry.source_id)
        {
            return false;
        }
        if let Some(since) = self.since_ts_ns
            && entry.ingest_ts_ns < since
        {
            return false;
        }

        for pred in &self.includes {
            if !eval_predicate(pred, entry, sources) {
                return false;
            }
        }
        for pred in &self.excludes {
            if eval_predicate(pred, entry, sources) {
                return false;
            }
        }

        true
    }

    /// Parallel chunked scan across a slice of entries using `rayon`.
    #[must_use]
    pub fn filter_indices(&self, entries: &[LogEntry], sources: &[SourceMeta]) -> Vec<usize> {
        entries
            .par_iter()
            .enumerate()
            .filter_map(|(idx, e)| self.matches(e, sources).then_some(idx))
            .collect()
    }
}

fn parse_predicate(token: &str) -> Option<Predicate> {
    if let Some(lvl_str) = token.strip_prefix("level>=") {
        return parse_level(lvl_str).map(Predicate::LevelMin);
    }
    if let Some(lvl_str) = token.strip_prefix("level:") {
        return parse_level(lvl_str).map(Predicate::LevelExact);
    }
    if let Some(src_str) = token.strip_prefix("source:")
        && !src_str.is_empty()
    {
        return Some(Predicate::SourceName(src_str.to_ascii_lowercase()));
    }
    if token.len() >= 2 && token.starts_with('/') && token.ends_with('/') {
        let inner = &token[1..token.len() - 1];
        if let Ok(re) = Regex::new(inner) {
            return Some(Predicate::Regex(re));
        }
    }
    if token.contains(['.', '*', '+', '?', '[', '(', '|', '^', '$'])
        && let Ok(re) = Regex::new(token)
    {
        return Some(Predicate::Regex(re));
    }
    Some(Predicate::Literal(token.as_bytes().to_vec()))
}

fn parse_level(s: &str) -> Option<LogLevel> {
    match s.to_ascii_lowercase().as_str() {
        "trace" => Some(LogLevel::Trace),
        "debug" => Some(LogLevel::Debug),
        "info" => Some(LogLevel::Info),
        "warn" | "warning" => Some(LogLevel::Warn),
        "error" | "err" => Some(LogLevel::Error),
        "fatal" | "panic" => Some(LogLevel::Fatal),
        _ => None,
    }
}

fn eval_predicate(pred: &Predicate, entry: &LogEntry, sources: &[SourceMeta]) -> bool {
    match pred {
        Predicate::LevelExact(lvl) => entry.level == *lvl,
        Predicate::LevelMin(min) => entry.level >= *min && entry.level != LogLevel::Unknown,
        Predicate::SourceName(needle) => sources
            .get(usize::from(entry.source_id))
            .is_some_and(|s| s.name.to_ascii_lowercase().contains(needle)),
        Predicate::Literal(lit) => memmem::find(&entry.raw, lit).is_some(),
        Predicate::Regex(re) => std::str::from_utf8(&entry.raw).is_ok_and(|t| re.is_match(t)),
    }
}

/// Aggregated error group keyed by `error_fingerprint`.
#[derive(Debug, Clone)]
pub struct ErrorGroup {
    pub fingerprint: u64,
    pub kind: ErrorKind,
    pub count: u64,
    pub affected_sources: usize,
    pub sample: String,
    pub last_entry_id: u64,
}

/// Groups all error entries by `error_fingerprint` sorted by descending occurrence count.
#[must_use]
pub fn aggregate_error_groups(entries: &[LogEntry]) -> Vec<ErrorGroup> {
    let mut map: HashMap<u64, (ErrorKind, u64, HashSet<SourceId>, String, u64)> = HashMap::new();

    for entry in entries {
        if entry.error_fingerprint == 0 {
            continue;
        }
        let rec = map.entry(entry.error_fingerprint).or_insert_with(|| {
            (
                entry.error_kind,
                0,
                HashSet::new(),
                String::from_utf8_lossy(&entry.raw).into_owned(),
                entry.id,
            )
        });
        rec.1 += 1;
        rec.2.insert(entry.source_id);
        rec.4 = entry.id;
    }

    let mut groups: Vec<ErrorGroup> = map
        .into_iter()
        .map(
            |(fingerprint, (kind, count, srcs, sample, last_entry_id))| ErrorGroup {
                fingerprint,
                kind,
                count,
                affected_sources: srcs.len(),
                sample,
                last_entry_id,
            },
        )
        .collect();

    groups.sort_unstable_by_key(|a| std::cmp::Reverse(a.count));
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use zerologstream_core::SourceKind;
    use zerologstream_core::parser::build_log_entry;

    #[test]
    fn hybrid_dsl_filters_level_source_and_exclude() {
        let sources = vec![
            SourceMeta {
                id: 0,
                name: "api-gw".into(),
                kind: SourceKind::Docker,
                total_lines: 0,
                error_lines: 0,
                connected: true,
            },
            SourceMeta {
                id: 1,
                name: "worker".into(),
                kind: SourceKind::File,
                total_lines: 0,
                error_lines: 0,
                connected: true,
            },
        ];

        let e1 = build_log_entry(1, 100, 0, Bytes::from_static(b"ERROR stripe timeout"));
        let e2 = build_log_entry(2, 101, 0, Bytes::from_static(b"ERROR healthcheck timeout"));
        let e3 = build_log_entry(3, 102, 1, Bytes::from_static(b"ERROR stripe timeout"));
        let e4 = build_log_entry(4, 103, 0, Bytes::from_static(b"INFO stripe ok"));

        let q = QueryFilter::parse("level>=warn source:api -healthcheck", None);
        assert!(q.matches(&e1, &sources));
        assert!(!q.matches(&e2, &sources));
        assert!(!q.matches(&e3, &sources));
        assert!(!q.matches(&e4, &sources));
    }

    #[test]
    fn aggregates_error_groups_by_fingerprint() {
        let e1 = build_log_entry(
            1,
            100,
            0,
            Bytes::from_static(b"ERROR sensor-1 CRC mismatch"),
        );
        let e2 = build_log_entry(
            2,
            101,
            1,
            Bytes::from_static(b"ERROR sensor-2 CRC mismatch"),
        );
        let e3 = build_log_entry(3, 102, 0, Bytes::from_static(b"INFO all ok"));
        let groups = aggregate_error_groups(&[e1, e2, e3]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[0].affected_sources, 2);
    }
}
