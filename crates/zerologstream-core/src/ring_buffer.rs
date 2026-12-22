use std::collections::VecDeque;

use crate::entry::{LogEntry, SourceId, SourceKind, SourceMeta};
use compact_str::CompactString;

/// Configuration for the in-memory bounded ring buffer (zero-disk by default).
#[derive(Debug, Clone, Copy)]
pub struct BufferConfig {
    pub max_lines: usize,
    pub max_bytes: usize,
}

impl Default for BufferConfig {
    fn default() -> Self {
        Self {
            max_lines: 200_000,
            max_bytes: 128 * 1024 * 1024,
        }
    }
}

/// Live buffer statistics for TUI & metrics.
#[derive(Debug, Clone, Copy, Default)]
pub struct BufferStats {
    pub current_lines: usize,
    pub current_bytes: usize,
    pub total_ingested: u64,
    pub total_evicted: u64,
    pub total_errors: u64,
}

/// Append-only bounded ring buffer keeping RAM strictly under budget.
#[derive(Debug)]
pub struct BoundedRingBuffer {
    config: BufferConfig,
    entries: VecDeque<LogEntry>,
    sources: Vec<SourceMeta>,
    current_bytes: usize,
    total_ingested: u64,
    total_evicted: u64,
    total_errors: u64,
    next_id: u64,
}

impl BoundedRingBuffer {
    #[must_use]
    pub fn new(config: BufferConfig) -> Self {
        Self {
            config,
            entries: VecDeque::with_capacity(config.max_lines.min(16_384)),
            sources: Vec::new(),
            current_bytes: 0,
            total_ingested: 0,
            total_evicted: 0,
            total_errors: 0,
            next_id: 1,
        }
    }

    /// Registers a new log source (or returns the existing [`SourceId`] on hot-reload).
    pub fn register_source(
        &mut self,
        name: impl Into<CompactString>,
        kind: SourceKind,
    ) -> SourceId {
        let name = name.into();
        if let Some(existing) = self
            .sources
            .iter()
            .find(|s| s.name == name && s.kind == kind)
        {
            return existing.id;
        }
        let id = u16::try_from(self.sources.len()).unwrap_or(u16::MAX);
        self.sources.push(SourceMeta {
            id,
            name,
            kind,
            total_lines: 0,
            error_lines: 0,
            connected: true,
        });
        id
    }

    /// Allocates the next monotonic sequence ID.
    pub fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Pushes a batch of entries, evicting oldest entries when line or byte limits are reached.
    pub fn push_batch(&mut self, batch: impl IntoIterator<Item = LogEntry>) {
        for entry in batch {
            self.push(entry);
        }
    }

    /// Pushes a single entry into the ring buffer.
    pub fn push(&mut self, entry: LogEntry) {
        let entry_bytes = entry.raw.len() + std::mem::size_of::<LogEntry>();
        self.total_ingested += 1;
        if entry.level.is_error() {
            self.total_errors += 1;
        }
        if let Some(src) = self.sources.get_mut(usize::from(entry.source_id)) {
            src.total_lines += 1;
            if entry.level.is_error() {
                src.error_lines += 1;
            }
        }

        self.entries.push_back(entry);
        self.current_bytes += entry_bytes;

        while self.entries.len() > self.config.max_lines
            || (self.current_bytes > self.config.max_bytes && self.entries.len() > 1)
        {
            if let Some(old) = self.entries.pop_front() {
                let old_bytes = old.raw.len() + std::mem::size_of::<LogEntry>();
                self.current_bytes = self.current_bytes.saturating_sub(old_bytes);
                self.total_evicted += 1;
            }
        }
    }

    #[must_use]
    pub fn stats(&self) -> BufferStats {
        BufferStats {
            current_lines: self.entries.len(),
            current_bytes: self.current_bytes,
            total_ingested: self.total_ingested,
            total_evicted: self.total_evicted,
            total_errors: self.total_errors,
        }
    }

    #[must_use]
    pub fn sources(&self) -> &[SourceMeta] {
        &self.sources
    }

    #[must_use]
    pub fn entries(&self) -> &VecDeque<LogEntry> {
        &self.entries
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::build_log_entry;
    use bytes::Bytes;

    #[test]
    fn evicts_oldest_when_max_lines_exceeded() {
        let mut buf = BoundedRingBuffer::new(BufferConfig {
            max_lines: 3,
            max_bytes: 1024 * 1024,
        });
        let src = buf.register_source("test", SourceKind::File);
        for i in 0..5 {
            let id = buf.allocate_id();
            buf.push(build_log_entry(
                id,
                i,
                src,
                Bytes::from(format!("INFO line {i}")),
            ));
        }
        assert_eq!(buf.len(), 3);
        assert_eq!(buf.stats().total_evicted, 2);
        assert_eq!(buf.entries().front().unwrap().id, 3);
    }
}
