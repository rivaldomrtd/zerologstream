#![forbid(unsafe_code)]

//! Ingestion engine for ZeroLogStream (`LogSource` trait + File, Stdin & Docker).

pub mod database;
pub mod dns;
pub mod docker;
#[cfg(feature = "mikrotik")]
pub mod mikrotik;
#[cfg(feature = "mqtt")]
pub mod mqtt;
pub mod network;
#[cfg(feature = "pcap")]
pub mod pcap;
#[cfg(feature = "sqlserver")]
pub mod sqlserver;

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader, SeekFrom};
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

/// A batch of raw log lines emitted by a [`LogSource`].
#[derive(Debug)]
pub struct RawBatch {
    pub source_id: SourceId,
    pub ingest_ts_ns: i64,
    pub lines: Vec<Bytes>,
}

/// Uniform trait for all log/telemetry sources.
#[async_trait]
pub trait LogSource: Send + Sync {
    fn id(&self) -> SourceId;
    fn name(&self) -> &str;
    fn kind(&self) -> SourceKind;
    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()>;
}

/// Local file tailer with truncation/rotation detection and 16ms batching.
pub struct FileTailSource {
    id: SourceId,
    name: String,
    path: PathBuf,
}

impl FileTailSource {
    #[must_use]
    pub fn new(id: SourceId, path: PathBuf) -> Self {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file")
            .to_string();
        Self { id, name, path }
    }
}

#[async_trait]
impl LogSource for FileTailSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::File
    }

    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut offset: u64 = 0;
        let mut file = File::open(&self.path).await?;
        let meta = file.metadata().await?;
        // Start from last 64KB if file is large so initial screen has context immediately.
        if meta.len() > 65_536 {
            offset = meta.len() - 65_536;
            file.seek(SeekFrom::Start(offset)).await?;
        }

        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut line_buf = Vec::with_capacity(1024);
        let mut batch = Vec::with_capacity(256);
        let mut tick = tokio::time::interval(Duration::from_millis(16));

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    loop {
                        line_buf.clear();
                        let n = reader.read_until(b'\n', &mut line_buf).await?;
                        if n == 0 {
                            // Check for file truncation (copytruncate rotation).
                            if let Ok(m) = tokio::fs::metadata(&self.path).await
                                && m.len() < offset
                            {
                                offset = 0;
                                let f = File::open(&self.path).await?;
                                reader = BufReader::with_capacity(64 * 1024, f);
                            }
                            break;
                        }
                        offset += n as u64;
                        while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
                            line_buf.pop();
                        }
                        if !line_buf.is_empty() {
                            let clean = redact_secrets(Bytes::copy_from_slice(&line_buf));
                            batch.push(clean);
                            if batch.len() >= 1000 {
                                let _ = tx.send(RawBatch {
                                    source_id: self.id,
                                    ingest_ts_ns: now_ns(),
                                    lines: std::mem::take(&mut batch),
                                });
                            }
                        }
                    }
                    if !batch.is_empty() {
                        let _ = tx.send(RawBatch {
                            source_id: self.id,
                            ingest_ts_ns: now_ns(),
                            lines: std::mem::take(&mut batch),
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

/// Stdin/Pipe log source.
pub struct StdinSource {
    id: SourceId,
}

impl StdinSource {
    #[must_use]
    pub const fn new(id: SourceId) -> Self {
        Self { id }
    }
}

#[async_trait]
impl LogSource for StdinSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        "stdin"
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Stdin
    }

    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let stdin = tokio::io::stdin();
        let mut reader = BufReader::with_capacity(64 * 1024, stdin);
        let mut line_buf = Vec::with_capacity(1024);

        loop {
            line_buf.clear();
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = reader.read_until(b'\n', &mut line_buf) => {
                    let n = res?;
                    if n == 0 {
                        break;
                    }
                    while matches!(line_buf.last(), Some(b'\n' | b'\r')) {
                        line_buf.pop();
                    }
                    if !line_buf.is_empty() {
                        let clean = redact_secrets(Bytes::copy_from_slice(&line_buf));
                        let _ = tx.send(RawBatch {
                            source_id: self.id,
                            ingest_ts_ns: now_ns(),
                            lines: vec![clean],
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

#[inline]
#[must_use]
pub fn now_ns() -> i64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(dur.as_nanos()).unwrap_or(i64::MAX)
}
