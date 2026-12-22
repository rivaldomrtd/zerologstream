use std::process::Stdio;

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// TCP JSON-lines / Syslog network receiver.
pub struct TcpLineSource {
    id: SourceId,
    name: String,
    bind_addr: String,
}

impl TcpLineSource {
    #[must_use]
    pub const fn new(id: SourceId, name: String, bind_addr: String) -> Self {
        Self {
            id,
            name,
            bind_addr,
        }
    }
}

#[async_trait]
impl LogSource for TcpLineSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Network
    }

    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let listener = TcpListener::bind(&self.bind_addr).await?;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let tx_conn = tx.clone();
                    let cancel_conn = cancel.clone();
                    let sid = self.id;
                    tokio::spawn(async move {
                        let mut reader = BufReader::with_capacity(32 * 1024, stream);
                        let mut buf = Vec::with_capacity(1024);
                        loop {
                            buf.clear();
                            tokio::select! {
                                _ = cancel_conn.cancelled() => break,
                                res = reader.read_until(b'\n', &mut buf) => {
                                    let Ok(n) = res else { break };
                                    if n == 0 { break; }
                                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                                        buf.pop();
                                    }
                                    if !buf.is_empty() {
                                        let clean = redact_secrets(Bytes::copy_from_slice(&buf));
                                        let _ = tx_conn.send(RawBatch {
                                            source_id: sid,
                                            ingest_ts_ns: now_ns(),
                                            lines: vec![clean],
                                        });
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

/// UDP Syslog / JSON-lines network receiver (ideal for ZTE/MikroTik/Cisco routers).
pub struct UdpLineSource {
    id: SourceId,
    name: String,
    bind_addr: String,
}

impl UdpLineSource {
    #[must_use]
    pub const fn new(id: SourceId, name: String, bind_addr: String) -> Self {
        Self {
            id,
            name,
            bind_addr,
        }
    }
}

#[async_trait]
impl LogSource for UdpLineSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Network
    }

    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let socket = UdpSocket::bind(&self.bind_addr).await?;
        let mut buf = vec![0_u8; 65_535];

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = socket.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { continue };
                    let slice = buf[..n].trim_ascii();
                    if !slice.is_empty() {
                        let line = format!("[{}] {}", peer.ip(), String::from_utf8_lossy(slice));
                        let clean = redact_secrets(Bytes::from(line));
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

/// Universal external connector (`type = "exec"`) spawning any script/binary that emits
/// JSON lines or plain text to stdout (no shell invocation; direct `argv` execution).
pub struct ExecSource {
    id: SourceId,
    name: String,
    program: String,
    args: Vec<String>,
}

impl ExecSource {
    #[must_use]
    pub const fn new(id: SourceId, name: String, program: String, args: Vec<String>) -> Self {
        Self {
            id,
            name,
            program,
            args,
        }
    }
}

#[async_trait]
impl LogSource for ExecSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Network
    }

    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut child = Command::new(&self.program)
            .args(&self.args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;

        let Some(stdout) = child.stdout.take() else {
            return Ok(());
        };
        let mut reader = BufReader::with_capacity(32 * 1024, stdout);
        let mut buf = Vec::with_capacity(1024);

        loop {
            buf.clear();
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = reader.read_until(b'\n', &mut buf) => {
                    let n = res?;
                    if n == 0 { break; }
                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                        buf.pop();
                    }
                    if !buf.is_empty() {
                        let clean = redact_secrets(Bytes::copy_from_slice(&buf));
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
