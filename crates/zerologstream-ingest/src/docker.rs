use anyhow::{Context, Result};
use async_trait::async_trait;
use bollard::Docker;
use bollard::container::{ListContainersOptions, LogOutput, LogsOptions};
use bytes::Bytes;
use crossbeam_channel::Sender;
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// Discovered running Docker container ready to stream.
#[derive(Debug, Clone)]
pub struct DiscoveredContainer {
    pub container_id: String,
    pub name: String,
}

/// Discovers running Docker containers matching an optional substring filter.
///
/// # Errors
/// Returns an error if the local Docker daemon socket is unreachable.
pub async fn discover_docker_containers(
    name_filter: Option<&str>,
) -> Result<Vec<DiscoveredContainer>> {
    let docker = Docker::connect_with_local_defaults()
        .context("failed to connect to local Docker daemon")?;

    let opts = ListContainersOptions::<String> {
        all: false,
        ..Default::default()
    };

    let containers = docker
        .list_containers(Some(opts))
        .await
        .context("failed to list running Docker containers")?;

    let mut out = Vec::new();
    for c in containers {
        let Some(id) = c.id else { continue };
        let raw_name = c
            .names
            .as_deref()
            .and_then(|n| n.first())
            .map_or_else(|| id.chars().take(12).collect(), |s| s.trim_start_matches('/').to_string());

        if let Some(filter) = name_filter
            && !raw_name.contains(filter)
        {
            continue;
        }
        out.push(DiscoveredContainer {
            container_id: id,
            name: raw_name,
        });
    }
    Ok(out)
}

/// Streams stdout/stderr from a single Docker container via `bollard`.
pub struct DockerContainerSource {
    id: SourceId,
    container_id: String,
    name: String,
}

impl DockerContainerSource {
    #[must_use]
    pub const fn new(id: SourceId, container_id: String, name: String) -> Self {
        Self {
            id,
            container_id,
            name,
        }
    }
}

#[async_trait]
impl LogSource for DockerContainerSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Docker
    }

    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let docker = Docker::connect_with_local_defaults()?;
        let opts = LogsOptions::<String> {
            follow: true,
            stdout: true,
            stderr: true,
            tail: "200".to_string(),
            ..Default::default()
        };

        let mut stream = docker.logs(&self.container_id, Some(opts));
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                next = stream.next() => {
                    let Some(item) = next else { break };
                    match item {
                        Ok(LogOutput::StdOut { message } | LogOutput::StdErr { message } | LogOutput::Console { message }) => {
                            for slice in message.split(|&b| b == b'\n') {
                                let trimmed = slice.strip_suffix(b"\r").unwrap_or(slice);
                                if !trimmed.is_empty() {
                                    let clean = redact_secrets(Bytes::copy_from_slice(trimmed));
                                    let _ = tx.send(RawBatch {
                                        source_id: self.id,
                                        ingest_ts_ns: now_ns(),
                                        lines: vec![clean],
                                    });
                                }
                            }
                        }
                        Ok(LogOutput::StdIn { .. }) => {}
                        Err(_) => break,
                    }
                }
            }
        }
        Ok(())
    }
}
