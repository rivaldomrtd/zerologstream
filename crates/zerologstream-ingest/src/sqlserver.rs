use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use tiberius::{Client, Config};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// Native pure-Rust async SQL Server (`tiberius`) log/error table poller.
pub struct SqlServerSource {
    id: SourceId,
    name: String,
    conn_str: String,
    query: String,
    poll_interval: Duration,
}

impl SqlServerSource {
    #[must_use]
    pub fn new(
        id: SourceId,
        name: String,
        conn_str: String,
        query: String,
        poll_interval_sec: u64,
    ) -> Self {
        Self {
            id,
            name,
            conn_str,
            query,
            poll_interval: Duration::from_secs(poll_interval_sec.max(1)),
        }
    }
}

async fn connect_tiberius(conn_str: &str) -> Result<Client<Compat<TcpStream>>> {
    let config = Config::from_ado_string(conn_str)
        .context("invalid SQL Server ADO.NET connection string")?;
    let addr = config.get_addr();
    let tcp = TcpStream::connect(&addr)
        .await
        .with_context(|| format!("failed to connect to SQL Server at {addr}"))?;
    tcp.set_nodelay(true)?;
    let client = Client::connect(config, tcp.compat_write())
        .await
        .context("SQL Server TDS handshake failed")?;
    Ok(client)
}

#[async_trait]
impl LogSource for SqlServerSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Database
    }

    async fn run(
        self: Box<Self>,
        tx: Sender<RawBatch>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut tick = tokio::time::interval(self.poll_interval);
        let mut client_opt = connect_tiberius(&self.conn_str).await.ok();

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    if client_opt.is_none() {
                        client_opt = connect_tiberius(&self.conn_str).await.ok();
                    }
                    let mut reset_client = false;
                    if let Some(ref mut client) = client_opt {
                        match client.simple_query(&self.query).await {
                            Ok(stream) => {
                                if let Ok(rows) = stream.into_first_result().await {
                                    let mut lines = Vec::with_capacity(rows.len());
                                    for row in rows {
                                        let mut line = String::from("{");
                                        for (idx, col) in row.columns().iter().enumerate() {
                                            if idx > 0 {
                                                line.push(',');
                                            }
                                            let val_str = row
                                                .try_get::<&str, _>(idx)
                                                .ok()
                                                .flatten()
                                                .map(str::to_string)
                                                .or_else(|| {
                                                    row.try_get::<i64, _>(idx)
                                                        .ok()
                                                        .flatten()
                                                        .map(|v| v.to_string())
                                                })
                                                .or_else(|| {
                                                    row.try_get::<i32, _>(idx)
                                                        .ok()
                                                        .flatten()
                                                        .map(|v| v.to_string())
                                                })
                                                .unwrap_or_else(|| "null".to_string());
                                            let escaped = val_str.replace('"', "\\\"");
                                            line.push_str(&format!("\"{}\":\"{}\"", col.name(), escaped));
                                        }
                                        line.push('}');
                                        lines.push(redact_secrets(Bytes::from(line)));
                                    }
                                    if !lines.is_empty() {
                                        let _ = tx.send(RawBatch {
                                            source_id: self.id,
                                            ingest_ts_ns: now_ns(),
                                            lines,
                                        });
                                    }
                                }
                            }
                            Err(_) => {
                                reset_client = true;
                            }
                        }
                    }
                    if reset_client {
                        client_opt = None;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Validates SQL table identifier (`^[a-zA-Z0-9_.]+$`) to prevent SQL injection.
fn validate_table_name(table: &str) -> Result<&str> {
    if table.is_empty()
        || !table
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
    {
        bail!("unsafe SQL Server audit table identifier: {table}");
    }
    Ok(table)
}

/// Writes an incident & self-healing audit record to SQL Server using parameterized `@P1..@P5`.
///
/// # Errors
/// Returns an error if the table identifier is invalid or SQL Server execution fails.
pub async fn write_sqlserver_audit(
    conn_str: &str,
    table: &str,
    playbook: &str,
    source: &str,
    diagnosis: &str,
    action_summary: &str,
    outcome: &str,
) -> Result<()> {
    let safe_table = validate_table_name(table)?;
    let mut client = connect_tiberius(conn_str).await?;
    let sql = format!(
        "INSERT INTO {safe_table} (playbook_name, source_name, diagnosis, action_summary, outcome) \
         VALUES (@P1, @P2, @P3, @P4, @P5)"
    );
    client
        .execute(
            sql,
            &[&playbook, &source, &diagnosis, &action_summary, &outcome],
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_sql_table_names() {
        assert!(validate_table_name("dbo.IncidentAuditLog").is_ok());
        assert!(validate_table_name("dbo.Logs; DROP TABLE Users--").is_err());
    }
}
