use std::time::Duration;

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use reqwest::Client;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// Summary returned by [`test_mikrotik_connection`].
#[derive(Debug, Clone)]
pub struct MikroTikHealth {
    pub board_name: String,
    pub version: String,
    pub cpu_load: u64,
}

/// Native MikroTik RouterOS REST API v7 connector for enterprise monitoring:
/// System Resources (CPU/RAM), Interfaces (RX/TX), Simple Queues (per-user), & DHCP Leases.
pub struct MikroTikSource {
    id: SourceId,
    name: String,
    base_url: String,
    username: String,
    password: String,
    tls_insecure: bool,
    poll_interval: Duration,
}

impl MikroTikSource {
    /// Creates a new [`MikroTikSource`] validating that `base_url` uses HTTP(S).
    ///
    /// # Errors
    /// Returns an error if `base_url` does not start with `https://` or `http://`.
    pub fn new(
        id: SourceId,
        name: String,
        base_url: String,
        username: String,
        password: String,
        tls_insecure: bool,
        poll_interval_sec: u64,
    ) -> Result<Self> {
        let trimmed = base_url.trim_end_matches('/').to_string();
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
            bail!("invalid MikroTik base_url (must start with https:// or http://): {trimmed}");
        }
        Ok(Self {
            id,
            name,
            base_url: trimmed,
            username,
            password,
            tls_insecure,
            poll_interval: Duration::from_secs(poll_interval_sec.max(2)),
        })
    }
}

fn build_client(tls_insecure: bool) -> Result<Client> {
    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .danger_accept_invalid_certs(tls_insecure)
        .build()?;
    Ok(client)
}

/// Tests connectivity and credentials against RouterOS `/rest/system/resource`.
///
/// # Errors
/// Returns an error if the router is unreachable, TLS fails, or credentials are rejected.
pub async fn test_mikrotik_connection(
    base_url: &str,
    username: &str,
    password: &str,
    tls_insecure: bool,
) -> Result<MikroTikHealth> {
    let trimmed = base_url.trim_end_matches('/');
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        bail!("URL must start with https:// or http://");
    }
    let client = build_client(tls_insecure)?;
    let url = format!("{trimmed}/rest/system/resource");
    let resp = client
        .get(&url)
        .basic_auth(username, Some(password))
        .send()
        .await
        .with_context(|| format!("failed to reach MikroTik REST API at {url}"))?;

    if !resp.status().is_success() {
        bail!(
            "MikroTik returned HTTP {} (check username/password or /ip/service www-ssl)",
            resp.status()
        );
    }

    let val: Value = resp
        .json()
        .await
        .context("unexpected non-JSON response from MikroTik")?;

    Ok(MikroTikHealth {
        board_name: val
            .get("board-name")
            .and_then(Value::as_str)
            .unwrap_or("RouterOS")
            .to_string(),
        version: val
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("7.x")
            .to_string(),
        cpu_load: val
            .get("cpu-load")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
    })
}

#[async_trait]
impl LogSource for MikroTikSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Network
    }

    async fn run(self: Box<Self>, tx: Sender<RawBatch>, cancel: CancellationToken) -> Result<()> {
        let client = build_client(self.tls_insecure)?;
        let mut tick = tokio::time::interval(self.poll_interval);
        let mut poll_count = 0_u64;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    poll_count += 1;
                    let mut lines = Vec::new();

                    // 1. System Resource (CPU, RAM, Uptime)
                    let res_url = format!("{}/rest/system/resource", self.base_url);
                    if let Ok(resp) = client
                        .get(&res_url)
                        .basic_auth(&self.username, Some(&self.password))
                        .send()
                        .await
                        && let Ok(val) = resp.json::<Value>().await
                        && let Some(line) = format_mikrotik_resource(&val)
                    {
                        lines.push(redact_secrets(Bytes::from(line)));
                    }

                    // 2. Simple Queues (per-user bandwidth & drops)
                    let queue_url = format!("{}/rest/queue/simple", self.base_url);
                    if let Ok(resp) = client
                        .get(&queue_url)
                        .basic_auth(&self.username, Some(&self.password))
                        .send()
                        .await
                        && let Ok(items) = resp.json::<Vec<Value>>().await
                    {
                        for item in items {
                            if let Some(line) = format_mikrotik_queue(&item) {
                                lines.push(redact_secrets(Bytes::from(line)));
                            }
                        }
                    }

                    // 3. Running Interfaces (every 2 polls)
                    if poll_count % 2 == 1 {
                        let iface_url = format!("{}/rest/interface", self.base_url);
                        if let Ok(resp) = client
                            .get(&iface_url)
                            .basic_auth(&self.username, Some(&self.password))
                            .send()
                            .await
                            && let Ok(items) = resp.json::<Vec<Value>>().await
                        {
                            for item in items {
                                if let Some(line) = format_mikrotik_interface(&item) {
                                    lines.push(redact_secrets(Bytes::from(line)));
                                }
                            }
                        }
                    }

                    // 4. Active DHCP leases (every 6 polls)
                    if poll_count == 1 || poll_count.is_multiple_of(6) {
                        let lease_url = format!("{}/rest/ip/dhcp-server/lease", self.base_url);
                        if let Ok(resp) = client
                            .get(&lease_url)
                            .basic_auth(&self.username, Some(&self.password))
                            .send()
                            .await
                            && let Ok(items) = resp.json::<Vec<Value>>().await
                        {
                            for item in items {
                                if let Some(line) = format_mikrotik_lease(&item) {
                                    lines.push(redact_secrets(Bytes::from(line)));
                                }
                            }
                        }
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
        }
        Ok(())
    }
}

/// Formats RouterOS `/rest/system/resource` into a compact health line.
#[must_use]
pub fn format_mikrotik_resource(val: &Value) -> Option<String> {
    let board = val.get("board-name")?.as_str()?;
    let cpu = val
        .get("cpu-load")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let total_mem = val
        .get("total-memory")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1)
        .max(1);
    let free_mem = val
        .get("free-memory")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let mem_used_pct = 100_u64.saturating_sub((free_mem * 100) / total_mem);
    let uptime = val.get("uptime").and_then(Value::as_str).unwrap_or("0s");

    let level = if cpu >= 85 || mem_used_pct >= 90 {
        "WARN"
    } else {
        "INFO"
    };

    Some(format!(
        r#"{{"level":"{level}","user":"mikrotik-sys","src_ip":"{board}","dst_ip":"cpu={cpu}%","msg":"ram={mem_used_pct}% uptime={uptime}"}}"#
    ))
}

/// Formats RouterOS `/rest/interface` running interface entry.
#[must_use]
pub fn format_mikrotik_interface(val: &Value) -> Option<String> {
    let running = val
        .get("running")
        .and_then(Value::as_str)
        .unwrap_or("false");
    if running != "true" {
        return None;
    }
    let name = val.get("name")?.as_str()?;
    let rx_err = val.get("rx-error").and_then(Value::as_str).unwrap_or("0");
    let tx_err = val.get("tx-error").and_then(Value::as_str).unwrap_or("0");
    let level = if rx_err != "0" || tx_err != "0" {
        "WARN"
    } else {
        "INFO"
    };
    Some(format!(
        r#"{{"level":"{level}","user":"iface","src_ip":"{name}","dst_ip":"up","msg":"iface {name} rx_err={rx_err} tx_err={tx_err}"}}"#
    ))
}

/// Formats a RouterOS `/rest/queue/simple` JSON object into a compact telemetry line.
#[must_use]
pub fn format_mikrotik_queue(val: &Value) -> Option<String> {
    let name = val.get("name")?.as_str()?;
    let target = val
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or("0.0.0.0/0");
    let rate_str = val.get("rate").and_then(Value::as_str).unwrap_or("0/0");
    let (up_bps, down_bps) = rate_str.split_once('/').unwrap_or(("0", "0"));
    let tx_mbps = up_bps.parse::<f64>().unwrap_or(0.0) / 1_000_000.0;
    let rx_mbps = down_bps.parse::<f64>().unwrap_or(0.0) / 1_000_000.0;
    let dropped = val.get("dropped").and_then(Value::as_str).unwrap_or("0/0");

    let level = if rx_mbps >= 50.0 || tx_mbps >= 50.0 {
        "WARN"
    } else {
        "INFO"
    };

    Some(format!(
        r#"{{"level":"{level}","user":"{name}","src_ip":"{target}","dst_ip":"mikrotik","rx_mbps":{rx_mbps:.2},"tx_mbps":{tx_mbps:.2},"msg":"mikrotik queue (drop={dropped})"}}"#
    ))
}

/// Formats a RouterOS `/rest/ip/dhcp-server/lease` JSON object into a compact telemetry line.
#[must_use]
pub fn format_mikrotik_lease(val: &Value) -> Option<String> {
    let status = val.get("status").and_then(Value::as_str).unwrap_or("");
    if status != "bound" {
        return None;
    }
    let ip = val.get("address")?.as_str()?;
    let mac = val
        .get("mac-address")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let host = val
        .get("host-name")
        .and_then(Value::as_str)
        .unwrap_or("client");
    Some(format!(
        r#"{{"level":"INFO","user":"{host}","src_ip":"{ip}","dst_ip":"dhcp","msg":"mikrotik lease mac={mac}"}}"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn formats_mikrotik_queue_and_lease() {
        let q = json!({
            "name": "budi-laptop",
            "target": "10.10.1.25/32",
            "rate": "2500000/60000000",
            "dropped": "0/12"
        });
        let line = format_mikrotik_queue(&q).unwrap();
        assert!(line.contains("\"level\":\"WARN\""));
        assert!(line.contains("\"user\":\"budi-laptop\""));
        assert!(line.contains("\"rx_mbps\":60.00"));

        let lease = json!({
            "status": "bound",
            "address": "10.10.1.25",
            "mac-address": "AA:BB:CC:DD:EE:FF",
            "host-name": "budi-laptop"
        });
        let lease_line = format_mikrotik_lease(&lease).unwrap();
        assert!(lease_line.contains("AA:BB:CC:DD:EE:FF"));
    }

    #[test]
    fn formats_mikrotik_resource_and_interface() {
        let res = json!({
            "board-name": "CCR2004-1G-12S+2XS",
            "cpu-load": "92",
            "total-memory": "4294967296",
            "free-memory": "2147483648",
            "uptime": "12d4h"
        });
        let line = format_mikrotik_resource(&res).unwrap();
        assert!(line.contains("\"level\":\"WARN\""));
        assert!(line.contains("ram=50%"));

        let iface = json!({
            "name": "ether1-wan",
            "running": "true",
            "rx-error": "0",
            "tx-error": "0"
        });
        assert!(format_mikrotik_interface(&iface).is_some());
    }

    #[test]
    fn rejects_invalid_mikrotik_url() {
        assert!(
            MikroTikSource::new(
                0,
                "hq".into(),
                "ftp://192.168.88.1".into(),
                "admin".into(),
                "pass".into(),
                false,
                5
            )
            .is_err()
        );
    }
}
