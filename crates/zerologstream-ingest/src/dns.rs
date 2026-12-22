use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// Pure-Rust DNS Audit Forwarder (`type = "dns_audit"`).
/// Forwards all DNS queries normally (never auto-blocks) and emits `WARN` alerts
/// for watchlist/suspicious domains so the auditor decides the action.
pub struct DnsAuditSource {
    id: SourceId,
    name: String,
    bind_addr: String,
    upstream: String,
    watchlist: Vec<String>,
}

impl DnsAuditSource {
    #[must_use]
    pub fn new(
        id: SourceId,
        name: String,
        bind_addr: String,
        upstream: String,
        watchlist: Vec<String>,
    ) -> Self {
        let normalized = watchlist
            .into_iter()
            .map(|w| w.trim().to_ascii_lowercase())
            .filter(|w| !w.is_empty())
            .collect();
        Self {
            id,
            name,
            bind_addr,
            upstream,
            watchlist: normalized,
        }
    }
}

#[async_trait]
impl LogSource for DnsAuditSource {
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
        let socket = std::sync::Arc::new(UdpSocket::bind(&self.bind_addr).await?);
        let upstream_addr: SocketAddr = self.upstream.parse()?;
        let mut buf = vec![0_u8; 4096];

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = socket.recv_from(&mut buf) => {
                    let Ok((n, client_addr)) = res else { continue };
                    let packet = buf[..n].to_vec();
                    if let Some(domain) = parse_dns_qname(&packet) {
                        let is_alert = is_watchlist_domain(&domain, &self.watchlist);
                        let (level, msg) = if is_alert {
                            ("WARN", "rogue/watchlist domain alert (auditor review)")
                        } else {
                            ("INFO", "dns query")
                        };
                        let line = format!(
                            r#"{{"level":"{level}","user":"dns","src_ip":"{}","dst_ip":"{domain}","msg":"{msg}"}}"#,
                            client_addr.ip(),
                        );
                        let clean = redact_secrets(Bytes::from(line));
                        let _ = tx.send(RawBatch {
                            source_id: self.id,
                            ingest_ts_ns: now_ns(),
                            lines: vec![clean],
                        });
                    }

                    // Always forward normally; auditor decides whether to block.
                    let sock_reply = std::sync::Arc::clone(&socket);
                    tokio::spawn(async move {
                        if let Ok(up) = UdpSocket::bind("0.0.0.0:0").await
                            && up.send_to(&packet, upstream_addr).await.is_ok()
                        {
                            let mut resp = [0_u8; 4096];
                            if let Ok(Ok((rn, _))) =
                                tokio::time::timeout(Duration::from_secs(2), up.recv_from(&mut resp)).await
                            {
                                let _ = sock_reply.send_to(&resp[..rn], client_addr).await;
                            }
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

/// Checks if a queried domain matches the user watchlist or built-in security risk patterns.
#[must_use]
pub fn is_watchlist_domain(domain: &str, watchlist: &[String]) -> bool {
    let lower = domain.to_ascii_lowercase();
    if lower.ends_with(".onion")
        || lower.contains("phish")
        || lower.contains("malware")
    {
        return true;
    }
    watchlist.iter().any(|w| lower == *w || lower.ends_with(&format!(".{w}")))
}

/// Extracts the first QNAME domain string from a raw DNS query packet (RFC 1035).
#[must_use]
pub fn parse_dns_qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 13 {
        return None;
    }
    let mut idx = 12;
    let mut labels = Vec::new();
    while idx < packet.len() {
        let len = usize::from(packet[idx]);
        idx += 1;
        if len == 0 {
            break;
        }
        if len >= 64 || idx + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[idx..idx + len]).ok()?;
        labels.push(label);
        idx += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_qname_from_raw_packet() {
        let mut pkt = vec![0_u8; 12];
        pkt.extend_from_slice(b"\x06tiktok\x03com\x00\x00\x01\x00\x01");
        assert_eq!(parse_dns_qname(&pkt).as_deref(), Some("tiktok.com"));
    }

    #[test]
    fn flags_watchlist_domains_without_blocking() {
        let wl = vec!["tiktok.com".to_string(), "instagram.com".to_string()];
        assert!(is_watchlist_domain("api.tiktok.com", &wl));
        assert!(is_watchlist_domain("badsite.onion", &wl));
        assert!(!is_watchlist_domain("docs.rust-lang.org", &wl));
    }
}
