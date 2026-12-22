use anyhow::{Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pnet_datalink::{Channel, interfaces};
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// Zeek-style Packet Inspector (`type = "pcap"`).
/// Extracts L3/L4 metadata, TLS ClientHello SNI hostnames, and cleartext L7 headers
/// (HTTP/FTP/Telnet) with automatic secret redaction.
pub struct PacketInspectorSource {
    id: SourceId,
    name: String,
    iface_name: Option<String>,
}

impl PacketInspectorSource {
    #[must_use]
    pub const fn new(id: SourceId, name: String, iface_name: Option<String>) -> Self {
        Self {
            id,
            name,
            iface_name,
        }
    }
}

#[async_trait]
impl LogSource for PacketInspectorSource {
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
        let all_ifaces = interfaces();
        let iface = if let Some(ref target) = self.iface_name {
            all_ifaces
                .into_iter()
                .find(|i| i.name == *target)
                .with_context(|| format!("network interface '{target}' not found"))?
        } else {
            all_ifaces
                .into_iter()
                .find(|i| !i.is_loopback() && i.is_up() && !i.ips.is_empty())
                .context("no active non-loopback network interface found for pcap")?
        };

        let Channel::Ethernet(_, mut rx) = pnet_datalink::channel(&iface, Default::default())
            .with_context(|| format!("failed to open packet capture on '{}'", iface.name))?
        else {
            anyhow::bail!("unsupported datalink channel type");
        };

        let sid = self.id;
        tokio::task::spawn_blocking(move || {
            while !cancel.is_cancelled() {
                let Ok(frame) = rx.next() else { continue };
                if let Some(line) = inspect_ethernet_frame(frame) {
                    let clean = redact_secrets(Bytes::from(line));
                    let _ = tx.send(RawBatch {
                        source_id: sid,
                        ingest_ts_ns: now_ns(),
                        lines: vec![clean],
                    });
                }
            }
        })
        .await?;

        Ok(())
    }
}

/// Inspects an Ethernet frame and emits a compact JSON telemetry line for TLS SNI
/// or cleartext L7 HTTP/FTP/Telnet traffic.
#[must_use]
pub fn inspect_ethernet_frame(frame: &[u8]) -> Option<String> {
    let parsed = SlicedPacket::from_ethernet(frame).ok()?;

    let (src_ip, dst_ip) = match parsed.net? {
        NetSlice::Ipv4(ip4) => (
            ip4.header().source_addr().to_string(),
            ip4.header().destination_addr().to_string(),
        ),
        NetSlice::Ipv6(ip6) => (
            ip6.header().source_addr().to_string(),
            ip6.header().destination_addr().to_string(),
        ),
        NetSlice::Arp(_) => return None,
    };

    let (proto, src_port, dst_port, payload) = match parsed.transport? {
        TransportSlice::Tcp(tcp) => (
            "tcp",
            tcp.source_port(),
            tcp.destination_port(),
            tcp.payload(),
        ),
        TransportSlice::Udp(udp) => (
            "udp",
            udp.source_port(),
            udp.destination_port(),
            udp.payload(),
        ),
        _ => return None,
    };

    if payload.is_empty() {
        return None;
    }

    if let Some(sni) = extract_tls_sni(payload) {
        return Some(format!(
            r#"{{"level":"INFO","user":"tls-sni","src_ip":"{src_ip}:{src_port}","dst_ip":"{sni}:{dst_port}","msg":"tls sni -> {dst_ip}"}}"#
        ));
    }

    if let Some(summary) = extract_cleartext_l7(payload) {
        let escaped = summary.replace('"', "'");
        return Some(format!(
            r#"{{"level":"WARN","user":"{proto}","src_ip":"{src_ip}:{src_port}","dst_ip":"{dst_ip}:{dst_port}","msg":"cleartext: {escaped}"}}"#
        ));
    }

    None
}

/// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello payload.
#[must_use]
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    // TLS Record: ContentType=0x16 (Handshake), Version (2B), Length (2B)
    if data.len() < 43 || data[0] != 0x16 || data[5] != 0x01 {
        return None;
    }
    // Handshake ClientHello starts at byte 5:
    // 5..9: type(1)+len(3), 9..11: version(2), 11..43: random(32)
    let mut pos = 43;
    if pos >= data.len() {
        return None;
    }
    let session_id_len = usize::from(data[pos]);
    pos += 1 + session_id_len;
    if pos + 2 > data.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos >= data.len() {
        return None;
    }
    let comp_len = usize::from(data[pos]);
    pos += 1 + comp_len;
    if pos + 2 > data.len() {
        return None;
    }
    let exts_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let exts_end = (pos + exts_len).min(data.len());

    while pos + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // SNI extension: list_len(2), name_type(1 == 0x00), name_len(2), hostname
            let name_type = data[pos + 2];
            let name_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
            if name_type == 0x00 && pos + 5 + name_len <= exts_end {
                return std::str::from_utf8(&data[pos + 5..pos + 5 + name_len])
                    .ok()
                    .map(str::to_string);
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts cleartext L7 HTTP/FTP/Telnet request line when unencrypted traffic is seen.
#[must_use]
pub fn extract_cleartext_l7(payload: &[u8]) -> Option<String> {
    const PREFIXES: [&[u8]; 7] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HTTP/1.",
        b"USER ",
        b"PASS ",
    ];
    if !PREFIXES.iter().any(|p| payload.starts_with(p)) {
        return None;
    }
    let line_end = payload
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(payload.len())
        .min(120);
    std::str::from_utf8(&payload[..line_end])
        .ok()
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_cleartext_http_request_line() {
        let req = b"GET /login?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(
            extract_cleartext_l7(req).as_deref(),
            Some("GET /login?token=abc HTTP/1.1")
        );
        assert!(extract_cleartext_l7(&[0x16, 0x03, 0x01, 0x00]).is_none());
    }

    #[test]
    fn extracts_tls_sni_from_client_hello() {
        // Construct minimal TLS ClientHello with SNI "instagram.com"
        let host = b"instagram.com";
        let sni_ext_len = 5 + host.len();
        let exts_len = 4 + sni_ext_len;
        let mut pkt = vec![0x16, 0x03, 0x01, 0x00, 0x00]; // Record header
        pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // Handshake header
        pkt.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        pkt.extend_from_slice(&[0_u8; 32]); // Random (now at offset 43)
        pkt.push(0); // Session ID len
        pkt.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites
        pkt.extend_from_slice(&[0x01, 0x00]); // Compression
        pkt.extend_from_slice(&(exts_len as u16).to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00]); // SNI ext type
        pkt.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        pkt.extend_from_slice(&((sni_ext_len - 2) as u16).to_be_bytes());
        pkt.push(0x00); // host_name
        pkt.extend_from_slice(&(host.len() as u16).to_be_bytes());
        pkt.extend_from_slice(host);

        assert_eq!(extract_tls_sni(&pkt).as_deref(), Some("instagram.com"));
    }
}
