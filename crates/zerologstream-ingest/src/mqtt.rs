use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use bytes::Bytes;
use crossbeam_channel::Sender;
use rumqttc::{AsyncClient, Event, Incoming, MqttOptions, QoS};
use tokio_util::sync::CancellationToken;
use zerologstream_core::{SourceId, SourceKind, redact_secrets};

use crate::{LogSource, RawBatch, now_ns};

/// MQTT Quality of Service level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MqttQos {
    AtMostOnce,
    AtLeastOnce,
    ExactlyOnce,
}

impl MqttQos {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::AtMostOnce => 0,
            Self::AtLeastOnce => 1,
            Self::ExactlyOnce => 2,
        }
    }

    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::AtLeastOnce,
            2 => Self::ExactlyOnce,
            _ => Self::AtMostOnce,
        }
    }

    #[must_use]
    pub const fn to_rumqttc(self) -> QoS {
        match self {
            Self::AtMostOnce => QoS::AtMostOnce,
            Self::AtLeastOnce => QoS::AtLeastOnce,
            Self::ExactlyOnce => QoS::ExactlyOnce,
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::AtMostOnce => Self::AtLeastOnce,
            Self::AtLeastOnce => Self::ExactlyOnce,
            Self::ExactlyOnce => Self::AtMostOnce,
        }
    }
}

/// Enterprise MQTT broker & PLC/sensor audit specification.
#[derive(Debug, Clone)]
pub struct MqttConnSpec {
    pub name: String,
    pub broker: String,
    pub port: u16,
    pub topics: Vec<String>,
    pub username: String,
    pub password: String,
    pub tls: bool,
    pub qos: MqttQos,
    pub offline_sec: u64,
    pub min_val: Option<f64>,
    pub max_val: Option<f64>,
}

impl MqttConnSpec {
    #[must_use]
    pub fn env_var_name(&self) -> String {
        let slug: String = self
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        format!("ZLS_MQTT_{}_PASS", slug.trim_matches('_'))
    }
}

fn build_mqtt_options(spec: &MqttConnSpec, suffix: &str) -> MqttOptions {
    let client_id = format!("zls-{suffix}-{}", std::process::id());
    let mut opts = MqttOptions::new(client_id, &spec.broker, spec.port);
    opts.set_keep_alive(Duration::from_secs(30));
    if !spec.username.is_empty() {
        opts.set_credentials(&spec.username, &spec.password);
    }
    if spec.tls {
        opts.set_transport(rumqttc::Transport::tls_with_default_config());
    }
    opts
}

/// Tests an MQTT broker connection live with a 5-second timeout.
pub async fn test_mqtt_connection(spec: &MqttConnSpec) -> Result<String> {
    let opts = build_mqtt_options(spec, "test");
    let (_client, mut eventloop) = AsyncClient::new(opts, 16);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match eventloop.poll().await {
                Ok(Event::Incoming(Incoming::ConnAck(ack))) => {
                    return Ok(format!(
                        "OK (MQTT) — {}:{} ({:?})",
                        spec.broker, spec.port, ack.code
                    ));
                }
                Ok(_) => {}
                Err(e) => bail!("MQTT connect failed: {e}"),
            }
        }
    })
    .await
    .context("MQTT connection test timed out after 5s")?
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn emit_mqtt_audit(source_name: &str, level: &str, topic: &str, msg: &str) -> Bytes {
    let raw = format!(
        r#"{{"source":"{}","level":"{}","user":"{}","msg":"{}"}}"#,
        json_escape(source_name),
        level,
        json_escape(topic),
        json_escape(msg),
    );
    redact_secrets(Bytes::from(raw))
}

fn is_plc_fault(payload_lower: &str) -> bool {
    [
        "nan",
        "e-stop",
        "estop",
        "emergency stop",
        "crc",
        "fault",
        "sensor offline",
        "overtemp",
        "overload",
        "alarm",
        "comm_err",
    ]
    .iter()
    .any(|kw| payload_lower.contains(kw))
}

fn extract_numeric_reading(payload: &str) -> Option<f64> {
    let trimmed = payload.trim();
    if let Ok(v) = trimmed.parse::<f64>()
        && v.is_finite()
    {
        return Some(v);
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(obj) = val.as_object()
    {
        for key in [
            "value",
            "val",
            "temp",
            "temperature",
            "pressure",
            "rpm",
            "voltage",
            "current",
        ] {
            if let Some(n) = obj.get(key).and_then(serde_json::Value::as_f64)
                && n.is_finite()
            {
                return Some(n);
            }
        }
    }
    None
}

fn classify_plc_message(spec: &MqttConnSpec, topic: &str, payload: &str) -> (&'static str, String) {
    let lower = payload.to_ascii_lowercase();
    if is_plc_fault(&lower) {
        return ("ERROR", format!("[PLC_SENSOR_FAULT] {topic} | {payload}"));
    }
    if let Some(val) = extract_numeric_reading(payload) {
        if let Some(min) = spec.min_val
            && val < min
        {
            return (
                "WARN",
                format!("[PLC_THRESHOLD_ALERT] {topic} | val={val} < min={min} | {payload}"),
            );
        }
        if let Some(max) = spec.max_val
            && val > max
        {
            return (
                "WARN",
                format!("[PLC_THRESHOLD_ALERT] {topic} | val={val} > max={max} | {payload}"),
            );
        }
    }
    ("INFO", format!("[MQTT_SENSOR] {topic} | {payload}"))
}

/// Real-time MQTT broker subscriber (`rumqttc`) with PLC/sensor fault, threshold & watchdog audit.
pub struct MqttSource {
    id: SourceId,
    spec: MqttConnSpec,
}

impl MqttSource {
    #[must_use]
    pub const fn new(id: SourceId, spec: MqttConnSpec) -> Self {
        Self { id, spec }
    }
}

#[async_trait]
impl LogSource for MqttSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn name(&self) -> &str {
        &self.spec.name
    }

    fn kind(&self) -> SourceKind {
        SourceKind::MqttPlc
    }

    async fn run(self: Box<Self>, tx: Sender<RawBatch>, cancel: CancellationToken) -> Result<()> {
        let suffix = format!("{}", self.id);
        let opts = build_mqtt_options(&self.spec, &suffix);
        let (client, mut eventloop) = AsyncClient::new(opts, 256);

        let qos = self.spec.qos.to_rumqttc();
        for topic in &self.spec.topics {
            let _ = client.subscribe(topic, qos).await;
        }

        let mut last_seen: HashMap<String, Instant> = HashMap::new();
        let mut offline_alerted: HashSet<String> = HashSet::new();
        let mut watchdog = tokio::time::interval(Duration::from_secs(5));

        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = watchdog.tick(), if self.spec.offline_sec > 0 => {
                    let threshold = Duration::from_secs(self.spec.offline_sec);
                    let mut alerts = Vec::new();
                    for (topic, ts) in &last_seen {
                        let silent = ts.elapsed();
                        if silent >= threshold && offline_alerted.insert(topic.clone()) {
                            alerts.push(emit_mqtt_audit(
                                &self.spec.name,
                                "WARN",
                                topic,
                                &format!("[PLC_HEARTBEAT_LOST] {topic} silent for {}s", silent.as_secs()),
                            ));
                        }
                    }
                    if !alerts.is_empty() {
                        let _ = tx.send(RawBatch {
                            source_id: self.id,
                            ingest_ts_ns: now_ns(),
                            lines: alerts,
                        });
                    }
                }
                ev = eventloop.poll() => {
                    match ev {
                        Ok(Event::Incoming(Incoming::Publish(p))) => {
                            let topic = p.topic.clone();
                            last_seen.insert(topic.clone(), Instant::now());
                            let mut batch = Vec::with_capacity(2);
                            if offline_alerted.remove(&topic) {
                                batch.push(emit_mqtt_audit(
                                    &self.spec.name,
                                    "INFO",
                                    &topic,
                                    &format!("[PLC_HEARTBEAT_RESTORED] {topic} online"),
                                ));
                            }
                            let payload = String::from_utf8_lossy(&p.payload);
                            let (level, msg) = classify_plc_message(&self.spec, &topic, &payload);
                            batch.push(emit_mqtt_audit(&self.spec.name, level, &topic, &msg));
                            let _ = tx.send(RawBatch {
                                source_id: self.id,
                                ingest_ts_ns: now_ns(),
                                lines: batch,
                            });
                        }
                        Ok(_) => {}
                        Err(_) => {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> MqttConnSpec {
        MqttConnSpec {
            name: "factory-mqtt".to_string(),
            broker: "127.0.0.1".to_string(),
            port: 1883,
            topics: vec!["factory/#".to_string()],
            username: String::new(),
            password: String::new(),
            tls: false,
            qos: MqttQos::AtLeastOnce,
            offline_sec: 60,
            min_val: Some(10.0),
            max_val: Some(85.0),
        }
    }

    #[test]
    fn detects_plc_fault_and_threshold_alerts() {
        let spec = sample_spec();
        let (lvl1, msg1) = classify_plc_message(&spec, "line1/plc01", r#"{"temp":92.5}"#);
        assert_eq!(lvl1, "WARN");
        assert!(msg1.contains("[PLC_THRESHOLD_ALERT]"));

        let (lvl2, msg2) = classify_plc_message(&spec, "line1/plc01", "E-STOP triggered");
        assert_eq!(lvl2, "ERROR");
        assert!(msg2.contains("[PLC_SENSOR_FAULT]"));

        let (lvl3, msg3) = classify_plc_message(&spec, "line1/plc01", r#"{"temp":45.0}"#);
        assert_eq!(lvl3, "INFO");
        assert!(msg3.contains("[MQTT_SENSOR]"));
    }

    #[test]
    fn formats_topic_enriched_audit_jsonl() {
        let line = emit_mqtt_audit(
            "factory-mqtt",
            "INFO",
            "factory/line1/temp",
            "[MQTT_SENSOR] factory/line1/temp | 42.1",
        );
        let text = String::from_utf8_lossy(&line);
        assert!(text.contains(r#""user":"factory/line1/temp""#));
        assert!(text.contains("[MQTT_SENSOR]"));
    }
}
