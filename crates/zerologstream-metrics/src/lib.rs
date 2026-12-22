#![forbid(unsafe_code)]

//! Real-time sliding-window HDRHistogram metrics & EWMA/Z-score anomaly burst detection
//! for ZeroLogStream (by VALDOOS).

use std::collections::VecDeque;

use hdrhistogram::Histogram;
use memchr::memmem;
use zerologstream_core::LogEntry;

/// Immutable snapshot of live system health & anomaly status for TUI/IPC rendering.
#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    pub lines_per_sec: f64,
    pub error_rate_pct: f64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub anomaly_active: bool,
    pub anomaly_z_score: f64,
    pub sparkline: Vec<u64>,
    pub daily_errors: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct TimeBucket {
    sec: i64,
    total: u64,
    errors: u64,
}

/// Sliding-window metrics engine with `hdrhistogram` latency quantiles and EWMA anomaly detector.
pub struct MetricsEngine {
    window_secs: usize,
    z_threshold: f64,
    buckets: VecDeque<TimeBucket>,
    latency_hist: Histogram<u64>,
    ewma_err_rate: f64,
    ewma_var: f64,
    samples_seen: u64,
    current_day_index: i64,
    daily_errors: u64,
}

impl MetricsEngine {
    #[must_use]
    pub fn new(window_secs: usize, z_threshold: f64) -> Self {
        let hist = Histogram::<u64>::new_with_bounds(1, 600_000, 2)
            .expect("static histogram bounds are valid");
        Self {
            window_secs: window_secs.max(10),
            z_threshold,
            buckets: VecDeque::with_capacity(window_secs.min(600)),
            latency_hist: hist,
            ewma_err_rate: 0.0,
            ewma_var: 0.0,
            samples_seen: 0,
            current_day_index: -1,
            daily_errors: 0,
        }
    }

    /// Ingests a batch of [`LogEntry`] items and updates sliding buckets, latency histogram,
    /// daily error counter (resets at UTC midnight), and EWMA/Z-score anomaly state.
    pub fn observe_batch(&mut self, entries: &[LogEntry]) {
        for entry in entries {
            let sec = entry.ingest_ts_ns.div_euclid(1_000_000_000);
            let day = sec.div_euclid(86_400);
            if self.current_day_index != day {
                self.current_day_index = day;
                self.daily_errors = 0;
            }

            let is_err = entry.level.is_error();
            if is_err {
                self.daily_errors += 1;
            }

            if self.buckets.back().is_none_or(|b| b.sec != sec) {
                // Close previous bucket into EWMA before starting a new second.
                if let Some(&prev) = self.buckets.back() {
                    self.update_ewma(prev);
                }
                self.buckets.push_back(TimeBucket {
                    sec,
                    total: 0,
                    errors: 0,
                });
                while self.buckets.len() > self.window_secs {
                    self.buckets.pop_front();
                }
            }

            if let Some(back) = self.buckets.back_mut() {
                back.total += 1;
                if is_err {
                    back.errors += 1;
                }
            }

            if let Some(lat_ms) = extract_latency_ms(&entry.raw) {
                let clamped = lat_ms.clamp(1, 600_000);
                let _ = self.latency_hist.record(clamped);
            }
        }
    }

    fn update_ewma(&mut self, bucket: TimeBucket) {
        if bucket.total == 0 {
            return;
        }
        let rate = (bucket.errors as f64 / bucket.total as f64) * 100.0;
        if self.samples_seen == 0 {
            self.ewma_err_rate = rate;
            self.ewma_var = 1.0;
        } else {
            const ALPHA: f64 = 0.2;
            let diff = rate - self.ewma_err_rate;
            self.ewma_err_rate += ALPHA * diff;
            self.ewma_var = (1.0 - ALPHA) * (self.ewma_var + ALPHA * diff * diff);
        }
        self.samples_seen += 1;
    }

    /// Produces a lightweight [`MetricsSnapshot`] for TUI rendering.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut total_window = 0_u64;
        let mut err_window = 0_u64;
        for b in &self.buckets {
            total_window += b.total;
            err_window += b.errors;
        }

        let active_secs = self.buckets.len().max(1) as f64;
        let lines_per_sec = total_window as f64 / active_secs;
        let error_rate_pct = if total_window > 0 {
            (err_window as f64 / total_window as f64) * 100.0
        } else {
            0.0
        };

        let latest_rate = self
            .buckets
            .back()
            .filter(|b| b.total > 0)
            .map_or(0.0, |b| (b.errors as f64 / b.total as f64) * 100.0);

        let std_dev = self.ewma_var.sqrt().max(0.5);
        let z_score = if self.samples_seen >= 5 {
            (latest_rate - self.ewma_err_rate) / std_dev
        } else {
            0.0
        };

        let sparkline: Vec<u64> = self
            .buckets
            .iter()
            .rev()
            .take(16)
            .map(|b| b.total)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        MetricsSnapshot {
            lines_per_sec,
            error_rate_pct,
            p50_ms: self.latency_hist.value_at_quantile(0.50),
            p95_ms: self.latency_hist.value_at_quantile(0.95),
            p99_ms: self.latency_hist.value_at_quantile(0.99),
            anomaly_active: z_score >= self.z_threshold,
            anomaly_z_score: z_score,
            sparkline,
            daily_errors: self.daily_errors,
        }
    }
}

/// Zero-alloc fast-path extractor for common latency keys (`latency_ms`, `duration_ms`, `elapsed`, `rt`).
#[must_use]
pub fn extract_latency_ms(raw: &[u8]) -> Option<u64> {
    const KEYS: [&[u8]; 4] = [b"latency_ms", b"duration_ms", b"elapsed", b"rt"];
    for key in KEYS {
        if let Some(pos) = memmem::find(raw, key) {
            let mut idx = pos + key.len();
            while idx < raw.len() && matches!(raw[idx], b'"' | b':' | b'=' | b' ') {
                idx += 1;
            }
            let start = idx;
            while idx < raw.len() && raw[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx > start
                && let Ok(s) = std::str::from_utf8(&raw[start..idx])
                && let Ok(val) = s.parse::<u64>()
            {
                return Some(val);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use zerologstream_core::parser::build_log_entry;

    #[test]
    fn computes_latency_quantiles_and_detects_anomaly_spike() {
        let mut engine = MetricsEngine::new(60, 2.0);
        // 10 baseline seconds with ~0% error
        for sec in 1..=10 {
            let mut batch = Vec::new();
            for i in 0..20 {
                let ts = sec * 1_000_000_000 + i;
                batch.push(build_log_entry(
                    i as u64,
                    ts,
                    0,
                    Bytes::from_static(b"INFO ok latency_ms=25"),
                ));
            }
            engine.observe_batch(&batch);
        }

        // Sudden 100% error spike in sec 11
        let spike: Vec<LogEntry> = (0..20)
            .map(|i| {
                build_log_entry(
                    i as u64,
                    11 * 1_000_000_000 + i,
                    0,
                    Bytes::from_static(b"ERROR crash latency_ms=420"),
                )
            })
            .collect();
        engine.observe_batch(&spike);

        let snap = engine.snapshot();
        assert!(snap.p95_ms >= 25);
        assert!(snap.anomaly_active);
        assert!(snap.anomaly_z_score >= 2.0);
        assert_eq!(snap.daily_errors, 20);
    }
}
