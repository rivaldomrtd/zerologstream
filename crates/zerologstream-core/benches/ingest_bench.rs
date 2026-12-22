use bytes::Bytes;
use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use zerologstream_core::{
    BoundedRingBuffer, BufferConfig, SourceKind, fast_parse_line, parser::build_log_entry,
};

fn bench_fast_parse_and_ingest(c: &mut Criterion) {
    let sample_lines: Vec<Bytes> = (0..10_000)
        .map(|i| {
            Bytes::from(format!(
                r#"{{"ts":"2026-12-22T12:00:00Z","level":"{}","trace_id":"req-{}","sensor_id":"temp-04","temp":42.5,"msg":"telemetry ok"}}"#,
                if i % 20 == 0 { "ERROR" } else { "INFO" },
                i
            ))
        })
        .collect();

    let mut group = c.benchmark_group("zerologstream_core");
    group.throughput(Throughput::Elements(sample_lines.len() as u64));

    group.bench_with_input(
        BenchmarkId::new("fast_parse_10k_json", sample_lines.len()),
        &sample_lines,
        |b, lines| {
            b.iter(|| {
                for line in lines {
                    black_box(fast_parse_line(black_box(line)));
                }
            });
        },
    );

    group.bench_with_input(
        BenchmarkId::new("ring_buffer_ingest_10k", sample_lines.len()),
        &sample_lines,
        |b, lines| {
            b.iter(|| {
                let mut ring = BoundedRingBuffer::new(BufferConfig::default());
                let src = ring.register_source("bench", SourceKind::MqttPlc);
                for (idx, line) in lines.iter().enumerate() {
                    let id = ring.allocate_id();
                    ring.push(build_log_entry(id, idx as i64, src, line.clone()));
                }
                black_box(ring.len());
            });
        },
    );

    group.finish();
}

criterion_group!(benches, bench_fast_parse_and_ingest);
criterion_main!(benches);
