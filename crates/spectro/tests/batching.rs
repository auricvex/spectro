//! Batching behaviour end-to-end against a fake OTLP/HTTP collector.
//!
//! One test only: the global subscriber can only be initialized once per
//! process, and each test file is its own process. The fake collector is a
//! minimal HTTP server that counts POSTs per signal path and answers 200
//! after a short delay, so exports are slow enough that a flood of spans
//! overflows the tiny trace queue.
//!
//! What this pins:
//! * custom batch settings are honoured end to end — traces, logs, and
//!   metrics each reach the collector on the configured schedule;
//! * a full queue drops instead of backpressuring: emitting far more
//!   spans than the queue can drain returns promptly, and flush and
//!   shutdown still succeed.
//!
//! What this cannot pin: the number of dropped spans/logs *as a live
//! count* — SDK 0.33.1 counts drops in private `AtomicUsize`s and
//! reports the total only as a `tracing` log event at shutdown, so the
//! count is known only after shutdown, through `Guard::stats()` (see
//! `tests/diagnostics.rs`, which pins it, and the `config::batch`
//! module docs). The metrics export timeout (spec default 30 s)
//! likewise has no knob on the thread-based periodic reader, so it is
//! documented, not tested.

#![cfg(all(feature = "traces", feature = "logs", feature = "metrics", feature = "otlp-http"))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use spectro::{Config, Exporter, LogsConfig, MetricsConfig, TracingConfig};

/// Per-signal request counts.
struct Counts {
    traces: AtomicUsize,
    logs: AtomicUsize,
    metrics: AtomicUsize,
}

/// Accept connections forever, handing each to a thread that answers 200
/// after `delay`.
///
/// Values are passed by value on purpose: they are moved into spawned
/// threads, so borrowing them would not live long enough.
#[allow(clippy::needless_pass_by_value)]
fn serve(listener: TcpListener, counts: Arc<Counts>, delay: Duration) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let counts = Arc::clone(&counts);
                thread::spawn(move || handle(stream, counts, delay));
            }
            Err(_) => return,
        }
    }
}

/// Read one HTTP request (headers + body), count it by path, answer 200.
#[allow(clippy::needless_pass_by_value)]
fn handle(stream: TcpStream, counts: Arc<Counts>, delay: Duration) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some(value) = line.strip_prefix("Content-Length:") {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if reader.read_exact(&mut body).is_err() {
        return;
    }
    if request_line.contains("/v1/traces") {
        counts.traces.fetch_add(1, Ordering::SeqCst);
    } else if request_line.contains("/v1/logs") {
        counts.logs.fetch_add(1, Ordering::SeqCst);
    } else if request_line.contains("/v1/metrics") {
        counts.metrics.fetch_add(1, Ordering::SeqCst);
    }
    // Slow export: with a 16-deep queue and a 50 ms schedule delay, the
    // batch thread drains far slower than the flood below produces.
    thread::sleep(delay);
    let _ = reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let _ = reader.get_mut().flush();
}

/// Wait until `get` reaches `want`, or `deadline` passes.
fn wait_until(mut get: impl FnMut() -> usize, want: usize, deadline: Duration) {
    let start = Instant::now();
    while get() < want && start.elapsed() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
}

#[tracing::instrument]
fn work() {
    tracing::info!("hello from a span");
}

#[test]
fn batching_exports_and_drops_without_backpressure() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake collector");
    let port = listener.local_addr().expect("local addr").port();
    let counts = Arc::new(Counts {
        traces: AtomicUsize::new(0),
        logs: AtomicUsize::new(0),
        metrics: AtomicUsize::new(0),
    });
    let server_counts = Arc::clone(&counts);
    thread::spawn(move || serve(listener, server_counts, Duration::from_millis(100)));

    let mut guard = Config::builder()
        .service_name("batching-test")
        .exporter(Exporter::builder().endpoint(format!("http://127.0.0.1:{port}")).build())
        .tracing(
            TracingConfig::builder()
                .batch_schedule_delay(Duration::from_millis(50))
                .batch_max_queue_size(16)
                .batch_max_export_batch_size(4)
                .build(),
        )
        .logs(
            LogsConfig::builder()
                .batch_schedule_delay(Duration::from_millis(50))
                .batch_max_queue_size(16)
                .batch_max_export_batch_size(4)
                .build(),
        )
        .metrics(MetricsConfig::builder().export_interval(Duration::from_millis(200)).build())
        .init()
        .expect("init with endpoint succeeds");

    // Phase 1: one span, one log, and one counter each reach the
    // collector on the configured schedule, proving the custom batch
    // settings and the metrics interval are honoured end to end.
    work();
    log::info!("hello from the log crate");
    if let Some(metrics) = guard.metrics() {
        metrics.counter("test_counter_total").add(1, &[]);
    }
    guard.flush().expect("flush succeeds");
    wait_until(|| counts.traces.load(Ordering::SeqCst), 1, Duration::from_secs(5));
    wait_until(|| counts.logs.load(Ordering::SeqCst), 1, Duration::from_secs(5));
    wait_until(|| counts.metrics.load(Ordering::SeqCst), 1, Duration::from_secs(5));
    assert!(counts.traces.load(Ordering::SeqCst) >= 1, "a trace batch must arrive");
    assert!(counts.logs.load(Ordering::SeqCst) >= 1, "a log batch must arrive");
    assert!(counts.metrics.load(Ordering::SeqCst) >= 1, "a metrics export must arrive");

    // Phase 2: flood the trace queue. The queue holds 16 spans and the
    // slow collector drains about 4 per 100 ms, so 2000 spans emitted in
    // a tight loop must mostly drop — and must return promptly, because
    // a full queue drops instead of backpressuring the request path.
    let start = Instant::now();
    for _ in 0..2000 {
        let _span = tracing::info_span!("flood");
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "emitting 2000 spans took {:?}; a full queue must not block",
        start.elapsed()
    );

    guard.flush().expect("flush after the flood succeeds");
    guard.shutdown().expect("shutdown succeeds");
}
