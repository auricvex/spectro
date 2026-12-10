//! SDK self-diagnostics end to end: the startup line, `Guard::stats`,
//! and the `on_error` callback, against a fake OTLP/HTTP collector.
//!
//! One test only: the global subscriber can only be initialized once
//! per process, and each test file is its own process. The fake
//! collector answers 500 for traces, so every trace export fails and
//! the callback fires, and the big flood overflows the trace/log
//! queues, so the SDK emits its shutdown drop events — which the
//! diagnostics layer captures into `Guard::stats`. The startup line is
//! captured by wrapping `init()` in a scoped subscriber: the scoped
//! default shadows the global one on the test thread, so the line
//! lands in the capturing writer instead of on stdout.
//!
//! The flood/quiescence/probe shape is the same as in
//! `tests/shutdown.rs`: the batch-size trigger makes the workers
//! export aggressively, so the shutdown error is pinned by one probe
//! span and log emitted after the workers go quiet, not by the flood.

#![cfg(all(feature = "traces", feature = "logs", feature = "metrics", feature = "otlp-http"))]

use std::fmt::Debug;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use spectro::diagnostics::{DiagnosticError, Signal};
use spectro::{Config, Exporter, LogsConfig, MetricsConfig, TracingConfig};
use tracing_subscriber::fmt::writer::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::{Registry, fmt};

/// A capturing writer: `Arc<Mutex<Vec<u8>>>` does not implement
/// `MakeWriter` (`&Mutex` is not `io::Write`), so this small wrapper
/// locks the buffer per write instead.
#[derive(Clone, Debug)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

struct SharedWriterGuard<'a>(MutexGuard<'a, Vec<u8>>);

impl Write for SharedWriterGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl<'a> MakeWriter<'a> for SharedWriter {
    type Writer = SharedWriterGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        SharedWriterGuard(self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }
}

/// Read what a capturing writer received.
fn captured_text(writer: &SharedWriter) -> String {
    let bytes = writer.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Accept connections forever, handing each to a thread that answers
/// 500 for traces and 200 for everything else, after a long delay so
/// the batch workers fall behind the floods. Every completed request
/// bumps `requests`, so the test can observe when the workers go quiet.
#[allow(clippy::needless_pass_by_value)]
fn serve(listener: TcpListener, requests: Arc<AtomicUsize>) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let requests = Arc::clone(&requests);
                thread::spawn(move || handle(stream, &requests));
            }
            Err(_) => return,
        }
    }
}

/// Read one HTTP request, then answer it: 500 for traces (so the trace
/// export fails), 200 for logs and metrics.
#[allow(clippy::needless_pass_by_value)]
fn handle(stream: TcpStream, requests: &AtomicUsize) {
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
    // Slow export: a batch takes 500 ms, so the workers fall far
    // behind the big flood below and the queues stay full.
    thread::sleep(Duration::from_millis(500));
    let status = if request_line.contains("/v1/traces") {
        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"
    } else {
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    };
    let _ = reader.get_mut().write_all(status.as_bytes());
    let _ = reader.get_mut().flush();
    requests.fetch_add(1, Ordering::SeqCst);
}

/// Wait until no collector request has completed for a full second —
/// longer than one 500 ms export, so no export is in flight — or
/// `limit` elapses. Returns whether quiescence was observed.
fn wait_for_quiescence(requests: &AtomicUsize, limit: Duration) -> bool {
    let start = Instant::now();
    let mut last_count = requests.load(Ordering::SeqCst);
    let mut quiet_since = Instant::now();
    while start.elapsed() < limit {
        thread::sleep(Duration::from_millis(250));
        let count = requests.load(Ordering::SeqCst);
        if count == last_count {
            if quiet_since.elapsed() >= Duration::from_secs(1) {
                return true;
            }
        } else {
            last_count = count;
            quiet_since = Instant::now();
        }
    }
    false
}

/// Emit `count` spans and log events. Spans are entered so they
/// definitely flow to the batch processor on close.
fn flood(count: usize) {
    for _ in 0..count {
        tracing::info_span!("flood").in_scope(|| {
            tracing::info!("flood log");
        });
    }
}

#[test]
fn diagnostics_startup_line_stats_and_on_error() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake collector");
    let port = listener.local_addr().expect("local addr").port();
    let requests = Arc::new(AtomicUsize::new(0));
    thread::spawn({
        let requests = Arc::clone(&requests);
        move || serve(listener, requests)
    });

    let seen = Arc::new(Mutex::new(Vec::<DiagnosticError>::new()));
    let seen_in_callback = Arc::clone(&seen);

    // Capture the startup line: the scoped subscriber shadows the
    // global one on this thread while `init()` runs.
    let writer = SharedWriter(Arc::new(Mutex::new(Vec::new())));
    let subscriber =
        Registry::default().with(fmt::layer().with_writer(writer.clone()).with_ansi(false));
    let mut guard = tracing::subscriber::with_default(subscriber, || {
        Config::builder()
            .service_name("diagnostics-test")
            .exporter(
                Exporter::builder()
                    .endpoint(format!("http://127.0.0.1:{port}"))
                    .timeout(Duration::from_secs(2))
                    .build(),
            )
            .tracing(TracingConfig::builder().batch_schedule_delay(Duration::from_secs(60)).build())
            .logs(LogsConfig::builder().batch_schedule_delay(Duration::from_secs(60)).build())
            .metrics(MetricsConfig::builder().export_interval(Duration::from_secs(60)).build())
            .on_error(move |error| {
                seen_in_callback
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(error);
            })
            .init()
            .expect("init with endpoint succeeds")
    });

    // The startup line appears exactly once, with one field per
    // signal and the callback armed.
    let startup = captured_text(&writer);
    assert_eq!(
        startup.matches("Observability initialized").count(),
        1,
        "startup line appears once: {startup}"
    );
    assert!(startup.contains("traces=\"exporting\""), "traces export: {startup}");
    assert!(startup.contains("logs=\"exporting\""), "logs export: {startup}");
    assert!(startup.contains("metrics=\"exporting\""), "metrics export: {startup}");
    assert!(startup.contains("on_error=\"set\""), "callback armed: {startup}");

    // Before shutdown the drop counts are unknown — the SDK reports
    // them only at shutdown — while metrics, which cannot drop, is
    // already known to be zero.
    let stats = guard.stats();
    assert_eq!(stats.spans_dropped, None, "spans unknown until shutdown");
    assert_eq!(stats.logs_dropped, None, "logs unknown until shutdown");
    assert_eq!(stats.metrics_dropped, Some(0), "metrics never drop");
    assert_eq!(stats.trace_export_errors, 0);
    assert_eq!(stats.log_export_errors, 0);
    assert_eq!(stats.metrics_export_errors, 0);

    if let Some(metrics) = guard.metrics() {
        metrics.counter("diagnostics_test_total").add(1, &[]);
    }
    flood(5_000);
    assert!(
        wait_for_quiescence(&requests, Duration::from_secs(15)),
        "workers did not go quiet after the flood; the probe would be swept up"
    );
    tracing::info_span!("diagnostics_probe").in_scope(|| {
        tracing::info!("diagnostics probe log");
    });

    // Shutdown reports the failing trace export (via its flush-first
    // step), and is bounded by the configured 2 s exporter timeout
    // per provider.
    let started = Instant::now();
    let err = guard.shutdown().expect_err("shutdown must report the failing trace export");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "shutdown took {:?}; it must be bounded by the configured timeout",
        started.elapsed()
    );
    assert!(
        err.to_string().contains("trace flush"),
        "shutdown reports the first export error (via its flush-first step): {err}"
    );

    // After shutdown the drop totals are known, from the SDK's own
    // shutdown events — not estimated, not zero.
    let stats = guard.stats();
    let spans = stats.spans_dropped.expect("spans dropped is known after shutdown");
    assert!(spans >= 1, "at least one span dropped: {stats:?}");
    let logs = stats.logs_dropped.expect("logs dropped is known after shutdown");
    assert!(logs >= 1, "at least one log dropped: {stats:?}");
    assert_eq!(stats.metrics_dropped, Some(0), "metrics never drop");
    assert!(stats.trace_export_errors >= 1, "failing trace exports are counted: {stats:?}");
    assert_eq!(stats.metrics_export_errors, 0, "metrics exports succeed: {stats:?}");

    // The callback fired for the failing trace export — at least once;
    // it may fire more than once for one failure (the SDK event and
    // the flush that observed it), so only the presence is pinned.
    let seen = seen.lock().expect("seen lock is never poisoned");
    assert!(
        seen.iter().any(|error| error.signal == Signal::Traces),
        "on_error fired for traces: {seen:?}"
    );

    // A second shutdown is a no-op that returns `Ok(())`, and the
    // stats do not change.
    drop(seen);
    guard.shutdown().expect("second shutdown is a no-op");
    assert_eq!(guard.stats(), stats, "stats are stable after a second shutdown");
}
