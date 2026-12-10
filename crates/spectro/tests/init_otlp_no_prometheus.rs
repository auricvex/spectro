//! OTLP-only export with the `prometheus` feature enabled: no Prometheus
//! listener starts, because the listener only starts when metrics use the
//! Prometheus exporter (the handle then carries a scraper) — with OTLP
//! metrics there is no scraper, so nothing binds `:9464`.
//!
//! One test only: the global subscriber can only be initialized once per
//! process, and each test file is its own process. The fake collector is a
//! minimal HTTP server that counts POSTs and always answers 200.

#![cfg(all(
    feature = "traces",
    feature = "logs",
    feature = "metrics",
    feature = "otlp-http",
    feature = "prometheus",
))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use spectro::{Config, Exporter};

/// Accept connections forever, handing each to a thread that answers 200.
// Values are passed by value on purpose: they are moved into spawned
// threads, so borrowing them would not live long enough.
#[allow(clippy::needless_pass_by_value)]
fn serve(listener: TcpListener, count: Arc<AtomicUsize>) {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let count = Arc::clone(&count);
                thread::spawn(move || handle(stream, count));
            }
            Err(_) => return,
        }
    }
}

/// Read one HTTP request (headers + body), count it, answer 200.
#[allow(clippy::needless_pass_by_value)]
fn handle(stream: TcpStream, count: Arc<AtomicUsize>) {
    let mut reader = BufReader::new(stream);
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
    count.fetch_add(1, Ordering::SeqCst);
    let _ = reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    let _ = reader.get_mut().flush();
}

#[test]
fn init_otlp_with_prometheus_feature_starts_no_listener() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake collector");
    let port = listener.local_addr().expect("local addr").port();
    let count = Arc::new(AtomicUsize::new(0));
    let server_count = Arc::clone(&count);
    thread::spawn(move || serve(listener, server_count));

    let mut guard = Config::builder()
        .service_name("init-otlp-no-prometheus-test")
        .exporter(Exporter::builder().endpoint(format!("http://127.0.0.1:{port}")).build())
        .init()
        .expect("init with endpoint succeeds");

    // OTLP-only export: the Prometheus listener never starts, even
    // though the feature is compiled in and its default is enabled —
    // no scraper exists for OTLP metrics, so there is nothing to serve.
    assert!(guard.prometheus_addr().is_none(), "no listener is running");
    let metrics = guard.metrics().expect("metrics enabled");
    metrics.counter("test_counter_total").add(1, &[]);

    guard.flush().expect("flush succeeds");

    // Flush waits for export, but count the requests defensively.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while count.load(Ordering::SeqCst) < 1 && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(count.load(Ordering::SeqCst) >= 1, "OTLP export reached the collector");

    guard.shutdown().expect("shutdown succeeds");
}
