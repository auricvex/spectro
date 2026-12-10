//! Axum example: automatic request spans with spectro's tower middleware.
//!
//! Serves one route, makes one request to it, prints the response status,
//! and exits — so it can run under `cargo test --examples` as well as
//! `cargo run --example axum_telemetry --all-features`.
//!
//! The console metrics exporter prints the `http.server.request.duration`
//! histogram on shutdown; with no OTLP endpoint set, traces stay
//! console-only, as spectro always does.

use spectro::tower::TelemetryLayer;
use spectro::{Config, ExporterKind, MetricsConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[allow(clippy::print_stdout)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut guard = Config::builder()
        .service_name("axum-telemetry-example")
        .metrics(MetricsConfig::builder().exporter_kind(ExporterKind::Console).build())
        .init()?;
    let mut layer = TelemetryLayer::new();
    if let Some(metrics) = guard.metrics() {
        layer = layer.with_metrics(metrics);
    }
    let app = axum::Router::new()
        .route("/users/{id}", axum::routing::get(|| async { "user ok" }))
        .layer(layer);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    stream
        .write_all(b"GET /users/123 HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n")
        .await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    println!("response: {}", text.lines().next().unwrap_or(""));
    server.abort();
    guard.shutdown()?;
    Ok(())
}
