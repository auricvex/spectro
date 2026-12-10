//! OTLP relay example: a relay mounted in axum, one request, print the
//! status, exit.
//!
//! Mirrors `axum_telemetry.rs`: it serves one request and exits, so it
//! can run under `cargo test --examples` as well as
//! `cargo run --example relay_axum --features relay`.
//!
//! The fake upstream answers 200 to every batch; the relay
//! authenticates the fixed test token, stamps the device id, and
//! forwards the empty batch upstream. Nothing here talks to a live
//! backend.

use std::sync::Arc;

use async_trait::async_trait;
use spectro::relay::{AuthError, Authenticator, Identity, RelayRequest, RelayService};
use spectro::{Exporter, RetryPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The test authenticator: only the fixed token is accepted.
#[derive(Debug)]
struct TestAuth;

#[async_trait]
impl Authenticator for TestAuth {
    async fn authenticate(&self, request: &RelayRequest<'_>) -> Result<Identity, AuthError> {
        let token = request.headers().get("authorization").and_then(|value| value.to_str().ok());
        match token {
            Some("Bearer test-token") => Ok(Identity::new("device-1")
                .with_scope("telemetry:traces")
                .with_scope("telemetry:logs")),
            _ => Err(AuthError::Unauthorized),
        }
    }
}

#[allow(clippy::print_stdout)]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Fake upstream collector: answers 200 to every batch.
    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let upstream_port = upstream_listener.local_addr()?.port();
    let upstream = axum::Router::new()
        .route("/v1/traces", axum::routing::post(|| async { "ok" }))
        .route("/v1/logs", axum::routing::post(|| async { "ok" }));
    let upstream_server =
        tokio::spawn(async move { axum::serve(upstream_listener, upstream).await });

    let relay = RelayService::builder()
        .authenticator(Arc::new(TestAuth))
        .upstream(
            Exporter::builder()
                .endpoint(format!("http://127.0.0.1:{upstream_port}"))
                .basic_auth("upstream-user", "upstream-token")
                .retry_policy(
                    RetryPolicy::recommended()
                        .with_initial_delay(std::time::Duration::from_millis(1))
                        .with_max_delay(std::time::Duration::from_millis(1))
                        .with_max_jitter(std::time::Duration::ZERO),
                )
                .build(),
        )
        .build()?;
    let app = axum::Router::new()
        .route_service("/v1/traces", relay.clone())
        .route_service("/v1/logs", relay);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
    stream
        .write_all(b"POST /v1/traces HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-type: application/x-protobuf\r\nauthorization: Bearer test-token\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        .await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    println!("response: {}", text.lines().next().unwrap_or(""));
    server.abort();
    upstream_server.abort();
    Ok(())
}
