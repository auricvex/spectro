//! OTLP relay integration tests through the public API: a real axum
//! app with the relay mounted (`route_service` on both paths) plus a
//! fake upstream collector that records the raw bytes it receives.
//!
//! The tests assert on the decoded bytes the upstream received — the
//! stamped identity, the redacted secrets, the upstream `Authorization`
//! header — and that the client's `Authorization` header was never
//! forwarded.

#![cfg(feature = "relay")]

#[cfg(test)]
#[path = "relay_support/mod.rs"]
mod support;

use std::sync::Arc;

use axum::http::StatusCode;
use opentelemetry_proto::tonic::common::v1::any_value::Value as ProtoValue;
use spectro::{Error, Exporter, Limits, Protocol, RelayService};
use support::*;

#[tokio::test]
async fn traces_forwarded_with_stamped_identity_and_redaction() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body =
        trace_batch(vec![span("login", vec![proto_kv("password", string_value("hunter2"))])]);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    let received = upstream.bodies.lock().unwrap().first().unwrap().clone();
    let attrs = trace_resource_attrs(&received);
    assert!(attrs.iter().any(|(key, value)| key == "device.id"
        && matches!(value, Some(ProtoValue::StringValue(id)) if id == "device-1")));
    assert!(!attrs.iter().any(|(key, value)| key == "device.id"
        && matches!(value, Some(ProtoValue::StringValue(id)) if id == "someone-else")));
    assert!(attrs.iter().any(|(key, value)| key == "service.name"
        && matches!(value, Some(ProtoValue::StringValue(name)) if name == "my-app")));
    let request = decode_traces(&received);
    let span_attrs = &request.resource_spans[0].scope_spans[0].spans[0].attributes;
    assert!(span_attrs.iter().any(|attribute| attribute.key == "password"
        && matches!(&attribute.value, Some(value)
            if matches!(&value.value, Some(ProtoValue::StringValue(text)) if text == "[redacted]"))));
    let authorization = upstream.authorization.lock().unwrap().first().unwrap().clone();
    assert_eq!(authorization.as_deref(), Some("Basic dXBzdHJlYW0tdXNlcjp1cHN0cmVhbS10b2tlbg=="));
    assert!(authorization.as_deref().is_some_and(|value| !value.contains(TEST_TOKEN)));
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn logs_forwarded_with_stamped_identity_and_redaction() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = log_batch(vec![log_record(
        vec![proto_kv("password", string_value("hunter2"))],
        "call home with Bearer abcdefghijklmnopqrstuvwxyz0123456789",
    )]);
    let (status, _) = post_batch(&relay_url, "/v1/logs", Some(TEST_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::OK);
    let received = upstream.bodies.lock().unwrap().first().unwrap().clone();
    let request = decode_logs(&received);
    let record = &request.resource_logs[0].scope_logs[0].log_records[0];
    assert!(record.attributes.iter().any(|attribute| attribute.key == "password"
        && matches!(&attribute.value, Some(value)
            if matches!(&value.value, Some(ProtoValue::StringValue(text)) if text == "[redacted]"))));
    let ProtoValue::StringValue(text) = record.body.as_ref().unwrap().value.clone().unwrap() else {
        panic!("a string log body must stay a string");
    };
    assert!(text.contains("[redacted]"));
    assert!(!text.contains("abcdefghijklmnopqrstuvwxyz0123456789"));
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn gzip_traces_and_logs_accepted() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let traces = gzip(&trace_batch(vec![span("GET /items", vec![])]));
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), Some("gzip"), traces).await;
    assert_eq!(status, StatusCode::OK);
    let logs = gzip(&log_batch(vec![log_record(vec![], "hello")]));
    let (status, _) =
        post_batch(&relay_url, "/v1/logs", Some(TEST_TOKEN), Some("gzip"), logs).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    let received = upstream.bodies.lock().unwrap().clone();
    assert_eq!(decode_traces(&received[0]).resource_spans[0].scope_spans[0].spans.len(), 1);
    assert_eq!(decode_logs(&received[1]).resource_logs[0].scope_logs[0].log_records.len(), 1);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn gzip_over_decompressed_cap_is_413() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let limits = Limits { max_body_bytes: 1024, ..Limits::default() };
    let relay = relay_for(&upstream_url, Some(limits));
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let big = "x".repeat(2000);
    let body = gzip(&trace_batch(vec![span("big", vec![proto_kv("data", string_value(&big))])]));
    assert!(body.len() < 1024, "wire body must fit the cap so only the decompressed size trips it");
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), Some("gzip"), body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn zip_bomb_shape_is_413() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let big = "a".repeat(2 * 1024 * 1024);
    let body = gzip(&trace_batch(vec![span("big", vec![proto_kv("data", string_value(&big))])]));
    assert!(body.len() < 10_000, "wire body is ~1 KB while the batch expands past 1 MiB");
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), Some("gzip"), body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn unknown_content_encoding_is_400() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), Some("br"), body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn wrong_content_type_is_415_and_unknown_path_is_404_and_get_is_405() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let client = reqwest::Client::new();
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let response = client
        .post(format!("{relay_url}/v1/traces"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("content-type", "text/plain")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let response = client
        .post(format!("{relay_url}/v1/metrics"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("content-type", "application/x-protobuf")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = client
        .get(format!("{relay_url}/v1/traces"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn bad_token_is_401_and_upstream_receives_nothing() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(BAD_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post_batch(&relay_url, "/v1/traces", None, None, vec![]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn missing_dpop_proof_is_401_and_upstream_receives_nothing() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_with_authenticator(&upstream_url, Arc::new(DpopRequiringAuth), None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let client = reqwest::Client::new();
    // A valid token with no DPoP proof header: 401, upstream
    // receives nothing.
    let response = client
        .post(format!("{relay_url}/v1/traces"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("content-type", "application/x-protobuf")
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    // The same token with a DPoP proof header: 200, upstream
    // receives the batch.
    let response = client
        .post(format!("{relay_url}/v1/traces"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("dpop", "test-proof")
        .header("content-type", "application/x-protobuf")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn revoked_token_is_403_and_unavailable_auth_is_503() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(REVOKED_TOKEN), None, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(UNAVAILABLE_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn missing_scope_is_403() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = log_batch(vec![log_record(vec![], "hello")]);
    let (status, _) = post_batch(&relay_url, "/v1/logs", Some(TRACES_ONLY_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TRACES_ONLY_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::OK);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn over_span_cap_is_429_with_retry_after() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let limits = Limits { max_spans_per_request: 1, ..Limits::default() };
    let relay = relay_for(&upstream_url, Some(limits));
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = trace_batch(vec![span("a", vec![]), span("b", vec![])]);
    let client = reqwest::Client::new();
    let response = client
        .post(format!("{relay_url}/v1/traces"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("content-type", "application/x-protobuf")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers().get("retry-after").unwrap(), "60");
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn over_wire_body_cap_is_413() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let limits = Limits { max_body_bytes: 10, ..Limits::default() };
    let relay = relay_for(&upstream_url, Some(limits));
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    assert!(body.len() > 10);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    upstream_handle.abort();
    relay_handle.abort();
}

#[test]
fn builder_rejects_missing_authenticator_upstream_protocol_and_zero_limits() {
    let upstream = Exporter::builder().endpoint("http://127.0.0.1:4318").build();
    let err = RelayService::builder().upstream(upstream.clone()).build().unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "relay.authenticator")
    );
    let err = RelayService::builder().authenticator(Arc::new(TestAuth)).build().unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "relay.upstream.endpoint")
    );
    let grpc =
        Exporter::builder().endpoint("http://127.0.0.1:4318").protocol(Protocol::Grpc).build();
    let err = RelayService::builder()
        .authenticator(Arc::new(TestAuth))
        .upstream(grpc)
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "relay.upstream.protocol")
    );
    let limits = Limits { max_body_bytes: 0, ..Limits::default() };
    let err = RelayService::builder()
        .authenticator(Arc::new(TestAuth))
        .upstream(upstream)
        .limits(limits)
        .build()
        .unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "relay.limits.max_body_bytes")
    );
}
