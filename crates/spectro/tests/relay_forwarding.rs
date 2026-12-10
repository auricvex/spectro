//! OTLP relay integration tests, second half: upstream retry and
//! failure, sampling `partial_success`, empty batches, and the
//! scripted stats sequence.

#![cfg(feature = "relay")]

#[cfg(test)]
#[path = "relay_support/mod.rs"]
mod support;

use std::sync::Arc;

use axum::http::StatusCode;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceResponse;
use opentelemetry_proto::tonic::common::v1::any_value::Value as ProtoValue;
use prost::Message;
use spectro::{Limits, RelayStats, Rule, SamplingRules};
use support::*;

#[tokio::test]
async fn empty_batch_is_accepted() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let received = upstream.bodies.lock().unwrap().first().unwrap().clone();
    let request = decode_traces(&received);
    assert_eq!(request.resource_spans.len(), 1);
    assert_eq!(request.resource_spans[0].scope_spans.len(), 0);
    let attrs = trace_resource_attrs(&received);
    assert_eq!(attrs.len(), 2);
    assert!(attrs.iter().any(|(key, value)| key == "device.id"
        && matches!(value, Some(ProtoValue::StringValue(id)) if id == "device-1")));
    assert!(attrs.iter().any(|(key, value)| key == "example.group.id"
        && matches!(value, Some(ProtoValue::StringValue(id)) if id == "group-1")));
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn upstream_429_then_200_is_retried() {
    let upstream = UpstreamState {
        statuses: Arc::new(std::sync::Mutex::new(vec![
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::OK,
        ])),
        ..UpstreamState::default()
    };
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn upstream_401_is_not_retried_and_relay_answers_502() {
    let upstream = UpstreamState {
        statuses: Arc::new(std::sync::Mutex::new(vec![StatusCode::UNAUTHORIZED])),
        ..UpstreamState::default()
    };
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay.clone()).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(upstream.hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(relay.stats().upstream_errors, 1);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn upstream_down_is_502_and_counts_upstream_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);
    let upstream_url = format!("http://127.0.0.1:{dead_port}");
    let relay = relay_for(&upstream_url, None);
    let (relay_url, relay_handle) = serve_relay(relay.clone()).await;
    let body = trace_batch(vec![span("GET /items", vec![])]);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(relay.stats().upstream_errors, 1);
    relay_handle.abort();
}

#[tokio::test]
async fn sampling_partial_success_names_the_dropping_rule() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let rules = SamplingRules::new(vec![Rule::drop_route("/healthz").unwrap()]).unwrap();
    let relay = relay_with_sampling(&upstream_url, rules);
    let (relay_url, relay_handle) = serve_relay(relay.clone()).await;
    let body = trace_batch(vec![
        span("GET /healthz", vec![proto_kv("http.route", string_value("/healthz"))]),
        span("GET /other", vec![proto_kv("http.route", string_value("/other"))]),
    ]);
    let (status, response_body) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, body).await;
    assert_eq!(status, StatusCode::OK);
    let response = ExportTraceServiceResponse::decode(response_body.as_slice()).unwrap();
    let partial = response.partial_success.unwrap();
    assert_eq!(partial.rejected_spans, 1);
    assert_eq!(partial.error_message, "drop_route /healthz");
    let received = upstream.bodies.lock().unwrap().first().unwrap().clone();
    let request = decode_traces(&received);
    assert_eq!(request.resource_spans[0].scope_spans[0].spans.len(), 1);
    assert_eq!(request.resource_spans[0].scope_spans[0].spans[0].name, "GET /other");
    assert_eq!(relay.stats().spans_forwarded, 1);
    assert_eq!(relay.stats().spans_dropped_sampling, 1);
    upstream_handle.abort();
    relay_handle.abort();
}

#[tokio::test]
async fn stats_scripted_sequence() {
    let upstream = UpstreamState::default();
    let (upstream_url, upstream_handle) = serve_upstream(upstream.clone()).await;
    let limits = Limits { max_spans_per_request: 2, ..Limits::default() };
    let relay = relay_for(&upstream_url, Some(limits));
    let (relay_url, relay_handle) = serve_relay(relay.clone()).await;
    let client = reqwest::Client::new();

    let two_spans = trace_batch(vec![span("a", vec![]), span("b", vec![])]);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, two_spans).await;
    assert_eq!(status, StatusCode::OK);
    let one_log = log_batch(vec![log_record(vec![], "hello")]);
    let (status, _) = post_batch(&relay_url, "/v1/logs", Some(TEST_TOKEN), None, one_log).await;
    assert_eq!(status, StatusCode::OK);
    let gzipped = gzip(&trace_batch(vec![span("c", vec![])]));
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), Some("gzip"), gzipped).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(BAD_TOKEN), None, vec![]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = post_batch(&relay_url, "/v1/traces", Some(REVOKED_TOKEN), None, vec![]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let three_spans = trace_batch(vec![span("a", vec![]), span("b", vec![]), span("c", vec![])]);
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, three_spans).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let (status, _) =
        post_batch(&relay_url, "/v1/traces", Some(TEST_TOKEN), None, vec![0xff; 4]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let response = client
        .post(format!("{relay_url}/v1/traces"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("content-type", "text/plain")
        .body(vec![1, 2, 3])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let response = client
        .post(format!("{relay_url}/v1/metrics"))
        .header("authorization", format!("Bearer {TEST_TOKEN}"))
        .header("content-type", "application/x-protobuf")
        .body(vec![1, 2, 3])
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

    let forwarded_bytes: u64 = upstream
        .bodies
        .lock()
        .unwrap()
        .iter()
        .map(|body| u64::try_from(body.len()).unwrap_or(u64::MAX))
        .sum();
    assert_eq!(
        relay.stats(),
        RelayStats {
            requests_accepted: 3,
            requests_rejected_auth: 2,
            requests_rejected_limits: 1,
            // 400 + 415 + 405: the 404 is answered by the router, not
            // the relay, so the relay never counts it.
            requests_rejected_malformed: 3,
            spans_forwarded: 3,
            spans_dropped_sampling: 0,
            logs_forwarded: 1,
            upstream_errors: 0,
            bytes_forwarded: forwarded_bytes,
        }
    );
    upstream_handle.abort();
    relay_handle.abort();
}
