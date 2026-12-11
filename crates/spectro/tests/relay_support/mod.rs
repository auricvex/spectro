//! Shared harness for the relay integration tests: a test
//! authenticator, a fake upstream collector, and batch builders.
//!
//! Everything here uses fixed test values only — never a real token,
//! never a live backend.

#![cfg(feature = "relay")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as ProtoValue;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue as ProtoKeyValue};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
use prost::Message;
use spectro::{
    AuthError, Authenticator, Exporter, Identity, Limits, RelayRequest, RelayService, RetryPolicy,
    SamplingRules,
};
use tokio::net::TcpListener;

/// The fixed bearer token the test authenticator accepts.
pub(crate) const TEST_TOKEN: &str = "test-token";
/// A token for an identity with traces scope only.
#[allow(dead_code)] // Used by tests/relay.rs only; shared via #[path].
pub(crate) const TRACES_ONLY_TOKEN: &str = "traces-only-token";
/// A token for a revoked device.
pub(crate) const REVOKED_TOKEN: &str = "revoked-token";
/// A token whose auth backend fails.
#[allow(dead_code)] // Used by tests/relay.rs only; shared via #[path].
pub(crate) const UNAVAILABLE_TOKEN: &str = "unavailable-token";
/// A token no identity holds.
pub(crate) const BAD_TOKEN: &str = "bad-token";
/// Upstream basic-auth username the relay is configured with.
pub(crate) const UPSTREAM_USER: &str = "upstream-user";
/// Upstream basic-auth password the relay is configured with.
pub(crate) const UPSTREAM_PASSWORD: &str = "upstream-token";

/// The test authenticator: `test-token` is device-1 with both scopes,
/// `traces-only-token` is device-1 with traces only, `revoked-token`
/// is forbidden, `unavailable-token` fails the backend, anything else
/// (or nothing) is unauthorized.
#[derive(Debug)]
pub(crate) struct TestAuth;

#[async_trait]
impl Authenticator for TestAuth {
    async fn authenticate(&self, request: &RelayRequest<'_>) -> Result<Identity, AuthError> {
        let token = request.headers().get("authorization").and_then(|value| value.to_str().ok());
        match token {
            Some("Bearer test-token") => Ok(Identity::new("device-1")
                .with_scope("telemetry:traces")
                .with_scope("telemetry:logs")
                .with_attribute("example.group.id", "group-1")),
            Some("Bearer traces-only-token") => {
                Ok(Identity::new("device-1").with_scope("telemetry:traces"))
            }
            Some("Bearer revoked-token") => Err(AuthError::Forbidden),
            Some("Bearer unavailable-token") => Err(AuthError::Unavailable),
            _ => Err(AuthError::Unauthorized),
        }
    }
}

/// The test authenticator for `DPoP`-bound tokens: the fixed test token
/// is accepted only when a `DPoP` proof header is present. This checks
/// presence only — a real host validates the proof with its `DPoP`
/// validator (see `spectro::relay::auth`).
#[derive(Debug)]
pub(crate) struct DpopRequiringAuth;

#[async_trait]
impl Authenticator for DpopRequiringAuth {
    async fn authenticate(&self, request: &RelayRequest<'_>) -> Result<Identity, AuthError> {
        let token = request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let has_proof = request.headers().contains_key("dpop");
        match (token, has_proof) {
            (Some(TEST_TOKEN), true) => Ok(Identity::new("device-1")
                .with_scope("telemetry:traces")
                .with_scope("telemetry:logs")),
            _ => Err(AuthError::Unauthorized),
        }
    }
}

/// What the fake upstream collector recorded.
#[derive(Clone, Default)]
pub(crate) struct UpstreamState {
    /// Requests received.
    pub(crate) hits: Arc<AtomicUsize>,
    /// Raw request bodies, in order.
    pub(crate) bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    /// `Authorization` values seen, in order.
    pub(crate) authorization: Arc<Mutex<Vec<Option<String>>>>,
    /// Statuses to answer, in order; the last one repeats.
    pub(crate) statuses: Arc<Mutex<Vec<StatusCode>>>,
}

/// The fake upstream handler: records the request and answers the next
/// configured status (200 by default), always with `Retry-After: 0`,
/// so a throttled retry costs the test nothing.
async fn upstream_handler(
    State(state): State<UpstreamState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    state.bodies.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(body.to_vec());
    let authorization =
        headers.get("authorization").and_then(|value| value.to_str().ok()).map(str::to_string);
    state
        .authorization
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(authorization);
    let status = {
        let mut statuses = state.statuses.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if statuses.len() > 1 {
            statuses.remove(0)
        } else if statuses.is_empty() {
            StatusCode::OK
        } else {
            statuses.first().copied().unwrap_or(StatusCode::OK)
        }
    };
    let Ok(response) = Response::builder()
        .status(status)
        .header("retry-after", "0")
        .body(axum::body::Body::empty())
    else {
        panic!("a test response builds");
    };
    response
}

/// Start the fake upstream on an ephemeral port; returns its base URL
/// and a handle to stop it.
pub(crate) async fn serve_upstream(state: UpstreamState) -> (String, tokio::task::JoinHandle<()>) {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("a test listener binds on an ephemeral port");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("a bound test listener has an address");
    };
    let url = format!("http://{addr}");
    let app = Router::new()
        .route("/v1/traces", post(upstream_handler))
        .route("/v1/logs", post(upstream_handler))
        .with_state(state);
    let handle = tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            panic!("a test server serves: {error}");
        }
    });
    (url, handle)
}

/// Start the relay app on an ephemeral port; returns its base URL and a
/// handle to stop it.
pub(crate) async fn serve_relay(relay: RelayService) -> (String, tokio::task::JoinHandle<()>) {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0").await else {
        panic!("a test listener binds on an ephemeral port");
    };
    let Ok(addr) = listener.local_addr() else {
        panic!("a bound test listener has an address");
    };
    let url = format!("http://{addr}");
    let app =
        Router::new().route_service("/v1/traces", relay.clone()).route_service("/v1/logs", relay);
    let handle = tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            panic!("a test server serves: {error}");
        }
    });
    (url, handle)
}

/// A retry policy that never waits on backoff, so tests run fast.
pub(crate) fn fast_policy() -> RetryPolicy {
    RetryPolicy::recommended()
        .with_initial_delay(Duration::from_millis(1))
        .with_max_delay(Duration::from_millis(1))
        .with_max_jitter(Duration::ZERO)
}

/// Build a relay pointed at `upstream_url`, with the test
/// authenticator, fast retries, and the given limits (or defaults).
pub(crate) fn relay_for(upstream_url: &str, limits: Option<Limits>) -> RelayService {
    relay_with_authenticator(upstream_url, Arc::new(TestAuth), limits)
}

/// Build a relay pointed at `upstream_url` with the given
/// authenticator, fast retries, and the given limits (or defaults).
pub(crate) fn relay_with_authenticator(
    upstream_url: &str,
    authenticator: Arc<dyn Authenticator>,
    limits: Option<Limits>,
) -> RelayService {
    let mut builder = RelayService::builder().authenticator(authenticator).upstream(
        Exporter::builder()
            .endpoint(upstream_url)
            .basic_auth(UPSTREAM_USER, UPSTREAM_PASSWORD)
            .retry_policy(fast_policy())
            .build(),
    );
    if let Some(limits) = limits {
        builder = builder.limits(limits);
    }
    let Ok(relay) = builder.build() else {
        panic!("a test relay builds");
    };
    relay
}

/// Build a relay pointed at `upstream_url` with sampling rules.
#[allow(dead_code)] // Used by tests/relay_forwarding.rs only; shared via #[path].
pub(crate) fn relay_with_sampling(upstream_url: &str, rules: SamplingRules) -> RelayService {
    RelayService::builder()
        .authenticator(Arc::new(TestAuth))
        .upstream(
            Exporter::builder()
                .endpoint(upstream_url)
                .basic_auth(UPSTREAM_USER, UPSTREAM_PASSWORD)
                .retry_policy(fast_policy())
                .build(),
        )
        .sampling_rules(rules)
        .build()
        .unwrap_or_else(|_| panic!("a test relay builds"))
}

/// POST a batch to the relay, returning the status and raw body.
/// `token` is the bearer token (`None` sends no `Authorization`
/// header); `encoding` is the `Content-Encoding` header value.
pub(crate) async fn post_batch(
    base: &str,
    path: &str,
    token: Option<&str>,
    encoding: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let client = reqwest::Client::new();
    let mut request = client
        .post(format!("{base}{path}"))
        .header("content-type", "application/x-protobuf")
        .body(body);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    if let Some(encoding) = encoding {
        request = request.header("content-encoding", encoding);
    }
    let Ok(response) = request.send().await else {
        panic!("a test request sends");
    };
    let Ok(status) = StatusCode::from_u16(response.status().as_u16()) else {
        panic!("a test response has a valid status");
    };
    let Ok(bytes) = response.bytes().await else {
        panic!("a test response body reads");
    };
    let bytes = bytes.to_vec();
    (status, bytes)
}

/// A string proto value.
pub(crate) fn string_value(text: &str) -> AnyValue {
    AnyValue { value: Some(ProtoValue::StringValue(text.to_string())) }
}

/// A proto attribute.
pub(crate) fn proto_kv(key: &str, value: AnyValue) -> ProtoKeyValue {
    ProtoKeyValue { key: key.to_string(), value: Some(value), key_strindex: 0 }
}

/// A span with the given name and attributes.
pub(crate) fn span(name: &str, attributes: Vec<ProtoKeyValue>) -> Span {
    Span { name: name.to_string(), attributes, ..Span::default() }
}

/// A traces request holding the spans, claiming a spoofed `device.id`.
pub(crate) fn trace_batch(spans: Vec<Span>) -> Vec<u8> {
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![
                    proto_kv("device.id", string_value("someone-else")),
                    proto_kv("service.name", string_value("my-app")),
                ],
                ..Resource::default()
            }),
            scope_spans: vec![ScopeSpans { spans, ..ScopeSpans::default() }],
            ..ResourceSpans::default()
        }],
    }
    .encode_to_vec()
}

/// A log record with the given attributes and string body.
pub(crate) fn log_record(attributes: Vec<ProtoKeyValue>, body: &str) -> LogRecord {
    LogRecord { attributes, body: Some(string_value(body)), ..LogRecord::default() }
}

/// A logs request holding the records, claiming a spoofed `device.id`.
pub(crate) fn log_batch(records: Vec<LogRecord>) -> Vec<u8> {
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![proto_kv("device.id", string_value("someone-else"))],
                ..Resource::default()
            }),
            scope_logs: vec![ScopeLogs { log_records: records, ..ScopeLogs::default() }],
            ..ResourceLogs::default()
        }],
    }
    .encode_to_vec()
}

/// Gzip `data` with the default compression level.
pub(crate) fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let Ok(()) = encoder.write_all(data) else {
        panic!("gzip encoding test data must succeed");
    };
    let Ok(gzipped) = encoder.finish() else {
        panic!("gzip encoding test data must succeed");
    };
    gzipped
}

/// Decode an upstream traces batch.
pub(crate) fn decode_traces(bytes: &[u8]) -> ExportTraceServiceRequest {
    let Ok(request) = ExportTraceServiceRequest::decode(bytes) else {
        panic!("upstream bytes must decode as traces");
    };
    request
}

/// Decode an upstream logs batch.
#[allow(dead_code)] // Used by tests/relay.rs only; shared via #[path].
pub(crate) fn decode_logs(bytes: &[u8]) -> ExportLogsServiceRequest {
    let Ok(request) = ExportLogsServiceRequest::decode(bytes) else {
        panic!("upstream bytes must decode as logs");
    };
    request
}

/// The resource attributes of the first resource in a traces batch.
pub(crate) fn trace_resource_attrs(bytes: &[u8]) -> Vec<(String, Option<ProtoValue>)> {
    let mut spans = decode_traces(bytes).resource_spans.into_iter();
    let Some(first) = spans.next() else {
        panic!("an upstream traces batch has a resource");
    };
    let Some(resource) = first.resource else {
        panic!("an upstream traces batch has a resource");
    };
    resource
        .attributes
        .iter()
        .map(|attribute| {
            (attribute.key.clone(), attribute.value.clone().and_then(|value| value.value))
        })
        .collect()
}
