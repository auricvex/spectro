use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use tokio::net::TcpListener;

use super::*;

/// Shared state of the fake upstream collector.
#[derive(Clone, Default)]
struct FakeState {
    /// Requests received.
    hits: Arc<AtomicUsize>,
    /// Statuses to answer, in order; the last one repeats.
    statuses: Arc<Mutex<Vec<StatusCode>>>,
    /// `Authorization` values seen, in order.
    authorization: Arc<Mutex<Vec<Option<String>>>>,
    /// `Content-Encoding` values seen, in order.
    content_encoding: Arc<Mutex<Vec<Option<String>>>>,
}

/// The fake upstream handler: records the request headers and answers
/// the next configured status, always with `Retry-After: 0`, so a
/// throttled retry costs the test nothing.
async fn fake_handler(
    State(state): State<FakeState>,
    headers: HeaderMap,
) -> axum::response::Response {
    state.hits.fetch_add(1, Ordering::SeqCst);
    let header =
        |name: &str| headers.get(name).and_then(|value| value.to_str().ok()).map(str::to_string);
    state.authorization.lock().unwrap().push(header("authorization"));
    state.content_encoding.lock().unwrap().push(header("content-encoding"));
    let status = {
        let mut statuses = state.statuses.lock().unwrap();
        if statuses.len() > 1 {
            statuses.remove(0)
        } else if statuses.is_empty() {
            StatusCode::OK
        } else {
            statuses.first().copied().unwrap_or(StatusCode::OK)
        }
    };
    axum::response::Response::builder()
        .status(status)
        .header(RETRY_AFTER, "0")
        .body(axum::body::Body::empty())
        .unwrap()
}

/// Start the fake upstream on an ephemeral port; returns its base URL
/// and a handle to stop it.
async fn serve(state: FakeState) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/v1/traces", post(fake_handler))
        .route("/v1/logs", post(fake_handler))
        .with_state(state);
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, handle)
}

/// A retry policy that never waits on backoff, so tests run fast.
fn fast_policy() -> RetryPolicy {
    RetryPolicy::recommended()
        .with_initial_delay(Duration::from_millis(1))
        .with_max_delay(Duration::from_millis(1))
        .with_max_jitter(Duration::ZERO)
}

/// Build an upstream client pointed at `url`.
fn test_client(
    url: &str,
    compression: Option<Compression>,
    configure: impl Fn(crate::config::ExporterBuilder) -> crate::config::ExporterBuilder,
) -> UpstreamClient {
    let mut builder = Exporter::builder().endpoint(url).retry_policy(fast_policy());
    if let Some(compression) = compression {
        builder = builder.compression(compression);
    }
    UpstreamClient::new(&configure(builder).build()).unwrap()
}

#[tokio::test]
async fn retries_on_429_then_delivers_and_gzips() {
    let state = FakeState {
        statuses: Arc::new(Mutex::new(vec![StatusCode::TOO_MANY_REQUESTS, StatusCode::OK])),
        ..FakeState::default()
    };
    let (url, handle) = serve(state.clone()).await;
    let client = test_client(&url, Some(Compression::Gzip), |builder| builder);
    assert_eq!(
        client.post(Signal::Traces, b"{}").await,
        UpstreamOutcome::Delivered(StatusCode::OK)
    );
    assert_eq!(state.hits.load(Ordering::SeqCst), 2);
    let encodings = {
        let encodings = state.content_encoding.lock().unwrap();
        encodings.clone()
    };
    assert_eq!(encodings.len(), 2);
    assert!(encodings.iter().all(|value| value.as_deref() == Some("gzip")));
    handle.abort();
}

#[tokio::test]
async fn does_not_retry_on_401() {
    let state = FakeState {
        statuses: Arc::new(Mutex::new(vec![StatusCode::UNAUTHORIZED])),
        ..FakeState::default()
    };
    let (url, handle) = serve(state.clone()).await;
    let client = test_client(&url, None, |builder| builder);
    assert_eq!(
        client.post(Signal::Logs, b"{}").await,
        UpstreamOutcome::Delivered(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(state.hits.load(Ordering::SeqCst), 1);
    handle.abort();
}

#[tokio::test]
async fn basic_auth_header_is_built_from_the_exporter() {
    let state = FakeState::default();
    let (url, handle) = serve(state.clone()).await;
    let client =
        test_client(&url, None, |builder| builder.basic_auth("upstream-user", "upstream-token"));
    assert_eq!(
        client.post(Signal::Traces, b"{}").await,
        UpstreamOutcome::Delivered(StatusCode::OK)
    );
    assert_eq!(
        state.authorization.lock().unwrap().as_slice(),
        [Some("Basic dXBzdHJlYW0tdXNlcjp1cHN0cmVhbS10b2tlbg==".to_string())]
    );
    handle.abort();
}

#[test]
fn new_rejects_non_protobuf_protocol_and_missing_endpoint() {
    let grpc =
        Exporter::builder().endpoint("http://127.0.0.1:4318").protocol(Protocol::Grpc).build();
    assert!(matches!(UpstreamClient::new(&grpc), Err(Error::InvalidConfig { variable, .. })
        if variable == "relay.upstream.protocol"));
    let no_endpoint = Exporter::builder().build();
    assert!(matches!(UpstreamClient::new(&no_endpoint), Err(Error::InvalidConfig { variable, .. })
        if variable == "relay.upstream.endpoint"));
}

#[test]
fn retry_after_parsing() {
    assert_eq!(parse_retry_after(Some("120")), Some(Duration::from_secs(120)));
    assert_eq!(parse_retry_after(Some("  5  ")), Some(Duration::from_secs(5)));
    assert_eq!(parse_retry_after(Some("nonsense")), None);
    assert_eq!(parse_retry_after(None), None);
    // A past date is no delay at all.
    assert_eq!(parse_retry_after(Some("Fri, 31 Dec 1999 23:59:59 GMT")), None);
    // A future date is a delay of more than a year.
    let future = parse_retry_after(Some("Tue, 01 Jan 2030 00:00:00 GMT")).unwrap();
    assert!(future > Duration::from_secs(365 * 24 * 3_600));
}

#[test]
fn jitter_is_bounded() {
    assert_eq!(jitter(Duration::ZERO), Duration::ZERO);
    assert!(jitter(Duration::from_millis(100)) <= Duration::from_millis(100));
}
