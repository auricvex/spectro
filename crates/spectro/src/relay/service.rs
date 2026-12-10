//! The relay service: a leaf tower `Service` accepting OTLP/HTTP
//! protobuf traces and logs from untrusted clients.
//!
//! One request, in order (spec §4): route and method, content checks,
//! capped body read, gzip decompression, auth, scope, limits, decode
//! (stamp, redact, sample), forward, respond. The service terminates
//! the request — there is no `RelayLayer`, because a layer wraps an
//! inner service and the relay has nothing to wrap.
//!
//! The service never fails the call itself: every outcome is an HTTP
//! response, so `Error = Infallible` and mounting in axum is trivial.
//! Client headers are never forwarded upstream, and upstream response
//! bodies and headers are never passed through. Rejections are logged
//! at WARN with the device id (when known) and the reason only — never
//! the `Authorization` value, never body bytes.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, StatusCode};
use http_body::Body;
use http_body_util::Full;
use tower::Service;

use super::auth::{AuthError, Authenticator, Identity, RelayRequest};
use super::builder::RelayBuilder;
use super::decode::{ProcessError, ProcessedBatch, Signal, process_logs, process_traces};
use super::limits::{LimitStore, Limits};
use super::read::{BodyEncoding, DecompressError, ReadError, decompress_gzip, read_capped_body};
use super::respond::{self, RelayResponse};
use super::stats::{Counters, RelayStats};
use super::upstream::{UpstreamClient, UpstreamOutcome};
use crate::SamplingRules;
use crate::redaction::Redactor;

/// Scope an identity needs to send traces.
const TRACES_SCOPE: &str = "telemetry:traces";
/// Scope an identity needs to send logs.
const LOGS_SCOPE: &str = "telemetry:logs";
/// The inbound protobuf media type.
const PROTOBUF_MEDIA_TYPE: &str = "application/x-protobuf";

/// Shared relay state, behind one `Arc` so cloning the service is cheap.
#[derive(Debug)]
pub(crate) struct Shared {
    /// The host's authenticator.
    pub(crate) authenticator: Arc<dyn Authenticator>,
    /// The upstream client, built once at build time.
    pub(crate) upstream: UpstreamClient,
    /// Per-identity abuse controls.
    pub(crate) limits: Limits,
    /// Per-identity rate-limit state.
    pub(crate) limit_store: Arc<dyn LimitStore>,
    /// The redactor applied to relayed batches.
    pub(crate) redactor: Arc<dyn Redactor>,
    /// Sampling rules applied post-hoc to relayed spans, if any.
    pub(crate) sampling: Option<SamplingRules>,
    /// The live counters.
    pub(crate) counters: Counters,
}

/// Accepts OTLP/HTTP protobuf batches, authenticates them, enforces
/// limits, stamps the authenticated identity, redacts, and forwards
/// them upstream. Clone is cheap: all shared state is behind `Arc`.
#[derive(Clone)]
pub struct RelayService {
    /// Shared state.
    state: Arc<Shared>,
}

impl RelayService {
    /// Creates the builder.
    #[must_use]
    pub fn builder() -> RelayBuilder {
        RelayBuilder::new()
    }

    /// Snapshots the counters. All counts are exact: the relay measures
    /// them itself.
    #[must_use]
    pub fn stats(&self) -> RelayStats {
        self.state.counters.snapshot()
    }

    /// Creates a service from shared state, for the builder.
    pub(crate) fn from_shared(state: Shared) -> Self {
        Self { state: Arc::new(state) }
    }
}

impl std::fmt::Debug for RelayService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never prints credentials, headers, or bodies: the shared
        // state holds the upstream credential.
        f.debug_struct("RelayService").finish_non_exhaustive()
    }
}

impl<ReqBody> Service<http::Request<ReqBody>> for RelayService
where
    ReqBody: Body<Data = Bytes> + Send + 'static,
    ReqBody::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Response = http::Response<Full<Bytes>>;
    type Error = Infallible;
    type Future =
        std::pin::Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // Always ready: limits are enforced inside `call`, not via
        // backpressure.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<ReqBody>) -> Self::Future {
        let state = Arc::clone(&self.state);
        Box::pin(async move { Ok(handle(state, request).await) })
    }
}

/// One request, in order: route and method, content checks, capped
/// body read, gzip decompression, auth, scope, limits, decode, forward.
async fn handle<ReqBody>(state: Arc<Shared>, request: http::Request<ReqBody>) -> RelayResponse
where
    ReqBody: Body<Data = Bytes> + Send + 'static,
    ReqBody::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (parts, body) = request.into_parts();
    let signal = match route(&state, &parts) {
        Ok(signal) => signal,
        Err(response) => return response,
    };
    let encoding = match content_checks(&state, &parts.headers) {
        Ok(encoding) => encoding,
        Err(response) => return response,
    };
    let wire = match read_capped_body(body, state.limits.max_body_bytes).await {
        Ok(wire) => wire,
        Err(ReadError::TooLarge) => {
            return body_too_large(&state, "request body over max_body_bytes");
        }
        Err(ReadError::Frame) => return malformed(&state, "request body frame failed"),
    };
    let body = match encoding {
        BodyEncoding::Plain => wire,
        BodyEncoding::Gzip => match decompress_gzip(&wire, state.limits.max_body_bytes) {
            Ok(body) => body,
            Err(DecompressError::TooLarge) => {
                return body_too_large(&state, "decompressed body over max_body_bytes");
            }
            Err(DecompressError::Invalid) => {
                return malformed(&state, "gzip body failed to decode");
            }
        },
    };
    let identity = match authenticate(&state, &parts, &body).await {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if !has_scope(&identity, signal) {
        state.counters.inc_rejected_auth();
        warn_rejected_device(&identity.device_id, "identity lacks the scope for this signal");
        return respond::empty(StatusCode::FORBIDDEN);
    }
    if !state.limit_store.allow(&identity.device_id, &state.limits, body.len()).await {
        state.counters.inc_rejected_limits();
        warn_rejected_device(&identity.device_id, "rate limit or daily byte budget exceeded");
        return respond::too_many_requests();
    }
    let processed = match process(&state, signal, &body, &identity) {
        Ok(processed) => processed,
        Err(response) => return response,
    };
    forward(&state, signal, &processed).await
}

/// Step 1: dispatch on the path, then the method. Any other path is
/// 404; a non-`POST` method is 405. Both are malformed rejections.
fn route(state: &Shared, parts: &http::request::Parts) -> Result<Signal, RelayResponse> {
    let path = parts.uri.path();
    let signal = if path.ends_with("/v1/traces") {
        Signal::Traces
    } else if path.ends_with("/v1/logs") {
        Signal::Logs
    } else {
        state.counters.inc_rejected_malformed();
        warn_rejected("unknown relay path");
        return Err(respond::empty(StatusCode::NOT_FOUND));
    };
    if parts.method != Method::POST {
        state.counters.inc_rejected_malformed();
        warn_rejected("non-POST relay method");
        return Err(respond::empty(StatusCode::METHOD_NOT_ALLOWED));
    }
    Ok(signal)
}

/// Step 2: content checks from headers only. The media type must be
/// `application/x-protobuf` (415); the encoding must be absent,
/// `identity`, or `gzip` (400); a `Content-Length` over the cap is 413
/// without reading the body.
fn content_checks(
    state: &Shared,
    headers: &http::HeaderMap,
) -> Result<BodyEncoding, RelayResponse> {
    if !is_protobuf(headers) {
        state.counters.inc_rejected_malformed();
        warn_rejected("content-type is not application/x-protobuf");
        return Err(respond::empty(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    }
    let Some(encoding) = body_encoding(headers) else {
        return Err(malformed(state, "unknown content-encoding"));
    };
    if let Some(length) = content_length(headers) {
        if length > state.limits.max_body_bytes {
            return Err(body_too_large(state, "content-length over max_body_bytes"));
        }
    }
    Ok(encoding)
}

/// Whether `Content-Type` is `application/x-protobuf`, media type
/// compared case-insensitively with parameters ignored.
fn is_protobuf(headers: &http::HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(PROTOBUF_MEDIA_TYPE))
}

/// The inbound body encoding from `Content-Encoding`: absent or
/// `identity` is plain, `gzip` is compressed, anything else is `None`.
fn body_encoding(headers: &http::HeaderMap) -> Option<BodyEncoding> {
    let Some(value) = headers.get(CONTENT_ENCODING) else {
        return Some(BodyEncoding::Plain);
    };
    let Ok(value) = value.to_str() else { return None };
    let value = value.trim();
    if value.eq_ignore_ascii_case("identity") {
        Some(BodyEncoding::Plain)
    } else if value.eq_ignore_ascii_case("gzip") {
        Some(BodyEncoding::Gzip)
    } else {
        None
    }
}

/// The `Content-Length` header as a byte count, or `None` when absent
/// or unparsable (the streaming cap still bounds the body then).
fn content_length(headers: &http::HeaderMap) -> Option<usize> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

/// Step 4: authenticate with the capped, decompressed body. The auth
/// error maps to 401, 403, or 503, all counted as auth rejections.
async fn authenticate(
    state: &Shared,
    parts: &http::request::Parts,
    body: &[u8],
) -> Result<Identity, RelayResponse> {
    let request = RelayRequest::new(&parts.method, parts.uri.path(), &parts.headers, body);
    match state.authenticator.authenticate(&request).await {
        Ok(identity) => Ok(identity),
        Err(AuthError::Unauthorized) => {
            Err(auth_rejected(state, "unauthorized", StatusCode::UNAUTHORIZED))
        }
        Err(AuthError::Forbidden) => Err(auth_rejected(state, "forbidden", StatusCode::FORBIDDEN)),
        Err(AuthError::Unavailable) => {
            Err(auth_rejected(state, "auth backend unavailable", StatusCode::SERVICE_UNAVAILABLE))
        }
    }
}

/// Step 5: the signal for the path must be in the identity's scopes.
fn has_scope(identity: &Identity, signal: Signal) -> bool {
    let scope = match signal {
        Signal::Traces => TRACES_SCOPE,
        Signal::Logs => LOGS_SCOPE,
    };
    identity.scopes.iter().any(|held| held == scope)
}

/// Steps 7–11: decode, count-check, stamp, redact, sample. A malformed
/// body is 400; a batch over the span/log cap is 429.
fn process(
    state: &Shared,
    signal: Signal,
    body: &[u8],
    identity: &Identity,
) -> Result<ProcessedBatch, RelayResponse> {
    let result = match signal {
        Signal::Traces => process_traces(
            body,
            identity,
            state.redactor.as_ref(),
            state.sampling.as_ref(),
            state.limits.max_spans_per_request,
        ),
        Signal::Logs => {
            process_logs(body, identity, state.redactor.as_ref(), state.limits.max_logs_per_request)
        }
    };
    match result {
        Ok(processed) => Ok(processed),
        Err(ProcessError::Malformed) => {
            Err(malformed(state, "request body is not valid OTLP protobuf"))
        }
        Err(ProcessError::TooManySpans | ProcessError::TooManyLogs) => {
            state.counters.inc_rejected_limits();
            warn_rejected_device(&identity.device_id, "batch over the per-request span/log cap");
            Err(respond::too_many_requests())
        }
    }
}

/// Steps 12–14: forward upstream and respond. A 2xx upstream answer is
/// 200 with the relay's own `partial_success`; any other outcome is 502
/// with the upstream error counted.
async fn forward(state: &Shared, signal: Signal, processed: &ProcessedBatch) -> RelayResponse {
    match state.upstream.post(signal, &processed.bytes).await {
        UpstreamOutcome::Delivered(status) if status.is_success() => {
            state.counters.inc_accepted();
            state.counters.add_spans_forwarded(processed.spans_forwarded);
            state.counters.add_spans_dropped_sampling(processed.spans_dropped_sampling);
            state.counters.add_logs_forwarded(processed.logs_forwarded);
            state
                .counters
                .add_bytes_forwarded(u64::try_from(processed.bytes.len()).unwrap_or(u64::MAX));
            respond::success(
                signal,
                processed.spans_dropped_sampling,
                processed.dropped_rule.as_deref(),
            )
        }
        UpstreamOutcome::Delivered(_) | UpstreamOutcome::Failed => {
            state.counters.inc_upstream_errors();
            respond::empty(StatusCode::BAD_GATEWAY)
        }
    }
}

/// A malformed rejection: 400, empty body, counted and logged at WARN.
fn malformed(state: &Shared, reason: &str) -> RelayResponse {
    state.counters.inc_rejected_malformed();
    warn_rejected(reason);
    respond::empty(StatusCode::BAD_REQUEST)
}

/// An over-cap rejection: 413, empty body, counted and logged at WARN.
fn body_too_large(state: &Shared, reason: &str) -> RelayResponse {
    state.counters.inc_rejected_limits();
    warn_rejected(reason);
    respond::empty(StatusCode::PAYLOAD_TOO_LARGE)
}

/// An auth rejection: 401, 403, or 503, empty body, counted and logged
/// at WARN. The device id is not known yet at this point.
fn auth_rejected(state: &Shared, reason: &str, status: StatusCode) -> RelayResponse {
    state.counters.inc_rejected_auth();
    warn_rejected(reason);
    respond::empty(status)
}

/// Log a rejection at WARN with the reason only — never the
/// `Authorization` value, never body bytes.
fn warn_rejected(reason: &str) {
    tracing::warn!(reason, "relay request rejected");
}

/// Log a rejection at WARN with the device id and the reason only.
fn warn_rejected_device(device_id: &str, reason: &str) {
    tracing::warn!(device_id, reason, "relay request rejected");
}
