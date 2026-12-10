//! Relay HTTP responses: empty rejections and the 200 success body.
//!
//! Rejection bodies are always empty: the relay never echoes upstream
//! bodies or headers, and never returns detail a client could use to
//! probe the backend. The 200 body is the matching OTLP response,
//! reflecting the relay's own sampling decisions only — an upstream
//! `partial_success` body is ignored.

use bytes::Bytes;
use http::StatusCode;
use http::header::{CONTENT_TYPE, RETRY_AFTER};
use http_body_util::Full;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceResponse;
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTracePartialSuccess, ExportTraceServiceResponse,
};
use prost::Message;

use super::decode::Signal;

/// A relay HTTP response: status, headers, and a `Full<Bytes>` body.
pub(crate) type RelayResponse = http::Response<Full<Bytes>>;

/// Seconds a rate-limited client waits before retrying.
const RETRY_AFTER_SECONDS: &str = "60";

/// An empty response with this status.
///
/// The statuses used here are constants, so the builder cannot fail;
/// the fallback is unreachable in practice.
fn response(status: StatusCode) -> RelayResponse {
    http::Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| http::Response::new(Full::new(Bytes::new())))
}

/// An empty response with this status.
pub(crate) fn empty(status: StatusCode) -> RelayResponse {
    response(status)
}

/// A 429 response with a `Retry-After: 60` header, empty body.
pub(crate) fn too_many_requests() -> RelayResponse {
    http::Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(RETRY_AFTER, RETRY_AFTER_SECONDS)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| http::Response::new(Full::new(Bytes::new())))
}

/// A 200 response with `Content-Type: application/x-protobuf` and the
/// matching OTLP response body.
///
/// When sampling dropped spans, `partial_success` is set:
/// `rejected_spans` is the dropped count and `error_message` names the
/// rule that dropped them. Log responses never carry a
/// `partial_success`: log records are never sampled.
pub(crate) fn success(signal: Signal, dropped: u64, rule: Option<&str>) -> RelayResponse {
    let body = match signal {
        Signal::Traces => trace_success_body(dropped, rule),
        Signal::Logs => ExportLogsServiceResponse { partial_success: None }.encode_to_vec(),
    };
    http::Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| http::Response::new(Full::new(Bytes::new())))
}

/// The encoded `ExportTraceServiceResponse` for a traces request.
fn trace_success_body(dropped: u64, rule: Option<&str>) -> Vec<u8> {
    let partial_success = if dropped == 0 {
        None
    } else {
        Some(ExportTracePartialSuccess {
            rejected_spans: i64::try_from(dropped).unwrap_or(i64::MAX),
            error_message: rule.unwrap_or_default().to_string(),
        })
    };
    ExportTraceServiceResponse { partial_success }.encode_to_vec()
}
