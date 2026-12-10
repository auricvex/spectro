//! Tower/axum HTTP server and client middleware (v1.1, S5).
//!
//! [`TelemetryLayer`] wraps any tower `Service` — an axum router
//! included, since axum is built on tower — and records one server span
//! per request, plus the `http.server.request.duration` histogram and the
//! `http.server.active_requests` gauge when a [`Metrics`] handle is
//! attached with [`TelemetryLayer::with_metrics`]. [`ClientTelemetryLayer`]
//! does the same for outgoing requests over any tower client service.
//!
//! This is library code, not a server: the layers never listen, bind, or
//! run an event loop — the application owns its server, spectro only
//! observes it (AGENTS.md §6 rule 5).
//!
//! # Server: axum
//!
//! Layer it on the router; axum inserts the matched route template
//! (`MatchedPath`) into the request extensions before the layer runs, so
//! the span and the histogram carry the route pattern (`/users/{id}`),
//! never the concrete URL. A request that reaches the layer without a
//! matched route — a bare tower service, or a route axum could not match
//! — is recorded under the single bounded label `"unknown"`.
//!
//! ```text
//! let app = Router::new()
//!     .route("/users/{id}", get(user))
//!     .layer(TelemetryLayer::new().with_metrics(metrics));
//! ```
//!
//! A runnable version of this lives in `examples/axum_telemetry.rs`.
//!
//! # Trace IDs in logs
//!
//! The request span is the active span for the whole request: the layer
//! enters it while the inner service runs, so `tracing` events emitted
//! by handlers — and JSON console lines, which carry the current span's
//! `trace_id`/`span_id` — belong to the request's trace. Incoming
//! `traceparent` headers are honoured: the request span becomes a child
//! of the propagated context, so a trace continues across services.
//!
//! # Client: tower services, and what is not covered
//!
//! [`ClientTelemetryLayer`] wraps any tower service that speaks
//! `http::Request`/`http::Response` (for example a hyper client), starts
//! one client span per request, injects the current trace context into
//! the outgoing headers, and records `http.client.request.duration` and
//! `http.client.active_requests`.
//!
//! It cannot wrap `reqwest::Client`: reqwest is not a tower `Service`, so
//! there is nothing for a tower layer to wrap. For reqwest, either use
//! the third-party `reqwest-middleware` crate with its `Middleware`
//! trait (spectro does not depend on it), or inject the current context
//! into a request yourself with [`inject_trace_headers`] before sending
//! it. For sqlx there is no middleware hook at all in sqlx's public API:
//! sqlx emits one `DEBUG` tracing event per statement (target
//! `sqlx::query`) and no spans, so wrap each query in an explicit span
//! — a `tracing::info_span!` with the `db.*` attributes, keeping
//! `db.query.text` to the statement with placeholders, never with the
//! bound values — and the query becomes a child of the request span.
//!
//! # Cardinality
//!
//! The same rule as [`crate::semconv`]: the route pattern is the label,
//! never the concrete URL, a user ID, or a request body. The duration
//! histogram carries only method, route, status code, scheme, and error
//! type; the active-requests gauge carries only method and scheme.
//!
//! # Span names and kinds
//!
//! The server span is named the fixed `"HTTP request"` and the client
//! span `"HTTP client request"` — `tracing` bakes span names into static
//! metadata, so the `{method} {route}` / `{method}` names the
//! conventions suggest cannot be built at runtime; method and route are
//! attributes, which is where backends group anyway. Both spans carry
//! `otel.kind` (`server` / `client`), unlike the standalone
//! [`crate::semconv::http_server_span`] helper, which leaves the kind
//! unset.
//!
//! # Why the live span is not built by `http_server_span`
//!
//! The request span must exist before the handler runs (so handler logs
//! land in it) but the status code is only known when the response
//! arrives. Recording the status onto the span afterwards would append
//! a second `http.response.status_code` attribute — the OpenTelemetry
//! layer extends attributes on record, it never replaces them — so the
//! layer creates the span with every field empty and records the
//! finished [`HttpServerExchange`]'s attributes exactly once, at the
//! end. The exchange stays the single source of truth for the values;
//! only the field declarations are repeated, because `tracing` needs
//! them at span-creation time.
//!
//! # Example
//!
//! ```rust
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use spectro::tower::TelemetryLayer;
//! use tower::{Layer, Service};
//!
//! let mut service = TelemetryLayer::new().layer(tower::service_fn(
//!     |_request: http::Request<()>| async {
//!         Ok::<_, std::convert::Infallible>(http::Response::new(()))
//!     },
//! ));
//! let request = http::Request::builder().uri("/users/123").body(())?;
//! let response = service.call(request).await?;
//! assert_eq!(response.status(), 200);
//! # Ok(())
//! # }
//! ```
//!
//! [`Metrics`]: crate::metrics::Metrics
//! [`HttpServerExchange`]: crate::semconv::HttpServerExchange

mod client;
mod headers;
mod server;

pub use client::{ClientTelemetryLayer, ClientTelemetryService};
pub use headers::inject_trace_headers;
use opentelemetry::metrics::UpDownCounter;
use opentelemetry::{KeyValue, Value};
pub use server::{TelemetryLayer, TelemetryService};
use tracing::Span;

/// Records finished-exchange attributes onto a span, exactly once each.
///
/// Only `String` and `i64` values occur in the exchanges spectro builds;
/// anything else is skipped rather than recorded wrong.
pub(crate) fn record_attributes(span: &Span, attributes: &[KeyValue]) {
    for attribute in attributes {
        match &attribute.value {
            Value::String(value) => {
                span.record(attribute.key.as_str(), value.as_str());
            }
            Value::I64(value) => {
                span.record(attribute.key.as_str(), *value);
            }
            _ => {}
        }
    }
}

/// The `network.protocol.version` string for an `http::Version`.
pub(crate) fn protocol_version(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_09 => "0.9",
        http::Version::HTTP_10 => "1.0",
        http::Version::HTTP_2 => "2",
        http::Version::HTTP_3 => "3",
        _ => "1.1",
    }
}

/// Decrements an active-requests gauge when dropped.
///
/// The middleware increments the gauge when the request starts and holds
/// one of these inside the response future, so the gauge returns to zero
/// even when the future is dropped or the inner service fails — the
/// decrement cannot be forgotten on any path out.
#[derive(Debug)]
pub(crate) struct ActiveGuard {
    counter: Option<UpDownCounter<i64>>,
    attributes: Vec<KeyValue>,
}

impl ActiveGuard {
    /// Creates the guard for `counter` (none when the layer has no
    /// metrics handle) with the attribute set the increment used, so the
    /// decrement lands on the same series.
    pub(crate) fn new(counter: Option<UpDownCounter<i64>>, attributes: Vec<KeyValue>) -> Self {
        Self { counter, attributes }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if let Some(counter) = &self.counter {
            counter.add(-1, &self.attributes);
        }
    }
}
