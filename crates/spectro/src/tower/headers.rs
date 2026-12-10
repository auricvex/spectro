//! Header propagation helpers: extract an incoming trace context, inject
//! an outgoing one.
//!
//! Both go through the process-global propagator, so they honour whatever
//! the application configured (W3C `TraceContext` + Baggage by default, or
//! the legacy formats spectro supports). Headers that are not valid
//! UTF-8, or values that are not valid header values, are skipped rather
//! than failing the request.

use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use opentelemetry::Context;
use opentelemetry::propagation::{Extractor, Injector};

/// Reads trace context from an [`HeaderMap`].
#[derive(Debug)]
pub(crate) struct HeaderExtractor<'a>(pub(crate) &'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.to_str().ok()
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(HeaderName::as_str).collect()
    }
}

/// Writes trace context into an [`HeaderMap`].
#[derive(Debug)]
pub(crate) struct HeaderInjector<'a>(pub(crate) &'a mut HeaderMap);

impl Injector for HeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        if let (Ok(name), Ok(header_value)) =
            (HeaderName::from_bytes(key.as_bytes()), HeaderValue::from_str(&value))
        {
            self.0.insert(name, header_value);
        }
    }
}

/// Extracts the parent context from incoming request headers.
///
/// With no propagator installed, or no `traceparent` header, this is the
/// invalid (root) context and the request span becomes a trace root.
pub(crate) fn extract_context(headers: &HeaderMap) -> Context {
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.extract(&HeaderExtractor(headers))
    })
}

/// Injects `context` into outgoing request headers.
pub(crate) fn inject_context(context: &Context, headers: &mut HeaderMap) {
    opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.inject_context(context, &mut HeaderInjector(headers));
    });
}

/// Injects the current trace context (`traceparent`, plus `baggage` when
/// present) into `headers`, for HTTP clients spectro does not wrap.
///
/// `reqwest` in particular: call this on the request headers before
/// sending, and the downstream service sees the request as part of the
/// current trace. With no propagator installed this writes nothing.
///
/// # Example
///
/// ```rust
/// use spectro::tower::inject_trace_headers;
///
/// let mut headers = http::HeaderMap::new();
/// // With no propagator installed this is a no-op, not an error.
/// inject_trace_headers(&mut headers);
/// assert!(headers.get("traceparent").is_none());
/// ```
pub fn inject_trace_headers(headers: &mut HeaderMap) {
    inject_context(&Context::current(), headers);
}

#[cfg(test)]
mod tests {
    use opentelemetry::propagation::TextMapPropagator;
    use opentelemetry::trace::{
        SpanContext, SpanId, TraceContextExt, TraceFlags, TraceId, TraceState,
    };
    use opentelemetry_sdk::propagation::TraceContextPropagator;

    use super::*;

    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn propagator() -> TraceContextPropagator {
        TraceContextPropagator::new()
    }

    #[test]
    fn extractor_reads_traceparent() {
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", HeaderValue::from_static(TRACEPARENT));
        let context = propagator().extract(&HeaderExtractor(&headers));
        let span_context = context.span().span_context().clone();
        assert_eq!(
            span_context.trace_id(),
            TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").expect("valid test trace id")
        );
        assert_eq!(
            span_context.span_id(),
            SpanId::from_hex("00f067aa0ba902b7").expect("valid test span id")
        );
        assert!(span_context.is_sampled());
    }

    #[test]
    fn extractor_without_traceparent_is_a_root() {
        let headers = HeaderMap::new();
        let context = propagator().extract(&HeaderExtractor(&headers));
        assert!(!context.span().span_context().is_valid());
    }

    #[test]
    fn injector_writes_traceparent() {
        let span_context = SpanContext::new(
            TraceId::from_hex("4bf92f3577b34da6a3ce929d0e0e4736").expect("valid test trace id"),
            SpanId::from_hex("00f067aa0ba902b7").expect("valid test span id"),
            TraceFlags::SAMPLED,
            true,
            TraceState::default(),
        );
        let context = Context::new().with_remote_span_context(span_context);
        let mut headers = HeaderMap::new();
        propagator().inject_context(&context, &mut HeaderInjector(&mut headers));
        assert_eq!(
            headers.get("traceparent").and_then(|value| value.to_str().ok()),
            Some(TRACEPARENT)
        );
    }
}
