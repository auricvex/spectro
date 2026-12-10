//! A redacting span processor: scrubs span attributes, span-event
//! attributes, and span-link attributes when a span ends, before the
//! wrapped processor (batch or simple) exports it.
//!
//! This is the pre-export redaction point for traces. It runs on
//! `on_end`, so every attribute set during the span's life is covered
//! — however it was recorded (`tracing` macros, the `OTel` API, or
//! [`SpanExt`](crate::span::SpanExt)) — and the console stdout exporter
//! sees redacted spans too, because the console provider wraps its
//! simple processor the same way.

use std::sync::Arc;
use std::time::Duration;

use opentelemetry::Context;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{Span, SpanData, SpanProcessor};

use super::{Redactor, redact_attributes};

/// Wraps a [`SpanProcessor`], redacting span data on `on_end` before
/// forwarding it. All other calls delegate unchanged.
#[derive(Debug)]
pub(crate) struct RedactingSpanProcessor<P> {
    inner: P,
    redactor: Arc<dyn Redactor>,
}

impl<P> RedactingSpanProcessor<P> {
    /// Wrap `inner` so spans are redacted with `redactor` on `on_end`.
    pub(crate) fn new(inner: P, redactor: Arc<dyn Redactor>) -> Self {
        Self { inner, redactor }
    }
}

impl<P: SpanProcessor> SpanProcessor for RedactingSpanProcessor<P> {
    fn on_start(&self, span: &mut Span, cx: &Context) {
        self.inner.on_start(span, cx);
    }

    fn on_end(&self, mut span: SpanData) {
        span.attributes = redact_attributes(&*self.redactor, &span.attributes);
        for event in &mut span.events.events {
            event.attributes = redact_attributes(&*self.redactor, &event.attributes);
        }
        for link in &mut span.links.links {
            link.attributes = redact_attributes(&*self.redactor, &link.attributes);
        }
        self.inner.on_end(span);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.inner.set_resource(resource);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use opentelemetry::KeyValue;
    use opentelemetry::trace::{SpanId, SpanKind, Status, TraceId};
    use opentelemetry_sdk::trace::{SpanData, SpanEvents, SpanLinks};

    use super::*;

    /// A recording processor: keeps every span it receives, so tests
    /// can assert on what the redacting wrapper forwarded. The capture
    /// is shared so the test can read it after moving the processor
    /// into the wrapper.
    #[derive(Debug)]
    struct RecordingProcessor {
        spans: Arc<Mutex<Vec<SpanData>>>,
    }

    impl SpanProcessor for RecordingProcessor {
        fn on_start(&self, _span: &mut Span, _cx: &Context) {}

        fn on_end(&self, span: SpanData) {
            self.spans.lock().expect("span lock is never poisoned").push(span);
        }

        fn force_flush(&self) -> OTelSdkResult {
            Ok(())
        }

        fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
            Ok(())
        }
    }

    fn span_data(attributes: Vec<KeyValue>) -> SpanData {
        SpanData {
            span_context: opentelemetry::trace::SpanContext::new(
                TraceId::from(1_u128),
                SpanId::from(1_u64),
                opentelemetry::trace::TraceFlags::SAMPLED,
                false,
                opentelemetry::trace::TraceState::default(),
            ),
            parent_span_id: SpanId::from(0_u64),
            parent_span_is_remote: false,
            span_kind: SpanKind::Internal,
            name: "test-span".into(),
            start_time: std::time::SystemTime::now(),
            end_time: std::time::SystemTime::now(),
            attributes,
            dropped_attributes_count: 0,
            events: SpanEvents::default(),
            links: SpanLinks::default(),
            status: Status::Unset,
            instrumentation_scope: opentelemetry::InstrumentationScope::builder("test").build(),
        }
    }

    #[test]
    fn on_end_redacts_attributes_before_forwarding() {
        let spans = Arc::new(Mutex::new(Vec::new()));
        let inner = RecordingProcessor { spans: spans.clone() };
        let processor = RedactingSpanProcessor::new(inner, super::super::default_redactor());
        processor.on_end(span_data(vec![
            KeyValue::new("user.email", "ade@example.com"),
            KeyValue::new("http.route", "/users/{id}"),
            KeyValue::new("password", "hunter2"),
        ]));
        let spans = spans.lock().expect("span lock is never poisoned");
        assert_eq!(spans.len(), 1);
        let attributes = &spans[0].attributes;
        assert_eq!(attributes[0].value.as_str().as_ref(), super::super::REDACTED);
        assert_eq!(attributes[1].value.as_str().as_ref(), "/users/{id}");
        assert_eq!(attributes[2].value.as_str().as_ref(), super::super::REDACTED);
        drop(spans);
    }

    #[test]
    fn on_end_redacts_event_attributes() {
        let spans = Arc::new(Mutex::new(Vec::new()));
        let inner = RecordingProcessor { spans: spans.clone() };
        let processor = RedactingSpanProcessor::new(inner, super::super::default_redactor());
        let mut span = span_data(vec![]);
        span.events.events.push(opentelemetry::trace::Event::new(
            "exception",
            std::time::SystemTime::now(),
            vec![KeyValue::new("exception.message", "login failed for ade@example.com")],
            0,
        ));
        processor.on_end(span);
        let spans = spans.lock().expect("span lock is never poisoned");
        let message = &spans[0].events.events[0].attributes[0].value;
        assert_eq!(
            message.as_str().as_ref(),
            "login failed for [redacted]",
            "the exception message is scrubbed, not blanked"
        );
        drop(spans);
    }
}
