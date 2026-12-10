//! Span extensions for error recording and status management.
//!
//! Provides ergonomic helpers for recording errors, exceptions, and
//! managing span status following OpenTelemetry semantic conventions.
//!
//! # How errors are recorded
//!
//! [`SpanExt::record_error`] and the free [`record_error`] function record
//! an error on a span in three parts, all through the OpenTelemetry span
//! API — not through `tracing` fields, which only stick when the field was
//! declared on the span:
//!
//! * the span status is set to `Error`, with the error message as its
//!   description;
//! * a span event named `exception` is added, with the
//!   `exception.message` and `exception.type` attributes (and
//!   `exception.stacktrace` when the caller supplies one via
//!   [`SpanExt::record_exception`]);
//! * the `error.type` span attribute is set to the Rust type name of the
//!   error.
//!
//! Recording goes through the `OTel` span API on purpose: the `exception`
//! event is a real span event in the exported span data regardless of
//! which `tracing` layers are installed. The SDK enforces the span-event
//! limit on events added this way (128 per span by default, configurable
//! per provider) — see the limit test in `tests/error_recording.rs`.
//!
//! Recording an error does **not** emit a log event. An earlier version of
//! `record_error` emitted a `tracing::error!` event as well; that was
//! removed because the OpenTelemetry layer turns every in-span tracing
//! event into an extra span event (named after the call site), so one
//! `record_error` call produced two span events — the real `exception`
//! event plus a duplicate — and a log record the caller never asked for.
//! Log the error yourself with `tracing::error!` if it should also appear
//! in logs.
//!
//! # Redaction
//!
//! Attributes and event attributes recorded here are redacted at
//! export and at local output by the redacting span processor (see
//! [`crate::redaction`]): a secret value in `exception.message` or
//! in a span attribute never reaches an exporter or the console.
//! Redaction happens on span end, not at record time, so the span
//! itself still carries the original values while it is live.

use std::fmt::Display;

use opentelemetry::KeyValue;
use opentelemetry::trace::{Status, TraceContextExt};
use tracing::Span;
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Records an `exception` event on the OpenTelemetry span behind `span`,
/// sets the span status to Error, and sets the `error.type` attribute.
///
/// All three writes go through the `OTel` span API, so the `exception`
/// event is present in exported span data even when no `tracing` layer
/// maps fields or events onto the span. The SDK drops events past the
/// span-event limit instead of growing the span without bound.
fn record_exception_event(span: &Span, error_type: &str, message: &str, stacktrace: Option<&str>) {
    let context = span.context();
    let otel_span = context.span();
    otel_span.set_status(Status::error(message.to_string()));
    otel_span.set_attribute(KeyValue::new("error.type", error_type.to_string()));
    let mut attributes = vec![
        KeyValue::new("exception.message", message.to_string()),
        KeyValue::new("exception.type", error_type.to_string()),
    ];
    if let Some(stacktrace) = stacktrace {
        attributes.push(KeyValue::new("exception.stacktrace", stacktrace.to_string()));
    }
    otel_span.add_event("exception", attributes);
}

/// Records an error on the current span.
///
/// The free-function form of [`SpanExt::record_error`]: same Error status,
/// `exception` span event, and `error.type` attribute, recorded on
/// [`Span::current`]. With no span current — or no subscriber installed —
/// this is a no-op.
///
/// # Example
///
/// ```rust
/// use spectro::span::record_error;
///
/// // With no subscriber installed the current span is disabled, so the
/// // recording is a no-op.
/// record_error(&std::io::Error::other("boom"));
/// ```
pub fn record_error<E: Display>(error: &E) {
    Span::current().record_error(error);
}

/// Extension trait for enhanced span operations.
///
/// # Example
///
/// ```rust
/// use spectro::SpanExt;
/// use tracing::Span;
///
/// // With no subscriber installed this is a disabled span, and every
/// // call below is a no-op.
/// Span::current().set_ok();
/// ```
pub trait SpanExt {
    /// Records an error on the span and sets its status to Error.
    ///
    /// Adds an `exception` span event (`exception.message` is the error's
    /// `Display` text, `exception.type` is the Rust type name of `E`),
    /// sets the span status to Error, and sets the `error.type` span
    /// attribute. No log event is emitted — see the module docs.
    ///
    /// A stacktrace cannot be recovered from a [`Display`]-only error;
    /// use [`SpanExt::record_exception`] when the caller has one.
    fn record_error<E: Display>(&self, error: &E);

    /// Records a structured exception following `OTel` semantic conventions.
    ///
    /// Same three writes as [`SpanExt::record_error`], but with the type,
    /// message, and stacktrace supplied directly, so a stacktrace captured
    /// by the caller is included as `exception.stacktrace` when `Some`.
    fn record_exception(&self, error_type: &str, message: &str, stacktrace: Option<&str>);

    /// Records a result — if `Err`, records the error on the span.
    fn record_result<T, E: Display>(&self, result: &Result<T, E>) -> &Self;

    /// Sets the span status to OK.
    fn set_ok(&self);

    /// Sets the span status to Error with a message.
    fn set_error(&self, message: &str);

    /// Sets a string attribute on the span.
    fn set_string_attribute(&self, key: &'static str, value: String);

    /// Sets an `i64` attribute on the span.
    fn set_i64_attribute(&self, key: &'static str, value: i64);
}

impl SpanExt for Span {
    fn record_error<E: Display>(&self, error: &E) {
        let message = error.to_string();
        let error_type = std::any::type_name::<E>();
        record_exception_event(self, error_type, &message, None);
    }

    fn record_exception(&self, error_type: &str, message: &str, stacktrace: Option<&str>) {
        record_exception_event(self, error_type, message, stacktrace);
    }

    fn record_result<T, E: Display>(&self, result: &Result<T, E>) -> &Self {
        if let Err(e) = result {
            self.record_error(e);
        }
        self
    }

    fn set_ok(&self) {
        self.record("otel.status_code", "OK");
    }

    fn set_error(&self, message: &str) {
        let context = self.context();
        let otel_span = context.span();
        otel_span.set_status(Status::error(message.to_string()));
    }

    fn set_string_attribute(&self, key: &'static str, value: String) {
        self.record(key, value.as_str());
    }

    fn set_i64_attribute(&self, key: &'static str, value: i64) {
        self.record(key, value);
    }
}

/// Extension trait for recording `Result` errors to the current span.
///
/// # Example
///
/// ```rust
/// use spectro::InstrumentedResult;
///
/// fn fallible() -> Result<String, std::io::Error> {
///     Ok("done".to_string())
/// }
///
/// // With no subscriber installed the current span is disabled, so the
/// // recording is a no-op and the result passes through unchanged.
/// let value = fallible().record_to_span();
/// assert!(value.is_ok());
/// ```
pub trait InstrumentedResult<T, E> {
    /// Records any error to the current span, returning the result unchanged.
    ///
    /// # Errors
    ///
    /// This method never fails itself; it returns its input unchanged, so
    /// an `Err` is the input's error, recorded to the span.
    fn record_to_span(self) -> Result<T, E>;

    /// Records any error to a specific span, returning the result unchanged.
    ///
    /// # Errors
    ///
    /// This method never fails itself; it returns its input unchanged, so
    /// an `Err` is the input's error, recorded to the span.
    fn record_to(self, span: &Span) -> Result<T, E>;
}

impl<T, E: Display> InstrumentedResult<T, E> for Result<T, E> {
    fn record_to_span(self) -> Self {
        if let Err(ref e) = self {
            Span::current().record_error(e);
        }
        self
    }

    fn record_to(self, span: &Span) -> Self {
        if let Err(ref e) = self {
            span.record_error(e);
        }
        self
    }
}

/// Context for tracking operation timing and recording it to a span.
#[derive(Debug)]
pub struct TimingContext {
    span: Span,
    start: std::time::Instant,
    _operation: String,
}

impl TimingContext {
    /// Creates a new timing context for an operation.
    pub fn new(span: Span, operation: impl Into<String>) -> Self {
        Self { span, start: std::time::Instant::now(), _operation: operation.into() }
    }

    /// Returns the elapsed duration since this context was created.
    pub fn elapsed(&self) -> std::time::Duration {
        self.start.elapsed()
    }

    /// Finishes timing and records the duration in milliseconds to the span.
    #[allow(clippy::cast_possible_truncation)]
    pub fn finish(self) {
        let dur = self.start.elapsed();
        self.span.record("duration_ms", dur.as_millis() as i64);
    }

    /// Finishes timing, recording the duration and any error to the span.
    #[allow(clippy::cast_possible_truncation)]
    pub fn finish_with_result<T, E: Display>(self, result: &Result<T, E>) {
        let dur = self.start.elapsed();
        self.span.record("duration_ms", dur.as_millis() as i64);
        self.span.record_result(result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instrumented_result_ok() {
        let result: Result<i32, &str> = Ok(42);
        assert!(result.record_to_span().is_ok());
    }

    #[test]
    fn instrumented_result_err() {
        let result: Result<i32, &str> = Err("test error");
        assert!(result.record_to_span().is_err());
    }
}
