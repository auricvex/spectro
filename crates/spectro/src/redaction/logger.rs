//! A redacting logger for the `tracing`-to-`OTel` bridge.
//!
//! The SDK's [`SdkLogRecord`](opentelemetry_sdk::logs::SdkLogRecord)
//! attributes are append-only from outside the SDK — there is no way
//! to replace an attribute once the record is built — so redaction
//! cannot happen in a log processor. Instead the bridge is built over
//! this logger: [`RedactingLogger::create_log_record`] hands the bridge
//! a [`RedactingLogRecord`], which redacts every field value and the
//! message body as the bridge adds them, and
//! [`RedactingLogger::emit`] forwards the finished inner record to the
//! real logger. The upstream bridge itself is untouched, so its
//! severity, target, event-name, and span-context behaviour cannot
//! drift from the official implementation.
//!
//! Log records emitted straight through the `OTel` Logger API (a
//! logger taken directly from the provider) bypass this wrapper —
//! that path is spectro's documented boundary, like raw `OTel`
//! instruments for metrics.

use std::borrow::Cow;
use std::sync::Arc;

use opentelemetry::logs::{AnyValue, LogRecord, Logger, LoggerProvider, Severity};
use opentelemetry::{InstrumentationScope, Key};
use opentelemetry_sdk::logs::{SdkLogRecord, SdkLogger, SdkLoggerProvider};

use super::{Redactor, redact_any_value};

/// A [`LoggerProvider`] that hands out redacting loggers bound to the
/// real provider's logger.
///
/// The scope the bridge asks for is ignored — the bridge always asks
/// for the default (empty) scope, and the stored logger was created
/// with it. The wrapper exists only to build the bridge; it is not
/// kept after that.
#[derive(Debug)]
pub(crate) struct RedactingLoggerProvider {
    logger: SdkLogger,
    redactor: Arc<dyn Redactor>,
}

impl RedactingLoggerProvider {
    /// Wrap the provider's default-scope logger with `redactor`.
    pub(crate) fn new(provider: &SdkLoggerProvider, redactor: Arc<dyn Redactor>) -> Self {
        Self { logger: provider.logger(""), redactor }
    }
}

impl LoggerProvider for RedactingLoggerProvider {
    type Logger = RedactingLogger;

    fn logger_with_scope(&self, _scope: InstrumentationScope) -> Self::Logger {
        RedactingLogger { inner: self.logger.clone(), redactor: self.redactor.clone() }
    }
}

/// A [`Logger`] whose records redact values as they are added.
#[derive(Debug, Clone)]
pub(crate) struct RedactingLogger {
    inner: SdkLogger,
    redactor: Arc<dyn Redactor>,
}

impl Logger for RedactingLogger {
    type LogRecord = RedactingLogRecord;

    fn create_log_record(&self) -> Self::LogRecord {
        RedactingLogRecord {
            inner: self.inner.create_log_record(),
            redactor: self.redactor.clone(),
        }
    }

    fn emit(&self, record: Self::LogRecord) {
        self.inner.emit(record.inner);
    }

    fn event_enabled(&self, severity: Severity, target: &str, event_name: Option<&str>) -> bool {
        self.inner.event_enabled(severity, target, event_name)
    }
}

/// A [`LogRecord`] that redacts values as they are added, then unwraps
/// to the inner record on emit.
///
/// String bodies are scrubbed as free text (never blanked); string
/// attributes go through [`Redactor::redact`] for their key; map values
/// are redacted per nested key; byte blobs are always replaced.
#[derive(Debug)]
pub(crate) struct RedactingLogRecord {
    inner: SdkLogRecord,
    redactor: Arc<dyn Redactor>,
}

impl LogRecord for RedactingLogRecord {
    fn set_event_name(&mut self, name: &'static str) {
        self.inner.set_event_name(name);
    }

    fn set_target<T>(&mut self, target: T)
    where
        T: Into<Cow<'static, str>>,
    {
        self.inner.set_target(target);
    }

    fn set_timestamp(&mut self, timestamp: std::time::SystemTime) {
        self.inner.set_timestamp(timestamp);
    }

    fn set_observed_timestamp(&mut self, timestamp: std::time::SystemTime) {
        self.inner.set_observed_timestamp(timestamp);
    }

    fn set_severity_text(&mut self, text: &'static str) {
        self.inner.set_severity_text(text);
    }

    fn set_severity_number(&mut self, number: Severity) {
        self.inner.set_severity_number(number);
    }

    fn set_body(&mut self, body: AnyValue) {
        let body = match &body {
            AnyValue::String(text) => {
                AnyValue::String(self.redactor.redact_text(text.as_str()).into())
            }
            _ => redact_any_value(&*self.redactor, "", &body),
        };
        self.inner.set_body(body);
    }

    fn add_attributes<I, K, V>(&mut self, attributes: I)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<Key>,
        V: Into<AnyValue>,
    {
        for (key, value) in attributes {
            self.add_attribute(key, value);
        }
    }

    fn add_attribute<K, V>(&mut self, key: K, value: V)
    where
        K: Into<Key>,
        V: Into<AnyValue>,
    {
        let key: Key = key.into();
        let value: AnyValue = value.into();
        let value = redact_any_value(&*self.redactor, key.as_str(), &value);
        self.inner.add_attribute(key, value);
    }

    fn set_trace_context(
        &mut self,
        trace_id: opentelemetry::TraceId,
        span_id: opentelemetry::SpanId,
        trace_flags: Option<opentelemetry::TraceFlags>,
    ) {
        self.inner.set_trace_context(trace_id, span_id, trace_flags);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_record_redacts_attributes_and_scrubs_the_body() {
        let logger = RedactingLogger {
            inner: SdkLoggerProvider::builder().build().logger("test"),
            redactor: super::super::default_redactor(),
        };
        let mut record = logger.create_log_record();
        record.set_body(AnyValue::String("login for ade@example.com".into()));
        record.add_attribute("password", "hunter2");
        record.add_attribute("http.route", "/users/{id}");
        record.add_attribute("user.email", "ade@example.com");
        let body = match record.inner.body() {
            Some(AnyValue::String(text)) => text.as_str().to_string(),
            other => panic!("body must be the scrubbed string, got {other:?}"),
        };
        assert_eq!(body, "login for [redacted]");
        let attributes: Vec<(String, String)> = record
            .inner
            .attributes_iter()
            .map(|(key, value)| {
                (
                    key.as_str().to_string(),
                    match value {
                        AnyValue::String(text) => text.as_str().to_string(),
                        other => format!("{other:?}"),
                    },
                )
            })
            .collect();
        assert_eq!(
            attributes,
            vec![
                ("password".to_string(), "[redacted]".to_string()),
                ("http.route".to_string(), "/users/{id}".to_string()),
                ("user.email".to_string(), "[redacted]".to_string()),
            ]
        );
    }
}
