//! Integration tests for built-in redaction (v1.1 S3, issue #22).
//!
//! The whole file needs the `test` feature: the end-to-end tests run
//! through `TestTelemetry`, whose span, log, and metric pipelines all
//! redact with the configured redactor. The pure-API test needs
//! nothing else, but it lives here so all redaction behaviour is
//! pinned in one place. Each end-to-end test is additionally gated
//! on the signal feature it captures.

#![cfg(feature = "test")]

use std::sync::Arc;

#[cfg(feature = "logs")]
use opentelemetry::logs::AnyValue;
#[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
use opentelemetry::{KeyValue, Value};
#[cfg(feature = "metrics")]
use opentelemetry_sdk::metrics::data::{
    AggregatedMetrics, Metric, MetricData, ResourceMetrics, ScopeMetrics,
};
use spectro::TestTelemetry;
use spectro::redaction::{BuiltInRedactor, RedactionMode, Redactor};

/// Find one attribute value by key.
#[cfg(any(feature = "traces", feature = "metrics"))]
fn attribute<'a>(attributes: &'a [KeyValue], key: &str) -> Option<&'a Value> {
    attributes.iter().find(|kv| kv.key.as_str() == key).map(|kv| &kv.value)
}

/// Find one exported metric by name.
#[cfg(feature = "metrics")]
fn find_metric<'a>(collected: &'a [ResourceMetrics], name: &str) -> Option<&'a Metric> {
    collected
        .iter()
        .flat_map(ResourceMetrics::scope_metrics)
        .flat_map(ScopeMetrics::metrics)
        .find(|metric| metric.name() == name)
}

#[test]
fn builtin_patterns_redact_secrets_and_pass_innocent_values() {
    let redactor = BuiltInRedactor::new(RedactionMode::Standard, Vec::<String>::new());
    // Positive: each pattern redacts.
    assert_eq!(redactor.redact("password", "hunter2"), "[redacted]");
    assert_eq!(redactor.redact("authorization", "Bearer abc.def.ghi"), "[redacted]");
    assert_eq!(redactor.redact("user.email", "ade@example.com"), "[redacted]");
    assert_eq!(redactor.redact("api_key", "AKIAIOSFODNN7EXAMPLE"), "[redacted]");
    assert_eq!(redactor.redact("card", "4111 1111 1111 1111"), "[redacted]");
    // Negative: innocent values pass through untouched.
    assert_eq!(redactor.redact("http.route", "/users/{id}"), "/users/{id}");
    assert_eq!(redactor.redact("job", "test"), "test");
    assert_eq!(redactor.redact("retry_count", "3"), "3");
    // Free text: secret spans are scrubbed, the rest of the line kept.
    assert_eq!(redactor.redact_text("login for ade@example.com"), "login for [redacted]");
}

#[test]
#[cfg(feature = "traces")]
fn span_attributes_and_error_events_are_redacted_before_export() {
    use spectro::SpanExt as _;

    let telemetry = TestTelemetry::new().expect("harness builds");
    tracing::subscriber::with_default(telemetry.subscriber(), || {
        let span = tracing::info_span!(
            "work",
            password = "hunter2",
            user_email = "ade@example.com",
            http_route = "/users/{id}",
        );
        span.in_scope(|| {
            let error = std::io::Error::other("login failed for ade@example.com");
            span.record_error(&error);
        });
    });
    let span = telemetry.span_named("work").expect("spans read").expect("span named work");
    assert_eq!(attribute(&span.attributes, "password"), Some(&Value::from("[redacted]")));
    assert_eq!(attribute(&span.attributes, "user_email"), Some(&Value::from("[redacted]")));
    assert_eq!(attribute(&span.attributes, "http_route"), Some(&Value::from("/users/{id}")));
    let event = span
        .events
        .iter()
        .find(|event| event.name.as_ref() == "exception")
        .expect("one exception event");
    assert_eq!(
        attribute(&event.attributes, "exception.message"),
        Some(&Value::from("login failed for [redacted]")),
        "the error message is scrubbed, not blanked"
    );
}

#[test]
#[cfg(feature = "logs")]
fn log_bodies_and_fields_are_redacted() {
    let telemetry = TestTelemetry::new().expect("harness builds");
    tracing::subscriber::with_default(telemetry.subscriber(), || {
        tracing::info!(
            password = "hunter2",
            user_email = "ade@example.com",
            "login for ade@example.com"
        );
    });
    let log = telemetry
        .log_with_message("login for [redacted]")
        .expect("logs read")
        .expect("log with the redacted body");
    let attributes: Vec<(String, String)> = log
        .record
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
    assert!(
        attributes.contains(&("password".to_string(), "[redacted]".to_string())),
        "password field redacted, got {attributes:?}"
    );
    assert!(
        attributes.contains(&("user_email".to_string(), "[redacted]".to_string())),
        "email field redacted, got {attributes:?}"
    );
}

#[test]
#[cfg(feature = "metrics")]
fn bound_metric_labels_are_redacted() {
    let telemetry = TestTelemetry::new().expect("harness builds");
    telemetry
        .metrics_handle()
        .expect("metrics handle")
        .bound_counter(
            "requests_total",
            vec![
                KeyValue::new("user.email", "ade@example.com"),
                KeyValue::new("http.route", "/users/{id}"),
            ],
        )
        .add(1);
    let collected = telemetry.metrics().expect("metrics read");
    let metric = find_metric(&collected, "requests_total").expect("metric exported");
    let AggregatedMetrics::U64(MetricData::Sum(sum)) = metric.data() else {
        panic!("expected u64 sum data for requests_total");
    };
    let points: Vec<Vec<KeyValue>> =
        sum.data_points().map(|point| point.attributes().cloned().collect()).collect();
    assert_eq!(points.len(), 1, "one data point for the bound labels");
    assert_eq!(attribute(&points[0], "user.email"), Some(&Value::from("[redacted]")));
    assert_eq!(attribute(&points[0], "http.route"), Some(&Value::from("/users/{id}")));
}

#[test]
#[cfg(feature = "traces")]
fn off_mode_passes_secrets_through() {
    let telemetry = TestTelemetry::builder()
        .redaction_mode(RedactionMode::Off)
        .build()
        .expect("harness builds");
    tracing::subscriber::with_default(telemetry.subscriber(), || {
        tracing::info_span!("work", password = "hunter2").in_scope(|| {});
    });
    let span = telemetry.span_named("work").expect("spans read").expect("span named work");
    assert_eq!(attribute(&span.attributes, "password"), Some(&Value::from("hunter2")));
}

#[test]
#[cfg(feature = "traces")]
fn strict_mode_redacts_unallowlisted_string_fields() {
    let telemetry = TestTelemetry::builder()
        .redaction_mode(RedactionMode::Strict)
        .build()
        .expect("harness builds");
    tracing::subscriber::with_default(telemetry.subscriber(), || {
        tracing::info_span!("work", job = "test", http_route = "/users/{id}").in_scope(|| {});
    });
    let span = telemetry.span_named("work").expect("spans read").expect("span named work");
    assert_eq!(attribute(&span.attributes, "job"), Some(&Value::from("[redacted]")));
    assert_eq!(attribute(&span.attributes, "http_route"), Some(&Value::from("[redacted]")));
}

#[test]
#[cfg(feature = "traces")]
fn allowlisted_field_passes_through() {
    let telemetry = TestTelemetry::builder()
        .redactor(Arc::new(BuiltInRedactor::new(RedactionMode::Standard, ["user.email"])))
        .build()
        .expect("harness builds");
    tracing::subscriber::with_default(telemetry.subscriber(), || {
        tracing::info_span!("work", password = "hunter2", user_email = "ade@example.com")
            .in_scope(|| {});
    });
    let span = telemetry.span_named("work").expect("spans read").expect("span named work");
    assert_eq!(
        attribute(&span.attributes, "user_email"),
        Some(&Value::from("ade@example.com")),
        "the allowlisted field passes through"
    );
    assert_eq!(attribute(&span.attributes, "password"), Some(&Value::from("[redacted]")));
}
