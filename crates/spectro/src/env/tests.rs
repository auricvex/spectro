use super::*;

/// Build an env map from `key=value` pairs.
fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
}

#[test]
fn read_env_returns_a_config() {
    // The process environment may or may not define OTEL_* variables;
    // either way the call must not panic.
    let _ = read_env();
}

#[test]
fn read_env_from_identity_vars() {
    let env = read_env_from(&vars(&[
        ("OTEL_SERVICE_NAME", "svc"),
        ("OTEL_RESOURCE_ATTRIBUTES", "service.version=1.2.3,team=eng"),
        ("OTEL_SDK_DISABLED", "true"),
    ]))
    .unwrap();
    assert_eq!(env.service_name.as_deref(), Some("svc"));
    assert_eq!(env.resource_attributes.len(), 2);
    assert!(env.sdk_disabled);
}

#[test]
fn read_env_from_empty_values_are_unset() {
    let env = read_env_from(&vars(&[
        ("OTEL_SERVICE_NAME", ""),
        ("OTEL_SDK_DISABLED", "  "),
        ("OTEL_PROPAGATORS", ""),
    ]))
    .unwrap();
    assert_eq!(env.service_name, None);
    assert!(!env.sdk_disabled);
    assert_eq!(env.propagators, None);
}

#[test]
fn read_env_from_generic_exporter_vars() {
    let env = read_env_from(&vars(&[
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4318"),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
        ("OTEL_EXPORTER_OTLP_HEADERS", "x-api-key=<redacted>"),
        ("OTEL_EXPORTER_OTLP_TIMEOUT", "2500"),
        ("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip"),
    ]))
    .unwrap();
    assert_eq!(env.endpoint.as_deref(), Some("http://localhost:4318"));
    assert_eq!(env.protocol, Some(Protocol::Grpc));
    assert_eq!(env.timeout, Some(Duration::from_millis(2500)));
    assert_eq!(env.compression, Some(Compression::Gzip));
    assert_eq!(env.headers.as_ref().map(HashMap::len), Some(1));
}

#[test]
fn read_env_from_per_signal_vars() {
    let env = read_env_from(&vars(&[
        ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://traces:4318"),
        ("OTEL_EXPORTER_OTLP_METRICS_PROTOCOL", "http/json"),
        ("OTEL_EXPORTER_OTLP_LOGS_TIMEOUT", "1000"),
        ("OTEL_TRACES_EXPORTER", "none"),
        ("OTEL_METRICS_EXPORTER", "prometheus"),
    ]))
    .unwrap();
    assert_eq!(env.traces.endpoint.as_deref(), Some("http://traces:4318"));
    assert_eq!(env.metrics.protocol, Some(Protocol::HttpJson));
    assert_eq!(env.logs.timeout, Some(Duration::from_millis(1000)));
    assert_eq!(env.traces_kind, Some(ExporterKind::Disabled));
    assert_eq!(env.metrics_kind, Some(ExporterKind::Prometheus));
}

#[test]
fn read_env_from_batch_and_limit_vars() {
    let env = read_env_from(&vars(&[
        ("OTEL_BSP_SCHEDULE_DELAY", "1000"),
        ("OTEL_BSP_EXPORT_TIMEOUT", "5000"),
        ("OTEL_BSP_MAX_QUEUE_SIZE", "1024"),
        ("OTEL_BSP_MAX_EXPORT_BATCH_SIZE", "256"),
        ("OTEL_BSP_MAX_CONCURRENT_EXPORTS", "2"),
        ("OTEL_BLRP_SCHEDULE_DELAY", "500"),
        ("OTEL_METRIC_EXPORT_INTERVAL", "15000"),
        ("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "64"),
        ("OTEL_ATTRIBUTE_COUNT_LIMIT", "32"),
    ]))
    .unwrap();
    assert_eq!(env.traces_batch.schedule_delay, Some(Duration::from_millis(1000)));
    assert_eq!(env.traces_batch.export_timeout, Some(Duration::from_millis(5000)));
    assert_eq!(env.traces_batch.max_queue_size, Some(1024));
    assert_eq!(env.traces_batch.max_export_batch_size, Some(256));
    assert_eq!(env.traces_batch.max_concurrent_exports, Some(2));
    assert_eq!(env.logs_batch.schedule_delay, Some(Duration::from_millis(500)));
    assert_eq!(env.metric_export_interval, Some(Duration::from_secs(15)));
    // The specific span limit wins; the generic fills event/link.
    assert_eq!(env.span_limits.attributes_per_span, Some(64));
    assert_eq!(env.span_limits.attributes_per_event, Some(32));
    assert_eq!(env.span_limits.attributes_per_link, Some(32));
}

#[test]
fn read_env_from_ignores_unhonoured_vars() {
    // The four spec variables SDK 0.33 exposes no way to wire are
    // not read at all: even garbage values have no effect and
    // produce no error (see the module docs).
    let env = read_env_from(&vars(&[
        ("OTEL_BLRP_EXPORT_TIMEOUT", "soon"),
        ("OTEL_METRIC_EXPORT_TIMEOUT", "-1"),
        ("OTEL_SPAN_ATTRIBUTE_VALUE_LENGTH_LIMIT", "many"),
        ("OTEL_METRICS_EXEMPLAR_FILTER", "always_on"),
    ]))
    .unwrap();
    assert_eq!(env.traces_batch.export_timeout, None);
    assert_eq!(env.logs_batch.export_timeout, None);
    assert_eq!(env.metric_export_interval, None);
    assert_eq!(env.span_limits.attributes_per_span, None);
}

#[test]
fn read_env_from_redaction_mode() {
    let env = read_env_from(&vars(&[("SPECTRO_PII_REDACTION_MODE", "strict")])).unwrap();
    assert_eq!(env.redaction_mode, Some(RedactionMode::Strict));
    let env = read_env_from(&vars(&[])).unwrap();
    assert_eq!(env.redaction_mode, None);
}

#[test]
fn read_env_from_rejects_bad_values_naming_the_variable() {
    for (key, value) in [
        ("OTEL_SDK_DISABLED", "maybe"),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "thrift"),
        ("OTEL_EXPORTER_OTLP_TIMEOUT", "soon"),
        ("OTEL_EXPORTER_OTLP_COMPRESSION", "zstd"),
        ("OTEL_TRACES_SAMPLER", "sometimes"),
        ("OTEL_PROPAGATORS", "datadog"),
        ("OTEL_BSP_MAX_QUEUE_SIZE", "-1"),
        ("OTEL_BSP_EXPORT_TIMEOUT", "soon"),
        ("OTEL_BSP_MAX_CONCURRENT_EXPORTS", "-1"),
        ("OTEL_SPAN_ATTRIBUTE_COUNT_LIMIT", "many"),
        ("SPECTRO_PII_REDACTION_MODE", "sometimes"),
    ] {
        let err = read_env_from(&vars(&[(key, value)])).unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig { variable, .. } if variable == key),
            "{key}={value} must fail naming {key}, got {err}"
        );
    }
}
