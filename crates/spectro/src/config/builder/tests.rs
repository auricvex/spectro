//! Unit tests for the config builder: defaults, env precedence,
//! redaction settings, sub-configs, and the file loader hook.
//! Integration tests in `tests/config_file.rs` cover the public
//! `from_file` API from outside the crate.

use std::collections::HashMap;

use super::*;
use crate::config::{ExporterKind, Sampling};

/// Build an env map from `key=value` pairs.
fn vars(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
}

/// Parse env vars, then build a config from them.
fn build_with(pairs: &[(&str, &str)]) -> Config {
    let env = crate::env::read_env_from(&vars(pairs)).unwrap();
    Config::builder().build_with_env(&env).unwrap()
}

#[test]
fn builder_beats_env_beats_defaults() {
    let env = crate::env::read_env_from(&vars(&[
        ("OTEL_SERVICE_NAME", "env-svc"),
        ("OTEL_RESOURCE_ATTRIBUTES", "service.version=9.9.9"),
    ]))
    .unwrap();
    // Builder wins over env.
    let config = Config::builder().service_name("builder-svc").build_with_env(&env).unwrap();
    assert_eq!(config.service_name, "builder-svc");
    // Env fills what the builder leaves unset.
    assert_eq!(config.service_version, "9.9.9");
    // Env wins over the default.
    let config = Config::builder().build_with_env(&env).unwrap();
    assert_eq!(config.service_name, "env-svc");
    // Defaults when nothing is set.
    let empty = crate::env::read_env_from(&vars(&[])).unwrap();
    let config = Config::builder().build_with_env(&empty).unwrap();
    assert_eq!(config.service_name, "unknown-service");
    assert_eq!(config.service_version, "0.0.0");
}

#[test]
fn resource_attributes_fill_identity_and_do_not_leak() {
    let config = build_with(&[(
        "OTEL_RESOURCE_ATTRIBUTES",
        "service.name=attr-svc,service.version=2.0.0,service.namespace=ns,\
             deployment.environment.name=staging,service.instance.id=i-1,team=eng",
    )]);
    assert_eq!(config.service_name, "attr-svc");
    assert_eq!(config.service_version, "2.0.0");
    assert_eq!(config.service_namespace.as_deref(), Some("ns"));
    assert_eq!(config.environment, "staging");
    assert_eq!(config.service_instance_id.as_deref(), Some("i-1"));
    // Only the non-identity attribute remains in the list.
    assert_eq!(config.custom_attributes, vec![("team".to_string(), "eng".to_string())]);
}

#[test]
fn sdk_disabled_disables_unset_signals_only() {
    let config = build_with(&[("OTEL_SDK_DISABLED", "true")]);
    assert!(config.tracing.is_none());
    assert!(config.logs.is_none());
    assert!(config.metrics.is_none());
    // An explicitly built signal wins over the kill-switch.
    let env = crate::env::read_env_from(&vars(&[("OTEL_SDK_DISABLED", "true")])).unwrap();
    let config =
        Config::builder().tracing(TracingConfig::builder().build()).build_with_env(&env).unwrap();
    assert!(config.tracing.is_some());
    assert!(config.logs.is_none());
}

#[test]
fn per_signal_exporter_overrides_generic() {
    let config = build_with(&[
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://generic:4318"),
        ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://traces:4318"),
        ("OTEL_EXPORTER_OTLP_TIMEOUT", "1000"),
        ("OTEL_EXPORTER_OTLP_TRACES_TIMEOUT", "2000"),
    ]);
    let tracing = config.tracing.unwrap();
    let traces_exporter = tracing.exporter.unwrap();
    assert_eq!(traces_exporter.endpoint.as_deref(), Some("http://traces:4318"));
    assert_eq!(traces_exporter.timeout, std::time::Duration::from_millis(2000));
    // Metrics and logs keep the generic endpoint and timeout.
    let metrics = config.metrics.unwrap();
    let metrics_exporter = metrics.exporter.unwrap();
    assert_eq!(metrics_exporter.endpoint.as_deref(), Some("http://generic:4318"));
    assert_eq!(metrics_exporter.timeout, std::time::Duration::from_millis(1000));
}

#[test]
fn exporter_kind_none_disables_only_that_signal() {
    let config = build_with(&[("OTEL_TRACES_EXPORTER", "none")]);
    assert!(config.tracing.is_none());
    assert!(config.logs.is_some());
    assert!(config.metrics.is_some());
    let config = build_with(&[("OTEL_METRICS_EXPORTER", "prometheus")]);
    assert_eq!(config.metrics.unwrap().exporter_kind, Some(ExporterKind::Prometheus));
}

#[test]
fn propagators_from_env_and_builder() {
    let config = build_with(&[("OTEL_PROPAGATORS", "b3,jaeger")]);
    assert_eq!(config.propagators, vec![Propagator::B3, Propagator::Jaeger]);
    let env = crate::env::read_env_from(&vars(&[("OTEL_PROPAGATORS", "b3")])).unwrap();
    let config = Config::builder().propagators([Propagator::XRay]).build_with_env(&env).unwrap();
    assert_eq!(config.propagators, vec![Propagator::XRay]);
    let config = build_with(&[("OTEL_PROPAGATORS", "none")]);
    assert_eq!(config.propagators, []);
}

#[test]
fn resource_detector_hook_adds_attributes() {
    let env = crate::env::read_env_from(&vars(&[])).unwrap();
    let config = Config::builder()
        .resource_detector(|| vec![("detected".to_string(), "yes".to_string())])
        .build_with_env(&env)
        .unwrap();
    assert!(config.custom_attributes.contains(&("detected".to_string(), "yes".to_string())));
}

/// Load TOML text as a file into a fresh builder. The temp file is
/// removed right after loading: `from_file` parses eagerly.
fn builder_with_file(name: &str, text: &str) -> ConfigBuilder {
    let path =
        std::env::temp_dir().join(format!("spectro-test-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, text).unwrap();
    let builder = Config::builder().from_file(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    builder
}

/// Build with a file's text and env pairs, in one step.
fn build_with_file_and_env(text: &str, name: &str, pairs: &[(&str, &str)]) -> Config {
    let env = crate::env::read_env_from(&vars(pairs)).unwrap();
    builder_with_file(name, text).build_with_env(&env).unwrap()
}

#[test]
fn file_beats_env_beats_defaults() {
    let text = r#"
            [exporter]
            endpoint = "http://file:4318"
            [resource]
            attributes = [{ name = "service.name", value = "file-svc" }]
            [tracer_provider]
            sampler = "always_on"
        "#;
    let pairs = &[
        ("OTEL_SERVICE_NAME", "env-svc"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://env:4318"),
        ("OTEL_TRACES_SAMPLER", "always_off"),
    ];
    // File wins over env on every field it sets.
    let config = build_with_file_and_env(text, "file-beats-env", pairs);
    assert_eq!(config.service_name, "file-svc");
    assert_eq!(config.exporter.as_ref().unwrap().endpoint.as_deref(), Some("http://file:4318"));
    assert_eq!(config.tracing.unwrap().sampling, Sampling::AlwaysOn);
    // Env fills what no file sets.
    let config = build_with(pairs);
    assert_eq!(config.service_name, "env-svc");
    assert_eq!(config.exporter.as_ref().unwrap().endpoint.as_deref(), Some("http://env:4318"));
    assert_eq!(config.tracing.unwrap().sampling, Sampling::AlwaysOff);
    // Defaults when neither sets anything.
    let config = build_with_file_and_env("", "file-empty", &[]);
    assert_eq!(config.service_name, "unknown-service");
    assert!(config.exporter.is_none());
    assert_eq!(config.tracing.unwrap().sampling, Sampling::default());
}

#[test]
fn builder_beats_file() {
    let text = r#"
            [exporter]
            endpoint = "http://file:4318"
            [resource]
            attributes = [{ name = "service.name", value = "file-svc" }]
            [tracer_provider]
            sampler = "always_on"
        "#;
    let config = builder_with_file("builder-beats-file", text)
        .service_name("builder-svc")
        .exporter(Exporter::builder().endpoint("http://builder:4318").build())
        .tracing(TracingConfig::builder().sampling(Sampling::AlwaysOff).build())
        .build_with_env(&crate::env::read_env_from(&vars(&[])).unwrap())
        .unwrap();
    assert_eq!(config.service_name, "builder-svc");
    assert_eq!(config.exporter.as_ref().unwrap().endpoint.as_deref(), Some("http://builder:4318"));
    assert_eq!(config.tracing.unwrap().sampling, Sampling::AlwaysOff);
}

#[test]
fn file_and_env_merge_field_by_field() {
    let text = r#"
            [tracer_provider.otlp]
            endpoint = "http://file-traces:4318"
            [tracer_provider.batch]
            schedule_delay_ms = 1000
        "#;
    let config = build_with_file_and_env(
        text,
        "field-merge",
        &[
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://generic:4318"),
            ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://env-traces:4318"),
            ("OTEL_BSP_MAX_QUEUE_SIZE", "1024"),
        ],
    );
    // File per-signal endpoint beats env per-signal endpoint.
    let tracing = config.tracing.unwrap();
    assert_eq!(
        tracing.exporter.as_ref().unwrap().endpoint.as_deref(),
        Some("http://file-traces:4318")
    );
    // File batch delay applies; the env queue size survives.
    assert_eq!(tracing.batch.schedule_delay, Some(std::time::Duration::from_millis(1000)));
    assert_eq!(tracing.batch.max_queue_size, Some(1024));
    // Signals the file does not touch keep the env generic endpoint.
    let metrics = config.metrics.unwrap();
    assert_eq!(metrics.exporter.as_ref().unwrap().endpoint.as_deref(), Some("http://generic:4318"));
    let logs = config.logs.unwrap();
    assert_eq!(logs.exporter.as_ref().unwrap().endpoint.as_deref(), Some("http://generic:4318"));
}

#[test]
fn file_signal_kinds_and_disable() {
    let config = build_with_file_and_env(
        "[tracer_provider]\nexporter = \"console\"\n[meter_provider]\nexporter = \"prometheus\"\n[logger_provider]\nexporter = \"none\"\n",
        "signal-kinds",
        &[],
    );
    assert_eq!(config.tracing.unwrap().exporter_kind, Some(ExporterKind::Console));
    assert_eq!(config.metrics.unwrap().exporter_kind, Some(ExporterKind::Prometheus));
    assert!(config.logs.is_none());
}

#[test]
fn file_without_endpoint_sends_nothing() {
    let config = build_with_file_and_env(
        "[resource]\nattributes = [{ name = \"service.name\", value = \"file-svc\" }]\n",
        "no-endpoint",
        &[],
    );
    assert_eq!(config.service_name, "file-svc");
    assert!(config.exporter.is_none());
    assert!(config.tracing.unwrap().exporter.is_none());
    assert!(config.logs.unwrap().exporter.is_none());
    assert!(config.metrics.unwrap().exporter.is_none());
}

#[test]
fn file_resource_attributes_fill_identity_and_win_over_env() {
    let config = build_with_file_and_env(
        "[resource]\nattributes = [{ name = \"service.name\", value = \"file-svc\" }, { name = \"team\", value = \"file\" }]\n",
        "resource-attrs",
        &[("OTEL_RESOURCE_ATTRIBUTES", "team=env,service.name=env-svc")],
    );
    assert_eq!(config.service_name, "file-svc");
    assert_eq!(config.custom_attributes, vec![("team".to_string(), "file".to_string())]);
}

#[test]
fn from_file_missing_file_fails_naming_the_path() {
    let err = Config::builder().from_file("/nonexistent/spectro.toml").unwrap_err();
    assert!(
        matches!(err, crate::error::Error::ConfigFile { ref path, .. } if path == "/nonexistent/spectro.toml"),
        "got {err}"
    );
}

#[test]
fn redaction_defaults_to_standard_built_in() {
    let config = build_with(&[]);
    assert_eq!(config.redactor.redact("password", "hunter2"), "[redacted]");
    assert_eq!(config.redactor.redact("username", "ade"), "ade");
}

#[test]
fn redaction_mode_from_env_and_builder() {
    let config = build_with(&[("SPECTRO_PII_REDACTION_MODE", "strict")]);
    assert_eq!(config.redactor.redact("username", "ade"), "[redacted]");
    // The builder beats the env var.
    let env =
        crate::env::read_env_from(&vars(&[("SPECTRO_PII_REDACTION_MODE", "strict")])).unwrap();
    let config = Config::builder().redaction_mode(RedactionMode::Off).build_with_env(&env).unwrap();
    assert_eq!(config.redactor.redact("password", "hunter2"), "hunter2");
}

#[test]
fn redaction_allowlist_passes_listed_fields_through() {
    let config = Config::builder().allow_field("user.email").build().unwrap();
    assert_eq!(config.redactor.redact("user.email", "ade@example.com"), "ade@example.com");
    assert_eq!(config.redactor.redact("other.email", "ade@example.com"), "[redacted]");
}

#[test]
fn explicit_redactor_wins_over_mode_and_allowlist() {
    use std::sync::Arc;

    use crate::redaction::BuiltInRedactor;

    let env =
        crate::env::read_env_from(&vars(&[("SPECTRO_PII_REDACTION_MODE", "strict")])).unwrap();
    let config = Config::builder()
        .redactor(Arc::new(BuiltInRedactor::new(RedactionMode::Off, Vec::<String>::new())))
        .allow_field("user.email")
        .build_with_env(&env)
        .unwrap();
    assert_eq!(config.redactor.redact("password", "hunter2"), "hunter2");
}
