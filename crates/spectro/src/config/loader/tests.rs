//! Unit tests for the file loader: parsing, substitution, and the
//! env-var file path. Precedence (builder > file > env > defaults) is
//! tested through the builder in `super::super::builder::tests`, which
//! can inject a parsed file into a [`ConfigBuilder`](crate::config::ConfigBuilder).

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use super::*;
use crate::config::{Compression, ExporterKind, Propagator, Protocol, Sampling};

/// Load TOML text with no environment variables set.
fn load(text: &str) -> Result<FileConfig, Error> {
    load_file_text(text, "test.toml", &|_| None)
}

/// Load TOML text with the given environment variables available.
fn load_with(text: &str, vars: &HashMap<String, String>) -> Result<FileConfig, Error> {
    load_file_text(text, "test.toml", &|name| vars.get(name).cloned())
}

/// The file path named by a `ConfigFile` error, if it is one.
fn config_file_error(err: &Error) -> Option<(&str, &str)> {
    match err {
        Error::ConfigFile { path, reason } => Some((path, reason)),
        _ => None,
    }
}

#[test]
fn empty_file_loads_as_no_settings() {
    let file = load("").unwrap();
    assert_eq!(file.resource_attributes, []);
    assert_eq!(file.propagators, None);
    assert_eq!(file.exporter.endpoint, None);
    assert_eq!(file.traces.kind, None);
}

#[test]
fn full_file_parses_every_supported_field() {
    let file = load(
        r#"
        [exporter]
        endpoint = "http://localhost:4318"
        protocol = "http/protobuf"
        timeout_ms = 5000
        compression = "gzip"
        headers = { "x-api-key" = "secret" }

        [resource]
        attributes = [
          { name = "service.name", value = "file-svc" },
          { name = "service.version", value = "1.2.3" },
          { name = "team", value = "eng" },
        ]

        [propagator]
        composite = ["tracecontext", "baggage"]

        [tracer_provider]
        exporter = "otlp"
        sampler = "traceidratio"
        sampler_arg = 0.25

        [tracer_provider.otlp]
        endpoint = "http://traces:4318"

        [tracer_provider.batch]
        schedule_delay_ms = 1000
        max_queue_size = 1024

        [tracer_provider.span_limits]
        attribute_count_limit = 32
        attributes_per_span = 64

        [meter_provider]
        exporter = "prometheus"
        export_interval_ms = 15000

        [logger_provider]
        exporter = "none"
        "#,
    )
    .unwrap();

    assert_eq!(file.exporter.endpoint.as_deref(), Some("http://localhost:4318"));
    assert_eq!(file.exporter.protocol, Some(Protocol::HttpProtobuf));
    assert_eq!(file.exporter.timeout, Some(Duration::from_millis(5000)));
    assert_eq!(file.exporter.compression, Some(Compression::Gzip));
    assert_eq!(file.exporter.headers.as_ref().map(HashMap::len), Some(1));
    assert_eq!(
        file.resource_attributes,
        vec![
            ("service.name".to_string(), "file-svc".to_string()),
            ("service.version".to_string(), "1.2.3".to_string()),
            ("team".to_string(), "eng".to_string()),
        ]
    );
    assert_eq!(file.propagators, Some(vec![Propagator::TraceContext, Propagator::Baggage]));
    assert_eq!(file.traces.kind, Some(ExporterKind::Otlp));
    assert_eq!(file.traces.sampler, Some(Sampling::TraceIdRatio(0.25)));
    assert_eq!(file.traces.exporter.endpoint.as_deref(), Some("http://traces:4318"));
    assert_eq!(file.traces.batch.schedule_delay, Some(Duration::from_millis(1000)));
    assert_eq!(file.traces.batch.max_queue_size, Some(1024));
    // The specific span limit wins; the generic fills event/link.
    assert_eq!(file.traces.span_limits.attributes_per_span, Some(64));
    assert_eq!(file.traces.span_limits.attributes_per_event, Some(32));
    assert_eq!(file.traces.span_limits.attributes_per_link, Some(32));
    assert_eq!(file.metrics.kind, Some(ExporterKind::Prometheus));
    assert_eq!(file.metrics.export_interval, Some(Duration::from_secs(15)));
    assert_eq!(file.logs.kind, Some(ExporterKind::Disabled));
}

#[test]
fn non_string_attribute_values_are_stringified() {
    let file = load(
        r#"
        [resource]
        attributes = [
          { name = "retries", value = 3 },
          { name = "ratio", value = 0.5 },
          { name = "enabled", value = true },
        ]
        "#,
    )
    .unwrap();
    assert_eq!(
        file.resource_attributes,
        vec![
            ("retries".to_string(), "3".to_string()),
            ("ratio".to_string(), "0.5".to_string()),
            ("enabled".to_string(), "true".to_string()),
        ]
    );
}

#[test]
// The `${...}` in the TOML text below is substitution syntax for the
// loader, not a formatting placeholder.
#[allow(clippy::literal_string_with_formatting_args)]
fn substitution_applies_to_file_values() {
    let vars = HashMap::from([("HOST".to_string(), "collector".to_string())]);
    let file = load_with(
        r#"
        [exporter]
        endpoint = "http://${HOST:-localhost}:4318"
        "#,
        &vars,
    )
    .unwrap();
    assert_eq!(file.exporter.endpoint.as_deref(), Some("http://collector:4318"));
    // A missing variable with a default falls back to it.
    let file = load_with(
        r#"
        [exporter]
        endpoint = "http://${MISSING:-localhost}:4318"
        "#,
        &vars,
    )
    .unwrap();
    assert_eq!(file.exporter.endpoint.as_deref(), Some("http://localhost:4318"));
}

#[test]
fn substitution_failure_names_the_variable_and_file() {
    let err = load(
        r#"
        [exporter]
        endpoint = "http://${NO_SUCH_VAR}:4318"
        "#,
    )
    .unwrap_err();
    let (path, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert_eq!(path, "test.toml");
    assert!(reason.contains("NO_SUCH_VAR"), "got {reason}");
}

#[test]
fn unparseable_toml_fails_naming_the_file() {
    let err = load("[exporter\nendpoint = ").unwrap_err();
    let (path, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert_eq!(path, "test.toml");
    assert!(reason.contains("could not be parsed as TOML"), "got {reason}");
}

#[test]
fn unknown_fields_fail_naming_the_field() {
    for text in [
        "[unknown_table]\nfoo = 1\n",
        "[exporter]\nendpoint = \"http://x\"\nretries = 3\n",
        "[tracer_provider]\nprocessors = []\n",
        "[meter_provider]\nsampler = \"always_on\"\n",
        "[logger_provider]\nspan_limits = {}\n",
    ] {
        let err = load(text).unwrap_err();
        let (path, reason) = config_file_error(&err).expect("a ConfigFile error");
        assert_eq!(path, "test.toml");
        assert!(reason.contains("unknown field"), "{text} got {reason}");
    }
}

#[test]
fn invalid_values_fail_naming_the_field() {
    for (text, field) in [
        ("[tracer_provider]\nsampler = \"sometimes\"\n", "tracer_provider.sampler"),
        ("[tracer_provider]\nsampler = \"jaeger_remote\"\n", "tracer_provider.sampler"),
        (
            "[tracer_provider]\nsampler = \"traceidratio\"\nsampler_arg = 2.0\n",
            "tracer_provider.sampler",
        ),
        (
            "[tracer_provider]\nsampler = \"always_on\"\nsampler_arg = 0.5\n",
            "tracer_provider.sampler",
        ),
        ("[tracer_provider]\nsampler_arg = 0.5\n", "tracer_provider.sampler_arg"),
        ("[exporter]\nprotocol = \"thrift\"\n", "exporter.protocol"),
        ("[exporter]\ncompression = \"zstd\"\n", "exporter.compression"),
        ("[exporter]\ntimeout_ms = -5\n", "exporter.timeout_ms"),
        ("[exporter]\nheaders = { \"x-key\" = 42 }\n", "exporter.headers"),
        ("[propagator]\ncomposite = [\"datadog\"]\n", "propagator.composite"),
        ("[propagator]\ncomposite = [\"none\", \"baggage\"]\n", "propagator.composite"),
        ("[tracer_provider]\nexporter = \"prometheus\"\n", "tracer_provider.exporter"),
        ("[tracer_provider]\nexporter = \"datadog\"\n", "tracer_provider.exporter"),
        ("[logger_provider.batch]\nexport_timeout_ms = 1000\n", "logger_provider.batch"),
        (
            "[resource]\nattributes = [{ name = \"team\", value = \"a\" }, { name = \"team\", value = \"b\" }]\n",
            "resource.attributes",
        ),
        ("[resource]\nattributes = [{ name = \"team\" }]\n", "resource.attributes"),
        ("[resource]\nattributes = \"team=eng\"\n", "resource.attributes"),
    ] {
        let err = load(text).unwrap_err();
        let (_, reason) = config_file_error(&err).expect("a ConfigFile error");
        assert!(reason.contains(field), "{text} must name {field}, got {reason}");
    }
}

#[test]
fn yaml_and_json_extensions_are_rejected_without_reading() {
    for name in ["config.yaml", "config.yml", "config.json"] {
        let err = load_file(Path::new(name)).unwrap_err();
        let (path, reason) = config_file_error(&err).expect("a ConfigFile error");
        assert_eq!(path, name);
        assert!(reason.contains("only TOML"), "got {reason}");
    }
}

#[test]
fn missing_file_fails_naming_the_path() {
    let err = load_file(Path::new("/nonexistent/spectro.toml")).unwrap_err();
    let (path, reason) = config_file_error(&err).expect("a ConfigFile error");
    assert_eq!(path, "/nonexistent/spectro.toml");
    assert!(reason.contains("could not be read"), "got {reason}");
}

#[test]
fn file_path_from_env_prefers_spectro_over_otel() {
    let vars = HashMap::from([
        ("SPECTRO_CONFIG_FILE".to_string(), "/etc/spectro.toml".to_string()),
        ("OTEL_CONFIG_FILE".to_string(), "/etc/otel.toml".to_string()),
    ]);
    assert_eq!(
        file_path_from_env(&|name| vars.get(name).cloned()).as_deref(),
        Some("/etc/spectro.toml")
    );
    let vars = HashMap::from([("OTEL_CONFIG_FILE".to_string(), "/etc/otel.toml".to_string())]);
    assert_eq!(
        file_path_from_env(&|name| vars.get(name).cloned()).as_deref(),
        Some("/etc/otel.toml")
    );
    // Empty values behave as unset.
    let vars = HashMap::from([
        ("SPECTRO_CONFIG_FILE".to_string(), "   ".to_string()),
        ("OTEL_CONFIG_FILE".to_string(), "/etc/otel.toml".to_string()),
    ]);
    assert_eq!(
        file_path_from_env(&|name| vars.get(name).cloned()).as_deref(),
        Some("/etc/otel.toml")
    );
    let vars: HashMap<String, String> = HashMap::new();
    assert_eq!(file_path_from_env(&|name| vars.get(name).cloned()), None);
}
