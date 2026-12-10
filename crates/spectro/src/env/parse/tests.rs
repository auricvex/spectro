//! Unit tests for the env-var value parsers.

use super::*;

#[test]
fn parse_bool_accepts_true_and_false() {
    assert!(parse_bool("OTEL_SDK_DISABLED", "true").unwrap());
    assert!(!parse_bool("OTEL_SDK_DISABLED", "FALSE").unwrap());
    assert!(parse_bool("OTEL_SDK_DISABLED", "maybe").is_err());
    let err = parse_bool("OTEL_SDK_DISABLED", "maybe").unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { variable, .. }
        if variable == "OTEL_SDK_DISABLED"));
}

#[test]
fn parse_millis_and_integers() {
    assert_eq!(parse_millis("X", "5000").unwrap(), Duration::from_millis(5000));
    assert!(parse_millis("X", "1.5").is_err());
    assert_eq!(parse_usize("X", "2048").unwrap(), 2048);
    assert!(parse_usize("X", "-1").is_err());
    assert_eq!(parse_u32("X", "128").unwrap(), 128);
    assert!(parse_u32("X", "4294967296").is_err());
}

#[test]
fn parse_ratio_rejects_out_of_range() {
    assert_eq!(parse_ratio("OTEL_TRACES_SAMPLER_ARG", "0.25").unwrap(), 0.25);
    assert!(parse_ratio("OTEL_TRACES_SAMPLER_ARG", "1.5").is_err());
    assert!(parse_ratio("OTEL_TRACES_SAMPLER_ARG", "all").is_err());
}

#[test]
fn parse_headers_value_splits_pairs() {
    let headers = parse_headers_value("x-api-key=abc,x-team=eng");
    assert_eq!(headers.get("x-api-key").map(String::as_str), Some("abc"));
    assert_eq!(headers.get("x-team").map(String::as_str), Some("eng"));
}

#[test]
fn parse_headers_value_skips_malformed_pairs() {
    let headers = parse_headers_value("good=yes,broken,also-good=no");
    assert_eq!(headers.len(), 2);
    assert_eq!(headers.get("good").map(String::as_str), Some("yes"));
    assert_eq!(headers.get("also-good").map(String::as_str), Some("no"));
}

#[test]
fn parse_headers_value_empty_is_empty() {
    assert!(parse_headers_value("").is_empty());
}

#[test]
fn parse_resource_attributes_splits_pairs() {
    let attrs =
        parse_resource_attributes("service.name=svc,deployment.environment.name=prod,k=v=w")
            .unwrap();
    assert_eq!(attrs.len(), 3);
    assert_eq!(attrs[0], ("service.name".to_string(), "svc".to_string()));
    assert_eq!(attrs[2], ("k".to_string(), "v=w".to_string()));
}

#[test]
fn parse_resource_attributes_rejects_malformed() {
    let err = parse_resource_attributes("good=yes,broken").unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { variable, .. }
        if variable == "OTEL_RESOURCE_ATTRIBUTES"));
    assert!(parse_resource_attributes("=value").is_err());
    assert_eq!(parse_resource_attributes("").unwrap(), []);
}

#[test]
fn parse_sampler_value_always() {
    assert_eq!(parse_sampler_value("always_on", None).unwrap(), Some(Sampling::AlwaysOn));
    assert_eq!(parse_sampler_value("ALWAYS_OFF", None).unwrap(), Some(Sampling::AlwaysOff));
}

#[test]
fn parse_sampler_value_trace_id_ratio() {
    assert_eq!(
        parse_sampler_value("traceidratio", Some("0.25")).unwrap(),
        Some(Sampling::TraceIdRatio(0.25))
    );
    // No argument defaults to sampling everything.
    assert_eq!(
        parse_sampler_value("traceidratio", None).unwrap(),
        Some(Sampling::TraceIdRatio(1.0))
    );
    // Out-of-range ratios are rejected, naming the argument variable.
    let err = parse_sampler_value("traceidratio", Some("1.5")).unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { variable, .. }
        if variable == "OTEL_TRACES_SAMPLER_ARG"));
}

#[test]
fn parse_sampler_value_parent_based() {
    assert_eq!(
        parse_sampler_value("parentbased_always_on", None).unwrap(),
        Some(Sampling::ParentBased(ParentBased::default()))
    );
    let expected = ParentBased::new(Sampling::TraceIdRatio(0.5));
    assert_eq!(
        parse_sampler_value("parentbased_traceidratio", Some("0.5")).unwrap(),
        Some(Sampling::ParentBased(expected))
    );
    assert_eq!(
        parse_sampler_value("parentbased_always_off", None).unwrap(),
        Some(Sampling::ParentBased(ParentBased::all(Sampling::AlwaysOff)))
    );
}

#[test]
fn parse_sampler_value_rejects_unknown_sampler() {
    let err = parse_sampler_value("sometimes", None).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "OTEL_TRACES_SAMPLER")
    );
}

#[test]
fn parse_sampler_value_rejects_bad_ratio() {
    let err = parse_sampler_value("traceidratio", Some("all")).unwrap_err();
    assert!(
        matches!(err, Error::InvalidConfig { variable, .. } if variable == "OTEL_TRACES_SAMPLER_ARG")
    );
}

#[test]
fn parse_sampler_value_rejects_jaeger_remote() {
    for name in ["jaeger_remote", "parentbased_jaeger_remote"] {
        let err = parse_sampler_value(name, None).unwrap_err();
        assert!(
            matches!(err, Error::InvalidConfig { variable, .. } if variable == "OTEL_TRACES_SAMPLER"),
            "{name} must fail naming OTEL_TRACES_SAMPLER"
        );
    }
}

#[test]
fn parse_propagators_value_lists() {
    assert_eq!(
        parse_propagators_value("tracecontext,baggage").unwrap(),
        Some(vec![Propagator::TraceContext, Propagator::Baggage])
    );
    assert_eq!(
        parse_propagators_value("b3, jaeger, xray").unwrap(),
        Some(vec![Propagator::B3, Propagator::Jaeger, Propagator::XRay])
    );
    assert_eq!(parse_propagators_value("none").unwrap(), Some(Vec::new()));
    assert_eq!(parse_propagators_value("").unwrap(), None);
    // Duplicates collapse, order is kept.
    assert_eq!(
        parse_propagators_value("baggage,tracecontext,baggage").unwrap(),
        Some(vec![Propagator::Baggage, Propagator::TraceContext])
    );
}

#[test]
fn parse_propagators_value_rejects_unknown_and_mixed_none() {
    let err = parse_propagators_value("tracecontext,datadog").unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { variable, .. } if variable == "OTEL_PROPAGATORS"));
    let err = parse_propagators_value("none,tracecontext").unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { variable, .. } if variable == "OTEL_PROPAGATORS"));
}

#[test]
fn parse_exporter_kind_values() {
    assert_eq!(
        parse_exporter_kind("OTEL_METRICS_EXPORTER", "prometheus", true).unwrap(),
        ExporterKind::Prometheus
    );
    assert!(parse_exporter_kind("OTEL_TRACES_EXPORTER", "prometheus", false).is_err());
    assert_eq!(
        parse_exporter_kind("OTEL_TRACES_EXPORTER", "none", false).unwrap(),
        ExporterKind::Disabled
    );
    assert!(parse_exporter_kind("OTEL_TRACES_EXPORTER", "datadog", false).is_err());
}

#[test]
fn parse_compression_value_values() {
    assert_eq!(
        parse_compression_value("OTEL_EXPORTER_OTLP_COMPRESSION", "gzip").unwrap(),
        Some(Compression::Gzip)
    );
    assert_eq!(parse_compression_value("OTEL_EXPORTER_OTLP_COMPRESSION", "none").unwrap(), None);
    assert_eq!(parse_compression_value("OTEL_EXPORTER_OTLP_COMPRESSION", "").unwrap(), None);
    assert!(parse_compression_value("OTEL_EXPORTER_OTLP_COMPRESSION", "zstd").is_err());
}

#[test]
fn parse_protocol_value_values() {
    assert_eq!(
        parse_protocol_value("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc").unwrap(),
        Protocol::Grpc
    );
    assert!(parse_protocol_value("OTEL_EXPORTER_OTLP_PROTOCOL", "thrift").is_err());
}

#[test]
fn parse_redaction_mode_value_values() {
    assert_eq!(parse_redaction_mode_value("off").unwrap(), Some(RedactionMode::Off));
    assert_eq!(parse_redaction_mode_value("STRICT").unwrap(), Some(RedactionMode::Strict));
    assert_eq!(parse_redaction_mode_value("standard").unwrap(), Some(RedactionMode::Standard));
    assert_eq!(parse_redaction_mode_value("").unwrap(), None);
    let err = parse_redaction_mode_value("sometimes").unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { variable, .. }
            if variable == "SPECTRO_PII_REDACTION_MODE"));
}
