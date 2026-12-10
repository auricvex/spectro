//! Console exporters: what [`ExporterKind::Console`](crate::config::ExporterKind::Console)
//! does per signal.
//!
//! Each signal's console kind exports to stdout through the official
//! `opentelemetry-stdout` exporters (0.33.x, matching the pinned SDK),
//! never through a re-implementation. The exporters print the record
//! the SDK would otherwise send over OTLP, so local development shows
//! the real pipeline output:
//!
//! * **Traces:** finished spans print to stdout as they end, via a
//!   simple span processor — the configured sampler and span limits
//!   still apply, only the destination changes. Span *events* also
//!   print through the console fmt layer, as usual.
//! * **Logs:** log records print to stdout as they arrive, via a
//!   simple log processor behind the `OpenTelemetryTracingBridge`.
//!   That means a console log appears twice: once as the fmt line
//!   (the human view) and once as the `OTel` record (the pipeline view,
//!   with resource and scope attached). Disable the fmt layer with
//!   [`ConfigBuilder::console_output(false)`](crate::config::ConfigBuilder::console_output)
//!   if only the record view is wanted.
//! * **Metrics:** measurements print to stdout on the configured
//!   export interval, via the stdout metric exporter on a periodic
//!   reader in [`Metrics::new`](crate::metrics::Metrics::new).
//!
//! All three exporters are synchronous (simple processor / periodic
//! reader with the configured interval for metrics), so output appears
//! promptly and `Guard::shutdown` flushes whatever is pending.

#[cfg(any(feature = "traces", feature = "logs"))]
use crate::config::Config;
#[cfg(any(feature = "traces", feature = "logs"))]
use crate::error::{Error, Result};

/// Build a tracer provider that prints finished spans to stdout.
///
/// The provider keeps the configured sampler and span limits exactly
/// as the OTLP provider does; only the exporter differs: a simple
/// span processor with the stdout exporter instead of the batch
/// processor with the OTLP exporter. Span attributes are redacted the
/// same way (see [`crate::tracing::build_tracer_provider`]), so the
/// printed spans never carry secrets either.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] when tracing is not configured.
#[cfg(feature = "traces")]
pub(crate) fn build_console_tracer_provider(
    config: &Config,
    resource: &opentelemetry_sdk::Resource,
) -> Result<opentelemetry_sdk::trace::SdkTracerProvider> {
    let Some(tracing) = config.tracing.as_ref() else {
        return Err(Error::invalid_config("tracing", "tracing is not configured"));
    };
    let processor = crate::redaction::processors::RedactingSpanProcessor::new(
        opentelemetry_sdk::trace::SimpleSpanProcessor::new(
            opentelemetry_stdout::SpanExporter::default(),
        ),
        config.redactor.clone(),
    );
    Ok(opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_sampler(crate::tracing::sampler_from(tracing)?)
        .with_span_limits(span_limits(&tracing.span_limits))
        .with_span_processor(processor)
        .build())
}

/// Translate spectro span limits into SDK span limits, starting from the
/// SDK defaults and overriding only the limits that were set.
///
/// This duplicates `crate::tracing::sdk_span_limits`, which is private
/// to that module; MS4 file ownership keeps the console builder here
/// instead of touching `tracing.rs`. After MS4, move one copy to a
/// shared spot and delete the other.
#[cfg(feature = "traces")]
fn span_limits(
    limits: &crate::config::signals::SpanLimits,
) -> opentelemetry_sdk::trace::SpanLimits {
    let mut sdk = opentelemetry_sdk::trace::SpanLimits::default();
    if let Some(limit) = limits.attributes_per_span {
        sdk.max_attributes_per_span = limit;
    }
    if let Some(limit) = limits.events_per_span {
        sdk.max_events_per_span = limit;
    }
    if let Some(limit) = limits.links_per_span {
        sdk.max_links_per_span = limit;
    }
    if let Some(limit) = limits.attributes_per_event {
        sdk.max_attributes_per_event = limit;
    }
    if let Some(limit) = limits.attributes_per_link {
        sdk.max_attributes_per_link = limit;
    }
    sdk
}

/// Build a logger provider that prints log records to stdout.
///
/// A simple log processor with the stdout exporter: records print as
/// they arrive, with no batching delay.
///
/// # Errors
///
/// Returns [`Error::InvalidConfig`] when logs are not configured.
#[cfg(feature = "logs")]
pub(crate) fn build_console_logger_provider(
    config: &Config,
    resource: &opentelemetry_sdk::Resource,
) -> Result<opentelemetry_sdk::logs::SdkLoggerProvider> {
    if config.logs.is_none() {
        return Err(Error::invalid_config("logs", "logs are not configured"));
    }
    Ok(opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_resource(resource.clone())
        .with_simple_exporter(opentelemetry_stdout::LogExporter::default())
        .build())
}

#[cfg(all(test, any(feature = "traces", feature = "logs")))]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "traces")]
    fn console_tracer_provider_exports_a_span_without_error() {
        use opentelemetry::trace::{Span, Tracer, TracerProvider as _};

        let config = Config::builder().service_name("console-test").build().unwrap();
        let resource =
            opentelemetry_sdk::Resource::builder().with_service_name("console-test").build();
        let provider = build_console_tracer_provider(&config, &resource)
            .expect("console tracer provider builds");
        // Ending a span exports it to stdout through the simple
        // processor; the assertion is that export (and the flush)
        // succeed, not what stdout captured.
        let tracer = provider.tracer("console-test");
        let mut span = tracer.start("console-span");
        span.end();
        provider.force_flush().expect("console span flush succeeds");
        provider.shutdown().expect("console provider shuts down");
    }

    #[test]
    #[cfg(feature = "traces")]
    fn console_span_limits_follow_the_config() {
        let config = Config::builder()
            .service_name("console-test")
            .tracing(crate::config::TracingConfig::builder().span_attribute_count_limit(7).build())
            .build()
            .unwrap();
        let tracing = config.tracing.as_ref().expect("tracing configured");
        assert_eq!(
            span_limits(&tracing.span_limits).max_attributes_per_span,
            7,
            "the console mapping applies configured limits"
        );
    }

    #[test]
    #[cfg(feature = "logs")]
    fn console_logger_provider_builds_and_flushes() {
        let config = Config::builder().service_name("console-test").build().unwrap();
        let resource =
            opentelemetry_sdk::Resource::builder().with_service_name("console-test").build();
        let provider = build_console_logger_provider(&config, &resource)
            .expect("console logger provider builds");
        provider.force_flush().expect("console log flush succeeds");
        provider.shutdown().expect("console provider shuts down");
    }
}
