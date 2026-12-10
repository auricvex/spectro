//! Provider construction for the three signals: the metrics handle,
//! the Prometheus standalone listener, and the log provider (plus the
//! `OpenTelemetryTracingBridge` layer that forwards `tracing` events
//! into it).

#[cfg(feature = "logs")]
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
#[cfg(any(feature = "logs", feature = "metrics"))]
use opentelemetry_sdk::Resource;
#[cfg(feature = "logs")]
use opentelemetry_sdk::logs::SdkLoggerProvider;
#[cfg(feature = "logs")]
use tracing_subscriber::{Layer, Registry};

#[cfg(any(feature = "logs", feature = "metrics"))]
use crate::config::{Config, ExporterKind};
#[cfg(any(feature = "logs", feature = "metrics"))]
use crate::error::Result;

/// Build the metrics handle for the configured exporter kind, if any.
///
/// OTLP export needs an endpoint; console and Prometheus kinds build
/// without one. Returns `None` when metrics are disabled.
#[cfg(feature = "metrics")]
pub(crate) fn build_metrics(
    config: &Config,
    resource: Resource,
    exporting: bool,
) -> Result<Option<crate::metrics::Metrics>> {
    match config.metrics.as_ref().map(|metrics| metrics.exporter_kind.unwrap_or(ExporterKind::Otlp))
    {
        Some(ExporterKind::Otlp) if exporting => {
            Ok(Some(crate::metrics::Metrics::new(config, resource)?))
        }
        Some(ExporterKind::Console | ExporterKind::Prometheus) => {
            Ok(Some(crate::metrics::Metrics::new(config, resource)?))
        }
        _ => Ok(None),
    }
}

/// Start the Prometheus standalone listener, if metrics use the
/// Prometheus exporter (the handle then carries a scraper) and the
/// listener is enabled in `PrometheusConfig`. Binds before the
/// subscriber is installed, so a taken port fails init instead of
/// half-initializing.
#[cfg(all(feature = "metrics", feature = "prometheus"))]
pub(crate) fn start_prometheus_listener(
    config: &Config,
    metrics: Option<&crate::metrics::Metrics>,
) -> Result<Option<crate::prometheus::Listener>> {
    if !config.prometheus.listener_enabled {
        return Ok(None);
    }
    match metrics.and_then(|metrics| metrics.scraper()) {
        Some(scraper) => Ok(Some(crate::prometheus::Listener::start(scraper, &config.prometheus)?)),
        None => Ok(None),
    }
}

/// Build the log provider for the configured kind, pushing the
/// `OpenTelemetryTracingBridge` layer for it.
///
/// OTLP needs an endpoint (`exporting`); console prints log records to
/// stdout through the official stdout exporter (M12, see
/// `crate::console`). Any other kind builds no provider.
///
/// # Errors
///
/// Returns an error when the provider cannot be built.
#[cfg(feature = "logs")]
pub(crate) fn build_log_provider(
    config: &Config,
    resource: &Resource,
    exporting: bool,
    layers: &mut Vec<Box<dyn Layer<Registry> + Send + Sync>>,
) -> Result<Option<SdkLoggerProvider>> {
    let kind = config.logs.as_ref().map(|logs| logs.exporter_kind.unwrap_or(ExporterKind::Otlp));
    let provider = match kind {
        Some(ExporterKind::Otlp) if exporting => {
            Some(crate::logs::build_logger_provider(config, resource)?)
        }
        Some(ExporterKind::Console) => {
            Some(crate::console::build_console_logger_provider(config, resource)?)
        }
        _ => None,
    };
    if let Some(provider) = &provider {
        // The bridge is built over a redacting logger, so log fields
        // and bodies are scrubbed as the record is built — before any
        // processor or exporter sees them. The upstream bridge itself
        // is untouched (see `crate::redaction::logger`).
        let redacting = crate::redaction::logger::RedactingLoggerProvider::new(
            provider,
            config.redactor.clone(),
        );
        layers.push(Box::new(OpenTelemetryTracingBridge::new(&redacting)));
    }
    Ok(provider)
}
