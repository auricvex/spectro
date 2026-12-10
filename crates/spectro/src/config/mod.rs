//! Configuration for the observability stack.
//!
//! Provides composable sub-configurations with builder patterns for
//! fine-grained control over exporter, tracing, and metrics settings.
//!
//! Resolution order: **builder values > file values > environment
//! variables > hardcoded defaults**. Environment variables are read
//! automatically and applied as defaults that builder methods can
//! override; a bad env var value fails [`ConfigBuilder::build`] with an
//! error naming the variable instead of being silently ignored. A config
//! file loaded with [`ConfigBuilder::from_file`] — or named by
//! `SPECTRO_CONFIG_FILE` / `OTEL_CONFIG_FILE` and picked up by `build`
//! — sits between the builder and the env vars: it fills what the
//! builder leaves unset and overrides env vars. The file is a TOML
//! subset of the `OTel` declarative schema, documented on
//! [`ConfigBuilder::from_file`]; it is a subset, not spec parity.

pub(crate) mod batch;
pub mod builder;
pub mod credentials;
pub mod exporter;
pub mod file;
pub mod level;
pub(crate) mod loader;
pub mod prometheus;
pub mod propagation;
pub mod protocol;
pub(crate) mod resolve;
pub mod sampling;
pub mod signals;
pub mod tls;

use std::sync::Arc;

pub use builder::ConfigBuilder;
pub use credentials::{Credentials, TokenCallback};
pub use exporter::{Compression, Exporter, ExporterBuilder, RetryPolicy};
pub use file::{FileAppenderConfig, FileAppenderConfigBuilder, Rotation};
pub use level::{Format, Level, resolve_format};
pub use prometheus::{PrometheusConfig, PrometheusConfigBuilder};
pub use propagation::Propagator;
pub use protocol::Protocol;
pub use sampling::{ParentBased, Rule, Sampling, SamplingRules};
pub use signals::{
    ExporterKind, LogsConfig, LogsConfigBuilder, MetricsConfig, MetricsConfigBuilder,
    TracingConfig, TracingConfigBuilder, View,
};
#[allow(unused_imports)] // only used from transport/ (compiled out without it)
pub(crate) use tls::LoadedTls;
pub use tls::TlsConfig;

/// Resolved configuration for the observability stack.
///
/// Construct via [`ConfigBuilder`]. Fields are private to the crate;
/// other modules in this crate read them directly.
//
// The namespace / instance-id / custom-attribute fields are only read by
// the resource builder, which is compiled out when no signal feature is
// enabled; that combination would otherwise warn as dead code.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct Config {
    pub(crate) service_name: String,
    pub(crate) service_version: String,
    pub(crate) environment: String,
    pub(crate) service_namespace: Option<String>,
    pub(crate) service_instance_id: Option<String>,
    /// `Some(exporter)` = export telemetry, `None` = console only:
    /// nothing is sent until an endpoint is configured.
    pub(crate) exporter: Option<Exporter>,
    /// `Some(config)` = tracing enabled, `None` = disabled.
    pub(crate) tracing: Option<TracingConfig>,
    /// `Some(config)` = log export enabled, `None` = disabled.
    pub(crate) logs: Option<LogsConfig>,
    /// `Some(config)` = metrics enabled, `None` = disabled.
    pub(crate) metrics: Option<MetricsConfig>,
    /// Prometheus scrape settings: standalone listener address, path,
    /// and whether `init()` starts the listener.
    pub(crate) prometheus: PrometheusConfig,
    /// Context propagators, in order (default `TraceContext` + `Baggage`).
    pub(crate) propagators: Vec<Propagator>,
    pub(crate) enable_console_output: bool,
    pub(crate) log_level: Level,
    /// Console output format, or `None` to auto-detect at init: pretty
    /// on a TTY, JSON otherwise (see `resolve_format` in `config::level`).
    pub(crate) output_format: Option<Format>,
    pub(crate) allowed_crates: Vec<String>,
    pub(crate) custom_filters: Vec<String>,
    pub(crate) custom_attributes: Vec<(String, String)>,
    /// `Some(config)` = also write JSON log lines to rolling files,
    /// `None` = console only. See [`FileAppenderConfig`].
    pub(crate) file_appender: Option<FileAppenderConfig>,
    /// Error callback invoked when the SDK reports an export or
    /// shutdown failure; `None` = no callback. See
    /// [`ConfigBuilder::on_error`](builder::ConfigBuilder::on_error).
    pub(crate) on_error: Option<crate::diagnostics::ErrorCallback>,
    /// The redactor applied to span attributes, log fields, and metric
    /// labels before export and before local output. Defaults to the
    /// built-in redactor in `Standard` mode; see
    /// [`ConfigBuilder::redactor`].
    pub(crate) redactor: Arc<dyn crate::redaction::Redactor>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            service_name: "unknown-service".to_string(),
            service_version: "0.0.0".to_string(),
            environment: "development".to_string(),
            service_namespace: None,
            service_instance_id: None,
            exporter: None,
            tracing: Some(TracingConfig::default()),
            logs: Some(LogsConfig::default()),
            metrics: Some(MetricsConfig::default()),
            prometheus: PrometheusConfig::default(),
            propagators: vec![Propagator::TraceContext, Propagator::Baggage],
            enable_console_output: true,
            log_level: Level::Info,
            output_format: None,
            allowed_crates: Vec::new(),
            custom_filters: Vec::new(),
            custom_attributes: Vec::new(),
            file_appender: None,
            on_error: None,
            redactor: crate::redaction::default_redactor(),
        }
    }
}

impl Config {
    /// Create a new builder.
    #[must_use]
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_defaults() {
        let config = Config::builder().build().unwrap();
        assert_eq!(config.service_name, "unknown-service");
        assert!(config.exporter.is_none());
        assert!(config.tracing.is_some());
        assert!(config.logs.is_some());
        assert!(config.metrics.is_some());
        assert_eq!(config.propagators, vec![Propagator::TraceContext, Propagator::Baggage]);
        assert!(config.enable_console_output);
    }

    #[test]
    fn builder_with_service_info() {
        let config = Config::builder()
            .service_name("test-svc")
            .service_version("1.0.0")
            .environment("test")
            .build()
            .unwrap();

        assert_eq!(config.service_name, "test-svc");
        assert_eq!(config.service_version, "1.0.0");
        assert_eq!(config.environment, "test");
    }

    #[test]
    fn builder_with_exporter() {
        let config = Config::builder()
            .exporter(
                Exporter::builder()
                    .endpoint("https://otel.example.com:4317")
                    .bearer_token("my-token")
                    .build(),
            )
            .build()
            .unwrap();

        let exporter = config.exporter.unwrap();
        assert_eq!(exporter.endpoint.as_deref(), Some("https://otel.example.com:4317"));
        assert!(matches!(exporter.credentials, Credentials::Bearer(_)));
    }

    #[test]
    fn builder_disable_tracing() {
        let config = Config::builder().disable_tracing().build().unwrap();
        assert!(config.tracing.is_none());
    }

    #[test]
    fn builder_disable_metrics() {
        let config = Config::builder().disable_metrics().build().unwrap();
        assert!(config.metrics.is_none());
    }

    #[test]
    fn builder_disable_and_enable_logging() {
        let config = Config::builder().disable_logging().build().unwrap();
        assert!(config.logs.is_none());
        let config = Config::builder().logs(LogsConfig::builder().build()).build().unwrap();
        assert!(config.logs.is_some());
    }

    #[test]
    fn trace_id_ratio_preserved() {
        let config = Config::builder()
            .tracing(TracingConfig::builder().sampling(Sampling::trace_id_ratio(0.1)).build())
            .build()
            .unwrap();
        assert_eq!(
            config.tracing.map(|tracing| tracing.sampling),
            Some(Sampling::TraceIdRatio(0.1))
        );
    }
}
