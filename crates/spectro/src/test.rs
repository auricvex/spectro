//! In-memory test harness: [`TestTelemetry`].
//!
//! Builds the trace, log, and meter providers against the SDK's
//! in-memory exporters, so a test can assert on emitted spans, logs,
//! and metrics with no network endpoint and no running async runtime.
//! The harness lives behind the `test` cargo feature, which enables
//! the SDK's `testing` feature; it is not part of the default set.
//!
//! # Usage
//!
//! [`TestTelemetry::init_test`] installs the harness's subscriber as
//! the process-global default — the same one-install rule as
//! [`crate::init_with_config`]: a second call in the same process
//! fails with [`crate::Error::SubscriberAlreadySet`]. Use it when the
//! code under test spans threads, for example under `#[tokio::test]`.
//! When one global install is too coarse — several tests in one binary
//! each want their own capture — build with [`TestTelemetry::new`] and
//! run the code under [`TestTelemetry::subscriber`] with
//! `tracing::subscriber::with_default`: that install is scoped to the
//! current thread, so parallel tests do not interfere. Spans created
//! on other threads (for example tasks spawned onto a multi-thread
//! runtime) are only captured by the global install.
//!
//! There is no `RUST_LOG` filtering here: every span and event reaches
//! the exporters, whatever the environment says.
//!
//! # Assert before shutdown
//!
//! The SDK's in-memory span and log exporters wipe their capture when
//! the provider shuts down (`reset_on_shutdown` defaults to true, and
//! the opt-out is test-only inside the SDK, so downstream code cannot
//! change it). Read and assert with [`TestTelemetry::spans`] and
//! [`TestTelemetry::logs`] *before* calling
//! [`TestTelemetry::shutdown`]; after shutdown both read back empty.
//! Metrics are the exception: the in-memory metric exporter has no
//! reset-on-shutdown behaviour, so [`TestTelemetry::metrics`] still
//! returns its capture after shutdown.
//!
//! # Deterministic IDs
//!
//! By default the harness uses the SDK's random ID generator, like
//! production. [`TestTelemetryBuilder::deterministic_ids`] swaps in a
//! sequential generator (trace and span IDs count up from 1) for tests
//! that pin IDs. Timestamps are not deterministic: SDK 0.33 stamps
//! spans and log records from the system clock with no injection
//! point, so snapshot tests must ignore or normalise timestamps.

use std::fmt;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::Arc;
#[cfg(feature = "traces")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use opentelemetry::logs::AnyValue;
#[cfg(feature = "traces")]
use opentelemetry::trace::{SpanId, TraceId};
#[cfg(feature = "logs")]
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
#[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::in_memory_exporter::LogDataWithResource;
#[cfg(feature = "logs")]
use opentelemetry_sdk::logs::{
    BatchLogProcessor, InMemoryLogExporter, InMemoryLogExporterBuilder, SdkLoggerProvider,
};
use opentelemetry_sdk::metrics::data::{ResourceMetrics, ScopeMetrics};
#[cfg(feature = "metrics")]
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, InMemoryMetricExporterBuilder};
use opentelemetry_sdk::trace::SpanData;
#[cfg(feature = "traces")]
use opentelemetry_sdk::trace::{
    BatchSpanProcessor, IdGenerator, InMemorySpanExporter, InMemorySpanExporterBuilder, Sampler,
    SdkTracerProvider,
};
#[cfg(feature = "traces")]
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::{Layer, Registry};

#[cfg(feature = "metrics")]
use crate::config::MetricsConfig;
use crate::diagnostics::DiagnosticsState;
use crate::error::{Error, Result};
use crate::guard::Guard;
#[cfg(feature = "metrics")]
use crate::metrics::Metrics;
use crate::redaction::{BuiltInRedactor, RedactionMode, Redactor};

mod providers;

/// Builder for [`TestTelemetry`].
///
/// Start from [`TestTelemetry::builder`]. The fields have
/// test-friendly defaults: the service name is `test-service`, IDs
/// are random (like production) unless
/// [`TestTelemetryBuilder::deterministic_ids`] opts into sequential IDs,
/// and redaction uses the built-in redactor in standard mode unless
/// [`TestTelemetryBuilder::redactor`] or
/// [`TestTelemetryBuilder::redaction_mode`] says otherwise.
#[derive(Clone)]
#[must_use]
pub struct TestTelemetryBuilder {
    service_name: String,
    // Only read when the `traces` feature is on (the sequential ID
    // generator feeds the tracer provider); without it the field is
    // set but never read.
    #[cfg_attr(not(feature = "traces"), allow(dead_code))]
    deterministic_ids: bool,
    // The redactor for the harness's span, log, and metric pipelines.
    // Resolved in `TestTelemetry::build`: an explicit redactor wins,
    // then the mode, then the default built-in in standard mode.
    // Only read when at least one signal feature is on.
    #[cfg_attr(
        not(any(feature = "traces", feature = "logs", feature = "metrics")),
        allow(dead_code)
    )]
    redactor: Option<Arc<dyn Redactor + UnwindSafe + RefUnwindSafe>>,
    #[cfg_attr(
        not(any(feature = "traces", feature = "logs", feature = "metrics")),
        allow(dead_code)
    )]
    redaction_mode: Option<RedactionMode>,
}

impl Default for TestTelemetryBuilder {
    fn default() -> Self {
        Self {
            service_name: "test-service".to_string(),
            deterministic_ids: false,
            redactor: None,
            redaction_mode: None,
        }
    }
}

impl fmt::Debug for TestTelemetryBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Manual impl: `Arc<dyn Redactor>` has no `Debug` (the trait
        // carries no `Debug` supertrait, deliberately — see
        // `redaction`), so the derive cannot cover the redactor fields.
        f.debug_struct("TestTelemetryBuilder")
            .field("service_name", &self.service_name)
            .field("deterministic_ids", &self.deterministic_ids)
            .finish_non_exhaustive()
    }
}

impl TestTelemetryBuilder {
    /// Set the `service.name` resource attribute for the harness.
    /// Defaults to `test-service`.
    pub fn service_name(mut self, name: impl Into<String>) -> Self {
        self.service_name = name.into();
        self
    }

    /// Use sequential trace and span IDs (counting up from 1) instead
    /// of random ones, for tests that pin IDs. Defaults to `false`.
    ///
    /// Timestamps stay non-deterministic (see the module docs), so this
    /// helps targeted assertions, not full snapshots.
    pub fn deterministic_ids(mut self, deterministic: bool) -> Self {
        self.deterministic_ids = deterministic;
        self
    }

    /// Use this redactor for the harness's span, log, and metric
    /// pipelines, instead of the default built-in one. Defaults to
    /// the built-in redactor in standard mode (see `redaction_mode`).
    pub fn redactor(mut self, redactor: Arc<dyn Redactor + UnwindSafe + RefUnwindSafe>) -> Self {
        self.redactor = Some(redactor);
        self
    }

    /// Use the built-in redactor in this mode for the harness's span,
    /// log, and metric pipelines. Defaults to standard. Ignored when
    /// [`TestTelemetryBuilder::redactor`] sets an explicit redactor.
    pub fn redaction_mode(mut self, mode: RedactionMode) -> Self {
        self.redaction_mode = Some(mode);
        self
    }

    /// Build the harness without installing any subscriber. Run code
    /// under [`TestTelemetry::subscriber`] to capture it.
    ///
    /// # Errors
    ///
    /// Returns an error if a provider cannot be built.
    pub fn build(self) -> Result<TestTelemetry> {
        TestTelemetry::build(self)
    }

    /// Build the harness and install its subscriber as the
    /// process-global default, like [`TestTelemetry::init_test`].
    ///
    /// # Errors
    ///
    /// Returns an error if a provider cannot be built, or if a tracing
    /// subscriber (or `log` logger) is already set globally.
    pub fn init_test(self) -> Result<TestTelemetry> {
        let telemetry = self.build()?;
        telemetry.install_global()?;
        Ok(telemetry)
    }
}

/// In-memory capture of emitted spans, logs, and metrics, for tests.
///
/// Build one with [`TestTelemetry::new`], [`TestTelemetry::builder`],
/// or [`TestTelemetry::init_test`]; run the code under test; then
/// assert on [`TestTelemetry::spans`], [`TestTelemetry::logs`], and
/// [`TestTelemetry::metrics`] — before shutting down (see the module
/// docs). Nothing is sent anywhere: there is no endpoint and no
/// network involved.
pub struct TestTelemetry {
    guard: Guard,
    #[cfg(feature = "traces")]
    spans: InMemorySpanExporter,
    #[cfg(feature = "logs")]
    logs: InMemoryLogExporter,
    #[cfg(feature = "metrics")]
    metrics_exporter: InMemoryMetricExporter,
    /// The redactor behind the log bridge (see `layers`); the span
    /// and metric pipelines hold their own clones. Only present when
    /// the `logs` feature is on.
    #[cfg(feature = "logs")]
    redactor: Arc<dyn Redactor>,
}

impl fmt::Debug for TestTelemetry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Manual impl: `Arc<dyn Redactor>` has no `Debug` (see the
        // `TestTelemetryBuilder` impl above for why).
        let mut debug = f.debug_struct("TestTelemetry");
        debug.field("guard", &self.guard);
        #[cfg(feature = "traces")]
        debug.field("spans", &self.spans);
        #[cfg(feature = "logs")]
        debug.field("logs", &self.logs);
        #[cfg(feature = "metrics")]
        debug.field("metrics_exporter", &self.metrics_exporter);
        debug.finish_non_exhaustive()
    }
}

impl TestTelemetry {
    /// Build a harness with defaults (service name `test-service`,
    /// random IDs), without installing any subscriber.
    ///
    /// # Errors
    ///
    /// Returns an error if a provider cannot be built.
    pub fn new() -> Result<Self> {
        Self::builder().build()
    }

    /// Start a builder for a harness with non-default options.
    pub fn builder() -> TestTelemetryBuilder {
        TestTelemetryBuilder::default()
    }

    /// Build a harness with defaults and install its subscriber as the
    /// process-global default.
    ///
    /// ```rust
    /// use spectro::TestTelemetry;
    ///
    /// let mut telemetry = TestTelemetry::init_test()?;
    /// tracing::info_span!("work").in_scope(|| {
    ///     tracing::info!("hello");
    /// });
    /// // With the `traces` feature off there is no span pipeline, so
    /// // the capture is empty; with it on, the span is there.
    /// # #[cfg(feature = "traces")]
    /// assert_eq!(telemetry.spans()?.len(), 1);
    /// # #[cfg(not(feature = "traces"))]
    /// assert_eq!(telemetry.spans()?.len(), 0);
    /// telemetry.shutdown()?;
    /// # Ok::<(), spectro::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if a provider cannot be built, or if a tracing
    /// subscriber (or `log` logger) is already set globally.
    pub fn init_test() -> Result<Self> {
        Self::builder().init_test()
    }

    /// Build a harness from a builder.
    fn build(builder: TestTelemetryBuilder) -> Result<Self> {
        #[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
        let resource = Resource::builder().with_service_name(builder.service_name.clone()).build();
        // An explicit redactor wins; otherwise the built-in one in
        // the requested mode (standard by default) — the same
        // resolution as `Config`'s builder.
        #[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
        let redactor: Arc<dyn Redactor> = builder.redactor.clone().unwrap_or_else(|| {
            Arc::new(BuiltInRedactor::new(
                builder.redaction_mode.unwrap_or_default(),
                Vec::<String>::new(),
            ))
        });
        #[cfg(feature = "traces")]
        let (trace_provider, spans) =
            providers::build_trace_provider(&resource, builder.deterministic_ids, &redactor);
        #[cfg(feature = "traces")]
        let trace_provider = Some(trace_provider);
        #[cfg(not(feature = "traces"))]
        let trace_provider = None;
        #[cfg(feature = "logs")]
        let (log_provider, logs) = providers::build_log_provider(&resource);
        #[cfg(feature = "logs")]
        let log_provider = Some(log_provider);
        #[cfg(not(feature = "logs"))]
        let log_provider = None;
        #[cfg(feature = "metrics")]
        let (metrics, metrics_exporter) = providers::build_metrics(&resource, &redactor)?;
        Ok(Self {
            guard: Guard {
                trace_provider,
                log_provider,
                #[cfg(feature = "metrics")]
                metrics: Some(metrics),
                #[cfg(all(feature = "metrics", feature = "prometheus"))]
                prometheus_listener: None,
                file_appender: None,
                // No exporter timeouts are configured for the harness,
                // so both shutdown bounds are the SDK's 5 s default.
                trace_shutdown_timeout: Duration::from_secs(5),
                log_shutdown_timeout: Duration::from_secs(5),
                service_name: builder.service_name,
                // The harness has no error callback; its metrics
                // pipeline exists exactly when the `metrics` feature
                // is on, so `Guard::stats` reports `Some(0)` for
                // metrics drops there and `None` without it.
                diagnostics: Arc::new(DiagnosticsState::new(None, cfg!(feature = "metrics"))),
            },
            #[cfg(feature = "traces")]
            spans,
            #[cfg(feature = "logs")]
            logs,
            #[cfg(feature = "metrics")]
            metrics_exporter,
            #[cfg(feature = "logs")]
            redactor,
        })
    }

    /// The subscriber routing `tracing` spans and events into this
    /// harness's in-memory providers, for scoped use with
    /// `tracing::subscriber::with_default`.
    ///
    /// Prefer [`TestTelemetry::init_test`] when the code under test
    /// spans threads: this install is scoped to the current thread,
    /// so spans created on other threads are not captured.
    #[must_use]
    pub fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
        tracing_subscriber::registry().with(self.layers())
    }

    /// Install this harness's subscriber as the process-global
    /// default. Only one global subscriber can exist; a second install
    /// fails with [`Error::SubscriberAlreadySet`].
    fn install_global(&self) -> Result<()> {
        use tracing_subscriber::util::SubscriberInitExt as _;
        tracing_subscriber::registry()
            .with(self.layers())
            .try_init()
            .map_err(|_| Error::SubscriberAlreadySet)
    }

    /// The subscriber layers routing `tracing` spans and events into
    /// the in-memory providers. No filter layer: everything is
    /// captured, whatever `RUST_LOG` says. No console layer: tests
    /// assert on the exporters, not on stdout.
    fn layers(&self) -> Vec<Box<dyn Layer<Registry> + Send + Sync>> {
        #[cfg_attr(not(any(feature = "traces", feature = "logs")), allow(unused_mut))]
        let mut layers: Vec<Box<dyn Layer<Registry> + Send + Sync>> = Vec::new();
        #[cfg(feature = "traces")]
        if let Some(provider) = &self.guard.trace_provider {
            use opentelemetry::trace::TracerProvider as _;
            layers.push(Box::new(OpenTelemetryLayer::new(
                provider.tracer(self.guard.service_name.clone()),
            )));
        }
        #[cfg(feature = "logs")]
        if let Some(provider) = &self.guard.log_provider {
            // The bridge is built over a redacting logger, so log
            // fields and bodies are scrubbed as the record is built —
            // before any processor or exporter sees them.
            let redacting = crate::redaction::logger::RedactingLoggerProvider::new(
                provider,
                self.redactor.clone(),
            );
            layers.push(Box::new(OpenTelemetryTracingBridge::new(&redacting)));
        }
        layers
    }

    /// The metrics handle, for recording instruments in the code under
    /// test. `None` when the `metrics` feature is off (the method does
    /// not exist at all then) — in practice always `Some`, because the
    /// harness always builds a metrics handle when the feature is on.
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn metrics_handle(&self) -> Option<&Metrics> {
        self.guard.metrics()
    }

    /// Flush all three providers, so pending spans, logs, and metrics
    /// reach the in-memory exporters. The `spans`, `logs`, and
    /// `metrics` accessors flush first, so explicit flushing is only
    /// needed when the test wants a flush point without reading.
    ///
    /// # Errors
    ///
    /// Returns the first flush error, if any.
    pub fn flush(&self) -> Result<()> {
        self.guard.flush()
    }

    /// Shut down all three providers.
    ///
    /// Read and assert captured data *before* calling this: shutdown
    /// wipes the span and log capture (see the module docs).
    /// Idempotent: a second call is a no-op returning `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns the first shutdown error, if any.
    pub fn shutdown(&mut self) -> Result<()> {
        self.guard.shutdown()
    }

    /// Shut down from async code, moving the blocking shutdown onto
    /// `tokio::task::spawn_blocking` like [`Guard::shutdown_async`].
    ///
    /// # Errors
    ///
    /// Returns the first shutdown error, if any, or an error if the
    /// shutdown task itself fails.
    #[cfg(feature = "tokio")]
    pub async fn shutdown_async(&mut self) -> Result<()> {
        self.guard.shutdown_async().await
    }

    /// Clear the captured spans, logs, and metrics without shutting
    /// down, so the next phase of a test starts from an empty capture.
    ///
    /// Data already queued in a batch processor but not yet flushed is
    /// not cleared: it still exports on the next flush. Flush first
    /// (or read through an accessor, which flushes) when the phase
    /// boundary must be exact.
    pub fn reset(&self) {
        #[cfg(feature = "traces")]
        self.spans.reset();
        #[cfg(feature = "logs")]
        self.logs.reset();
        #[cfg(feature = "metrics")]
        self.metrics_exporter.reset();
    }

    /// The service name this harness was built with.
    #[must_use]
    pub fn service_name(&self) -> &str {
        self.guard.service_name()
    }

    /// Flush, then return every span captured so far.
    ///
    /// Returns an empty vector when the `traces` feature is off: there
    /// is no span pipeline to capture from, and that is not an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the flush or the exporter read fails.
    pub fn spans(&self) -> Result<Vec<SpanData>> {
        #[cfg(feature = "traces")]
        {
            self.flush()?;
            self.spans
                .get_finished_spans()
                .map_err(|error| Error::shutdown(format!("span capture read: {error}")))
        }
        #[cfg(not(feature = "traces"))]
        {
            Ok(Vec::new())
        }
    }

    /// Flush, then return the captured span with the given name, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the flush or the exporter read fails.
    pub fn span_named(&self, name: &str) -> Result<Option<SpanData>> {
        Ok(self.spans()?.into_iter().find(|span| span.name.as_ref() == name))
    }

    /// Flush, then return every log record captured so far.
    ///
    /// Returns an empty vector when the `logs` feature is off: there is
    /// no log pipeline to capture from, and that is not an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the flush or the exporter read fails.
    pub fn logs(&self) -> Result<Vec<LogDataWithResource>> {
        #[cfg(feature = "logs")]
        {
            self.flush()?;
            self.logs
                .get_emitted_logs()
                .map_err(|error| Error::shutdown(format!("log capture read: {error}")))
        }
        #[cfg(not(feature = "logs"))]
        {
            Ok(Vec::new())
        }
    }

    /// Flush, then return the captured log whose body is the given
    /// message, if any. The body is the `tracing` event's message (or
    /// the `log` record's message, via the `log` bridge).
    ///
    /// # Errors
    ///
    /// Returns an error if the flush or the exporter read fails.
    pub fn log_with_message(&self, message: &str) -> Result<Option<LogDataWithResource>> {
        Ok(self.logs()?.into_iter().find(|log| {
            matches!(log.record.body(), Some(AnyValue::String(body)) if body.as_ref() == message)
        }))
    }

    /// Flush, then return every metric capture so far.
    ///
    /// Returns an empty vector when the `metrics` feature is off: there
    /// is no meter pipeline to capture from, and that is not an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the flush or the exporter read fails.
    pub fn metrics(&self) -> Result<Vec<ResourceMetrics>> {
        #[cfg(feature = "metrics")]
        {
            self.flush()?;
            self.metrics_exporter
                .get_finished_metrics()
                .map_err(|error| Error::shutdown(format!("metric capture read: {error}")))
        }
        #[cfg(not(feature = "metrics"))]
        {
            Ok(Vec::new())
        }
    }

    /// Flush, then report whether a metric with the given name was
    /// captured.
    ///
    /// A boolean, not the metric itself: the SDK's `Metric` type is not
    /// `Clone`, so a found metric cannot be returned by value. Assert
    /// on points through [`TestTelemetry::metrics`].
    ///
    /// # Errors
    ///
    /// Returns an error if the flush or the exporter read fails.
    pub fn has_metric_named(&self, name: &str) -> Result<bool> {
        Ok(self
            .metrics()?
            .iter()
            .flat_map(ResourceMetrics::scope_metrics)
            .flat_map(ScopeMetrics::metrics)
            .any(|metric| metric.name() == name))
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{RefUnwindSafe, UnwindSafe};

    use super::*;

    fn assert_unwind_safe<T: UnwindSafe + RefUnwindSafe>() {}

    /// Regression test: `TestTelemetryBuilder` must stay `UnwindSafe`
    /// and `RefUnwindSafe`. v1.1 (S3) added the `Arc<dyn Redactor>`
    /// field, which silently dropped both auto traits until
    /// semver-checks caught it against 0.1.0.
    #[test]
    fn test_telemetry_builder_is_unwind_safe() {
        assert_unwind_safe::<TestTelemetryBuilder>();
    }
}
