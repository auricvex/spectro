//! Initialization: [`init_with_config`] and [`ConfigBuilder::init`].
//!
//! The default path is synchronous and needs no async runtime: OTLP/HTTP
//! uses the SDK's blocking client on SDK-owned background threads.
//!
//! Sending is opt-in: if no OTLP endpoint is configured anywhere (builder
//! or environment), initialization still succeeds, but only console output
//! is produced and one clear line says telemetry is not being exported.
//! Nothing is ever sent to the spec's `localhost:4318` default silently.
//!
//! The work is split across the `init/` submodules: [`layers`](self::layers)
//! builds the subscriber layers, [`providers`](self::providers) builds the
//! signal providers, [`resource`](self::resource) builds the `OTel` `resource`,
//! and [`validate`](self::validate) checks the configuration. This file
//! keeps the entry points and the wiring between them.

mod layers;
mod providers;
mod resource;
mod validate;

use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
pub(crate) use layers::JsonWithTraceIds;
#[cfg(feature = "traces")]
use opentelemetry::trace::TracerProvider as _;
#[cfg(not(feature = "logs"))]
use opentelemetry_sdk::logs::SdkLoggerProvider;
#[cfg(not(feature = "traces"))]
use opentelemetry_sdk::trace::SdkTracerProvider;
#[cfg(feature = "traces")]
use tracing_opentelemetry::OpenTelemetryLayer;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use self::layers::{base_layers, file_appender_layer};
#[cfg(feature = "logs")]
use self::providers::build_log_provider;
#[cfg(feature = "metrics")]
use self::providers::build_metrics;
#[cfg(all(feature = "metrics", feature = "prometheus"))]
use self::providers::start_prometheus_listener;
#[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
use self::resource::build_resource;
use self::validate::{check_signal_features, validate_sampling};
#[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
use crate::config::ExporterKind;
use crate::config::{Config, ConfigBuilder, Exporter};
use crate::diagnostics::{DiagnosticsLayer, DiagnosticsState};
use crate::error::{Error, Result};
use crate::guard::Guard;

impl ConfigBuilder {
    /// Build the configuration and initialize the observability stack.
    ///
    /// Equivalent to `init_with_config(self.build()?)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration is invalid (for example a bad
    /// environment variable or an out-of-range sampling ratio), if an
    /// exporter cannot be built, or if a tracing subscriber is already set.
    pub fn init(self) -> Result<Guard> {
        init_with_config(self.build()?)
    }
}

/// Initialize the observability stack with a pre-built configuration.
///
/// Prefer [`ConfigBuilder::init`] for a fluent API. Only the binary calls
/// this, once; libraries must never call it.
///
/// If no OTLP endpoint is configured, initialization succeeds with
/// console-only output and logs one clear line saying telemetry is not
/// being exported. An endpoint set on one signal's exporter enables
/// export for that signal alone; signals without an endpoint stay
/// console-only.
///
/// # Errors
///
/// Returns an error if the configuration is invalid, if an exporter
/// cannot be built, if a required cargo feature is missing (for example
/// tracing without the `traces` feature, or an endpoint without any
/// transport feature), if the Prometheus listener cannot bind its
/// address, or if a tracing subscriber is already set.
pub fn init_with_config(config: Config) -> Result<Guard> {
    validate_sampling(&config)?;
    check_signal_features(
        config.tracing.is_some(),
        config.logs.is_some(),
        config.metrics.is_some(),
    )?;

    // Export is per signal: a signal exports via OTLP when its effective
    // exporter — the per-signal override, or the global exporter when the
    // signal does not override it — has an endpoint. A per-signal endpoint
    // alone enables export for that signal; signals without an endpoint
    // stay console-only. The per-signal builders resolve the effective
    // exporter the same way (`signal.exporter.or(global)`), so the gate
    // and the build can never disagree.
    let global_exporter = config.exporter.as_ref();
    let traces_exporting = signal_exports(
        config.tracing.as_ref().and_then(|tracing| tracing.exporter.as_ref()),
        global_exporter,
    );
    let logs_exporting = signal_exports(
        config.logs.as_ref().and_then(|logs| logs.exporter.as_ref()),
        global_exporter,
    );
    let metrics_exporting = signal_exports(
        config.metrics.as_ref().and_then(|metrics| metrics.exporter.as_ref()),
        global_exporter,
    );
    let exporting = traces_exporting || logs_exporting || metrics_exporting;
    #[cfg(not(any(feature = "otlp-http", feature = "otlp-grpc", feature = "otlp-json")))]
    if exporting {
        return Err(Error::invalid_config(
            "exporter",
            "OTLP export requires a transport feature (otlp-http, otlp-grpc, or otlp-json)",
        ));
    }

    #[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
    let resource = build_resource(&config);

    // Context propagation is about context flow, not export: install the
    // configured propagators whenever the traces feature is on, even if
    // tracing itself is disabled or console-only.
    #[cfg(feature = "traces")]
    crate::propagate::set_global_propagator(&config);

    // No explicit `LogTracer::init()` here: `try_init()` below installs
    // the `log` bridge itself, with the subscriber's max-level hint so
    // the filter still decides. Installing a logger beforehand makes
    // `try_init()` fail with `SetLoggerError`.

    // Only the traces/logs blocks push extra layers; without those
    // features the binding is never mutated.
    #[cfg_attr(not(any(feature = "traces", feature = "logs")), allow(unused_mut))]
    let mut layers = base_layers(&config);

    // M12: file appender, built before any provider (see `file_appender_layer`).
    let file_appender = file_appender_layer(&config, &mut layers)?;

    #[cfg(feature = "traces")]
    let trace_provider = match config
        .tracing
        .as_ref()
        .map(|tracing| tracing.exporter_kind.unwrap_or(ExporterKind::Otlp))
    {
        Some(ExporterKind::Otlp) if traces_exporting => {
            let provider = crate::tracing::build_tracer_provider(&config, &resource)?;
            let tracer = provider.tracer(config.service_name.clone());
            layers.push(Box::new(OpenTelemetryLayer::new(tracer)));
            Some(provider)
        }
        Some(ExporterKind::Console) => {
            // M12: finished spans print to stdout through the official
            // stdout exporter (see `crate::console`).
            let provider = crate::console::build_console_tracer_provider(&config, &resource)?;
            let tracer = provider.tracer(config.service_name.clone());
            layers.push(Box::new(OpenTelemetryLayer::new(tracer)));
            Some(provider)
        }
        _ => None,
    };
    #[cfg(not(feature = "traces"))]
    let trace_provider: Option<SdkTracerProvider> = None;

    #[cfg(feature = "logs")]
    let log_provider = build_log_provider(&config, &resource, logs_exporting, &mut layers)?;
    #[cfg(not(feature = "logs"))]
    let log_provider: Option<SdkLoggerProvider> = None;

    #[cfg(feature = "metrics")]
    let metrics = build_metrics(&config, resource, metrics_exporting)?;

    #[cfg(all(feature = "metrics", feature = "prometheus"))]
    let prometheus_listener = start_prometheus_listener(&config, metrics.as_ref())?;

    // S6: the diagnostics layer captures the SDK's own drop and error
    // events (see `crate::diagnostics`). It is installed as a plain
    // layer, not wrapped in `.with_filter(...)`: the SDK emits its
    // drop warnings reentrantly from inside the log bridge's
    // `on_event`, and a filtered layer that disabled the outer event
    // would trip tracing-subscriber's filter bookkeeping when that
    // nested event dispatches. The layer checks the target itself in
    // `on_event`, so user spans and logs never reach its counters.
    // The state is shared with the guard, which snapshots it as
    // [`Stats`](crate::diagnostics::Stats).
    #[cfg(feature = "metrics")]
    let has_metrics = metrics.is_some();
    #[cfg(not(feature = "metrics"))]
    let has_metrics = false;
    let diagnostics = Arc::new(DiagnosticsState::new(config.on_error.clone(), has_metrics));
    layers.push(Box::new(DiagnosticsLayer::new(Arc::clone(&diagnostics))));

    tracing_subscriber::registry()
        .with(layers)
        .try_init()
        .map_err(|_| Error::SubscriberAlreadySet)?;

    log_initialized(&config, exporting);

    // MS5: shutdown is bounded per signal by the configured exporter
    // timeout (see `shutdown_timeout`); without an exporter for a
    // signal the SDK's 5 s default applies.
    let trace_shutdown_timeout = shutdown_timeout(
        config.tracing.as_ref().and_then(|tracing| tracing.exporter.as_ref()),
        config.exporter.as_ref(),
    );
    let log_shutdown_timeout = shutdown_timeout(
        config.logs.as_ref().and_then(|logs| logs.exporter.as_ref()),
        config.exporter.as_ref(),
    );

    Ok(Guard {
        trace_provider,
        log_provider,
        #[cfg(feature = "metrics")]
        metrics,
        // M12: the file writer, flushed on shutdown (see `guard.rs`).
        file_appender,
        // M13: the Prometheus listener, stopped on shutdown.
        #[cfg(all(feature = "metrics", feature = "prometheus"))]
        prometheus_listener,
        trace_shutdown_timeout,
        log_shutdown_timeout,
        service_name: config.service_name,
        diagnostics,
    })
}

/// Log the one line that says whether telemetry is being exported.
///
/// The line appears exactly once per initialization, with one field
/// per signal — `exporting`, `console`, `prometheus` (metrics only),
/// or `off` — and whether an error callback is registered
/// (`on_error`, `set` or `unset`), so an operator can confirm at
/// startup what is flowing where and whether failures will be
/// reported through the callback.
fn log_initialized(config: &Config, exporting: bool) {
    #[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
    let (traces, logs, metrics) = (
        signal_state(
            config
                .tracing
                .as_ref()
                .map(|tracing| tracing.exporter_kind.unwrap_or(ExporterKind::Otlp)),
            signal_exports(
                config.tracing.as_ref().and_then(|tracing| tracing.exporter.as_ref()),
                config.exporter.as_ref(),
            ),
        ),
        signal_state(
            config.logs.as_ref().map(|logs| logs.exporter_kind.unwrap_or(ExporterKind::Otlp)),
            signal_exports(
                config.logs.as_ref().and_then(|logs| logs.exporter.as_ref()),
                config.exporter.as_ref(),
            ),
        ),
        signal_state(
            config
                .metrics
                .as_ref()
                .map(|metrics| metrics.exporter_kind.unwrap_or(ExporterKind::Otlp)),
            signal_exports(
                config.metrics.as_ref().and_then(|metrics| metrics.exporter.as_ref()),
                config.exporter.as_ref(),
            ),
        ),
    );
    #[cfg(not(any(feature = "traces", feature = "logs", feature = "metrics")))]
    let (traces, logs, metrics) = ("off", "off", "off");
    let on_error = if config.on_error.is_some() { "set" } else { "unset" };
    if exporting {
        tracing::info!(
            service.name = %config.service_name,
            service.version = %config.service_version,
            environment = %config.environment,
            traces = traces,
            logs = logs,
            metrics = metrics,
            on_error = on_error,
            "Observability initialized",
        );
    } else {
        tracing::info!(
            service.name = %config.service_name,
            service.version = %config.service_version,
            environment = %config.environment,
            traces = traces,
            logs = logs,
            metrics = metrics,
            on_error = on_error,
            "Observability initialized (console only — no OTLP endpoint configured, telemetry is not being exported)",
        );
    }
}

/// One signal's state for the startup line: exporting via OTLP, the
/// console or Prometheus kind, or off (disabled, or OTLP with no
/// endpoint, so no provider exists for the signal).
#[cfg(any(feature = "traces", feature = "logs", feature = "metrics"))]
fn signal_state(kind: Option<ExporterKind>, exporting: bool) -> &'static str {
    match kind {
        Some(ExporterKind::Otlp) if exporting => "exporting",
        Some(ExporterKind::Console) => "console",
        Some(ExporterKind::Prometheus) => "prometheus",
        _ => "off",
    }
}

/// Whether one signal exports via OTLP: its effective exporter — the
/// per-signal override, or the global exporter when the signal does not
/// override it — has an endpoint. A per-signal exporter without an
/// endpoint overrides the global one wholesale, so it also disables
/// export for that signal when a global endpoint is set.
fn signal_exports(signal_exporter: Option<&Exporter>, global_exporter: Option<&Exporter>) -> bool {
    signal_exporter.or(global_exporter).is_some_and(|exporter| exporter.endpoint.is_some())
}

/// Resolve the shutdown bound for one signal.
///
/// The signal exporter's configured timeout wins, then the global
/// exporter's; with no exporter for the signal the SDK's 5 s default
/// shutdown bound applies. The exporter timeout is the per-export
/// deadline, so it is also the right bound for the final export a
/// shutdown performs: a shutdown waits at most this long per provider
/// (traces, then logs, then metrics), and the first export error is
/// reported instead of being masked by a later success.
fn shutdown_timeout(
    signal_exporter: Option<&Exporter>,
    global_exporter: Option<&Exporter>,
) -> Duration {
    signal_exporter
        .or(global_exporter)
        .map_or_else(|| Duration::from_secs(5), |exporter| exporter.timeout)
}
