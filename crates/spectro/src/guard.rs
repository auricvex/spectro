//! Lifecycle guard: [`Guard`], returned by initialization and held for
//! the life of the process. Dropping it flushes best-effort; explicit
//! [`Guard::shutdown`] is the reporting path.

use std::fmt::{Debug, Formatter};
#[cfg(all(feature = "metrics", feature = "prometheus"))]
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;

use crate::diagnostics::{DiagnosticError, DiagnosticsState, Signal, Stats};
use crate::error::{Error, Result};
#[cfg(feature = "metrics")]
use crate::metrics::Metrics;
#[cfg(all(feature = "metrics", feature = "prometheus"))]
use crate::prometheus::Listener;

/// Guard managing the lifecycle of the observability stack.
///
/// Keep alive for the duration of your application. Dropping the guard
/// triggers a best-effort synchronous flush; for error reporting, call
/// [`Guard::shutdown`] explicitly. After [`Guard::shutdown`] (or
/// [`Guard::shutdown_async`]) returns, calling it again is a no-op that
/// returns `Ok(())`.
pub struct Guard {
    pub(crate) trace_provider: Option<SdkTracerProvider>,
    pub(crate) log_provider: Option<SdkLoggerProvider>,
    #[cfg(feature = "metrics")]
    pub(crate) metrics: Option<Metrics>,
    // M13: the standalone Prometheus listener started by `init()`;
    // `None` when the metrics exporter is not Prometheus or the
    // listener is disabled in [`crate::config::PrometheusConfig`].
    #[cfg(all(feature = "metrics", feature = "prometheus"))]
    pub(crate) prometheus_listener: Option<Listener>,
    // M12: the rolling file writer, if one was configured.
    pub(crate) file_appender: Option<crate::file_appender::FileAppender>,
    // MS5: per-signal shutdown bounds, resolved at init from the
    // configured exporter timeouts (see `crate::init::shutdown_timeout`
    // via `init_with_config`): the trace exporter's timeout, else the
    // global exporter's, else the SDK's 5 s default. `shutdown()` passes
    // these to the providers' `shutdown_with_timeout`, so a shutdown
    // waits at most this long per provider instead of the SDK default.
    // Metrics has no equivalent field: the SDK's periodic reader ignores
    // the timeout argument, so its shutdown stays on the SDK's internal
    // 5 s bound (see [`Guard::shutdown`]).
    pub(crate) trace_shutdown_timeout: Duration,
    // Bound for shutting down the log provider, resolved the same way
    // as `trace_shutdown_timeout`.
    pub(crate) log_shutdown_timeout: Duration,
    pub(crate) service_name: String,
    // S6: shared diagnostics state, fed by the layer installed at
    // init and snapshotted by [`Guard::stats`].
    pub(crate) diagnostics: Arc<DiagnosticsState>,
}

impl Debug for Guard {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("Guard");
        debug.field("service_name", &self.service_name);
        debug.field("traces", &self.trace_provider.is_some());
        debug.field("logs", &self.log_provider.is_some());
        #[cfg(feature = "metrics")]
        debug.field("metrics", &self.metrics.is_some());
        // M13: whether a Prometheus listener is held.
        #[cfg(all(feature = "metrics", feature = "prometheus"))]
        debug.field("prometheus_listener", &self.prometheus_listener.is_some());
        // M12: whether a file writer is held.
        debug.field("file_appender", &self.file_appender.is_some());
        // MS5: the per-signal shutdown bounds.
        debug.field("trace_shutdown_timeout", &self.trace_shutdown_timeout);
        debug.field("log_shutdown_timeout", &self.log_shutdown_timeout);
        // S6: the current diagnostics snapshot.
        debug.field("stats", &self.diagnostics.snapshot());
        debug.finish_non_exhaustive()
    }
}

impl Guard {
    /// Get the metrics handle, if one was built: metrics enabled, and
    /// either an OTLP endpoint configured, or the Console or Prometheus
    /// exporter kind (neither needs an endpoint). `None` when metrics
    /// are disabled, or when the metrics exporter is OTLP with no
    /// endpoint set.
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn metrics(&self) -> Option<&Metrics> {
        self.metrics.as_ref()
    }

    /// Get the address the Prometheus standalone listener is bound to,
    /// if it is running. `None` when the metrics exporter is not
    /// Prometheus or the listener is disabled in
    /// [`crate::config::PrometheusConfig`].
    #[cfg(all(feature = "metrics", feature = "prometheus"))]
    #[must_use]
    pub fn prometheus_addr(&self) -> Option<SocketAddr> {
        self.prometheus_listener.as_ref().map(Listener::local_addr)
    }

    /// Get the service name.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Snapshot the SDK self-diagnostics: dropped spans, logs, and
    /// metrics, and failed export attempts per signal (see
    /// [`Stats`]).
    ///
    /// Drop counts are `None` until the SDK has reported them, which
    /// happens only at shutdown — so read the counts after
    /// [`Guard::shutdown`] or [`Guard::shutdown_async`], not before.
    /// `None` means "unknown", never "zero": before shutdown, drops
    /// may already have happened without the total being known yet.
    ///
    /// # Example
    ///
    /// ```
    /// use spectro::Config;
    ///
    /// let builder = Config::builder().service_name("stats-doc");
    /// # #[cfg(not(feature = "traces"))]
    /// # let builder = builder.disable_tracing();
    /// # #[cfg(not(feature = "logs"))]
    /// # let builder = builder.disable_logging();
    /// # #[cfg(not(feature = "metrics"))]
    /// # let builder = builder.disable_metrics();
    /// let mut guard = builder.init()?;
    /// let stats = guard.stats();
    /// assert_eq!(stats.trace_export_errors, 0);
    /// assert!(stats.spans_dropped.is_none(), "unknown until shutdown");
    /// guard.shutdown()?;
    /// # Ok::<(), spectro::Error>(())
    /// ```
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.diagnostics.snapshot()
    }

    /// Flush all pending telemetry without shutting down.
    ///
    /// Flushes the trace, log, and metrics providers, and the file
    /// writer when one is configured. Every provider is flushed even if
    /// an earlier one fails; the first error is returned.
    ///
    /// The flush is bounded by the SDK: the providers expose no
    /// flush-with-timeout API, and each processor's `force_flush` waits
    /// at most its internal 5 s. The configured exporter timeout is
    /// honoured by [`Guard::shutdown`], not here.
    ///
    /// # Errors
    ///
    /// Returns the first flush error, if any.
    pub fn flush(&self) -> Result<()> {
        flush_providers(
            self.trace_provider.as_ref(),
            self.log_provider.as_ref(),
            #[cfg(feature = "metrics")]
            self.metrics.as_ref(),
            self.file_appender.as_ref(),
            &self.diagnostics,
        )
    }

    /// Gracefully shut down all telemetry providers.
    ///
    /// This is preferred over relying on [`Drop`] because errors can be
    /// reported. Idempotent: a second call is a no-op returning `Ok(())`.
    /// Every provider is shut down even if an earlier one fails; the first
    /// error is returned. Safe to call from a non-tokio thread or from
    /// `spawn_blocking`. Do not call it from a single-threaded tokio
    /// runtime — use [`Guard::shutdown_async`] instead.
    ///
    /// Bounded: the flush is bounded by the SDK's internal 5 s per
    /// processor, and the trace and log providers then shut down with
    /// `shutdown_with_timeout`, using the per-signal exporter timeout
    /// resolved at init (default 10 s, else the SDK's 5 s default when
    /// no exporter is configured for the signal). The metrics provider
    /// takes the same call, but SDK 0.33.1's periodic reader ignores
    /// the timeout argument and shuts down on its internal 5 s bound,
    /// so the metrics shutdown is bounded by the SDK, not by the
    /// configured timeout.
    ///
    /// The flush runs first on purpose: the SDK's
    /// `shutdown_with_timeout` discards the final export's result (it
    /// maps the batch worker's reply to `Ok(())`), so without the flush
    /// a failing final export would be silently swallowed. Flushing
    /// first reports it — `force_flush` returns the export result —
    /// and the first error across both phases is returned.
    ///
    /// No runtime check enforces the single-threaded rule above: tokio
    /// exposes no API that distinguishes a current-thread worker from a
    /// `spawn_blocking` thread (both report the same `Handle` and both
    /// carry a task ID), so a check would falsely reject the documented
    /// `spawn_blocking` pattern. The rule is enforced by documentation
    /// and by the regression test that proves [`Guard::shutdown_async`]
    /// and `spawn_blocking` shutdowns complete from a current-thread
    /// runtime.
    ///
    /// Dropped spans and logs are reported through [`Guard::stats`],
    /// not here: the SDK reports its drop totals as log events during
    /// this shutdown, and the guard records them (see [`Stats`]). A
    /// shutdown that dropped records still returns `Ok(())` unless an
    /// export itself failed.
    ///
    /// # Errors
    ///
    /// Returns the first shutdown error, if any.
    pub fn shutdown(&mut self) -> Result<()> {
        // MS5: flush first (see the docs above), so a failing final
        // export is reported instead of swallowed by the SDK shutdown.
        // Every provider is still shut down even when the flush failed;
        // the flush error wins because it happened first.
        let mut first = flush_providers(
            self.trace_provider.as_ref(),
            self.log_provider.as_ref(),
            #[cfg(feature = "metrics")]
            self.metrics.as_ref(),
            self.file_appender.as_ref(),
            &self.diagnostics,
        )
        .err();
        // The providers move out here; remember which existed so the
        // drop counts can be finalized below.
        let had_traces = self.trace_provider.is_some();
        let had_logs = self.log_provider.is_some();
        if let Err(error) = shutdown_providers(
            self.trace_provider.take(),
            self.trace_shutdown_timeout,
            self.log_provider.take(),
            self.log_shutdown_timeout,
            &self.diagnostics,
        ) {
            if first.is_none() {
                first = Some(error);
            }
        }
        // S6: the SDK emits its drop totals at the start of the
        // providers' shutdown, so the counts are known now even when
        // the shutdown itself failed; fill in zero for any present
        // provider that reported no drops.
        self.diagnostics.finalize(had_traces, had_logs);
        // M13: stop accepting scrapes before shutting down the
        // providers, so no scrape races provider shutdown.
        #[cfg(all(feature = "metrics", feature = "prometheus"))]
        if let Some(listener) = self.prometheus_listener.take() {
            if let Err(error) = listener.stop() {
                if first.is_none() {
                    first = Some(error);
                }
            }
        }
        #[cfg(feature = "metrics")]
        if let Some(metrics) = self.metrics.take() {
            if let Err(error) = metrics.shutdown() {
                if let Error::Shutdown(message) = &error {
                    self.diagnostics.report(DiagnosticError {
                        signal: Signal::Metrics,
                        message: message.clone(),
                    });
                }
                if first.is_none() {
                    first = Some(error);
                }
            }
        }
        // M12: flush the file writer last, then drop it, so a second
        // shutdown is a no-op for the file too. `first` is `mut` in both
        // feature configurations for exactly this block.
        if let Some(appender) = self.file_appender.take() {
            if let Err(error) = appender.flush() {
                if first.is_none() {
                    first = Some(Error::shutdown(format!("file appender flush: {error}")));
                }
            }
        }
        match first {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Gracefully shut down all telemetry providers, from async code.
    ///
    /// Moves the blocking shutdown onto `tokio::task::spawn_blocking`, so
    /// the caller's worker thread is never blocked. Same first-error and
    /// idempotency rules as [`Guard::shutdown`].
    ///
    /// # Errors
    ///
    /// Returns the first shutdown error, if any, or an error if the
    /// shutdown task itself fails.
    #[cfg(feature = "tokio")]
    pub async fn shutdown_async(&mut self) -> Result<()> {
        let trace_provider = self.trace_provider.take();
        let trace_shutdown_timeout = self.trace_shutdown_timeout;
        let log_provider = self.log_provider.take();
        let log_shutdown_timeout = self.log_shutdown_timeout;
        #[cfg(feature = "metrics")]
        let metrics = self.metrics.take();
        // M12: the file writer moves into the blocking task with the
        // providers, and is flushed there.
        let file_appender = self.file_appender.take();
        // M13: the Prometheus listener moves in too, and is stopped
        // there before the providers shut down.
        #[cfg(all(feature = "metrics", feature = "prometheus"))]
        let prometheus_listener = self.prometheus_listener.take();
        // S6: the diagnostics state moves in too, for the same
        // reporting and finalization as `shutdown`.
        let diagnostics = Arc::clone(&self.diagnostics);
        tokio::task::spawn_blocking(move || {
            // MS5: flush first, on the blocking thread (same reason as
            // `shutdown`: the SDK shutdown swallows the final export's
            // result, so the flush is the reporting path).
            let mut first = flush_providers(
                trace_provider.as_ref(),
                log_provider.as_ref(),
                #[cfg(feature = "metrics")]
                metrics.as_ref(),
                file_appender.as_ref(),
                &diagnostics,
            )
            .err();
            let had_traces = trace_provider.is_some();
            let had_logs = log_provider.is_some();
            if let Err(error) = shutdown_providers(
                trace_provider,
                trace_shutdown_timeout,
                log_provider,
                log_shutdown_timeout,
                &diagnostics,
            ) {
                if first.is_none() {
                    first = Some(error);
                }
            }
            // S6: finalize the drop counts, as in `shutdown`.
            diagnostics.finalize(had_traces, had_logs);
            #[cfg(all(feature = "metrics", feature = "prometheus"))]
            if let Some(listener) = prometheus_listener {
                if let Err(error) = listener.stop() {
                    if first.is_none() {
                        first = Some(error);
                    }
                }
            }
            #[cfg(feature = "metrics")]
            if let Some(metrics) = metrics {
                if let Err(error) = metrics.shutdown() {
                    if let Error::Shutdown(message) = &error {
                        diagnostics.report(DiagnosticError {
                            signal: Signal::Metrics,
                            message: message.clone(),
                        });
                    }
                    if first.is_none() {
                        first = Some(error);
                    }
                }
            }
            if let Some(appender) = file_appender {
                if let Err(error) = appender.flush() {
                    if first.is_none() {
                        first = Some(Error::shutdown(format!("file appender flush: {error}")));
                    }
                }
            }
            match first {
                Some(error) => Err(error),
                None => Ok(()),
            }
        })
        .await
        .map_err(|error| Error::shutdown(format!("shutdown task failed: {error}")))?
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // Best-effort flush only; errors are swallowed and never panic.
        // Explicit shutdown() is the reporting path.
        let _ = self.flush();
    }
}

/// Flush the trace, log, and metrics providers and the file writer,
/// returning the first error. Every provider is flushed even if an
/// earlier one fails.
///
/// Each provider error is also reported to the diagnostics callback
/// (see `DiagnosticsState::report`),
/// so a failing export notifies the callback as well as the caller.
/// The file writer has no signal and is not reported to the callback;
/// its failure still surfaces through the returned error.
///
/// This is the shared body of [`Guard::flush`] and the flush-first
/// phase of [`Guard::shutdown`]/[`Guard::shutdown_async`]: the SDK's
/// `shutdown_with_timeout` discards the final export's result, so the
/// flush is the only path that reports a failing export.
fn flush_providers(
    trace_provider: Option<&SdkTracerProvider>,
    log_provider: Option<&SdkLoggerProvider>,
    #[cfg(feature = "metrics")] metrics: Option<&Metrics>,
    file_appender: Option<&crate::file_appender::FileAppender>,
    diagnostics: &DiagnosticsState,
) -> Result<()> {
    let mut first: Option<Error> = None;
    if let Some(provider) = trace_provider {
        if let Err(error) = provider.force_flush() {
            let message = format!("trace flush: {error}");
            diagnostics
                .report(DiagnosticError { signal: Signal::Traces, message: message.clone() });
            first = Some(Error::shutdown(message));
        }
    }
    if let Some(provider) = log_provider {
        if let Err(error) = provider.force_flush() {
            let message = format!("log flush: {error}");
            diagnostics.report(DiagnosticError { signal: Signal::Logs, message: message.clone() });
            if first.is_none() {
                first = Some(Error::shutdown(message));
            }
        }
    }
    #[cfg(feature = "metrics")]
    if let Some(metrics) = metrics {
        if let Err(error) = metrics.flush() {
            // `Metrics::flush` already wraps the SDK error as
            // `Error::Shutdown("metrics flush: ...")`; report its
            // inner message so the callback sees the same text.
            if let Error::Shutdown(message) = &error {
                diagnostics
                    .report(DiagnosticError { signal: Signal::Metrics, message: message.clone() });
            }
            if first.is_none() {
                first = Some(error);
            }
        }
    }
    // M12: the file writer flushes with everything else.
    if let Some(appender) = file_appender {
        if let Err(error) = appender.flush() {
            if first.is_none() {
                first = Some(Error::shutdown(format!("file appender flush: {error}")));
            }
        }
    }
    match first {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Shut down the trace and log providers, returning the first error.
///
/// Each provider is shut down with `shutdown_with_timeout` and its own
/// bound (see [`Guard::shutdown`]), so a shutdown waits at most the
/// configured exporter timeout per provider.
///
/// Each provider error is also reported to the diagnostics callback,
/// as in [`flush_providers`].
fn shutdown_providers(
    trace_provider: Option<SdkTracerProvider>,
    trace_timeout: Duration,
    log_provider: Option<SdkLoggerProvider>,
    log_timeout: Duration,
    diagnostics: &DiagnosticsState,
) -> Result<()> {
    let mut first: Option<Error> = None;
    if let Some(provider) = trace_provider {
        if let Err(error) = provider.shutdown_with_timeout(trace_timeout) {
            let message = format!("trace shutdown: {error}");
            diagnostics
                .report(DiagnosticError { signal: Signal::Traces, message: message.clone() });
            first = Some(Error::shutdown(message));
        }
    }
    if let Some(provider) = log_provider {
        if let Err(error) = provider.shutdown_with_timeout(log_timeout) {
            let message = format!("log shutdown: {error}");
            diagnostics.report(DiagnosticError { signal: Signal::Logs, message: message.clone() });
            if first.is_none() {
                first = Some(Error::shutdown(message));
            }
        }
    }
    match first {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry_sdk::trace::SdkTracerProvider;

    use super::*;

    /// A guard with real trace and log providers and nothing else, for
    /// lifecycle tests that do not need a full `init()`.
    fn test_guard() -> Guard {
        Guard {
            trace_provider: Some(SdkTracerProvider::builder().build()),
            log_provider: Some(SdkLoggerProvider::builder().build()),
            #[cfg(feature = "metrics")]
            metrics: None,
            #[cfg(all(feature = "metrics", feature = "prometheus"))]
            prometheus_listener: None,
            file_appender: None,
            trace_shutdown_timeout: Duration::from_secs(5),
            log_shutdown_timeout: Duration::from_secs(5),
            service_name: "test-svc".to_string(),
            diagnostics: Arc::new(DiagnosticsState::new(None, false)),
        }
    }

    #[test]
    fn shutdown_is_idempotent() {
        let mut guard = test_guard();
        guard.shutdown().expect("first shutdown succeeds");
        guard.shutdown().expect("second shutdown is a no-op");
        // Dropping after shutdown flushes nothing and never panics.
    }

    #[test]
    fn stats_are_unknown_before_shutdown_and_zero_after() {
        let mut guard = test_guard();
        let stats = guard.stats();
        assert_eq!(stats.spans_dropped, None, "unknown until shutdown");
        assert_eq!(stats.logs_dropped, None, "unknown until shutdown");
        assert_eq!(stats.metrics_dropped, None, "test guard has no metrics pipeline");
        assert_eq!(stats.trace_export_errors, 0);
        guard.shutdown().expect("shutdown succeeds");
        let stats = guard.stats();
        assert_eq!(
            stats.spans_dropped,
            Some(0),
            "no drop event fired, so shutdown finalized the count to zero"
        );
        assert_eq!(stats.logs_dropped, Some(0));
        guard.shutdown().expect("second shutdown is a no-op");
        assert_eq!(guard.stats(), stats, "a second shutdown changes nothing");
    }

    #[test]
    fn drop_without_shutdown_is_best_effort() {
        drop(test_guard());
    }
}
